import Crypto
import DoubleRatchetKit
import Foundation
import NeedleTailLogger
import PQSSession
import SessionEvents
import SessionModels

struct Unsupported: Error {}

/// The server's part: everyone's published keys.
actor KeyServer {
    private var configurations: [String: UserConfiguration] = [:]
    private var curveKeys: [String: [UserConfiguration.SignedOneTimePublicKey]] = [:]
    private var kemKeys: [String: [UserConfiguration.SignedMLKEMOneTimeKey]] = [:]

    func publish(_ configuration: UserConfiguration, for name: String) {
        configurations[name] = configuration
        curveKeys[name] = configuration.signedOneTimePublicKeys
        kemKeys[name] = configuration.signedMLKEMOneTimePublicKeys
    }

    func configuration(of name: String) throws -> UserConfiguration {
        guard let configuration = configurations[name] else { throw PQSError.userNotFound }
        return configuration
    }

    func add(_ keys: [UserConfiguration.SignedOneTimePublicKey], for name: String) { curveKeys[name, default: []] += keys }
    func add(_ keys: [UserConfiguration.SignedMLKEMOneTimeKey], for name: String) { kemKeys[name, default: []] += keys }

    /// One key of each kind, which nobody gets again.
    func takeOneTimeKeys(of name: String) throws -> OneTimeKeys {
        let signingKey = try Curve25519.Signing.PublicKey(rawRepresentation: configuration(of: name).signingPublicKey)
        return OneTimeKeys(
            x25519: try curveKeys[name]?.popLast()?.verified(using: signingKey),
            mlKEM: try kemKeys[name]?.popLast()?.verified(using: signingKey))
    }

    func keyIds(of name: String, _ kind: KeyKind) -> [UUID] {
        switch kind {
        case .x25519: curveKeys[name, default: []].map(\.id)
        case .mlKEM: kemKeys[name, default: []].map(\.id)
        }
    }

    func removeKeys(of name: String, _ kind: KeyKind, id: UUID? = nil) {
        switch kind {
        case .x25519: curveKeys[name]?.removeAll { id == nil || $0.id == id }
        case .mlKEM: kemKeys[name]?.removeAll { id == nil || $0.id == id }
        }
    }
}

/// A message on its way.
struct Letter: Sendable {
    let message: SignedRatchetMessage
    let metadata: SignedRatchetMessageMetadata
}

/// A device's connection to the server.
struct Connection: PQSTransport, PQSKeyDirectory, PQSRecoveryTransport {
    let server: KeyServer
    let outgoing: AsyncStream<Letter>.Continuation

    func sendMessage(_ message: SignedRatchetMessage, metadata: SignedRatchetMessageMetadata) async throws {
        outgoing.yield(Letter(message: message, metadata: metadata))
    }
    func createUploadPacket(secretName: String, deviceId: UUID, recipient: MessageRecipient, metadata: Data) async throws {}

    func findConfiguration(for secretName: String) async throws -> UserConfiguration { try await server.configuration(of: secretName) }
    func publishUserConfiguration(_ configuration: UserConfiguration, recipient secretName: String, recipient identity: UUID) async throws {
        await server.publish(configuration, for: secretName)
    }
    func fetchOneTimeKeys(for secretName: String, deviceId: String) async throws -> OneTimeKeys { try await server.takeOneTimeKeys(of: secretName) }
    func fetchOneTimeKeyIdentities(for secretName: String, deviceId: String, type: KeyKind) async throws -> [UUID] {
        await server.keyIds(of: secretName, type)
    }
    func updateOneTimeKeys(for secretName: String, deviceId: String, keys: [UserConfiguration.SignedOneTimePublicKey]) async throws {
        await server.add(keys, for: secretName)
    }
    func updateOneTimeMLKEMKeys(for secretName: String, deviceId: String, keys: [UserConfiguration.SignedMLKEMOneTimeKey]) async throws {
        await server.add(keys, for: secretName)
    }
    func batchDeleteOneTimeKeys(for secretName: String, with id: String, type: KeyKind) async throws {
        await server.removeKeys(of: secretName, type)
    }
    func deleteOneTimeKeys(for secretName: String, with id: String, type: KeyKind) async throws {
        if let id = UUID(uuidString: id) { await server.removeKeys(of: secretName, type, id: id) }
    }

    // Nothing that is measured rotates keys or loses a message. If that changes, the benchmark must stop.
    func publishRotatedKeys(for secretName: String, deviceId: String, rotated keys: RotatedPublicKeys) async throws { throw Unsupported() }
    func sendOutOfBandResendRequest(failedEnvelopeMessageIds: [String], to secretName: String, deviceId: UUID, requestingDeviceId: UUID) async throws { throw Unsupported() }
    func sendOutOfBandResendUnavailable(unavailableEnvelopeMessageIds: [String], to secretName: String, deviceId: UUID, respondingDeviceId: UUID) async throws { throw Unsupported() }
}

/// The app, which hears of every message that was read and stored.
struct App: MessageStoreObserver, MessagingPolicy, RecoveryObserver {
    let read: AsyncStream<Void>.Continuation

    func createdMessage(_ message: EncryptedMessage) async { read.yield() }
    func updatedMessage(_ message: EncryptedMessage) async {}
    func deletedMessage(_ message: EncryptedMessage) async {}
    func createdContact(_ contact: Contact) async throws {}
    func removedCommunication(_ type: MessageRecipient) async throws {}
    func synchronize(contact: Contact, requestFriendship: Bool, notifyPeerOfCreation: Bool) async throws {}
    func transportContactMetadata() async throws {}
    func pushContactMetadata(to secretName: String) async throws {}
    func updateContact(_ contact: Contact) async throws {}
    func contactMetadata(changed for: Contact) async {}
    func updatedCommunication(_ model: BaseCommunication, members: Set<String>) async {}
    func createdChannel(_ model: BaseCommunication) async {}

    func synchronizeCommunication(recipient: MessageRecipient, sharedIdentifier: String, metadata: Data) async throws {}
    func requestFriendshipStateChange(recipient: MessageRecipient, blockData: Data?, metadata: Data, currentState: FriendshipMetadata.State) async throws {}
    func deliveryStateChanged(recipient: MessageRecipient, metadata: Data) async throws {}
    func createdContact(recipient: MessageRecipient) async throws {}
    func requestMetadata(recipient: MessageRecipient) async throws {}
    func editMessage(recipient: MessageRecipient, metadata: Data) async throws {}
    func shouldPersist(transportInfo: Data?) -> Bool { true }
    func shouldReplayNonPersistentOutbound(transportInfo: Data?) -> Bool { false }
    func shouldSyncToSiblings(transportInfo: Data?) -> Bool { true }
    func retrieveUserInfo(_ transportInfo: Data?) async -> (secretName: String, deviceId: String)? { nil }
    func updateCryptoMessageMetadata(_ message: CryptoMessage, sharedMessageId: String) -> CryptoMessage { message }
    func updateEncryptableMessageMetadata(
        _ message: EncryptedMessage, transportInfo: Data?, identity: SessionIdentity, recipient: MessageRecipient
    ) async -> EncryptedMessage { message }
    func shouldFinishCommunicationSynchronization(_ transportInfo: Data?) -> Bool { false }
    func processMessage(_ message: CryptoMessage, senderSecretName: String, senderDeviceId: UUID) async -> Bool { true }
    func shouldSendAutomaticDeliveryReceipts() async -> Bool { false }

    func inboundRecoveryDeferred(senderSecretName: String, senderDeviceId: UUID, failedSharedMessageId: String, failureClass: String) async {}
    func inboundMessagePendingRecovery(senderSecretName: String, senderDeviceId: UUID, sharedMessageId: String) async {}
    func inboundCiphertextAccepted(sharedMessageId: String) async {}
    func inboundContentUnrecoverable(senderSecretName: String, senderDeviceId: UUID, sharedMessageId: String) async {}
    func isInboundRecoveryPlaceholder(transportInfo: Data?) -> Bool { false }
    func outboundMessageUnrecoverable(sharedMessageId: String, reason: String) async {}
    func reestablishmentEpisodeDidEnd(senderSecretName: String, senderDeviceId: UUID) async {}
    func linkedDeviceReportedPotentialCompromise(deviceId: UUID, intentId: UUID?) async {}
    func peerAccountIdentityChanged(secretName: String, deviceId: UUID, failedSharedMessageId: String?) async {}
    func shouldSuppressInboundRecoveryFromSender(_ senderSecretName: String) async -> Bool { false }
    func preferredOnlinePeerDeviceId(for secretName: String) async -> UUID? { nil }
}

/// Writes nothing. The library's own writes a file for every session.
struct NoAudit: PQSAuditSink {
    var isEnabled: Bool { false }
    func configure(isEnabled: Bool) {}
    func log(_ channel: PQSAuditLog.Channel, _ message: @autoclosure () -> String, level: Level) {}
}
