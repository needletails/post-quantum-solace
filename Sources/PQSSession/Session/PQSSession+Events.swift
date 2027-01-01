//
//  SessionEvents.swift
//  post-quantum-solace
//
//  Created by Cole M on 2024-09-14.
//
//  Copyright (c) 2025 NeedleTails Organization.
//
//  This project is licensed under the AGPL-3.0 License.
//
//  See the LICENSE file for more information.
//
//  This file is part of the Post-Quantum Solace SDK, which provides
//  post-quantum cryptographic session management capabilities.
//

import Foundation
import NeedleTailAsyncSequence
import SessionEvents
import SessionModels
import Crypto
import DoubleRatchetKit
import NeedleTailLogger

/// Extension to `PQSSession` providing all event-driven messaging, contact management, and protocol conformance for session events.
///
/// This extension implements the core logic for sending and receiving messages, managing contacts, updating delivery states, and handling
/// communication synchronization. It also provides the concrete implementation for the `ContactService` protocol, allowing the session to
/// interact with the rest of the system in a modular, event-driven fashion.
///
/// - Handles outbound and inbound message flows, including encryption, key refresh, and persistence decisions.
/// - Manages contact creation, updates, and friendship state changes.
/// - Provides hooks for delivery state updates, metadata requests, and message editing.
/// - Ensures all operations are performed securely and asynchronously, leveraging the actor model for thread safety.

// MARK: PQSSession Events

public extension PQSSession {
    /// Sends an encrypted text message to a specified recipient with optional metadata and destruction settings.
    ///
    /// This method handles the complete message lifecycle including automatic key refresh, message encryption,
    /// and delivery through the transport layer. It automatically refreshes one-time keys if the supply is low
    /// (see `PQSSessionConstants.oneTimeKeyLowWatermark`) to ensure continuous communication capability.
    ///
    /// ## Message Flow
    /// 1. **Key Refresh**: Automatically refreshes one-time keys if supply is low
    /// 2. **Message Creation**: Constructs a `CryptoMessage` with provided parameters
    /// 3. **Encryption**: Encrypts the message using Double Ratchet protocol
    /// 4. **Delivery**: Sends the encrypted message through the transport layer
    ///
    /// ## Usage Example
    /// ```swift
    /// try await session.send(
    ///     recipient: .nickname("alice"),
    ///     text: "Hello, how are you?",
    ///     metadata: try BinaryEncoder().encode(MyAppMetadata(priority: .high)),
    ///     destructionTime: 3600 // Message self-destructs in 1 hour
    /// )
    /// ```
    ///
    /// `metadata` is an opaque `Data` blob owned by the application; the SDK
    /// encrypts and forwards it untouched alongside the message envelope.
    ///
    /// - Parameters:
    ///   - recipient: The intended recipient of the message. Can be a nickname, group, or other recipient type.
    ///   - text: The text content of the message. Defaults to an empty string.
    ///   - transportInfo: Optional transport-specific data for routing or delivery context.
    ///   - metadata: Additional metadata associated with the message (timestamps, flags, etc.).
    ///   - destructionTime: Optional time interval in seconds after which the message should be automatically destroyed.
    ///     If `nil`, the message persists indefinitely.
    ///   - coalescingKey: Optional supersede key for ephemeral (non-persisted) state publishes.
    ///     When set, enqueueing replaces any pending job with the same key on the same recipient
    ///     device lane instead of accumulating behind it. Ignored for persisted messages.
    ///
    /// - Throws:
    ///   - `PQSError.sessionNotInitialized` if the session is not properly initialized
    ///   - `PQSError.databaseNotInitialized` if the database delegate is not set
    ///   - `PQSError.transportNotInitialized` if the transport delegate is not set
    ///   - `PQSError.invalidSignature` if cryptographic operations fail
    ///   - `PQSError.drainedKeys` if key refresh fails due to insufficient keys
    ///
    /// - Important: This method automatically handles key refresh when needed. Ensure your transport delegate
    ///   is properly configured to handle key upload/download operations.
    /// - Note: Messages with `destructionTime` set will be automatically deleted after the specified duration.
    ///   This deletion happens on both sender and recipient devices.
    func send(
        recipient: MessageRecipient,
        text: String = "",
        transportInfo: Data? = nil,
        metadata: Data = .init(),
        destructionTime: TimeInterval? = nil,
        sharedIdOverride: String? = nil,
        shouldPersistOverride: Bool? = nil,
        targetDeviceId: UUID? = nil,
        coalescingKey: String? = nil
    ) async throws {
        do {
            let message = CryptoMessage(
                text: text,
                metadata: metadata,
                recipient: recipient,
                transportInfo: transportInfo,
                sentDate: Date(),
                destructionTime: destructionTime)
            
            try await processWrite(
                message: message,
                session: self,
                sharedIdOverride: sharedIdOverride,
                shouldPersistOverride: shouldPersistOverride,
                targetDeviceId: targetDeviceId,
                coalescingKey: coalescingKey
            )
        } catch {
            logger.log(level: .error, message: "\(error)")
            throw error
        }
    }
    
    /// Receives and processes an inbound encrypted message from another user.
    ///
    /// This method handles the complete inbound message lifecycle including automatic key refresh,
    /// message decryption, and processing through the task processor. It automatically refreshes
    /// one-time keys if the supply is low (see `PQSSessionConstants.oneTimeKeyLowWatermark`) to ensure continuous communication capability.
    ///
    /// ## Message Processing Flow
    /// 1. **Key Refresh**: Automatically refreshes one-time keys if supply is low
    /// 2. **Message Validation**: Verifies the signed ratchet message authenticity
    /// 3. **Decryption**: Decrypts the message using Double Ratchet protocol
    /// 4. **Processing**: Handles the message through the task processor
    /// 5. **Persistence**: Stores the message if required by the session delegate
    ///
    /// ## Usage Example
    /// ```swift
    /// // Called by your transport layer when receiving a message
    /// try await session.receiveMessage(
    ///     message: signedRatchetMessage,
    ///     sender: "alice",
    ///     deviceId: UUID(),
    ///     messageId: "msg_123"
    /// )
    /// ```
    ///
    /// - Parameters:
    ///   - message: The signed ratchet message containing the encrypted payload and cryptographic metadata.
    ///   - sender: The secret name of the message sender for authentication and routing.
    ///   - deviceId: The unique identifier of the sender's device for multi-device support.
    ///   - messageId: A unique identifier for the message used for deduplication and tracking.
    ///
    /// - Throws:
    ///   - `PQSError.sessionNotInitialized` if the session is not properly initialized
    ///   - `PQSError.databaseNotInitialized` if the database delegate is not set
    ///   - `PQSError.invalidSignature` if message signature verification fails
    ///   - `PQSError.drainedKeys` if key refresh fails due to insufficient keys
    ///   - `PQSError.sessionDecryptionError` if message decryption fails
    ///
    /// - Important: This method should be called by your transport layer implementation when
    ///   receiving messages from the network. It handles all the cryptographic processing automatically.
    /// - Note: The method automatically refreshes keys when needed, ensuring continuous communication
    ///   capability without manual intervention.
    func receiveMessage(
        message: SignedRatchetMessage,
        sender: String,
        deviceId: UUID,
        messageId: String,
        logicalMessageId: String? = nil
    ) async throws {
        if isInboundFailureQuarantined(sender: sender, deviceId: deviceId, messageId: messageId) {
            logger.log(level: .info, message: "Ignoring quarantined inbound message tuple for sender=\(sender) deviceId=\(deviceId.uuidString)")
            return
        }
        do {
            if !otkUploadCircuitOpen {
                if let sessionContext = await sessionContext, Self.localDeviceOneTimeKeysAreLow(in: sessionContext, type: .x25519) {
                    async let _ = await refreshOneTimeKeysTask()
                }
                if let sessionContext = await sessionContext, Self.localDeviceOneTimeKeysAreLow(in: sessionContext, type: .mlKEM) {
                    async let _ = await refreshMLKEMOneTimeKeysTask()
                }
            }
            
            let message = InboundTaskMessage(
                message: message,
                senderSecretName: sender,
                senderDeviceId: deviceId,
                sharedMessageId: messageId,
                logicalSharedId: logicalMessageId)
            
            try await messagePipeline.inboundTask(
                message,
                session: self)
            
        } catch {
            logger.log(level: .error, message: "Error during message processing: \(error)")
            throw error
        }
    }
    
    func requestMessageResend(
        sharedMessageId: String,
        senderName: String,
        senderDeviceId: UUID
    ) async throws {
        try await requestMessageResend(
            sharedMessageIds: [sharedMessageId],
            senderName: senderName,
            senderDeviceId: senderDeviceId)
    }
    
    func requestMessageResend(
        sharedMessageIds: [String],
        senderName: String,
        senderDeviceId: UUID
    ) async throws {
        let sharedMessageIds = sharedMessageIds.filter { !$0.isEmpty }
        guard !sharedMessageIds.isEmpty else { return }
        
        guard let context = await sessionContext else {
            throw PQSError.sessionNotInitialized
        }
        
        // Strict §4.1: retry requests are out-of-band. They must not
        // select a Double Ratchet session, mint/demote/promote a lane, or encrypt.
        let requestingDeviceId = context.sessionUser.deviceId
        // Mark sent/transported only after the authenticated OOB write succeeds so a
        // transport failure leaves the tuple retryable (no false suppress / attempt burn).
        try await transportDelegate?.sendOutOfBandResendRequest(
            failedEnvelopeMessageIds: sharedMessageIds,
            to: senderName,
            deviceId: senderDeviceId,
            requestingDeviceId: requestingDeviceId)
        markPeerResendRequestSent(
            sender: senderName,
            deviceId: senderDeviceId,
            failedMessageId: sharedMessageIds[0])
        markPeerResendRequestTransported(
            sender: senderName,
            deviceId: senderDeviceId,
            failedMessageIds: sharedMessageIds)
        logger.log(
            level: .info,
            message: "pqs.recovery.resendRequestSubmittedOutOfBand sender=\(senderName) deviceId=\(senderDeviceId) requestingDeviceId=\(requestingDeviceId) requestedCount=\(sharedMessageIds.count) ids=\(sharedMessageIds.joined(separator: ","))")
    }
    
    @discardableResult
    func handleOutOfBandResendRequest(
        from senderName: String,
        deviceId senderDeviceId: UUID,
        failedSharedMessageIds: [String]
    ) async throws -> PQSSession.OutOfBandResendResult {
        try await messagePipeline.handleOutOfBandResendRequest(
            from: senderName,
            deviceId: senderDeviceId,
            failedSharedMessageIds: failedSharedMessageIds,
            session: self)
    }
    
    /// Applies an authenticated transport-level terminal-unavailable notice.
    /// The transport must verify origin/signature before invoking this method.
    func handleOutOfBandResendUnavailable(
        from senderName: String,
        deviceId senderDeviceId: UUID,
        unavailableEnvelopeMessageIds: [String]
    ) async {
        _ = await clearPendingResends(
            sender: senderName,
            deviceId: senderDeviceId,
            messageIds: unavailableEnvelopeMessageIds)
        let delegate = sessionDelegate
        for messageId in unavailableEnvelopeMessageIds {
            // The sender's replay already landed; its earlier "unavailable" answer is stale.
            if wasInboundResendSettled(sender: senderName, deviceId: senderDeviceId, sharedId: messageId) {
                auditSink.log(.recovery, "pqs.recovery.unavailableNoticeIgnored reason=alreadyRecovered sharedId=\(messageId) sender=\(senderName) deviceId=\(senderDeviceId.uuidString)")
                continue
            }
            let newlyTerminal = markInboundContentUnrecoverable(
                sender: senderName,
                deviceId: senderDeviceId,
                sharedId: messageId)
            guard newlyTerminal else { continue }
            auditSink.log(.recovery, "pqs.recovery.contentUnrecoverable sharedId=\(messageId) sender=\(senderName) deviceId=\(senderDeviceId.uuidString) reason=oobUnavailable")
            // Protocol signal: drives the transport's terminal purge of the
            // spool copy.
            _ = await scheduleTransportProtocolWork {
                await delegate?.inboundContentUnrecoverable(
                    senderSecretName: senderName,
                    senderDeviceId: senderDeviceId,
                    sharedMessageId: messageId)
            }
        }
    }
    
    // MARK: Outbound
    
    /// Processes an outbound message by encrypting and sending it to all target devices.
    ///
    /// This internal method handles the outbound message processing pipeline, including session validation,
    /// message encryption using the Double Ratchet protocol, and delivery to all devices associated with
    /// the recipient. It determines whether messages should be persisted based on the session delegate's
    /// `shouldPersist` method.
    ///
    /// ## Processing Flow
    /// 1. **Session Validation**: Ensures session context and cache are available
    /// 2. **Key Retrieval**: Gets the database symmetric key for encryption
    /// 3. **Persistence Decision**: Determines if the message should be stored locally
    /// 4. **Encryption & Delivery**: Encrypts and sends to all recipient devices
    ///
    /// - Parameters:
    ///   - message: The cryptographic message to be processed and sent.
    ///   - session: The current cryptographic session instance.
    ///
    /// - Throws:
    ///   - `PQSError.sessionNotInitialized` if the session context is not available
    ///   - `PQSError.databaseNotInitialized` if the cache is not available
    ///   - `PQSError.invalidSignature` if cryptographic operations fail
    ///   - `PQSError.transportNotInitialized` if the transport delegate is not set
    ///
    /// - Important: This method is called internally by `send`. It handles the complex
    ///   logic of multi-device delivery and persistence decisions.
    /// - Note: The method automatically handles device discovery and ensures messages are delivered
    ///   to all devices associated with the recipient.
    internal func processWrite(
        message: CryptoMessage,
        session: PQSSession,
        sharedIdOverride: String? = nil,
        shouldPersistOverride: Bool? = nil,
        targetDeviceId: UUID? = nil,
        coalescingKey: String? = nil
    ) async throws {
        
        guard let sessionContext = await session.sessionContext else {
            throw PQSError.sessionNotInitialized
        }
        guard let cache = await session.cache else {
            throw PQSError.databaseNotInitialized
        }
        
        let symmetricKey = try await getDatabaseSymmetricKey()
        let mySecretName = sessionContext.sessionUser.secretName
        
        var shouldPersist = shouldPersistOverride ?? (sessionDelegate?.shouldPersist(transportInfo: message.transportInfo) == false ? false : true)
        
        if let data = message.transportInfo {
            do {
                let event = try BinaryDecoder().decode(TransportEvent.self, from: data)
                switch event {
                case .sessionReestablishment:
                    shouldPersist = false
                case .linkedDeviceReprovisioning:
                    shouldPersist = false
                case .synchronizeOneTimeKeys(_):
                    shouldPersist = false
                case .refreshOneTimeKeys:
                    shouldPersist = false
                case .publishedOneTimeKeysReplenished:
                    shouldPersist = false
                }
            } catch {}
        }
        
        try await messagePipeline.outboundTask(
            message: message,
            cache: cache,
            symmetricKey: symmetricKey,
            session: session,
            sender: mySecretName,
            type: message.recipient,
            sharedIdOverride: sharedIdOverride,
            targetDeviceId: targetDeviceId,
            shouldPersist: shouldPersist,
            coalescingKey: coalescingKey,
            logger: logger)
    }
    
    func createConversation(
        sender: String,
        recipient: MessageRecipient,
        channelName: String,
        administrator: String,
        members: Set<String>,
        operators: Set<String>,
        title: String? = nil,
        image: Data? = nil,
        imageVersion: UInt64? = nil,
        welcomeMessage: String? = nil,
        transportInfo: Data? = nil,
        shouldSynchronize: Bool = true
    ) async throws {
        
        guard let cache else {
            throw PQSError.databaseNotInitialized
        }
        
        let info = ChannelInfo(
            name: channelName,
            administrator: administrator,
            members: members,
            operators: operators,
            title: title
        ).updatingImage(image, version: imageVersion)
        
        let metadata = try BinaryEncoder().encode(info)
        
        try await messagePipeline.createChannelCommunication(
            sender: sender,
            recipient: recipient,
            channelName: channelName,
            administrator: administrator,
            members: members,
            operators: operators,
            symmetricKey: getDatabaseSymmetricKey(),
            session: self,
            cache: cache,
            metadata: metadata,
            shouldSynchronize: shouldSynchronize)
        
        if let welcomeMessage, let transportInfo {
            try await send(
                recipient: recipient,
                text: welcomeMessage,
                transportInfo: transportInfo,
                metadata: metadata,
                destructionTime: nil)
        }
    }
    
    internal func createChannelCommunication(
        sender: String,
        recipient: MessageRecipient,
        channelName: String,
        administrator: String,
        members: Set<String>,
        operators: Set<String>,
        symmetricKey: SymmetricKey,
        session: PQSSession,
        cache: SessionCache,
        metadata: Data
    ) async throws {
        try await messagePipeline.createChannelCommunication(
            sender: sender,
            recipient: recipient,
            channelName: channelName,
            administrator: administrator,
            members: members,
            operators: operators,
            symmetricKey: getDatabaseSymmetricKey(),
            session: self,
            cache: cache,
            metadata: metadata)
    }
    
    func updateChannelMembership(
        channelName: String,
        administrator: String,
        members: Set<String>,
        operators: Set<String>,
        title: String? = nil,
        image: Data? = nil,
        imageVersion: UInt64? = nil,
        shouldSynchronize: Bool
    ) async throws {
        guard let cache else {
            throw PQSError.databaseNotInitialized
        }
        try await messagePipeline.updateChannelMembership(
            channelName: channelName,
            administrator: administrator,
            members: members,
            operators: operators,
            title: title,
            image: image,
            imageVersion: imageVersion,
            symmetricKey: getDatabaseSymmetricKey(),
            session: self,
            cache: cache,
            shouldSynchronize: shouldSynchronize)
    }
}

// MARK: - PQSSession ContactService Protocol Conformance

extension PQSSession: ContactService {
    
    /// Requires all necessary session parameters for processing.
    /// - Returns: A tuple containing all required session parameters.
    /// - Throws: An error if any of the required parameters are not initialized.
    private func requireAllSessionParameters() async throws -> (sessionContext: SessionContext,
                                                                cache: PQSPersistenceHost,
                                                                transportDelegate: PQSNetworkHost,
                                                                receiverDelegate: MessageStoreObserver,
                                                                sessionDelegate: PQSHostDelegate,
                                                                symmetricKey: SymmetricKey)
    {
        guard let sessionContext = await sessionContext else {
            throw PQSError.sessionNotInitialized
        }
        guard let cache else {
            throw PQSError.databaseNotInitialized
        }
        guard let transportDelegate else {
            throw PQSError.transportNotInitialized
        }
        guard let receiverDelegate else {
            throw PQSError.receiverDelegateNotSet
        }
        guard let sessionDelegate else {
            throw PQSError.sessionNotInitialized
        }
        let symmetricKey = try await getDatabaseSymmetricKey()
        
        return (sessionContext, cache, transportDelegate, receiverDelegate, sessionDelegate, symmetricKey)
    }
    
    /// Requires session parameters excluding the transport delegate.
    /// - Returns: A tuple containing the required session parameters.
    /// - Throws: An error if any of the required parameters are not initialized.
    func requireSessionParametersWithoutTransportDelegate() async throws -> (sessionContext: SessionContext,
                                                                             cache: PQSPersistenceHost,
                                                                             receiverDelegate: MessageStoreObserver,
                                                                             sessionDelegate: PQSHostDelegate,
                                                                             symmetricKey: SymmetricKey)
    {
        guard let sessionContext = await sessionContext else {
            throw PQSError.sessionNotInitialized
        }
        guard let cache else {
            throw PQSError.databaseNotInitialized
        }
        guard let receiverDelegate else {
            throw PQSError.receiverDelegateNotSet
        }
        guard let sessionDelegate else {
            throw PQSError.sessionNotInitialized
        }
        let symmetricKey = try await getDatabaseSymmetricKey()
        
        return (sessionContext, cache, receiverDelegate, sessionDelegate, symmetricKey)
    }
    
    // MARK: - Contact Management
    
    /// Adds a list of contacts to the session.
    /// - Parameter infos: An array of shared contact information to be added.
    /// - Throws: An error if the addition of contacts fails.
    public func addContacts(_ infos: [SharedContactInfo]) async throws {
        let params = try await requireAllSessionParameters()
        
        if let eventDelegate {
            try await eventDelegate.addContacts(
                infos,
                sessionContext: params.sessionContext,
                cache: params.cache,
                transport: params.transportDelegate,
                receiver: params.receiverDelegate,
                sessionDelegate: params.sessionDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger
            )
        } else {
            try await addContacts(
                infos,
                sessionContext: params.sessionContext,
                cache: params.cache,
                transport: params.transportDelegate,
                receiver: params.receiverDelegate,
                sessionDelegate: params.sessionDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger
            )
        }
    }
    
    /// Updates or creates a contact with the specified secret name and metadata.
    /// - Parameters:
    ///   - secretName: The secret name of the contact to be updated or created.
    ///   - metadata: Additional metadata associated with the contact.
    ///   - requestFriendship: A boolean indicating whether to request friendship.
    /// - Returns: A `ContactModel` representing the updated or created contact.
    /// - Throws: An error if the operation fails.
    public func createContact(
        secretName: String,
        metadata: Data = .init(),
        friendshipMetadata: FriendshipMetadata? = nil,
        requestFriendship: Bool,
        notifyPeerOfCreation: Bool = true,
        friendshipMetadataConflictPolicy: FriendshipMetadataConflictPolicy = .preferSettled
    ) async throws -> ContactModel {
        let params = try await requireAllSessionParameters()
        if let eventDelegate {
            return try await eventDelegate.createContact(
                secretName: secretName,
                metadata: metadata,
                friendshipMetadata: friendshipMetadata,
                requestFriendship: requestFriendship,
                notifyPeerOfCreation: notifyPeerOfCreation,
                sessionContext: params.sessionContext,
                cache: params.cache,
                transport: params.transportDelegate,
                receiver: params.receiverDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger,
                friendshipMetadataConflictPolicy: friendshipMetadataConflictPolicy
            )
        } else {
            return try await createContact(
                secretName: secretName,
                metadata: metadata,
                friendshipMetadata: friendshipMetadata,
                requestFriendship: requestFriendship,
                notifyPeerOfCreation: notifyPeerOfCreation,
                sessionContext: params.sessionContext,
                cache: params.cache,
                transport: params.transportDelegate,
                receiver: params.receiverDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger,
                friendshipMetadataConflictPolicy: friendshipMetadataConflictPolicy
            )
        }
    }
    
    /// Sends a communication synchronization request for the specified contact.
    /// - Parameter secretName: The secret name of the contact to synchronize with.
    /// - Throws: An error if the synchronization request fails.
    public func sendCommunicationSynchronization(contact secretName: String) async throws {
        let params = try await requireSessionParametersWithoutTransportDelegate()
        // On Contact Created attempt to create session identities
        _ = try await refreshIdentities(secretName: secretName, forceRefresh: true)
        if let eventDelegate {
            return try await eventDelegate.sendCommunicationSynchronization(
                recipient: .nickname(secretName),
                sessionContext: params.sessionContext,
                sessionDelegate: params.sessionDelegate,
                cache: params.cache,
                receiver: params.receiverDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger)
        } else {
            return try await sendCommunicationSynchronization(
                recipient: .nickname(secretName),
                sessionContext: params.sessionContext,
                sessionDelegate: params.sessionDelegate,
                cache: params.cache,
                receiver: params.receiverDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger)
        }
    }
    
    /// Requests a change in the friendship state for a specified contact.
    /// - Parameters:
    ///   - state: The new friendship state to be set.
    ///   - contact: The contact whose friendship state is to be changed.
    /// - Throws: An error if the request fails.
    public func requestFriendshipStateChange(
        state: FriendshipMetadata.State,
        contact: Contact
    ) async throws {
        let params = try await requireSessionParametersWithoutTransportDelegate()
        
        if let eventDelegate {
            return try await eventDelegate.requestFriendshipStateChange(
                state: state,
                contact: contact,
                cache: params.cache,
                receiver: params.receiverDelegate,
                sessionDelegate: params.sessionDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger
            )
        } else {
            return try await requestFriendshipStateChange(
                state: state,
                contact: contact,
                cache: params.cache,
                receiver: params.receiverDelegate,
                sessionDelegate: params.sessionDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger
            )
        }
    }
    
    /// Updates the delivery state of a specified message.
    /// - Parameters:
    ///   - message: The encrypted message whose delivery state is to be updated.
    ///   - deliveryState: The new delivery state to be set.
    ///   - messageRecipient: The recipient of the message.
    ///   - allowExternalUpdate: A boolean indicating whether to allow external updates.
    /// - Throws: An error if the update fails.
    public func updateMessageDeliveryState(
        _ message: EncryptedMessage,
        deliveryState: DeliveryState,
        messageRecipient: MessageRecipient,
        allowExternalUpdate: Bool = false
    ) async throws {
        let params = try await requireSessionParametersWithoutTransportDelegate()
        
        if let eventDelegate {
            return try await eventDelegate.updateMessageDeliveryState(
                message,
                deliveryState: deliveryState,
                messageRecipient: messageRecipient,
                allowExternalUpdate: allowExternalUpdate,
                sessionDelegate: params.sessionDelegate,
                cache: params.cache,
                receiver: params.receiverDelegate,
                symmetricKey: params.symmetricKey
            )
        } else {
            return try await updateMessageDeliveryState(
                message,
                deliveryState: deliveryState,
                messageRecipient: messageRecipient,
                allowExternalUpdate: allowExternalUpdate,
                sessionDelegate: params.sessionDelegate,
                cache: params.cache,
                receiver: params.receiverDelegate,
                symmetricKey: params.symmetricKey
            )
        }
    }
    
    /// Sends an acknowledgment that a contact has been created to the specified recipient.
    /// - Parameter secretName: The secret name of the recipient to acknowledge.
    /// - Throws: An error if the acknowledgment fails.
    public func sendContactCreatedAcknowledgment(recipient secretName: String) async throws {
        guard let sessionDelegate else { throw PQSError.sessionNotInitialized }
        if let eventDelegate {
            return try await eventDelegate.sendContactCreatedAcknowledgment(
                recipient: secretName,
                sessionDelegate: sessionDelegate,
                logger: logger
            )
        } else {
            return try await sendContactCreatedAcknowledgment(
                recipient: secretName,
                sessionDelegate: sessionDelegate,
                logger: logger
            )
        }
    }
    
    /// Requests metadata from a specified contact.
    /// - Parameter secretName: The secret name of the contact to request metadata from.
    /// - Throws: An error if the request fails.
    public func requestMetadata(from secretName: String) async throws {
        guard let sessionDelegate else { throw PQSError.sessionNotInitialized }
        if let eventDelegate {
            return try await eventDelegate.requestMetadata(
                from: secretName,
                sessionDelegate: sessionDelegate,
                logger: logger
            )
        } else {
            return try await requestMetadata(
                from: secretName,
                sessionDelegate: sessionDelegate,
                logger: logger
            )
        }
    }
    
    /// Requests the metadata of the current user.
    /// - Throws: An error if the request fails.
    public func requestMyMetadata() async throws {
        guard let sessionDelegate else { throw PQSError.sessionNotInitialized }
        if let eventDelegate {
            return try await eventDelegate.requestMyMetadata(
                sessionDelegate: sessionDelegate,
                logger: logger
            )
        } else {
            return try await requestMyMetadata(
                sessionDelegate: sessionDelegate,
                logger: logger
            )
        }
    }
    
    /// Edits the current message with new text.
    /// - Parameters:
    ///   - message: The encrypted message to be edited.
    ///   - newText: The new text to replace the current message text.
    /// - Throws: An error if the editing fails.
    public func editCurrentMessage(_ message: EncryptedMessage, newText: String) async throws {
        guard let cache else { throw PQSError.databaseNotInitialized }
        guard let receiverDelegate else { throw PQSError.receiverDelegateNotSet }
        guard let sessionDelegate else { throw PQSError.sessionNotInitialized }
        let symmetricKey = try await getDatabaseSymmetricKey()
        
        if let eventDelegate {
            return try await eventDelegate.editCurrentMessage(
                message,
                newText: newText,
                sessionDelegate: sessionDelegate,
                cache: cache,
                receiver: receiverDelegate,
                symmetricKey: symmetricKey,
                logger: logger
            )
        } else {
            return try await editCurrentMessage(
                message,
                newText: newText,
                sessionDelegate: sessionDelegate,
                cache: cache,
                receiver: receiverDelegate,
                symmetricKey: symmetricKey,
                logger: logger
            )
        }
    }
    
    /// Finds the communication associated with a specified message recipient.
    /// - Parameter messageRecipient: The recipient of the message to find communication for.
    /// - Returns: A `BaseCommunication` object representing the found communication.
    /// - Throws: An error if the communication cannot be found.
    public func conversation(for messageRecipient: MessageRecipient) async throws -> BaseCommunication {
        guard let cache else { throw PQSError.databaseNotInitialized }
        let symmetricKey = try await getDatabaseSymmetricKey()
        
        if let eventDelegate {
            return try await eventDelegate.conversation(
                for: messageRecipient,
                cache: cache,
                symmetricKey: symmetricKey
            )
        } else {
            return try await conversation(
                for: messageRecipient,
                cache: cache,
                symmetricKey: symmetricKey
            )
        }
    }

    /// Deletes a communication from the store and the in-memory cache together.
    ///
    /// Deleting on the persistence host directly leaves the cache holding the model, so
    /// ``conversation(for:)`` keeps returning a conversation the store no longer has.
    /// - Throws: `PQSError.databaseNotInitialized` before the cache exists, or the store's error.
    public func deleteCommunication(_ communication: BaseCommunication) async throws {
        guard let cache else { throw PQSError.databaseNotInitialized }
        try await cache.deleteCommunication(communication)
    }

    /// Deletes a contact from the store and the in-memory cache together.
    ///
    /// Deleting on the persistence host directly leaves the cache holding the model, so the
    /// next `createContact` for that name finds a contact the store no longer has and fails
    /// updating its row.
    /// - Throws: `PQSError.databaseNotInitialized` before the cache exists, or the store's error.
    public func deleteContact(_ id: UUID) async throws {
        guard let cache else { throw PQSError.databaseNotInitialized }
        try await cache.deleteContact(id)
    }

    /// Stores a contact record the host changed, in the store and in the session's copy of its
    /// contacts. A session that has not read its contacts reads none for this: its first read
    /// loads the record as stored.
    ///
    /// Updating on the persistence host directly leaves the cache holding the older record,
    /// and the session's next write of that contact (a friendship change, a peer's friendship
    /// packet, refreshed keys) stores that older record: the host's change is gone.
    /// - Throws: `PQSError.databaseNotInitialized` before the cache exists, or the store's error.
    public func updateContact(_ contact: ContactModel) async throws {
        guard let cache else { throw PQSError.databaseNotInitialized }
        try await cache.updateContact(contact)
    }

    /// Runs `change`, one read, change and store of a contact record, with no other change of
    /// a contact in between, the host's or the session's own.
    ///
    /// A host that changes a record reads it from its store, sets its value and stores it
    /// with `updateContact(_:)`. The session changes records too: a block, a peer's friendship
    /// packet, a peer's new devices. Made at the same moment, each stored a record without the
    /// other's value. `change` holds the whole of one change, its read included. It must not
    /// start another one, which would wait for this one to end.
    ///
    /// `change` runs where the caller runs (`isolation`), so a caller inside an actor uses that
    /// actor's state in it as it does outside.
    public func changingContacts<T>(
        isolation: isolated (any Actor)? = #isolation,
        _ change: () async throws -> T
    ) async throws -> T {
        guard let cache = await cache else { return try await change() }
        await cache.beginContactChange()
        do {
            let result = try await change()
            await cache.endContactChange()
            return result
        } catch {
            await cache.endContactChange()
            throw error
        }
    }
}
