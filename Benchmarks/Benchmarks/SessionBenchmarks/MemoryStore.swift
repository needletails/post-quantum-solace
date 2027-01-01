import Crypto
import DoubleRatchetKit
import Foundation
import PQSSession
import SessionEvents
import SessionModels

/// A device's database, in memory. As a real one does, it gives out a new object for every row it reads.
actor MemoryStore: PQSStore, PQSRecoveryStore {
    private var context: Data?
    private var identities: [UUID: Data] = [:]
    private var contacts: [UUID: Data] = [:]
    private var communications: [UUID: Data] = [:]
    private var messages: [UUID: EncryptedMessage] = [:]
    private var messageIds: [String: UUID] = [:]
    private var jobs: [UUID: JobModel] = [:]
    private var sent: [String: OutboundDeviceSendRecord] = [:]
    private var accepted: [String: AcceptedEnvelopeRecord] = [:]

    // MARK: The session

    func createLocalSessionContext(_ data: Data) { context = data }
    func updateLocalSessionContext(_ data: Data) { context = data }
    func deleteLocalSessionContext() { context = nil }
    func fetchLocalSessionContext() throws -> Data {
        guard let context else { throw PQSError.databaseNotInitialized }
        return context
    }
    func fetchLocalDeviceSalt(keyData: Data) -> Data { keyData + Data("salt".utf8) }
    func deleteLocalDeviceSalt() {}

    // MARK: Rows

    func createSessionIdentity(_ session: SessionIdentity) { identities[session.id] = session.data }
    func updateSessionIdentity(_ session: SessionIdentity) { identities[session.id] = session.data }
    func deleteSessionIdentity(_ id: UUID) { identities[id] = nil }
    func fetchSessionIdentities() -> [SessionIdentity] { identities.map { SessionIdentity(id: $0.key, data: $0.value) } }

    func createContact(_ contact: ContactModel) { contacts[contact.id] = contact.data }
    func updateContact(_ contact: ContactModel) { contacts[contact.id] = contact.data }
    func deleteContact(_ id: UUID) { contacts[id] = nil }
    func fetchContacts() -> [ContactModel] { contacts.map { ContactModel(id: $0.key, data: $0.value) } }

    func createCommunication(_ communication: BaseCommunication) { communications[communication.id] = communication.data }
    func updateCommunication(_ communication: BaseCommunication) { communications[communication.id] = communication.data }
    func deleteCommunication(_ communication: BaseCommunication) { communications[communication.id] = nil }
    func fetchCommunications() -> [BaseCommunication] { communications.map { BaseCommunication(id: $0.key, data: $0.value) } }

    // MARK: Messages

    func createMessage(_ message: EncryptedMessage, symmetricKey: SymmetricKey) {
        messages[message.id] = message
        messageIds[message.sharedId] = message.id
    }
    func updateMessage(_ message: EncryptedMessage, symmetricKey: SymmetricKey) { messages[message.id] = message }
    func deleteMessage(_ message: EncryptedMessage) {
        messages[message.id] = nil
        messageIds[message.sharedId] = nil
    }
    func fetchMessage(id: UUID) throws -> EncryptedMessage {
        guard let message = messages[id] else { throw PQSError.databaseNotInitialized }
        return try copy(message)
    }
    func fetchMessage(sharedId: String) throws -> EncryptedMessage {
        guard let message = try fetchMessageIfExists(sharedId: sharedId) else { throw PQSError.databaseNotInitialized }
        return message
    }
    func fetchMessageIfExists(sharedId: String) throws -> EncryptedMessage? {
        try messageIds[sharedId].flatMap { messages[$0] }.map(copy)
    }
    func fetchMessages(sharedCommunicationId: UUID) -> [MessageRecord] { [] }
    func messageCount(sharedIdentifier: UUID) -> Int { messages.count }
    func streamMessages(sharedIdentifier: UUID) -> (AsyncThrowingStream<EncryptedMessage, any Error>, AsyncThrowingStream<EncryptedMessage, any Error>.Continuation?) {
        (AsyncThrowingStream { $0.finish() }, nil)
    }

    private func copy(_ message: EncryptedMessage) throws -> EncryptedMessage {
        try EncryptedMessage(
            id: message.id, communicationId: message.communicationId, sessionContextId: message.sessionContextId,
            sharedId: message.sharedId, sequenceNumber: message.sequenceNumber, data: message.data)
    }

    // MARK: Jobs

    func fetchJobs() -> [JobModel] { Array(jobs.values) }
    func createJob(_ job: JobModel) { jobs[job.id] = job }
    func updateJob(_ job: JobModel) { jobs[job.id] = job }
    func deleteJob(_ job: JobModel) { jobs[job.id] = nil }
    func updateSessionIdentity(_ session: SessionIdentity, andPreparedJob job: JobModel) {
        updateSessionIdentity(session)
        updateJob(job)
    }

    func createMediaJob(_ packet: DataPacket) {}
    func fetchAllMediaJobs() -> [DataPacket] { [] }
    func fetchMediaJobs(recipient: String, symmetricKey: SymmetricKey) -> [DataPacket] { [] }
    func fetchMediaJob(synchronizationIdentifier: String, symmetricKey: SymmetricKey) -> DataPacket? { nil }
    func fetchMediaJob(id: UUID) -> DataPacket? { nil }
    func deleteMediaJob(_ id: UUID) {}

    // MARK: Recovery

    func upsertOutboundDeviceSendRecord(_ record: OutboundDeviceSendRecord) { sent[record.envelopeMessageId] = record }
    func fetchOutboundDeviceSendRecord(sharedId: String, recipientDeviceId: UUID) -> OutboundDeviceSendRecord? {
        sent.values.first { $0.sharedId == sharedId && $0.recipientDeviceId == recipientDeviceId }
    }
    func fetchOutboundDeviceSendRecord(envelopeMessageId: String) -> OutboundDeviceSendRecord? { sent[envelopeMessageId] }
    func deleteOutboundDeviceSendRecords(sharedId: String) { sent = sent.filter { $0.value.sharedId != sharedId } }

    func upsertAcceptedEnvelope(_ record: AcceptedEnvelopeRecord) {
        for key in record.lookupKeys { accepted[key] = record }
    }
    func fetchAcceptedEnvelope(senderSecretName: String, senderDeviceId: UUID, envelopeMessageId: String) -> AcceptedEnvelopeRecord? {
        accepted["\(senderSecretName)|\(senderDeviceId.uuidString)|\(envelopeMessageId)"]
    }
    func fetchAcceptedEnvelope(senderSecretName: String, senderDeviceId: UUID, frameFingerprint: Data) -> AcceptedEnvelopeRecord? {
        accepted[AcceptedEnvelopeRecord.fingerprintStorageKey(
            senderSecretName: senderSecretName, senderDeviceId: senderDeviceId, frameFingerprint: frameFingerprint)]
    }
    func pruneAcceptedEnvelopes(olderThan date: Date) -> Int {
        let old = accepted.filter { $0.value.acceptedAt < date }
        for key in old.keys { accepted[key] = nil }
        return Set(old.values).count
    }
}
