//
//  PQSSessionStore.swift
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

import DoubleRatchetKit
import Foundation
import SessionModels
import Crypto

// MARK: - SortOrder Enum

/// An enumeration representing the order in which items can be sorted.
/// - `ascending`: Represents an ascending order.
/// - `descending`: Represents a descending order.
public enum SortOrder: Sendable {
    case ascending, descending
}

// MARK: - MessageRecord Struct

/// A struct that wraps a private message along with its associated shared communication ID.
/// This struct is used to manage encrypted messages in a secure manner.
public struct MessageRecord: Sendable {
    /// The unique identifier for the shared communication associated with the message.
    public let sharedCommunicationId: UUID

    /// The encrypted message.
    public let message: EncryptedMessage

    /// Initializes a new instance of `MessageRecord`.
    /// - Parameters:
    ///   - sharedCommunicationId: The unique identifier for the shared communication.
    ///   - message: The encrypted message to be wrapped.
    public init(sharedCommunicationId: UUID, message: EncryptedMessage) {
        self.sharedCommunicationId = sharedCommunicationId
        self.message = message
    }
}

// MARK: - Persistence protocols

/// Typical host store: core CRUD plus recovery ledgers on one object.
public typealias PQSPersistenceHost = PQSStore & PQSRecoveryStore

public extension PQSStore {
    /// Source-compatible default for 4.x hosts: delete then create. Not atomic;
    /// see the requirement's documentation.
    func replaceLocalSessionContext(_ data: Data) async throws {
        try await deleteLocalSessionContext()
        try await createLocalSessionContext(data)
    }

    /// A store has no contact changes of its own to keep apart: see the requirement.
    func changingContacts<T: Sendable>(_ change: @Sendable () async throws -> T) async throws -> T {
        try await change()
    }
}

/// Core session persistence. The atomic identity+job commit is required.
public protocol PQSStore: Sendable {
    /// Creates a local device configuration with the provided data.
    /// - Parameter data: The configuration data to be stored.
    /// - Throws: An error if the operation fails, such as if the data is invalid or if there is a database error.
    func createLocalSessionContext(_ data: Data) async throws

    /// Retrieves the local device configuration.
    /// - Returns: The configuration data stored in the database.
    /// - Throws: An error if the operation fails, such as if the configuration does not exist or if there is a database error.
    func fetchLocalSessionContext() async throws -> Data

    /// Retrieves the local device salt.
    /// - Returns: The salt data associated with the local device.
    /// - Throws: An error if the operation fails, such as if the salt does not exist or if there is a database error.
    func fetchLocalDeviceSalt(keyData: Data) async throws -> Data

    /// Deletes the local device salt from the local database.
    /// - Throws: An error if the operation fails.
    func deleteLocalDeviceSalt() async throws

    /// Updates the local device configuration with the provided data.
    /// - Parameter data: The new configuration data to be stored.
    /// - Throws: An error if the operation fails, such as if the data is invalid or if there is a database error.
    func updateLocalSessionContext(_ data: Data) async throws

    /// Deletes the local device configuration.
    /// - Throws: An error if the operation fails, such as if the configuration does not exist or if there is a database error.
    func deleteLocalSessionContext() async throws

    /// Replaces the stored local session context with `data` in one durable step.
    ///
    /// The session context holds every private key of the device. The default
    /// implementation deletes and then creates, which leaves a window where a
    /// crash loses the context entirely; hosts should override with a single
    /// transaction (upsert) so a failed write leaves the previous blob in place.
    func replaceLocalSessionContext(_ data: Data) async throws

    /// Creates a new session identity in the database.
    /// - Parameter session: The `SessionIdentity` object to be created.
    /// - Throws: An error if the operation fails.
    func createSessionIdentity(_ session: SessionIdentity) async throws

    /// Fetches all session identities from the database.
    /// - Returns: An array of `SessionIdentity` objects.
    /// - Throws: An error if the operation fails.
    func fetchSessionIdentities() async throws -> [SessionIdentity]

    /// Updates an existing session identity in the database.
    /// - Parameter session: The `SessionIdentity` object to be updated.
    /// - Throws: An error if the operation fails.
    func updateSessionIdentity(_ session: SessionIdentity) async throws

    /// Removes a session identity from the database by its identifier.
    /// - Parameter id: The unique identifier of the session identity to be removed.
    /// - Throws: An error if the operation fails.
    func deleteSessionIdentity(_ id: UUID) async throws

    /// Fetches all contacts from the database.
    /// - Returns: An array of `ContactModel` objects.
    /// - Throws: An error if the operation fails.
    func fetchContacts() async throws -> [ContactModel]

    /// Creates a new contact in the database.
    /// - Parameter contact: The `ContactModel` object to be created.
    /// - Throws: An error if the operation fails.
    func createContact(_ contact: ContactModel) async throws

    /// Updates an existing contact in the database.
    /// - Parameter contact: The `ContactModel` object to be updated.
    /// - Throws: An error if the operation fails.
    func updateContact(_ contact: ContactModel) async throws

    /// Removes a contact from the database by its identifier.
    /// - Parameter id: The unique identifier of the contact to be removed.
    /// - Throws: An error if the operation fails.
    func deleteContact(_ id: UUID) async throws

    /// Runs `change`, one read, change and store of a contact record, with no other such
    /// change in between.
    ///
    /// A contact's record is one row holding values of several owners: the friendship state,
    /// the friend's devices, a host's own values. Each owner reads the record, sets its value
    /// and stores the whole record, so two changes made at the same moment each stored a
    /// record without the other's value. The session's cache keeps them apart; a store, which
    /// only writes the rows it is handed, has the default, which runs `change` at once.
    func changingContacts<T: Sendable>(_ change: @Sendable () async throws -> T) async throws -> T

    /// Fetches all communications from the database.
    /// - Returns: An array of `BaseCommunication` objects.
    /// - Throws: An error if the operation fails.
    func fetchCommunications() async throws -> [BaseCommunication]

    /// Creates a new communication in the database.
    /// - Parameter communication: The `BaseCommunication` object to be created.
    /// - Throws: An error if the operation fails.
    func createCommunication(_ communication: BaseCommunication) async throws

    /// Updates an existing communication in the database.
    /// - Parameter communication: The `BaseCommunication` object to be updated.
    /// - Throws: An error if the operation fails.
    func updateCommunication(_ communication: BaseCommunication) async throws

    /// Removes a communication from the database.
    /// - Parameter communication: The `BaseCommunication` object to be removed.
    /// - Throws: An error if the operation fails.
    func deleteCommunication(_ communication: BaseCommunication) async throws

    /// Fetches messages associated with a specific shared communication identifier.
    /// - Parameter sharedCommunicationId: The unique identifier for the shared communication.
    /// - Returns: An array of `MessageRecord` objects.
    /// - Throws: An error if the operation fails.
    func fetchMessages(sharedCommunicationId: UUID) async throws -> [MessageRecord]

    /// Fetches a message by its unique identifier.
    /// - Parameter messageId: The unique identifier of the message to be fetched.
    /// - Returns: The corresponding `EncryptedMessage`.
    /// - Throws: An error if the operation fails.
    func fetchMessage(id: UUID) async throws -> EncryptedMessage

    /// Fetches a message by its shared message identifier.
    /// - Parameter sharedMessageId: The shared identifier of the message to be fetched.
    /// - Returns: The corresponding `EncryptedMessage`.
    /// - Throws: An error if the operation fails.
    func fetchMessage(sharedId: String) async throws -> EncryptedMessage

    /// Fetches a message by its shared message identifier, returning `nil` when no
    /// message exists. Recovery paths probe for replayable messages with this method,
    /// where "not found" is an expected outcome rather than a store failure.
    /// - Parameter sharedId: The shared identifier of the message to be fetched.
    /// - Returns: The corresponding `EncryptedMessage`, or `nil` if no message exists.
    /// - Throws: An error only if the lookup itself fails (e.g. the database is unavailable).
    func fetchMessageIfExists(sharedId: String) async throws -> EncryptedMessage?

    /// Creates a new message in the database.
    /// - Parameters:
    ///   - message: The `EncryptedMessage` to be created.
    ///   - symmetricKey: The symmetric key used for encryption.
    /// - Throws: An error if the operation fails.
    func createMessage(_ message: EncryptedMessage, symmetricKey: SymmetricKey) async throws

    /// Updates an existing message in the database.
    /// - Parameters:
    ///   - message: The `EncryptedMessage` to be updated.
    ///   - symmetricKey: The symmetric key used for encryption.
    /// - Throws: An error if the operation fails.
    func updateMessage(_ message: EncryptedMessage, symmetricKey: SymmetricKey) async throws

    /// Removes a message from the database.
    /// - Parameter message: The `EncryptedMessage` to be removed.
    /// - Throws: An error if the operation fails.
    func deleteMessage(_ message: EncryptedMessage) async throws

    /// Streams messages associated with a specific shared identifier.
    /// - Parameter sharedIdentifier: The unique identifier for the shared communication.
    /// - Returns: A tuple containing an `AsyncThrowingStream` of `EncryptedMessage` and its continuation.
    /// - Throws: An error if the operation fails.
    func streamMessages(sharedIdentifier: UUID) async throws -> (AsyncThrowingStream<EncryptedMessage, Error>, AsyncThrowingStream<EncryptedMessage, Error>.Continuation?)

    /// Retrieves the count of messages for a specific shared identifier.
    /// - Parameter sharedIdentifier: The unique identifier for the shared communication.
    /// - Returns: The count of messages as an `Int`.
    /// - Throws: An error if the operation fails.
    func messageCount(sharedIdentifier: UUID) async throws -> Int

    /// Fetches all jobs asynchronously.
    /// - Returns: An array of `JobModel` representing the jobs.
    /// - Throws: An error if the operation fails.
    func fetchJobs() async throws -> [JobModel]

    /// Creates a new job asynchronously.
    /// - Parameter job: The `JobModel` instance to be created.
    /// - Throws: An error if the operation fails.
    func createJob(_ job: JobModel) async throws

    /// Updates an existing job asynchronously.
    /// - Parameter job: The `JobModel` instance to be updated.
    /// - Throws: An error if the operation fails.
    func updateJob(_ job: JobModel) async throws

    /// Atomically commits a post-encrypt ratchet checkpoint and its prepared job.
    /// Production stores must implement this as one database transaction.
    func updateSessionIdentity(_ session: SessionIdentity, andPreparedJob job: JobModel) async throws

    /// Removes a job asynchronously.
    /// - Parameter job: The `JobModel` instance to be removed.
    /// - Throws: An error if the operation fails.
    func deleteJob(_ job: JobModel) async throws

    /// Creates a media job asynchronously.
    /// - Parameter packet: The `DataPacket` instance representing the media job to be created.
    /// - Throws: An error if the operation fails.
    func createMediaJob(_ packet: DataPacket) async throws

    /// Finds all media jobs asynchronously.
    /// - Returns: An array of `DataPacket` representing all media jobs.
    /// - Throws: An error if the operation fails.
    func fetchAllMediaJobs() async throws -> [DataPacket]

    /// Finds media jobs for a specific recipient asynchronously.
    /// - Parameters:
    ///   - recipient: The recipient's identifier for whom to find media jobs.
    ///   - symmetricKey: The symmetric key used for decryption.
    /// - Returns: An array of `DataPacket` representing the media jobs for the recipient.
    /// - Throws: An error if the operation fails.
    func fetchMediaJobs(recipient: String, symmetricKey: SymmetricKey) async throws -> [DataPacket]

    /// Finds a media job by its synchronization identifier asynchronously.
    /// - Parameters:
    ///   - synchronizationIdentifier: The identifier used for synchronization.
    ///   - symmetricKey: The symmetric key used for decryption.
    /// - Returns: An optional `DataPacket` representing the media job, or `nil` if not found.
    /// - Throws: An error if the operation fails.
    func fetchMediaJob(synchronizationIdentifier: String, symmetricKey: SymmetricKey) async throws -> DataPacket?

    /// Finds a media job by its unique identifier asynchronously.
    /// - Parameter id: The unique identifier of the media job.
    /// - Returns: An optional `DataPacket` representing the media job, or `nil` if not found.
    /// - Throws: An error if the operation fails.
    func fetchMediaJob(id: UUID) async throws -> DataPacket?

    /// Deletes a media job by its unique identifier asynchronously.
    /// - Parameter id: The unique identifier of the media job to be deleted.
    /// - Throws: An error if the operation fails.
    func deleteMediaJob(_ id: UUID) async throws
}

/// Outbound send records and accepted-envelope ledgers. Hosts must implement these.
public protocol PQSRecoveryStore: Sendable {
    func upsertOutboundDeviceSendRecord(_ record: OutboundDeviceSendRecord) async throws

    func fetchOutboundDeviceSendRecord(
        sharedId: String,
        recipientDeviceId: UUID
    ) async throws -> OutboundDeviceSendRecord?

    func fetchOutboundDeviceSendRecord(
        envelopeMessageId: String
    ) async throws -> OutboundDeviceSendRecord?

    func deleteOutboundDeviceSendRecords(sharedId: String) async throws

    func upsertAcceptedEnvelope(_ record: AcceptedEnvelopeRecord) async throws

    func fetchAcceptedEnvelope(
        senderSecretName: String,
        senderDeviceId: UUID,
        envelopeMessageId: String
    ) async throws -> AcceptedEnvelopeRecord?

    /// Lookup by the digest of the signed payload
    /// (`AcceptedEnvelopeRecord.frameFingerprint`), so a redelivery that was
    /// given a fresh envelope id is still recognised. Hosts whose schema does
    /// not persist the field keep the default, which returns `nil` and leaves
    /// the envelope-id match in place.
    func fetchAcceptedEnvelope(
        senderSecretName: String,
        senderDeviceId: UUID,
        frameFingerprint: Data
    ) async throws -> AcceptedEnvelopeRecord?

    func pruneAcceptedEnvelopes(olderThan: Date) async throws -> Int
}

public extension PQSRecoveryStore {
    func fetchAcceptedEnvelope(
        senderSecretName _: String,
        senderDeviceId _: UUID,
        frameFingerprint _: Data
    ) async throws -> AcceptedEnvelopeRecord? {
        nil
    }
}
