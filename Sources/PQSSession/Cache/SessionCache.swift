//
//  SessionCache.swift
//  post-quantum-solace
//
//  Created by Cole M on 2024-09-15.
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
import SessionEvents
import SessionModels
import Crypto

/// A protocol defining the requirements for a cache synchronizer.
protocol SessionCacheSynchronizer: Sendable {
    func synchronizeLocalConfiguration(_ data: Data) async throws
}

/// A row of one of `SessionCache`'s lists, by its store id.
protocol CachedRow { var id: UUID { get } }
extension SessionIdentity: CachedRow {}
extension ContactModel: CachedRow {}
extension BaseCommunication: CachedRow {}
extension JobModel: CachedRow {}
extension DataPacket: CachedRow {}

/// An actor that manages session caching and synchronization.
///
/// This actor provides a two-tier caching system with in-memory cache and persistent store.
/// It implements the `PQSPersistenceHost` protocol with consistent naming conventions and
/// additional cache management capabilities.
///
/// ## Key Features
/// - **Consistent API**: All methods follow standardized naming patterns without prepositions
/// - **Thread Safety**: Uses actor isolation for concurrent access
/// - **Cache Management**: Built-in cache refreshing and statistics
/// - **Error Handling**: Comprehensive error types with detailed descriptions
/// - **Synchronization**: Optional external synchronization support
///
/// ## Naming Conventions
/// - **Fetch Methods**: `fetch{Entity}({parameter}: {type})`
/// - **Create Methods**: `create{Entity}(_ {entity}: {EntityType})`
/// - **Delete Methods**: `delete{Entity}({parameter}: {type})`
/// - **Count Methods**: `{entity}Count({parameter}: {type})`
/// - **No Prepositions**: Parameter labels are clear and direct
///
/// ## Usage Example
/// ```swift
/// let cache = SessionCache(store: someStore)
///
/// // Fetch with consistent naming
/// let message = try await cache.fetchMessage(id: messageId)
/// let contacts = try await cache.fetchContacts()
///
/// // Cache management
/// let stats = cache.getCacheStats()
/// try await cache.refreshCache()
/// ```
actor SessionCache: PQSStore, PQSRecoveryStore {
    // MARK: - Properties

    private let store: any PQSPersistenceHost
    private var sessionIdentities = [SessionIdentity]()
    private var messages = [EncryptedMessage]()
    private var contacts = [ContactModel]()
    /// Reads of the whole contact list in flight (`loadContacts()`).
    private var contactLoadsReading = 0
    /// A contact was stored while none was in memory and a list read overlapped the write:
    /// that read may hold the row as it was, so the list is read again (`updateContact`).
    private var contactListMayPredateAWrite = false
    /// A contact change is running (`changingContacts`), and the ones waiting for their turn.
    private var contactChangeRunning = false
    private var contactChangesWaiting: [CheckedContinuation<Void, Never>] = []
    private var communicationTypes = [BaseCommunication]()
    private var jobs = [JobModel]()
    private var mediaJobs = [DataPacket]()
    /// For `reloaded(_:_:)`, kept while a reload reads: a counter ordering reload starts and list
    /// writes, the last write to each row by list, and per list the latest start that replaced it.
    private var reloadsReading = 0
    private var sequence = 0
    private var rowWrites = [ObjectIdentifier: [UUID: Int]]()
    private var listReplaced = [ObjectIdentifier: Int]()
    private var localDeviceConfiguration: Data?
    private var localDeviceSalt: Data?
    var synchronizer: SessionCacheSynchronizer?

    // MARK: - Initializer

    init(store: any PQSPersistenceHost) {
        self.store = store
    }

    /// Reads rows from the store for a caller that puts them in memory in place of `memory()`.
    /// The store answers after an await, and other calls on this actor run meanwhile: rows read
    /// before a write that this cache then published to memory would put older data back (an
    /// identity's earlier ratchet bytes, a deleted job). Writers persist before they publish, and
    /// while a reload reads, every list write records its row (`upsert`, `replace`, `remove`). So
    /// the result is the store's rows, except that a row written since this read began keeps its
    /// state in memory (its value there, or absent if it was removed), and rows added to memory
    /// since then follow the store's. If a reload that began later replaced the
    /// list meanwhile, memory is newer than this read and is returned as it is. One read, however
    /// often writers publish.
    private func reloaded<Row: CachedRow>(
        _ memory: () -> [Row],
        _ read: () async throws -> [Row]
    ) async throws -> [Row] {
        sequence += 1
        let start = sequence
        reloadsReading += 1
        defer {
            reloadsReading -= 1
            if reloadsReading == 0 {
                rowWrites.removeAll()
                listReplaced.removeAll()
            }
        }
        let stored = try await read()
        let list = ObjectIdentifier(Row.self)
        if let replaced = listReplaced[list], replaced > start { return memory() }
        listReplaced[list] = start
        let written = Set((rowWrites[list] ?? [:]).filter { $0.value > start }.keys)
        if written.isEmpty { return stored }
        let kept = memory().filter { written.contains($0.id) }
        let storedIds = Set(stored.map(\.id))
        return stored.compactMap { row -> Row? in
            written.contains(row.id) ? kept.first { $0.id == row.id } : row
        } + kept.filter { !storedIds.contains($0.id) }
    }

    /// Records a write to a row of `Row`'s list for the reloads reading (see `reloaded(_:_:)`).
    private func noteWrite<Row: CachedRow>(_: Row.Type, _ id: UUID) {
        guard reloadsReading > 0 else { return }
        sequence += 1
        rowWrites[ObjectIdentifier(Row.self), default: [:]][id] = sequence
    }

    /// Puts `row` in place of the row with its id, or at the end if there is none. A create
    /// publishes after its store write, so a reload may already have read the row and put it in.
    /// Fetches read the store only while a list is empty, so creates load an empty list first
    /// (`fetch…`): one row put in a list never loaded would stand for every row on disk.
    private func upsert<Row: CachedRow>(_ row: Row, in list: inout [Row]) {
        noteWrite(Row.self, row.id)
        if let index = list.firstIndex(where: { $0.id == row.id }) {
            list[index] = row
        } else {
            list.append(row)
        }
    }

    /// Replaces the row with `row`'s id if `list` holds it. Callers publish after their store
    /// write, and other calls on this actor run during that await and can remove rows, so the
    /// row's position is looked up now.
    private func replace<Row: CachedRow>(_ row: Row, in list: inout [Row]) {
        if let index = list.firstIndex(where: { $0.id == row.id }) {
            noteWrite(Row.self, row.id)
            list[index] = row
        }
    }

    private func remove<Row: CachedRow>(_ id: UUID, from list: inout [Row]) {
        noteWrite(Row.self, id)
        list.removeAll { $0.id == id }
    }

    /// Whether `store` is the very object this cache writes through. Value-type
    /// stores never compare equal, so they are always treated as new.
    func isBacked(by store: any PQSPersistenceHost) -> Bool {
        (self.store as AnyObject) === (store as AnyObject)
    }

    // MARK: - Synchronizer Management

    func setSynchronizer(_ synchronizer: SessionCacheSynchronizer?) {
        self.synchronizer = synchronizer
    }

    func setLocalDeviceConfiguration(_ configuration: Data) async throws {
        do {
            try await synchronizer?.synchronizeLocalConfiguration(configuration)
            localDeviceConfiguration = configuration
        } catch {
            throw CacheErrors.synchronizationFailed
        }
    }

    // MARK: - Local Device Configuration Methods

    /// Creates a local device configuration and caches it.
    /// - Parameter data: The configuration data to be cached.
    /// - Throws: An error if the creation fails.
    func createLocalSessionContext(_ data: Data) async throws {
        guard !data.isEmpty else {
            throw CacheErrors.invalidData
        }

        try await store.createLocalSessionContext(data)
        try await setLocalDeviceConfiguration(data)
    }

    /// Fetches the local device configuration, either from cache or the store.
    /// - Returns: The cached or fetched configuration data.
    /// - Throws: An error if the configuration cannot be found.
    ///
    /// Reads must not run the synchronizer: it decrypts the blob and installs
    /// `sessionContext` on the session as a side effect. `verifyAppPassword`'s
    /// cold-cache fetch was silently unlocking a not-yet-wired session that
    /// way (context present, delegates absent). Context installation belongs
    /// to explicit events only: `unlock`, linking, and persisted writes.
    func fetchLocalSessionContext() async throws -> Data {
        if let localDeviceConfiguration {
            return localDeviceConfiguration
        } else {
            let data = try await store.fetchLocalSessionContext()
            localDeviceConfiguration = data
            return data
        }
    }

    /// Re-reads the local session context from the store, replacing the warm copy.
    /// For a store another process wrote (`PQSSession.refreshSessionCache`): the
    /// warm copy is this process's past, not the store's present. Like
    /// `fetchLocalSessionContext`, this installs nothing on the session; the
    /// caller does, under its commit lock.
    func reloadLocalSessionContext() async throws -> Data {
        let data = try await store.fetchLocalSessionContext()
        localDeviceConfiguration = data
        return data
    }

    /// Updates the local device configuration and refreshes the cache.
    /// - Parameter data: The new configuration data.
    /// - Throws: An error if the update fails.
    func updateLocalSessionContext(_ data: Data) async throws {
        guard !data.isEmpty else {
            throw CacheErrors.invalidData
        }
        // Durable write first, as one store-level replace. The warm copy and the
        // live context must never claim a blob the store does not hold.
        try await store.replaceLocalSessionContext(data)
        try await setLocalDeviceConfiguration(data)
    }

    /// Deletes the local device configuration and clears the cache.
    /// - Throws: An error if the deletion fails.
    func deleteLocalSessionContext() async throws {
        try await store.deleteLocalSessionContext()
        localDeviceConfiguration = nil
    }

    // MARK: - Local Device Salt Methods

    /// Fetches the local device salt, either from cache or the store.
    /// - Returns: The cached or fetched salt.
    /// - Throws: An error if the salt cannot be found.
    func fetchLocalDeviceSalt(keyData: Data) async throws -> Data {
        if let cachedSalt = localDeviceSalt {
            return cachedSalt
        } else {
            localDeviceSalt = try await store.fetchLocalDeviceSalt(keyData: keyData)
            guard let salt = localDeviceSalt else {
                throw CacheErrors.localDeviceSaltIsNil
            }
            return salt
        }
    }

    func deleteLocalDeviceSalt() async throws {
        try await store.deleteLocalDeviceSalt()
        localDeviceSalt = nil
    }

    // MARK: - Session Identity Methods

    /// Creates a new session identity and caches it.
    /// - Parameter session: The session identity to be created.
    /// - Throws: An error if the creation fails.
    func createSessionIdentity(_ session: SessionIdentity) async throws {
        _ = try await fetchSessionIdentities()
        try await store.createSessionIdentity(session)
        upsert(session, in: &sessionIdentities)
    }

    /// Fetches all session identities from the store and updates the cache.
    /// - Returns: An array of session identities.
    /// - Throws: An error if fetching fails.
    func fetchSessionIdentities() async throws -> [SessionIdentity] {
        if !sessionIdentities.isEmpty {
            return sessionIdentities
        } else {
            let identities = try await reloaded({ sessionIdentities }) { try await store.fetchSessionIdentities() }
            sessionIdentities = identities // Update the cache
            return identities
        }
    }

    /// Updates an existing session identity.
    /// - Parameter session: The session identity to be updated.
    /// - Throws: An error if the update fails.
    func updateSessionIdentity(_ session: SessionIdentity) async throws {
        if sessionIdentities.isEmpty {
            let identities = try await reloaded({ sessionIdentities }) { try await store.fetchSessionIdentities() }
            sessionIdentities = identities // Update the cache
        }
        guard sessionIdentities.contains(where: { $0.id == session.id }) else {
            throw CacheErrors.sessionIdentityNotFound
        }
        try await store.updateSessionIdentity(session)
        replace(session, in: &sessionIdentities)
    }

    func updateSessionIdentity(_ session: SessionIdentity, andPreparedJob job: JobModel) async throws {
        try await store.updateSessionIdentity(session, andPreparedJob: job)
    }

    /// Removes a session identity from the cache and store.
    /// - Parameter id: The session identity to be removed.
    /// - Throws: An error if the removal fails.
    func deleteSessionIdentity(_ id: UUID) async throws {
        do {
            try await store.deleteSessionIdentity(id)
            remove(id, from: &sessionIdentities)
        } catch {
            let identities = try await store.fetchSessionIdentities()
            guard identities.contains(where: { $0.id == id }) else {
                remove(id, from: &sessionIdentities)
                return
            }
            throw error
        }
    }

    // MARK: - Message Methods

    /// Fetches a message by its ID. It reads the store, not `messages`: the host writes
    /// receipts to the store directly, so a cached copy can hold an older delivery state.
    /// - Parameter messageId: The ID of the message to fetch.
    /// - Returns: The fetched message.
    /// - Throws: An error if fetching fails.
    func fetchMessage(id: UUID) async throws -> EncryptedMessage {
        do {
            return try await store.fetchMessage(id: id)
        } catch {
            throw CacheErrors.messageNotFound
        }
    }

    /// Fetches a message by its shared message ID.
    /// - Parameter sharedMessageId: The shared message ID of the message to fetch.
    /// - Returns: The fetched message.
    /// - Throws: An error if fetching fails.
    func fetchMessage(sharedId: String) async throws -> EncryptedMessage {
        if let message = messages.first(where: { $0.sharedId == sharedId }) {
            return message
        } else {
            do {
                let message = try await store.fetchMessage(sharedId: sharedId)
                messages.append(message) // Cache the fetched message
                return message
            } catch {
                throw CacheErrors.messageNotFound
            }
        }
    }

    /// Fetches a message by its shared message ID, returning `nil` when it does not exist.
    /// Recovery paths use this to probe for replayable messages without treating an
    /// expected miss as a store failure. It reads the store, not `messages`: the host and
    /// the extension write rows directly, so the list can hold a row that is gone or stale.
    /// - Parameter sharedId: The shared message ID of the message to fetch.
    /// - Returns: The fetched message, or `nil` if no message exists for the shared ID.
    func fetchMessageIfExists(sharedId: String) async throws -> EncryptedMessage? {
        try await store.fetchMessageIfExists(sharedId: sharedId)
    }

    /// Fetches a message using a custom predicate.
    /// - Parameter predicate: A closure that takes a message and returns an optional message if it matches the criteria.
    /// - Returns: The first message that matches the predicate, or nil if none found.
    @Sendable
    func fetchMessage(matching predicate: @escaping @Sendable (EncryptedMessage) async -> EncryptedMessage?) async throws -> EncryptedMessage? {
        for message in messages {
            if let found = await predicate(message) {
                return found
            }
        }
        return nil
    }

    func fetchMessages(sharedCommunicationId: UUID) async throws -> [MessageRecord] {
        try await store.fetchMessages(sharedCommunicationId: sharedCommunicationId)
    }

    /// Creates a new message and caches it.
    /// - Parameter message: The message to be created.
    /// - Throws: An error if the creation fails.
    func createMessage(_ message: EncryptedMessage, symmetricKey: SymmetricKey) async throws {
        try await store.createMessage(message, symmetricKey: symmetricKey)
        messages.append(message)
    }

    /// Updates an existing message.
    /// - Parameter message: The message to be updated.
    /// - Throws: An error if the update fails.
    func updateMessage(_ message: EncryptedMessage, symmetricKey: SymmetricKey) async throws {
        if let index = messages.firstIndex(where: { $0.id == message.id }) {
            messages[index] = message
        }
        try await store.updateMessage(message, symmetricKey: symmetricKey)
    }

    /// Removes a message from the cache and store.
    /// - Parameter message: The message to be removed.
    /// - Throws: An error if the removal fails.
    func deleteMessage(_ message: EncryptedMessage) async throws {
        messages.removeAll(where: { $0.id == message.id })
        try await store.deleteMessage(message)
        try await store.deleteOutboundDeviceSendRecords(sharedId: message.sharedId)
    }

    func upsertOutboundDeviceSendRecord(_ record: OutboundDeviceSendRecord) async throws {
        try await store.upsertOutboundDeviceSendRecord(record)
    }

    func fetchOutboundDeviceSendRecord(
        sharedId: String,
        recipientDeviceId: UUID
    ) async throws -> OutboundDeviceSendRecord? {
        try await store.fetchOutboundDeviceSendRecord(
            sharedId: sharedId,
            recipientDeviceId: recipientDeviceId)
    }

    func fetchOutboundDeviceSendRecord(
        envelopeMessageId: String
    ) async throws -> OutboundDeviceSendRecord? {
        try await store.fetchOutboundDeviceSendRecord(envelopeMessageId: envelopeMessageId)
    }

    func deleteOutboundDeviceSendRecords(sharedId: String) async throws {
        try await store.deleteOutboundDeviceSendRecords(sharedId: sharedId)
    }

    func upsertAcceptedEnvelope(_ record: AcceptedEnvelopeRecord) async throws {
        try await store.upsertAcceptedEnvelope(record)
    }

    func fetchAcceptedEnvelope(
        senderSecretName: String,
        senderDeviceId: UUID,
        envelopeMessageId: String
    ) async throws -> AcceptedEnvelopeRecord? {
        try await store.fetchAcceptedEnvelope(
            senderSecretName: senderSecretName,
            senderDeviceId: senderDeviceId,
            envelopeMessageId: envelopeMessageId)
    }

    func fetchAcceptedEnvelope(
        senderSecretName: String,
        senderDeviceId: UUID,
        frameFingerprint: Data
    ) async throws -> AcceptedEnvelopeRecord? {
        try await store.fetchAcceptedEnvelope(
            senderSecretName: senderSecretName,
            senderDeviceId: senderDeviceId,
            frameFingerprint: frameFingerprint)
    }

    func pruneAcceptedEnvelopes(olderThan: Date) async throws -> Int {
        try await store.pruneAcceptedEnvelopes(olderThan: olderThan)
    }

    /// Inserts a message into the cache with proper ordering.
    /// - Parameter message: The message to be inserted.
    /// - Throws: An error if the insertion fails.
    func insertMessage(_ message: EncryptedMessage) async throws {
        if !messages.contains(where: { $0.id == message.id }) {
            messages.append(message)
            messages.sort(by: { $0.sequenceNumber < $1.sequenceNumber })
        }
    }

    /// Fetches cached messages for a specific shared ID.
    /// - Parameter sharedId: The shared ID to filter messages by.
    /// - Returns: An array of cached messages.
    /// - Throws: An error if fetching fails.
    func fetchCachedMessages(sharedId: String) async throws -> [EncryptedMessage] {
        messages.filter { $0.sharedId == sharedId }
    }

    /// Gets the count of messages for a specific communication.
    /// - Parameter communicationId: The communication ID to count messages for.
    /// - Returns: The number of messages.
    func messageCount(communicationId: UUID) -> Int {
        messages.count(where: { $0.communicationId == communicationId })
    }

    /// Streams messages for a specific shared identifier.
    /// - Parameter sharedIdentifier: The shared identifier to stream messages for.
    /// - Returns: A tuple containing the stream and its continuation.
    /// - Throws: An error if streaming fails.
    func streamMessages(sharedIdentifier: UUID) async throws -> (AsyncThrowingStream<EncryptedMessage, Error>, AsyncThrowingStream<EncryptedMessage, Error>.Continuation?) {
        try await store.streamMessages(sharedIdentifier: sharedIdentifier)
    }

    /// Gets the message count for a specific shared identifier.
    /// - Parameter sharedIdentifier: The shared identifier to count messages for.
    /// - Returns: The number of messages.
    /// - Throws: An error if counting fails.
    func messageCount(sharedIdentifier: UUID) async throws -> Int {
        try await store.messageCount(sharedIdentifier: sharedIdentifier)
    }

    // MARK: - Contact Methods

    /// Runs `change`, one read, change and store of a contact record, once every change asked
    /// for before it has ended (see `PQSStore.changingContacts`).
    ///
    /// The session's contact changes and the host's each read a record, set a value and store
    /// the whole record. Two at the same moment each stored a record without the other's
    /// value. `change` must not ask for another change: it would wait for itself.
    func changingContacts<T: Sendable>(_ change: @Sendable () async throws -> T) async throws -> T {
        await beginContactChange()
        defer { endContactChange() }
        return try await change()
    }

    /// Returns when it is this contact change's turn. Every call is followed by one
    /// `endContactChange()`, whether the change stored anything or threw.
    func beginContactChange() async {
        if contactChangeRunning {
            await withCheckedContinuation { contactChangesWaiting.append($0) }
        }
        contactChangeRunning = true
    }

    /// Ends the running contact change: the turn passes to the one that has waited longest.
    func endContactChange() {
        if contactChangesWaiting.isEmpty {
            contactChangeRunning = false
        } else {
            contactChangesWaiting.removeFirst().resume()
        }
    }

    /// Fetches all contacts from the cache or store.
    /// - Returns: An array of contacts.
    /// - Throws: An error if fetching fails.
    func fetchContacts() async throws -> [ContactModel] {
        if contacts.isEmpty || contactListMayPredateAWrite {
            try await loadContacts()
        }
        return contacts
    }

    /// Reads every contact from the store into memory (see `reloaded(_:_:)`).
    private func loadContacts() async throws {
        contactLoadsReading += 1
        defer { contactLoadsReading -= 1 }
        // This read begins after every write stored so far. If it fails, or its caller is
        // cancelled, the list is still owed a read: the next fetch makes it.
        let owed = contactListMayPredateAWrite
        contactListMayPredateAWrite = false
        do {
            contacts = try await reloaded({ contacts }) { try await store.fetchContacts() }
        } catch {
            if owed { contactListMayPredateAWrite = true }
            throw error
        }
    }

    /// Creates a new contact and caches it.
    /// - Parameter contact: The contact to be created.
    /// - Throws: An error if the creation fails.
    func createContact(_ contact: ContactModel) async throws {
        _ = try await fetchContacts()
        try await store.createContact(contact)
        upsert(contact, in: &contacts) // Cache the new contact
    }

    /// Updates an existing contact in the cache and store.
    /// - Parameter contact: The contact to be updated.
    /// - Throws: An error if the update fails.
    func updateContact(_ contact: ContactModel) async throws {
        // With no contact in memory there is no older copy to replace, and the first fetch
        // reads this row from the store: the list is not loaded to hold one row. A host stores
        // a contact per incoming message (its unread count), and a process that only receives
        // (an iOS notification extension, 24 MB) would otherwise hold every contact for it.
        // A load that overlapped the store write may have read the row as it was: read again.
        if contacts.isEmpty {
            try await store.updateContact(contact)
            if !contacts.isEmpty || contactLoadsReading > 0 {
                contactListMayPredateAWrite = true
                try await loadContacts()
            }
            return
        }
        // Persist first, then publish (see `reloaded(_:_:)`). Stores throw for a missing row
        // (GRDB `RecordError.recordNotFound`), so a nonexistent contact still fails loudly and
        // never lands in memory. Memory can lag the store (e.g. a contact re-created around a
        // delete while the array was already populated): appending then heals the staleness
        // instead of aborting the caller's state transition with `contactNotFound`. A contact
        // memory held is only replaced: one a delete removed during the store write stays out.
        let cached = try await fetchContacts().contains { $0.id == contact.id }
        try await store.updateContact(contact)
        if cached {
            replace(contact, in: &contacts)
        } else {
            upsert(contact, in: &contacts)
        }
    }

    /// Removes a contact from the cache and store.
    /// - Parameter id: The contact ID to be removed.
    /// - Throws: An error if the removal fails.
    func deleteContact(_ id: UUID) async throws {
        try await store.deleteContact(id)
        remove(id, from: &contacts)
    }

    // MARK: - Communication Type Methods

    /// Fetches all communication types from the cache or store.
    /// - Returns: An array of communication types.
    /// - Throws: An error if fetching fails.
    func fetchCommunications() async throws -> [BaseCommunication] {
        if communicationTypes.isEmpty {
            communicationTypes = try await reloaded({ communicationTypes }) { try await store.fetchCommunications() }
        }
        return communicationTypes
    }

    /// Creates a new communication type and caches it.
    /// - Parameter type: The communication type to be created.
    /// - Throws: An error if the creation fails.
    func createCommunication(_ type: BaseCommunication) async throws {
        _ = try await fetchCommunications()
        try await store.createCommunication(type)
        upsert(type, in: &communicationTypes) // Cache the new communication type
    }

    /// Updates an existing communication type in the cache and store.
    /// - Parameter type: The communication type to be updated.
    /// - Throws: An error if the update fails.
    func updateCommunication(_ type: BaseCommunication) async throws {
        guard communicationTypes.contains(where: { $0.id == type.id }) else {
            throw CacheErrors.communicationTypeNotFound
        }
        try await store.updateCommunication(type)
        // Publish after persisting (see `reloaded(_:_:)`).
        replace(type, in: &communicationTypes)
    }

    /// Removes a communication type from the cache and store.
    /// - Parameter communication: The communication type to be removed.
    /// - Throws: An error if the removal fails.
    func deleteCommunication(_ communication: BaseCommunication) async throws {
        try await store.deleteCommunication(communication)
        remove(communication.id, from: &communicationTypes)
    }

    // MARK: - Job Methods

    /// Fetches all jobs from the cache or store.
    /// - Returns: An array of jobs.
    /// - Throws: An error if fetching fails.
    func fetchJobs() async throws -> [JobModel] {
        // If the jobs cache is empty, fetch from the store
        if jobs.isEmpty {
            jobs = try await reloaded({ jobs }) { try await store.fetchJobs() }
        }
        return jobs
    }

    /// Creates a new job and caches it.
    /// - Parameter job: The job to be created.
    /// - Throws: An error if the creation fails.
    func createJob(_ job: JobModel) async throws {
        _ = try await fetchJobs()
        try await store.createJob(job) // Persist the job in the store
        upsert(job, in: &jobs) // Cache the new job
    }

    /// Updates an existing job in the cache and store.
    /// - Parameter job: The job to be updated.
    /// - Throws: An error if the update fails.
    func updateJob(_ job: JobModel) async throws {
        guard try await jobIndex(for: job) != nil else {
            throw CacheErrors.jobNotFound
        }
        try await store.updateJob(job) // Persist the updated job in the store
        // Publish only after persistence succeeds.
        replace(job, in: &jobs)
    }

    /// Index of `job` in the warm list, consulting the store on a miss.
    ///
    /// The warm list is a cache, not the source of truth. A host that re-attaches
    /// its store builds a fresh `SessionCache` whose list is empty while the row is
    /// still on disk; deciding `jobNotFound` from memory alone rolled the ratchet
    /// back and skipped the send (dogfood 2026-10-19..21, 2,910 occurrences).
    /// On a miss the list is reloaded; `reloaded(_:_:)` keeps a `createJob` that
    /// published during the read.
    private func jobIndex(for job: JobModel) async throws -> Int? {
        if let index = jobs.firstIndex(where: { $0.id == job.id }) {
            return index
        }
        jobs = try await reloaded({ jobs }) { try await store.fetchJobs() }
        return jobs.firstIndex(where: { $0.id == job.id })
    }

    /// Publishes the encrypted ratchet checkpoint and prepared transport payload
    /// only after the backing store has committed both atomically.
    func commitPreparedOutbound(
        sessionIdentity: SessionIdentity,
        job: JobModel
    ) async throws {
        // The warm list is a cache, not the source of truth. Every other identity
        // mutation falls back to the store on a miss; commit did not, so a row that
        // was evicted/never loaded in memory but present on disk turned an
        // ephemeral receipt into "Unhandled error ... sessionIdentityNotFound.
        // Deleting job" while the next job on the same lane resolved it fine
        // (dogfood 2026-09-17 23:35, lanes 3E0E4F00 / EA6A76D3).
        var identityIndex = sessionIdentities.firstIndex(where: { $0.id == sessionIdentity.id })
        if identityIndex == nil {
            let identities = try await reloaded({ sessionIdentities }) { try await store.fetchSessionIdentities() }
            sessionIdentities = identities
            identityIndex = sessionIdentities.firstIndex(where: { $0.id == sessionIdentity.id })
        }
        guard identityIndex != nil else {
            throw CacheErrors.sessionIdentityNotFound
        }
        // Same rule for the job row (see `jobIndex(for:)`).
        guard try await jobIndex(for: job) != nil else {
            throw CacheErrors.jobNotFound
        }
        try await store.updateSessionIdentity(
            sessionIdentity,
            andPreparedJob: job)
        replace(sessionIdentity, in: &sessionIdentities)
        replace(job, in: &jobs)
    }

    /// Removes a job from the cache and store.
    /// - Parameter job: The job to be removed.
    /// - Throws: An error if the removal fails.
    func deleteJob(_ job: JobModel) async throws {
        // Store first: `fetchJobs()` reloads from the store when the in-memory
        // list is empty. Clearing memory before the store lets a concurrent
        // fetch resurrect the row that is still being deleted.
        try await store.deleteJob(job)
        remove(job.id, from: &jobs)
    }

    // MARK: - Media Job Methods

    /// Creates a new media job and caches it.
    /// - Parameter packet: The `DataPacket` representing the media job to be created.
    /// - Throws: An error if the creation fails in the store.
    func createMediaJob(_ packet: DataPacket) async throws {
        _ = try await fetchAllMediaJobs()
        try await store.createMediaJob(packet) // Persist the media job in the store
        upsert(packet, in: &mediaJobs) // Cache the new media job
    }

    /// Fetches all media jobs from the cache or store.
    /// - Returns: An array of `DataPacket` representing all media jobs.
    /// - Throws: An error if fetching fails from the store.
    func fetchAllMediaJobs() async throws -> [DataPacket] {
        if mediaJobs.isEmpty {
            mediaJobs = try await reloaded({ mediaJobs }) { try await store.fetchAllMediaJobs() } // Fetch from the store if cache is empty
        }
        return mediaJobs // Return the cached media jobs
    }

    /// Finds a specific media job by its ID, either from the cache or the store.
    /// A row read from the store is not added to the list: it could be deleted while the read is
    /// in flight, and on a cold cache one row would stand for the whole list.
    /// - Parameter id: The unique identifier of the media job to fetch.
    /// - Returns: An optional `DataPacket` representing the media job if found, or `nil` if not found.
    /// - Throws: An error if fetching fails from the store.
    func fetchMediaJob(id: UUID) async throws -> DataPacket? {
        if let job = mediaJobs.first(where: { $0.id == id }) {
            return job // Return from cache if found
        }
        do {
            return try await store.fetchMediaJob(id: id) // Fetch from the store
        } catch {
            throw CacheErrors.mediaJobNotFound
        }
    }

    func fetchMediaJobs(recipient: String, symmetricKey: SymmetricKey) async throws -> [DataPacket] {
        try await store.fetchMediaJobs(recipient: recipient, symmetricKey: symmetricKey)
    }

    func fetchMediaJob(synchronizationIdentifier: String, symmetricKey: SymmetricKey) async throws -> DataPacket? {
        try await store.fetchMediaJob(synchronizationIdentifier: synchronizationIdentifier, symmetricKey: symmetricKey)
    }

    /// Deletes a media job from both the cache and the store.
    /// - Parameter id: The unique identifier of the media job to be removed.
    /// - Throws: An error if the removal fails in the store.
    func deleteMediaJob(_ id: UUID) async throws {
        try await store.deleteMediaJob(id) // Remove from the store
        remove(id, from: &mediaJobs) // Remove from cache
    }

    // MARK: - Cache Management

    /// Refreshes the cache by fetching fresh data from the persistent store for all major entities.
    /// - Throws: An error if any fetch operation from the store fails.
    /// Use this to synchronize the in-memory cache with the latest data from the store.
    func refreshCache() async throws {
        sessionIdentities = try await reloaded({ sessionIdentities }) { try await store.fetchSessionIdentities() }
        try await loadContacts()
        communicationTypes = try await reloaded({ communicationTypes }) { try await store.fetchCommunications() }
        jobs = try await reloaded({ jobs }) { try await store.fetchJobs() }
        mediaJobs = try await reloaded({ mediaJobs }) { try await store.fetchAllMediaJobs() }
    }

    /// Returns statistics about the current state of the cache.
    /// - Returns: A `CacheStats` struct containing counts for each cached entity and flags for local device configuration/salt.
    /// Use this to monitor cache usage and health.
    func getCacheStats() -> CacheStats {
        CacheStats(
            sessionIdentityCount: sessionIdentities.count,
            messageCount: messages.count,
            contactCount: contacts.count,
            communicationCount: communicationTypes.count,
            jobCount: jobs.count,
            mediaJobCount: mediaJobs.count,
            hasLocalDeviceConfiguration: localDeviceConfiguration != nil,
            hasLocalDeviceSalt: localDeviceSalt != nil
        )
    }

    /// Checks if a given item is present in the cache.
    /// - Parameter item: The item to check (must be one of the supported types: EncryptedMessage, ContactModel, JobModel, DataPacket).
    /// - Returns: `true` if the item is cached, `false` otherwise.
    /// Use this to quickly determine if an entity is already cached.
    func isCached(_ item: some Any) -> Bool {
        switch item {
        case let message as EncryptedMessage:
            messages.contains { $0.id == message.id }
        case let contact as ContactModel:
            contacts.contains { $0.id == contact.id }
        case let job as JobModel:
            jobs.contains { $0.id == job.id }
        case let mediaJob as DataPacket:
            mediaJobs.contains { $0.id == mediaJob.id }
        default:
            false
        }
    }

    // MARK: - Cache Statistics

    /// A struct containing statistics about the cache.
    /// Provides counts for each major cached entity and flags for local device configuration and salt.
    struct CacheStats {
        /// The number of session identities in the cache.
        let sessionIdentityCount: Int
        /// The number of messages in the cache.
        let messageCount: Int
        /// The number of contacts in the cache.
        let contactCount: Int
        /// The number of communication types in the cache.
        let communicationCount: Int
        /// The number of jobs in the cache.
        let jobCount: Int
        /// The number of media jobs in the cache.
        let mediaJobCount: Int
        /// Whether a local device configuration is cached.
        let hasLocalDeviceConfiguration: Bool
        /// Whether a local device salt is cached.
        let hasLocalDeviceSalt: Bool

        init(
            sessionIdentityCount: Int,
            messageCount: Int,
            contactCount: Int,
            communicationCount: Int,
            jobCount: Int,
            mediaJobCount: Int,
            hasLocalDeviceConfiguration: Bool,
            hasLocalDeviceSalt: Bool
        ) {
            self.sessionIdentityCount = sessionIdentityCount
            self.messageCount = messageCount
            self.contactCount = contactCount
            self.communicationCount = communicationCount
            self.jobCount = jobCount
            self.mediaJobCount = mediaJobCount
            self.hasLocalDeviceConfiguration = hasLocalDeviceConfiguration
            self.hasLocalDeviceSalt = hasLocalDeviceSalt
        }
    }

    // MARK: - Error Handling

    enum CacheErrors: Error, LocalizedError {
        case localDeviceConfigurationIsNil
        case localDeviceSaltIsNil
        case sessionIdentityNotFound
        case messageNotFound
        case contactNotFound
        case communicationTypeNotFound
        case jobNotFound
        case mediaJobNotFound
        case synchronizationFailed
        case invalidData

        var errorDescription: String? {
            switch self {
            case .localDeviceConfigurationIsNil:
                return "Local device configuration is nil"
            case .localDeviceSaltIsNil:
                return "Local device salt is nil"
            case .sessionIdentityNotFound:
                return "Session identity not found in cache"
            case .messageNotFound:
                return "Message not found in cache"
            case .contactNotFound:
                return "Contact not found in cache"
            case .communicationTypeNotFound:
                return "Communication type not found in cache"
            case .jobNotFound:
                return "Job not found in cache"
            case .mediaJobNotFound:
                return "Media job not found in cache"
            case .synchronizationFailed:
                return "Failed to synchronize with external system"
            case .invalidData:
                return "Invalid data provided"
            }
        }

        var failureReason: String? {
            switch self {
            case .localDeviceConfigurationIsNil:
                return "The local device configuration was not properly initialized"
            case .localDeviceSaltIsNil:
                return "The local device salt was not found in the store"
            case .sessionIdentityNotFound:
                return "The requested session identity does not exist in the cache"
            case .messageNotFound:
                return "The requested message does not exist in the cache"
            case .contactNotFound:
                return "The requested contact does not exist in the cache"
            case .communicationTypeNotFound:
                return "The requested communication type does not exist in the cache"
            case .jobNotFound:
                return "The requested job does not exist in the cache"
            case .mediaJobNotFound:
                return "The requested media job does not exist in the cache"
            case .synchronizationFailed:
                return "The synchronization operation failed due to network or system issues"
            case .invalidData:
                return "The provided data is invalid or corrupted"
            }
        }

        var recoverySuggestion: String? {
            switch self {
            case .localDeviceConfigurationIsNil:
                return "Try creating a new local session context"
            case .localDeviceSaltIsNil:
                return "Try regenerating the device salt"
            case .sessionIdentityNotFound, .messageNotFound, .contactNotFound, .communicationTypeNotFound, .jobNotFound, .mediaJobNotFound:
                return "Try refreshing the cache or checking if the item exists in the store"
            case .synchronizationFailed:
                return "Check your network connection and try again"
            case .invalidData:
                return "Verify the data format and try again"
            }
        }
    }
}
