//
//  ContactChangesAtOnceTests.swift
//  post-quantum-solace
//
//  A contact's record is one row that holds values of several owners: the friendship state,
//  the friend's account document, and values of the host (a chat flag, an unread count, a
//  peer's consent). Each owner reads the record, sets its value and stores the whole record.
//
//  What it caught: two owners changing one contact at the same moment each stored a record
//  without the other's value. A host that had read the record stored it after the session's
//  block, and the block was gone; a block that had changed its copy stored it after the
//  host's value, and the value was gone. One change now runs at a time, its read included
//  (`PQSSession.changingContacts`).
//
//  Each test holds one change between its read and its store and starts the other. With the
//  rule the other waits, so each test gives it a moment and then lets the first go on.
//
//  The store is the row-detaching one, as an SQL store is: every read builds new objects.
//

import BinaryCodable
import Crypto
import Foundation
import NeedleTailCrypto
import NeedleTailLogger
@testable import PQSSession
import SessionEvents
import SessionModels
import Testing

/// Opened once; `wait()` returns when it is open.
private actor Latch {
    private var isOpen = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    var opened: Bool { isOpen }

    func open() {
        isOpen = true
        for continuation in waiting { continuation.resume() }
        waiting = []
    }

    func wait() async {
        if isOpen { return }
        await withCheckedContinuation { waiting.append($0) }
    }
}

@Suite(.serialized)
actor ContactChangesAtOnceTests {
    /// A change the session makes to a contact's record.
    enum SessionChange: String, CaseIterable, Sendable {
        /// The app's block.
        case block
        /// The friend's friendship packet, here an acceptance.
        case friendshipPacket
        /// The friend's account document as the directory has it now, after a refresh.
        case refreshedDocument
        /// The friend's new account key, accepted by the user.
        case acceptedNewIdentity
    }

    /// Which change is held between its read and its store while the other is made.
    enum Held: String, CaseIterable, Sendable {
        case hostChange, sessionChange
    }

    private static let hostKey = "userMarkedMetadata"
    private static let hostValue = Data("pinned".utf8)

    let crypto = NeedleTailCrypto()
    let directory = TransportStore()
    var session = PQSSession()

    private func setupSession() async throws -> MockIdentityStore {
        let mockUserData = MockUserData(session: session)
        let store = MockIdentityStore(mockUserData: mockUserData, session: session, isSender: true)
        await store.setDetachesRows(true)
        let transport = _MockTransportDelegate(session: session, store: directory)
        await store.setLocalSalt("contactChangesAtOnceSalt")
        await session.setDatabaseDelegate(conformer: store)
        await session.setTransportDelegate(conformer: transport)
        await session.setPQSSessionDelegate(conformer: SessionDelegate(session: session))
        await session.setReceiverDelegate(conformer: ReceiverDelegate(session: session))
        await session.setConnectivity(true)
        await directory.setPublishableName(mockUserData.ssn)
        session = try await session.createAccount(secretName: mockUserData.ssn, appPassword: mockUserData.sap) {}
        await session.setAppPassword(mockUserData.sap)
        session = try await session.unlock(appPassword: mockUserData.sap)
        return store
    }

    /// An account document as the directory serves it.
    private func publishedDocument() async throws -> (document: UserConfiguration, deviceId: UUID) {
        let peer = PQSSession()
        defer { Task { await peer.shutdown() } }
        let bundle = try await peer.createDeviceCryptographicBundle(isMaster: true)
        return (bundle.userConfiguration, bundle.deviceKeys.deviceId)
    }

    /// Carol in the directory and a contact for her in the store, friendship pending. The
    /// contact holds her document as a client before device key bundles stored it, so a
    /// refresh has her current document to store.
    private func friendInTheStore(_ store: MockIdentityStore) async throws -> (contact: Contact, document: UserConfiguration, key: SymmetricKey) {
        let published = try await publishedDocument()
        await directory.upsertUserConfiguration(secretName: "carol", deviceId: published.deviceId, config: published.document)
        let key = try await session.getDatabaseSymmetricKey()
        var stored = published.document.withoutOneTimeKeys
        stored.signedDeviceKeyBundles.removeAll()
        let metadata = ["friendshipMetadata": try BinaryEncoder().encode(FriendshipMetadata())]
        let record = try ContactModel(
            id: UUID(),
            props: .init(secretName: "carol", configuration: stored, metadata: metadata),
            symmetricKey: key)
        try await store.createContact(record)
        return (Contact(id: record.id, secretName: "carol", configuration: stored, metadata: metadata), published.document, key)
    }

    /// The host's change as nudge-kit makes one: the record read from the store, the host's
    /// value set, the record stored through the session. `afterRead` runs in between.
    private static func hostChange(
        session: PQSSession,
        store: MockIdentityStore,
        key: SymmetricKey,
        afterRead: @escaping @Sendable () async -> Void = {}
    ) async throws {
        try await session.changingContacts {
            let record = try #require(try await store.fetchContacts().first)
            await afterRead()
            _ = try await record.updatePropsMetadata(symmetricKey: key, metadata: hostValue, with: hostKey)
            try await session.updateContact(record)
        }
    }

    /// Makes `change` and returns what the stored record must then show.
    private static func make(
        _ change: SessionChange,
        session: PQSSession,
        directory: TransportStore,
        friend: Contact,
        proposed: (document: UserConfiguration, deviceId: UUID),
        key: SymmetricKey
    ) async throws {
        switch change {
        case .block:
            let cache = try #require(await session.cache)
            try await session.requestFriendshipStateChange(
                state: .blocked,
                contact: friend,
                cache: cache,
                receiver: RecordingReceiver(),
                sessionDelegate: RecordingHostDelegate(),
                symmetricKey: key,
                logger: NeedleTailLogger("[ contact-changes-at-once-test ]", level: .error))
        case .friendshipPacket:
            var accepted = FriendshipMetadata()
            accepted.setAcceptedState()
            _ = try await session.createContact(
                secretName: "carol",
                friendshipMetadata: accepted,
                requestFriendship: false,
                notifyPeerOfCreation: false,
                friendshipMetadataConflictPolicy: .inboundFriendship)
        case .refreshedDocument:
            _ = try await session.refreshIdentities(secretName: "carol", forceRefresh: true)
        case .acceptedNewIdentity:
            await directory.upsertUserConfiguration(secretName: "carol", deviceId: proposed.deviceId, config: proposed.document)
            // The record is stored first; what follows talks to the friend's devices, which
            // this test does not have.
            _ = try? await session.acknowledgePeerAccountIdentityChange(secretName: "carol", proposedConfiguration: proposed.document)
        }
    }

    /// Whether the stored record shows `change`.
    private static func shows(
        _ change: SessionChange,
        _ props: ContactModel.UnwrappedProps,
        document: UserConfiguration,
        proposed: UserConfiguration
    ) throws -> Bool {
        let friendship = try props.metadata["friendshipMetadata"].map { try BinaryDecoder().decode(FriendshipMetadata.self, from: $0) }
        switch change {
        case .block:
            return friendship?.myState == .blocked
        case .friendshipPacket:
            // The friend's side of the relationship; this user's side stays as it was.
            return friendship?.theirState == .accepted
        case .refreshedDocument:
            return try BinaryEncoder().encode(props.configuration) == BinaryEncoder().encode(document.withoutOneTimeKeys)
        case .acceptedNewIdentity:
            return props.configuration.signingPublicKey == proposed.signingPublicKey
        }
    }

    /// Returns when `task` has ended or after `limit`: time for a change to run to its end,
    /// which it does unless it has to wait for the one that is held.
    private static func giveTime<T: Sendable>(to task: Task<T, Error>, limit: Duration = .milliseconds(400)) async {
        let ended = Latch()
        Task {
            _ = await task.result
            await ended.open()
        }
        let deadline = ContinuousClock.now + limit
        while await !ended.opened, ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(5))
        }
    }

    @Test(
        "the host's value and the session's change of one contact, made at the same moment, are both in the record",
        arguments: SessionChange.allCases, Held.allCases)
    func bothChangesAreInTheRecord(_ change: SessionChange, _ held: Held) async throws {
        let store = try await setupSession()
        defer { Task { await session.shutdown() } }
        let friend = try await friendInTheStore(store)
        let proposed = try await publishedDocument()
        // The session holds its contacts, as it does once it has made one contact change.
        _ = try await session.cache?.fetchContacts()
        let session = session
        let directory = directory
        let key = friend.key
        let reached = Latch()
        let mayGoOn = Latch()

        switch held {
        case .hostChange:
            // The host has read the record and not yet stored it.
            let host = Task {
                try await Self.hostChange(session: session, store: store, key: key) {
                    await reached.open()
                    await mayGoOn.wait()
                }
            }
            await reached.wait()
            let sessionChange = Task {
                try await Self.make(change, session: session, directory: directory, friend: friend.contact, proposed: proposed, key: key)
            }
            await Self.giveTime(to: sessionChange)
            await mayGoOn.open()
            try await host.value
            try await sessionChange.value
        case .sessionChange:
            // The session has changed its record and its store of it has not landed yet.
            await store.setBeforeNextContactUpdate {
                await reached.open()
                await mayGoOn.wait()
            }
            let sessionChange = Task {
                try await Self.make(change, session: session, directory: directory, friend: friend.contact, proposed: proposed, key: key)
            }
            await reached.wait()
            let host = Task { try await Self.hostChange(session: session, store: store, key: key) }
            await Self.giveTime(to: host)
            await mayGoOn.open()
            try await sessionChange.value
            try await host.value
        }

        let row = try #require(try await store.fetchContacts().first)
        let props = try await row.decryptProps(symmetricKey: key)
        #expect(props.metadata[Self.hostKey] == Self.hostValue, "the host's value is not in the stored record")
        #expect(
            try Self.shows(change, props, document: friend.document, proposed: proposed.document),
            "the session's change (\(change.rawValue)) is not in the stored record")
    }

    /// Control: what the test above stands on. Made one after the other, both changes are in
    /// the record, in either order, so a missing one above is lost to the overlap.
    @Test(
        "made one after the other, the host's value and the session's change are both in the record",
        arguments: SessionChange.allCases, [true, false])
    func oneAfterTheOtherBothChangesAreInTheRecord(_ change: SessionChange, hostFirst: Bool) async throws {
        let store = try await setupSession()
        defer { Task { await session.shutdown() } }
        let friend = try await friendInTheStore(store)
        let proposed = try await publishedDocument()
        _ = try await session.cache?.fetchContacts()

        if hostFirst { try await Self.hostChange(session: session, store: store, key: friend.key) }
        try await Self.make(change, session: session, directory: directory, friend: friend.contact, proposed: proposed, key: friend.key)
        if !hostFirst { try await Self.hostChange(session: session, store: store, key: friend.key) }

        let row = try #require(try await store.fetchContacts().first)
        let props = try await row.decryptProps(symmetricKey: friend.key)
        #expect(props.metadata[Self.hostKey] == Self.hostValue, "the host's value is not in the stored record")
        #expect(
            try Self.shows(change, props, document: friend.document, proposed: proposed.document),
            "the session's change (\(change.rawValue)) is not in the stored record")
    }

    /// Both changes are the session's own here: the user's block and the friend's friendship
    /// packet, which arrives when it arrives. Nothing a friend sends lifts a block, so in
    /// either order the friend is blocked afterwards.
    ///
    /// What it caught: the packet worked out the friendship from the record it had read and
    /// stored it after the block, and the friend was not blocked.
    @Test(
        "the user's block and the friend's friendship packet, made at the same moment, leave the friend blocked",
        arguments: [SessionChange.block, .friendshipPacket])
    func aBlockAndAFriendsPacketAtOnceLeaveTheFriendBlocked(heldAtTheStore held: SessionChange) async throws {
        let store = try await setupSession()
        defer { Task { await session.shutdown() } }
        let friend = try await friendInTheStore(store)
        let proposed = try await publishedDocument()
        _ = try await session.cache?.fetchContacts()
        let session = session
        let directory = directory
        let key = friend.key
        let other: SessionChange = held == .block ? .friendshipPacket : .block
        let reached = Latch()
        let mayGoOn = Latch()

        await store.setBeforeNextContactUpdate {
            await reached.open()
            await mayGoOn.wait()
        }
        let first = Task {
            try await Self.make(held, session: session, directory: directory, friend: friend.contact, proposed: proposed, key: key)
        }
        await reached.wait()
        let second = Task {
            try await Self.make(other, session: session, directory: directory, friend: friend.contact, proposed: proposed, key: key)
        }
        await Self.giveTime(to: second)
        await mayGoOn.open()
        try await first.value
        try await second.value

        let row = try #require(try await store.fetchContacts().first)
        let props = try await row.decryptProps(symmetricKey: key)
        let friendship = try BinaryDecoder().decode(FriendshipMetadata.self, from: try #require(props.metadata["friendshipMetadata"]))
        #expect(friendship.myState == .blocked, "the block is not in the stored record: \(friendship.myState)/\(friendship.theirState)")
    }

    /// The rule holds one change at a time; a change that throws must not hold the next one.
    @Test("a change that throws lets the next change run")
    func aChangeThatThrowsLetsTheNextRun() async throws {
        struct Refused: Error {}
        let store = try await setupSession()
        defer { Task { await session.shutdown() } }
        let friend = try await friendInTheStore(store)

        await #expect(throws: Refused.self) {
            try await self.session.changingContacts { throw Refused() }
        }
        try await Self.hostChange(session: session, store: store, key: friend.key)

        let row = try #require(try await store.fetchContacts().first)
        #expect(try await row.decryptProps(symmetricKey: friend.key).metadata[Self.hostKey] == Self.hostValue)
    }

    /// Changes wait their turn and run in the order they asked.
    @Test("changes asked for while one runs each run alone, in the order they were asked")
    func waitingChangesRunOneAtATimeInOrder() async throws {
        actor Record {
            var running = 0
            var mostAtOnce = 0
            var order: [Int] = []
            func begin(_ number: Int) {
                running += 1
                mostAtOnce = max(mostAtOnce, running)
                order.append(number)
            }
            func end() { running -= 1 }
        }
        _ = try await setupSession()
        defer { Task { await session.shutdown() } }
        let session = session
        let record = Record()
        let firstRuns = Latch()
        let firstMayEnd = Latch()

        let first = Task {
            try await session.changingContacts {
                await record.begin(0)
                await firstRuns.open()
                await firstMayEnd.wait()
                await record.end()
            }
        }
        await firstRuns.wait()
        var others: [Task<Void, Error>] = []
        for number in 1...5 {
            others.append(Task {
                try await session.changingContacts {
                    await record.begin(number)
                    try await Task.sleep(for: .milliseconds(5))
                    await record.end()
                }
            })
            // Each has asked before the next one does.
            try await Task.sleep(for: .milliseconds(30))
        }
        await firstMayEnd.open()
        try await first.value
        for other in others { try await other.value }

        #expect(await record.mostAtOnce == 1)
        #expect(await record.order == [0, 1, 2, 3, 4, 5])
    }
}
