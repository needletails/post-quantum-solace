//
//  HostContactRecordTests.swift
//  post-quantum-solace
//
//  A host keeps values of its own on a contact's record: a chat flag, a local name, a peer's
//  consent. The session keeps every contact in memory and stores that copy on its own
//  contact writes, so a record the host changed has to reach that copy as well as the store.
//
//  What it caught: the session had no call for that. A host read the record from its store,
//  set its value and stored it there, which left the session's copy without the value. The
//  session's next write of the contact, a friendship change here, stored that copy and the
//  host's value was gone.
//
//  The store is the row-detaching one, as an SQL store is: every read builds new objects.
//

import BinaryCodable
import Crypto
import Foundation
import NeedleTailLogger
import SessionEvents
import Testing
@testable import PQSSession
@testable import SessionModels

@Suite("A contact record the host changes")
struct HostContactRecordTests {
    private static let hostKey = "userMarkedMetadata"
    private static let hostValue = Data("pinned".utf8)

    private static let configuration = UserConfiguration(
        signingPublicKey: Data(),
        signedDevices: [],
        signedOneTimePublicKeys: [],
        signedMLKEMOneTimePublicKeys: [])

    private struct Harness {
        let session = PQSSession()
        let store: MockIdentityStore
        let receiver = RecordingReceiver()
        let host = RecordingHostDelegate()
        let symmetric = SymmetricKey(size: .bits256)
        let logger = NeedleTailLogger("[ host-contact-record-test ]", level: .error)
        let contact: Contact

        /// One friend, "bob", in the store before the session loads its contacts.
        init(sessionReadsItsContacts: Bool = true) async throws {
            store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
            await store.setDetachesRows(true)
            var friends = FriendshipMetadata()
            friends.setAcceptedState()
            let metadata = ["friendshipMetadata": try BinaryEncoder().encode(friends)]
            let model = try ContactModel(
                id: UUID(),
                props: .init(secretName: "bob", configuration: HostContactRecordTests.configuration, metadata: metadata),
                symmetricKey: symmetric)
            try await store.createContact(model)
            contact = Contact(id: model.id, secretName: "bob", configuration: HostContactRecordTests.configuration, metadata: metadata)
            await session.attachPersistenceHost(store)
            // The session loads its copy of the contact, as its first contact read does.
            if sessionReadsItsContacts { _ = try await session.cache?.fetchContacts() }
        }

        /// The session's own write of the contact: the app's block.
        func block() async throws {
            let cache = try #require(await session.cache)
            try await session.requestFriendshipStateChange(
                state: .blocked,
                contact: contact,
                cache: cache,
                receiver: receiver,
                sessionDelegate: host,
                symmetricKey: symmetric,
                logger: logger)
        }

        /// What the store's row holds.
        func storedMetadata() async throws -> [String: Data] {
            let row = try #require(try await store.fetchContacts().first)
            return try await row.decryptProps(symmetricKey: symmetric).metadata
        }

        func storedFriendship() async throws -> FriendshipMetadata {
            let data = try #require(try await storedMetadata()["friendshipMetadata"])
            return try BinaryDecoder().decode(FriendshipMetadata.self, from: data)
        }
    }

    @Test("a value the host stores through the session is still there after the session's next write of the contact")
    func aValueStoredThroughTheSessionOutlivesItsNextWrite() async throws {
        let harness = try await Harness()
        // The host's own read of its store, as nudge-kit reads a contact it is about to change.
        let record = try #require(try await harness.store.fetchContacts().first)
        _ = try await record.updatePropsMetadata(symmetricKey: harness.symmetric, metadata: Self.hostValue, with: Self.hostKey)
        try await harness.session.updateContact(record)
        #expect(try await harness.storedMetadata()[Self.hostKey] == Self.hostValue)

        try await harness.block()

        #expect(try await harness.storedMetadata()[Self.hostKey] == Self.hostValue, "the block stored a record without the host's value")
        #expect(try await harness.storedFriendship().myState == .blocked)
    }

    /// Control: what the test above stands on. The store hands the host an object of its own,
    /// and the record stored through the session is the one the session holds afterwards.
    @Test("a record stored through the session becomes the record the session holds")
    func aRecordStoredThroughTheSessionIsTheOneItHolds() async throws {
        let harness = try await Harness()
        let held = try #require(try await harness.session.cache?.fetchContacts().first)
        let record = try #require(try await harness.store.fetchContacts().first)
        #expect(record !== held)

        _ = try await record.updatePropsMetadata(symmetricKey: harness.symmetric, metadata: Self.hostValue, with: Self.hostKey)
        try await harness.session.updateContact(record)

        #expect(try await harness.session.cache?.fetchContacts().first === record)
        #expect(try await harness.session.cache?.fetchContacts().count == 1)
        #expect(try await harness.store.fetchContacts().first?.data == record.data)
    }

    /// A process that only receives (an iOS notification extension) changes a contact per
    /// message and never needs the contact list: storing one record must not load the list.
    @Test("a record stored before the session read its contacts makes it read none, and the value outlives the session's next write")
    func aRecordStoredBeforeTheSessionReadItsContactsLoadsNone() async throws {
        let harness = try await Harness(sessionReadsItsContacts: false)
        let record = try #require(try await harness.store.fetchContacts().first)
        _ = try await record.updatePropsMetadata(symmetricKey: harness.symmetric, metadata: Self.hostValue, with: Self.hostKey)

        try await harness.session.updateContact(record)

        #expect(await harness.session.cache?.getCacheStats().contactCount == 0, "storing one record made the session hold its contacts")
        #expect(try await harness.storedMetadata()[Self.hostKey] == Self.hostValue)

        try await harness.block()

        #expect(try await harness.storedMetadata()[Self.hostKey] == Self.hostValue, "the block stored a record without the host's value")
        #expect(try await harness.storedFriendship().myState == .blocked)
    }

    @Test("before a store is attached the session has nowhere to store a record")
    func withoutAStoreARecordIsNotStored() async throws {
        let harness = try await Harness()
        let record = try #require(try await harness.store.fetchContacts().first)
        await #expect(throws: PQSError.databaseNotInitialized) { try await PQSSession().updateContact(record) }
    }
}
