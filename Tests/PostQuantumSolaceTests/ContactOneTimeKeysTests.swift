//
//  ContactOneTimeKeysTests.swift
//  post-quantum-solace
//
//  A contact keeps a copy of the friend's account document: the account's signing key and
//  its devices. The directory's document also lists the account's one-time keys, 100 of
//  each kind for a device. Whoever starts a session with the friend spends one, straight
//  from the directory; nothing reads them from a contact.
//
//  What it caught: a contact was created without them (about 6 KB) and stored with all of
//  them at the friend's first identity refresh (about 216 KB), then stored again at every
//  refresh, because the keys the directory lists change as they are spent. A host reads the
//  whole contact list to find one contact, so every reader paid for it: 65 MB a read at 300
//  contacts, in a notification extension that has 24 MB.
//

import BinaryCodable
import Crypto
import Foundation
import NeedleTailCrypto
@testable import PQSSession
import SessionModels
import Testing

@Suite(.serialized)
actor ContactOneTimeKeysTests {
    let crypto = NeedleTailCrypto()
    let directory = TransportStore()
    var session = PQSSession()

    /// How a record stored with one-time keys is changed next.
    enum Change: String, CaseIterable, Sendable {
        case oneValue, allValues, contactDetails
    }

    private func setupSession() async throws -> MockIdentityStore {
        let mockUserData = MockUserData(session: session)
        let store = MockIdentityStore(mockUserData: mockUserData, session: session, isSender: true)
        // As an SQL store: a write stores the record's bytes, a read hands out a new object.
        await store.setDetachesRows(true)
        let transport = _MockTransportDelegate(session: session, store: directory)
        await store.setLocalSalt("contactOneTimeKeysSalt")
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

    /// A friend's account document as the directory serves it, one-time keys included.
    private func publishedDocument() async throws -> (document: UserConfiguration, deviceId: UUID) {
        let peer = PQSSession()
        defer { Task { await peer.shutdown() } }
        let bundle = try await peer.createDeviceCryptographicBundle(isMaster: true)
        try #require(!bundle.userConfiguration.signedOneTimePublicKeys.isEmpty)
        try #require(!bundle.userConfiguration.signedMLKEMOneTimePublicKeys.isEmpty)
        return (bundle.userConfiguration, bundle.deviceKeys.deviceId)
    }

    private static func withoutOneTimeKeys(_ document: UserConfiguration) -> UserConfiguration {
        var document = document
        document.signedOneTimePublicKeys.removeAll()
        document.signedMLKEMOneTimePublicKeys.removeAll()
        return document
    }

    private static func bytes(_ document: UserConfiguration) throws -> Data {
        try BinaryEncoder().encode(document)
    }

    /// A record that holds `props` byte for byte, one-time keys included, as a version
    /// before this rule stored it.
    private func recordStoring(_ props: ContactModel.UnwrappedProps, key: SymmetricKey) throws -> ContactModel {
        let encrypted = try #require(try crypto.encrypt(data: BinaryEncoder().encode(props), symmetricKey: key))
        return ContactModel(id: UUID(), data: encrypted)
    }

    // MARK: - The record

    @Test("a contact record holds the friend's devices and none of the friend's one-time keys")
    func aNewRecordHoldsNoOneTimeKeys() async throws {
        let document = try await publishedDocument().document
        let key = SymmetricKey(size: .bits256)

        let record = try ContactModel(
            id: UUID(),
            props: .init(secretName: "carol", configuration: document, metadata: [:]),
            symmetricKey: key)

        let stored = try await record.decryptProps(symmetricKey: key).configuration
        #expect(stored.signedOneTimePublicKeys.isEmpty)
        #expect(stored.signedMLKEMOneTimePublicKeys.isEmpty)
        #expect(try Self.bytes(stored) == Self.bytes(Self.withoutOneTimeKeys(document)), "the rest of the document is not as it was")
        let asCreated = try ContactModel(
            id: UUID(),
            props: .init(secretName: "carol", configuration: Self.withoutOneTimeKeys(document), metadata: [:]),
            symmetricKey: key)
        #expect(record.data.count == asCreated.data.count, "\(record.data.count) bytes stored where \(asCreated.data.count) hold the contact")
    }

    @Test("a record stored with one-time keys is stored without them at its next change", arguments: Change.allCases)
    func aRecordStoredWithOneTimeKeysLosesThemAtItsNextChange(_ change: Change) async throws {
        let document = try await publishedDocument().document
        let key = SymmetricKey(size: .bits256)
        let record = try recordStoring(
            .init(secretName: "carol", configuration: document, metadata: ["kept": Data([1])]),
            key: key)
        let bytesBefore = record.data.count

        switch change {
        case .oneValue:
            _ = try await record.updatePropsMetadata(symmetricKey: key, metadata: Data([2]), with: "set")
        case .allValues:
            var props = try await record.decryptProps(symmetricKey: key)
            props.metadata["set"] = Data([2])
            _ = try await record.updateProps(symmetricKey: key, props: props)
        case .contactDetails:
            _ = try await record.updateContact(ContactMetadata(nickname: "c"), symmetricKey: key)
        }

        let props = try await record.decryptProps(symmetricKey: key)
        #expect(props.configuration.signedOneTimePublicKeys.isEmpty)
        #expect(props.configuration.signedMLKEMOneTimePublicKeys.isEmpty)
        #expect(try Self.bytes(props.configuration) == Self.bytes(Self.withoutOneTimeKeys(document)), "the rest of the document is not as it was")
        #expect(props.metadata["kept"] == Data([1]))
        #expect(record.data.count * 4 < bytesBefore, "\(record.data.count) bytes stored, \(bytesBefore) before the change")
    }

    // MARK: - The session's refresh of a friend's identities

    /// Puts carol in the directory and a contact for her in the store, the contact holding
    /// `stored(document)` as her document. The session has not read its contacts yet.
    private func friendInTheStore(
        _ store: MockIdentityStore,
        holding stored: (UserConfiguration) -> UserConfiguration
    ) async throws -> (document: UserConfiguration, deviceId: UUID, key: SymmetricKey) {
        let published = try await publishedDocument()
        await directory.upsertUserConfiguration(secretName: "carol", deviceId: published.deviceId, config: published.document)
        let key = try await session.getDatabaseSymmetricKey()
        var friends = FriendshipMetadata()
        friends.setAcceptedState()
        let record = try recordStoring(
            .init(
                secretName: "carol",
                configuration: stored(published.document),
                metadata: ["friendshipMetadata": try BinaryEncoder().encode(friends)]),
            key: key)
        try await store.createContact(record)
        return (published.document, published.deviceId, key)
    }

    @Test("a refresh of a friend's identities leaves the contact as it was created, and does not store it again")
    func aRefreshDoesNotStoreTheFriendsOneTimeKeys() async throws {
        let store = try await setupSession()
        defer { Task { await session.shutdown() } }
        let friend = try await friendInTheStore(store, holding: Self.withoutOneTimeKeys)
        let rowBefore = try #require(await store.contacts.first)
        let bytesBefore = rowBefore.data.count

        _ = try await session.refreshIdentities(secretName: "carol", forceRefresh: true)

        let row = try #require(await store.contacts.first)
        let stored = try await row.decryptProps(symmetricKey: friend.key).configuration
        #expect(stored.signedOneTimePublicKeys.isEmpty)
        #expect(stored.signedMLKEMOneTimePublicKeys.isEmpty)
        #expect(row.data.count == bytesBefore, "\(row.data.count) bytes stored after the refresh, \(bytesBefore) before it")
        #expect(row === rowBefore, "the contact was stored again although nothing a contact keeps had changed")

        // The directory lists other one-time keys once some are spent. That is no change to
        // what a contact keeps.
        var spent = friend.document
        spent.signedOneTimePublicKeys.removeFirst()
        spent.signedMLKEMOneTimePublicKeys.removeFirst()
        await directory.upsertUserConfiguration(secretName: "carol", deviceId: friend.deviceId, config: spent)
        _ = try await session.refreshIdentities(secretName: "carol", forceRefresh: true)

        #expect(try #require(await store.contacts.first) === rowBefore, "the contact was stored again because the directory listed other one-time keys")
    }

    @Test("a contact stored with one-time keys is stored without them at the friend's next identity refresh")
    func aRefreshRemovesOneTimeKeysAnOlderVersionStored() async throws {
        let store = try await setupSession()
        defer { Task { await session.shutdown() } }
        let friend = try await friendInTheStore(store, holding: { $0 })
        let bytesBefore = try #require(await store.contacts.first).data.count

        _ = try await session.refreshIdentities(secretName: "carol", forceRefresh: true)

        let row = try #require(await store.contacts.first)
        let props = try await row.decryptProps(symmetricKey: friend.key)
        #expect(props.configuration.signedOneTimePublicKeys.isEmpty)
        #expect(props.configuration.signedMLKEMOneTimePublicKeys.isEmpty)
        #expect(try Self.bytes(props.configuration) == Self.bytes(Self.withoutOneTimeKeys(friend.document)), "the rest of the document is not as it was")
        #expect(props.metadata["friendshipMetadata"] != nil)
        #expect(row.data.count * 4 < bytesBefore, "\(row.data.count) bytes stored, \(bytesBefore) before the refresh")
    }
}
