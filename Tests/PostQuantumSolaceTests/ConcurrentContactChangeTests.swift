//
//  ConcurrentContactChangeTests.swift
//  post-quantum-solace
//
//  An app changes a contact's friendship state while another change to the same contact is
//  still being applied: the user blocks a contact twice in a row, or acts while the peer's
//  own change arrives. `PQSSession` lets the next call in at every await, and every call
//  gets the one `ContactModel` instance the session cache hands out.
//
//  Only real entry points are used: `requestFriendshipStateChange` on two connected
//  sessions, whose change reaches the peer through `send` and `receiveMessage` and is
//  applied there by the host's `createContact`. Nothing forces an order, so the scenario
//  runs many rounds on one pair.
//
//  What it caught: `ContactModel.data` was read without the instance's lock (the store
//  reading the row's bytes to write them) while another call's `updateProps` replaced it on
//  another thread. `--sanitize=thread` reports the race, so that is the build to run this
//  file with.
//
//  The second suite is about two changes to different metadata keys of one contact at the
//  same moment, a friendship change while a peer's packet is stored, for example. What it
//  caught: `ContactModel.updatePropsMetadata` read the record, set its key and wrote the
//  record back with the lock released in between, so each of two callers wrote the record
//  without the other's key.
//
//  The last two suites are about two changes to the same metadata key at the same moment.
//  What they caught: `ContactModel.updateContact` (a contact's details) and the session's
//  friendship change each read the stored value, worked out the new one and wrote it in
//  separate steps. A nickname and an email set at once lost one of the two; a block worked
//  out from the state before a reset was written over the reset, leaving a state that
//  neither order of the two changes gives.
//

import BinaryCodable
import Crypto
import Foundation
import NeedleTailLogger
import SessionEvents
import Testing
@testable import PQSSession
@testable import SessionModels

extension EndToEndTests {
    /// `rounds` rounds in which `changersPerSide` tasks on each of `changingSides` block the
    /// one contact at once. Returns the calls that threw and, per side, why the contact row
    /// is not a readable blocked contact at the end (empty when it is).
    func concurrentFriendshipChanges(
        rounds: Int, changersPerSide: Int, bothSides: Bool
    ) async throws -> (callErrors: [String], rowErrors: [String]) {
        let pair = try await connectedPair()
        // As the app's SQL store: every write reads the row's bytes.
        await pair.aliceStore.setDetachesRows(true)
        await pair.bobStore.setDetachesRows(true)
        try await settleLanes(pair)
        await jobLoopIdle(pair.alice)
        await jobLoopIdle(pair.bob)
        await pair.alice.setLogLevel(.info)
        await pair.bob.setLogLevel(.info)

        var sides: [(session: PQSSession, store: MockIdentityStore, peer: String, contact: Contact)] = []
        for (session, store, peer) in [(pair.alice, pair.aliceStore, "bob"), (pair.bob, pair.bobStore, "alice")] {
            sides.append((session, store, peer, try await friendshipContact(on: session, peer: peer)))
        }
        let changing = bothSides ? sides : [sides[0]]

        var callErrors: [String] = []
        for round in 0..<rounds {
            callErrors += await withTaskGroup(of: String?.self) { group in
                for side in changing {
                    for _ in 0..<changersPerSide {
                        group.addTask {
                            do {
                                try await side.session.requestFriendshipStateChange(state: .blocked, contact: side.contact)
                                return nil
                            } catch {
                                return "round \(round) to \(side.peer): \(error)"
                            }
                        }
                    }
                }
                var errors: [String] = []
                for await error in group { if let error { errors.append(error) } }
                return errors
            }
            // The change travels to the peer as a message; let both sides apply it.
            await pair.alice.waitForOutboundJobDrain()
            await pair.bob.waitForOutboundJobDrain()
            await jobLoopIdle(pair.alice)
            await jobLoopIdle(pair.bob)
        }

        var rowErrors: [String] = []
        for side in sides {
            let key = try await side.session.getDatabaseSymmetricKey()
            var found = false
            for row in try await side.store.fetchContacts() {
                guard let props = await row.props(symmetricKey: key) else {
                    rowErrors.append("\(side.peer): a stored contact row does not decrypt")
                    continue
                }
                guard props.secretName == side.peer else { continue }
                found = true
                let friendship = props.metadata["friendshipMetadata"].flatMap {
                    try? BinaryDecoder().decode(FriendshipMetadata.self, from: $0)
                }
                if friendship?.myState != .blocked {
                    rowErrors.append("\(side.peer): stored state \(String(describing: friendship?.myState))")
                }
            }
            if !found { rowErrors.append("\(side.peer): no stored contact row") }
        }

        await pair.finish()
        await shutdownSessions()
        return (callErrors, rowErrors)
    }

    private func friendshipContact(on session: PQSSession, peer: String) async throws -> Contact {
        let cache = try #require(await session.cache)
        let key = try await session.getDatabaseSymmetricKey()
        for model in try await cache.fetchContacts() {
            if let props = await model.props(symmetricKey: key), props.secretName == peer {
                return try await model.makeDecryptedModel(of: Contact.self, symmetricKey: key)
            }
        }
        throw PQSError.cannotFindContact
    }

    @Test("several friendship changes to one contact at once leave a readable contact row")
    func concurrentFriendshipChangesLeaveAReadableContact() async throws {
        let result = try await concurrentFriendshipChanges(rounds: 40, changersPerSide: 3, bothSides: true)
        #expect(result.callErrors.isEmpty, "\(result.callErrors.prefix(5))")
        #expect(result.rowErrors.isEmpty, "\(result.rowErrors)")
    }

    /// Control: the same changes one at a time from one side, so no two calls on a contact overlap.
    @Test("one friendship change at a time leaves a readable contact row")
    func oneFriendshipChangeAtATimeLeavesAReadableContact() async throws {
        let result = try await concurrentFriendshipChanges(rounds: 40, changersPerSide: 1, bothSides: false)
        #expect(result.callErrors.isEmpty, "\(result.callErrors.prefix(5))")
        #expect(result.rowErrors.isEmpty, "\(result.rowErrors)")
    }
}

@Suite("Two metadata keys of one contact")
struct ContactMetadataKeyWriteTests {
    private static let firstKey = "friendshipMetadata"
    private static let secondKey = "directTransportMetadata"

    /// Writes two metadata keys on one fresh contact in each of `rounds` rounds, at the same
    /// moment or one after the other. Returns the rounds whose stored record is not exactly
    /// the contact it started as plus both keys.
    private func roundsWithAWrongRecord(rounds: Int, atOnce: Bool) async throws -> Int {
        let key = SymmetricKey(size: .bits256)
        var wrong = 0
        for _ in 0..<rounds {
            let model = try ContactModel(
                id: UUID(),
                props: .init(
                    secretName: "bob",
                    configuration: UserConfiguration(
                        signingPublicKey: Data(),
                        signedDevices: [],
                        signedOneTimePublicKeys: [],
                        signedMLKEMOneTimePublicKeys: []),
                    metadata: ["kept": Data([0])]),
                symmetricKey: key)
            if atOnce {
                async let first = model.updatePropsMetadata(symmetricKey: key, metadata: Data([1]), with: Self.firstKey)
                async let second = model.updatePropsMetadata(symmetricKey: key, metadata: Data([2]), with: Self.secondKey)
                _ = try await (first, second)
            } else {
                _ = try await model.updatePropsMetadata(symmetricKey: key, metadata: Data([1]), with: Self.firstKey)
                _ = try await model.updatePropsMetadata(symmetricKey: key, metadata: Data([2]), with: Self.secondKey)
            }
            let stored = try await model.decryptProps(symmetricKey: key)
            let expected = ["kept": Data([0]), Self.firstKey: Data([1]), Self.secondKey: Data([2])]
            if stored.secretName != "bob" || stored.metadata != expected { wrong += 1 }
        }
        return wrong
    }

    @Test("two metadata keys written at the same moment are both kept")
    func twoMetadataKeysWrittenAtOnceAreBothKept() async throws {
        let wrong = try await roundsWithAWrongRecord(rounds: 1000, atOnce: true)
        #expect(wrong == 0, "rounds of 1000 in which one of the two keys was lost")
    }

    /// Control: the same two writes one after the other.
    @Test("two metadata keys written one after the other are both kept")
    func twoMetadataKeysWrittenInTurnAreBothKept() async throws {
        let wrong = try await roundsWithAWrongRecord(rounds: 1000, atOnce: false)
        #expect(wrong == 0, "rounds of 1000 in which one of the two keys was lost")
    }

    @Test("a metadata write returns the record it stored")
    func aMetadataWriteReturnsTheRecordItStored() async throws {
        let key = SymmetricKey(size: .bits256)
        let model = try ContactModel(
            id: UUID(),
            props: .init(
                secretName: "bob",
                configuration: UserConfiguration(
                    signingPublicKey: Data(),
                    signedDevices: [],
                    signedOneTimePublicKeys: [],
                    signedMLKEMOneTimePublicKeys: []),
                metadata: ["kept": Data([0])]),
            symmetricKey: key)
        let returned = try #require(try await model.updatePropsMetadata(symmetricKey: key, metadata: Data([1]), with: Self.firstKey))
        let stored = try await model.decryptProps(symmetricKey: key)
        #expect(returned.secretName == "bob")
        #expect(returned.metadata == ["kept": Data([0]), Self.firstKey: Data([1])])
        #expect(stored.metadata == returned.metadata)
        // A wrong key changes nothing and throws.
        let before = model.data
        await #expect(throws: (any Error).self) {
            _ = try await model.updatePropsMetadata(symmetricKey: SymmetricKey(size: .bits256), metadata: Data([9]), with: Self.firstKey)
        }
        #expect(model.data == before)
    }
}

@Suite("Two details of one contact")
struct ContactDetailWriteTests {
    private static func contact(key: SymmetricKey, metadata: [String: Data]) throws -> ContactModel {
        try ContactModel(
            id: UUID(),
            props: .init(
                secretName: "bob",
                configuration: UserConfiguration(
                    signingPublicKey: Data(),
                    signedDevices: [],
                    signedOneTimePublicKeys: [],
                    signedMLKEMOneTimePublicKeys: []),
                metadata: metadata),
            symmetricKey: key)
    }

    private static func details(of model: ContactModel, key: SymmetricKey) async throws -> ContactMetadata? {
        try await model.decryptProps(symmetricKey: key).metadata["contactMetadata"].map {
            try BinaryDecoder().decode(ContactMetadata.self, from: $0)
        }
    }

    /// Sets a nickname and an email on one fresh contact in each of `rounds` rounds, at the same
    /// moment or one after the other. Returns the rounds whose stored details are not the
    /// status the contact started with plus both.
    private func roundsWithWrongDetails(rounds: Int, atOnce: Bool) async throws -> Int {
        let key = SymmetricKey(size: .bits256)
        let start = try BinaryEncoder().encode(ContactMetadata(status: "start"))
        var wrong = 0
        for _ in 0..<rounds {
            let model = try Self.contact(key: key, metadata: ["contactMetadata": start])
            if atOnce {
                async let nickname = model.updateContact(ContactMetadata(nickname: "nick"), symmetricKey: key)
                async let email = model.updateContact(ContactMetadata(email: "bob@example.com"), symmetricKey: key)
                _ = try await (nickname, email)
            } else {
                _ = try await model.updateContact(ContactMetadata(nickname: "nick"), symmetricKey: key)
                _ = try await model.updateContact(ContactMetadata(email: "bob@example.com"), symmetricKey: key)
            }
            let stored = try await Self.details(of: model, key: key)
            if stored?.status != "start" || stored?.nickname != "nick" || stored?.email != "bob@example.com" {
                wrong += 1
            }
        }
        return wrong
    }

    @Test("a nickname and an email set at the same moment are both kept")
    func twoContactDetailsSetAtOnceAreBothKept() async throws {
        let wrong = try await roundsWithWrongDetails(rounds: 1000, atOnce: true)
        #expect(wrong == 0, "rounds of 1000 in which one of the two details was lost")
    }

    /// Control: the same two changes one after the other.
    @Test("a nickname and an email set one after the other are both kept")
    func twoContactDetailsSetInTurnAreBothKept() async throws {
        let wrong = try await roundsWithWrongDetails(rounds: 1000, atOnce: false)
        #expect(wrong == 0, "rounds of 1000 in which one of the two details was lost")
    }

    @Test("a change to one detail keeps the others, the other keys and what it returns")
    func aContactDetailChangeKeepsTheRest() async throws {
        let key = SymmetricKey(size: .bits256)
        // A contact without details gets them from the first change.
        let model = try Self.contact(key: key, metadata: ["kept": Data([0])])
        _ = try await model.updateContact(ContactMetadata(status: "away", firstName: "Bob"), symmetricKey: key)
        // A field left out of a change keeps its value.
        let returned = try #require(try await model.updateContact(ContactMetadata(nickname: "nick"), symmetricKey: key))
        let stored = try #require(try await Self.details(of: model, key: key))
        #expect(stored.status == "away")
        #expect(stored.firstName == "Bob")
        #expect(stored.nickname == "nick")
        #expect(stored.email == nil)
        let props = try await model.decryptProps(symmetricKey: key)
        #expect(props.metadata["kept"] == Data([0]))
        #expect(props.secretName == "bob")
        #expect(returned.metadata == props.metadata)
        // A wrong key changes nothing and throws.
        let before = model.data
        await #expect(throws: (any Error).self) {
            _ = try await model.updateContact(ContactMetadata(nickname: "other"), symmetricKey: SymmetricKey(size: .bits256))
        }
        #expect(model.data == before)
    }
}

/// The session's friendship change, as `PQSSession` runs it, against the real `SessionCache`
/// over a store double that takes calls at the same moment and, as the app's SQL store, keeps
/// its own copy of every row. The receiver and the host take the calls and do nothing, so a
/// round costs no network and the suite can run many.
@Suite("Two friendship changes to one contact")
struct FriendshipChangeWriteTests {
    private enum Order { case atOnce, blockFirst, resetFirst }

    private static let configuration = UserConfiguration(
        signingPublicKey: Data(),
        signedDevices: [],
        signedOneTimePublicKeys: [],
        signedMLKEMOneTimePublicKeys: [])

    private static func signature(_ friendship: FriendshipMetadata) -> String {
        "\(friendship.myState)/\(friendship.theirState), before the block: "
            + "\(String(describing: friendship.blockedPreviousMyState))/\(String(describing: friendship.blockedPreviousTheirState))"
    }

    private static var friends: FriendshipMetadata {
        var friendship = FriendshipMetadata()
        friendship.setAcceptedState()
        return friendship
    }

    private struct Harness {
        let session = PQSSession()
        let store: MockIdentityStore
        let cache: SessionCache
        let receiver = RecordingReceiver()
        let host = RecordingHostDelegate()
        let key = SymmetricKey(size: .bits256)
        let logger = NeedleTailLogger("[ friendship-change-test ]", level: .error)
        let model: ContactModel
        let contact: Contact

        /// One contact, "bob". `stored` is the friendship state in the contact's record and
        /// `passed` the one in the copy the caller hands to the change, nil for none.
        init(stored: FriendshipMetadata?, passed: FriendshipMetadata?) async throws {
            store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
            await store.setDetachesRows(true)
            cache = SessionCache(store: store)
            let storedMetadata = try stored.map { ["friendshipMetadata": try BinaryEncoder().encode($0)] } ?? [:]
            let passedMetadata = try passed.map { ["friendshipMetadata": try BinaryEncoder().encode($0)] } ?? [:]
            model = try ContactModel(
                id: UUID(),
                props: .init(secretName: "bob", configuration: FriendshipChangeWriteTests.configuration, metadata: storedMetadata),
                symmetricKey: key)
            try await cache.createContact(model)
            contact = Contact(id: model.id, secretName: "bob", configuration: FriendshipChangeWriteTests.configuration, metadata: passedMetadata)
        }

        func change(to state: FriendshipMetadata.State) async throws {
            try await session.requestFriendshipStateChange(
                state: state,
                contact: contact,
                cache: cache,
                receiver: receiver,
                sessionDelegate: host,
                symmetricKey: key,
                logger: logger)
        }

        /// The friendship state in the store's row, which must be the one the session cache holds.
        func storedFriendship() async throws -> FriendshipMetadata? {
            let row = try #require(try await store.fetchContacts().first)
            let cached = try #require(try await cache.fetchContacts().first)
            #expect(row.data == cached.data, "the store's row is not the record the session cache holds")
            return try await row.decryptProps(symmetricKey: key).metadata["friendshipMetadata"].map {
                try BinaryDecoder().decode(FriendshipMetadata.self, from: $0)
            }
        }
    }

    /// `rounds` rounds, each on a fresh pair of friends: a block and a reset to pending, at the
    /// same moment or in the given order. Returns the stored state after each round.
    ///
    /// At the same moment, the two take turns to start first: a block that overwrites a reset
    /// shows in the stored state, a reset that overwrites a block does not.
    private func statesAfterABlockAndAReset(rounds: Int, order: Order) async throws -> [String] {
        var states: [String] = []
        for round in 0..<rounds {
            let harness = try await Harness(stored: Self.friends, passed: Self.friends)
            switch order {
            case .atOnce:
                async let first: Void = harness.change(to: round.isMultiple(of: 2) ? .blocked : .pending)
                async let second: Void = harness.change(to: round.isMultiple(of: 2) ? .pending : .blocked)
                _ = try await (first, second)
            case .blockFirst:
                try await harness.change(to: .blocked)
                try await harness.change(to: .pending)
            case .resetFirst:
                try await harness.change(to: .pending)
                try await harness.change(to: .blocked)
            }
            states.append(Self.signature(try #require(try await harness.storedFriendship())))
        }
        return states
    }

    private static var blockThenReset: String {
        var friendship = friends
        friendship.setBlockState(isBlocking: true)
        friendship.resetToPendingState()
        return signature(friendship)
    }

    private static var resetThenBlock: String {
        var friendship = friends
        friendship.resetToPendingState()
        friendship.setBlockState(isBlocking: true)
        return signature(friendship)
    }

    @Test("a block and a reset at the same moment leave the state one of the two orders gives")
    func aBlockAndAResetAtOnceLeaveAStateSomeOrderGives() async throws {
        let states = try await statesAfterABlockAndAReset(rounds: 3000, order: .atOnce)
        let neither = states.filter { $0 != Self.blockThenReset && $0 != Self.resetThenBlock }
        let wrong = neither.count
        #expect(wrong == 0, "rounds of 3000 that ended as neither order gives, for example: \(neither.first ?? "")")
    }

    /// Control: the same two changes one after the other, in both orders.
    @Test("a block and a reset one after the other leave the state their order gives")
    func aBlockAndAResetInTurnLeaveTheStateTheirOrderGives() async throws {
        let blockFirst = try await statesAfterABlockAndAReset(rounds: 20, order: .blockFirst)
        #expect(blockFirst.allSatisfy { $0 == Self.blockThenReset }, "\(Set(blockFirst))")
        let resetFirst = try await statesAfterABlockAndAReset(rounds: 20, order: .resetFirst)
        #expect(resetFirst.allSatisfy { $0 == Self.resetThenBlock }, "\(Set(resetFirst))")
        #expect(Self.blockThenReset != Self.resetThenBlock)
    }

    @Test("a refused friendship change writes nothing")
    func aRefusedFriendshipChangeWritesNothing() async throws {
        let harness = try await Harness(stored: Self.friends, passed: Self.friends)
        let before = harness.model.data
        await #expect(throws: FriendshipRequestError.alreadyAccepted) {
            try await harness.change(to: .requested)
        }
        #expect(harness.model.data == before)
        #expect(try await harness.store.fetchContacts().first?.data == before)
    }

    @Test("a friendship change starts from the stored state, and from the caller's copy only when none is stored")
    func aFriendshipChangeStartsFromTheStoredState() async throws {
        var requested = FriendshipMetadata()
        requested.setRequestedState()
        var blockedFriends = Self.friends
        blockedFriends.setBlockState(isBlocking: true)
        var blockedRequest = requested
        blockedRequest.setBlockState(isBlocking: true)

        // The record says friends, the caller's copy still says requested: the record wins.
        let lagging = try await Harness(stored: Self.friends, passed: requested)
        try await lagging.change(to: .blocked)
        #expect(Self.signature(try #require(try await lagging.storedFriendship())) == Self.signature(blockedFriends))

        // The record holds no friendship state: the caller's copy is the start.
        let bare = try await Harness(stored: nil, passed: requested)
        try await bare.change(to: .blocked)
        #expect(Self.signature(try #require(try await bare.storedFriendship())) == Self.signature(blockedRequest))

        // An unblock brings back the state from before the block.
        try await lagging.change(to: .unblocked)
        #expect(Self.signature(try #require(try await lagging.storedFriendship())) == Self.signature(Self.friends))
    }
}
