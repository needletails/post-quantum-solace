//
//  ContactWriteBeforeLoadTests.swift
//  post-quantum-solace
//
//  SessionCache reads every contact into memory at its first contact read and keeps them. A
//  host stores a contact it changed through the cache (PQSSession.updateContact), so that the
//  cache's copy is the stored record.
//
//  What it caught: while the cache held no contact, that write first read every contact from
//  the store and kept them all, to replace one. A host that changes a contact per incoming
//  message (a chat's unread count) made a process that otherwise never needs the list hold
//  all of it: an iOS notification extension, which has 24 MB.
//
//  With no contact in memory there is no older copy to replace: the write goes to the store
//  and the first read loads the row as written. A load that overlaps the write may have read
//  the row as it was before it, and must not leave that row in memory.
//
//  Real piece: SessionCache. Double: the store, which counts its reads and runs a cache call
//  at a chosen point of a read or a write, the turn a real store's await gives.
//

import Foundation
@testable import PQSSession
import SessionModels
import Testing

@Suite(.serialized)
struct ContactWriteBeforeLoadTests {
    typealias Store = SessionIdentityTests.MockSessionIdentityStore

    private static let written = Data([0xC1])

    /// A store holding `count` contacts that no cache has read, and a changed copy of one.
    private func storeHolding(_ count: Int) -> (store: Store, changed: ContactModel) {
        let store = Store()
        let rows = (0 ..< count).map { ContactModel(id: UUID(), data: Data([UInt8($0)])) }
        store.contacts = rows
        return (store, ContactModel(id: rows[count / 2].id, data: Self.written))
    }

    private func held(_ cache: SessionCache, _ id: UUID) async throws -> Data? {
        try await cache.fetchContacts().first { $0.id == id }?.data
    }

    private struct ReadFailed: Error {}
    private struct WriteFailed: Error {}

    /// The task a store hook started, handed to the test body.
    private final class Started: @unchecked Sendable {
        var load: Task<[ContactModel], Error>?
    }

    @Test("A write while no contact is in memory reads none, and the first read holds the row as written")
    func writeBeforeLoadReadsNoContacts() async throws {
        let (store, changed) = storeHolding(40)
        let cache = SessionCache(store: store)

        try await cache.updateContact(changed)

        #expect(store.contacts.first { $0.id == changed.id }?.data == Self.written, "the row is not stored")
        #expect(store.reads[.contacts, default: 0] == 0, "the write read every contact from the store")
        #expect(await cache.getCacheStats().contactCount == 0, "the write left every contact in memory")

        let contacts = try await cache.fetchContacts()
        #expect(contacts.count == 40)
        #expect(contacts.first { $0.id == changed.id }?.data == Self.written, "the first read holds the row from before the write")
    }

    @Test("A write while contacts are in memory replaces the one held (control)")
    func writeAfterLoadReplacesTheHeldRow() async throws {
        let (store, changed) = storeHolding(40)
        let cache = SessionCache(store: store)
        _ = try await cache.fetchContacts()

        try await cache.updateContact(changed)

        #expect(store.reads[.contacts, default: 0] == 1, "one read, the load before the write")
        #expect(try await cache.fetchContacts().first { $0.id == changed.id } === changed)
    }

    // The three ways a load can overlap a write that found no contact in memory.

    @Test("A load that ran during the store write does not leave the older row in memory")
    func loadDuringTheWriteDoesNotKeepTheOlderRow() async throws {
        let (store, changed) = storeHolding(3)
        let cache = SessionCache(store: store)
        // The write has begun and the row is unchanged: another caller loads the contacts.
        store.beforeNextWrite = { _ = try await cache.fetchContacts() }

        try await cache.updateContact(changed)

        #expect(try await held(cache, changed.id) == Self.written, "memory holds the row from before the write")
        #expect(await cache.getCacheStats().contactCount == 3)
    }

    @Test("A write during a load's read is in the list that load returns")
    func writeDuringALoadIsInTheLoadedList() async throws {
        let (store, changed) = storeHolding(3)
        let cache = SessionCache(store: store)
        // The load has taken its rows: the write runs before the load returns them.
        store.afterNextRead[.contacts] = { try await cache.updateContact(changed) }

        let loaded = try await cache.fetchContacts()

        #expect(loaded.count == 3)
        #expect(loaded.first { $0.id == changed.id }?.data == Self.written, "the load returned the row from before the write")
        #expect(try await held(cache, changed.id) == Self.written, "memory holds the row from before the write")
    }

    @Test("A load still reading when the write returns does not put the older row in memory")
    func loadStillReadingAfterTheWriteDoesNotPutBackTheOlderRow() async throws {
        let (store, changed) = storeHolding(3)
        let cache = SessionCache(store: store)
        let (tookRows, signalTookRows) = AsyncStream<Void>.makeStream()
        let (released, release) = AsyncStream<Void>.makeStream()
        let started = Started()
        // The write has begun: another caller starts a load. That load takes its rows, the row
        // still unchanged, and waits before it returns them; the write goes on meanwhile.
        store.beforeNextWrite = {
            store.afterNextRead[.contacts] = {
                signalTookRows.yield()
                for await _ in released { break }
            }
            started.load = Task {
                // A fetch that found the contacts in memory reads nothing: the write goes on.
                defer { signalTookRows.yield() }
                return try await cache.fetchContacts()
            }
            for await _ in tookRows { break }
        }

        try await cache.updateContact(changed)
        #expect(store.contacts.first { $0.id == changed.id }?.data == Self.written)
        release.yield()
        _ = try await #require(started.load).value

        #expect(try await held(cache, changed.id) == Self.written, "memory holds the row from before the write")
        #expect(await cache.getCacheStats().contactCount == 3)
    }

    @Test("A refresh still reading when the write returns does not put the older row in memory")
    func refreshStillReadingAfterTheWriteDoesNotPutBackTheOlderRow() async throws {
        let (store, changed) = storeHolding(3)
        let cache = SessionCache(store: store)
        let (tookRows, signalTookRows) = AsyncStream<Void>.makeStream()
        let (released, release) = AsyncStream<Void>.makeStream()
        let refresh = Started()
        // The write has begun: a refresh starts, takes the contact rows with the row still
        // unchanged, and waits before it returns them; the write goes on meanwhile.
        store.beforeNextWrite = {
            store.afterNextRead[.contacts] = {
                signalTookRows.yield()
                for await _ in released { break }
            }
            refresh.load = Task {
                try await cache.refreshCache()
                return []
            }
            for await _ in tookRows { break }
        }

        try await cache.updateContact(changed)
        release.yield()
        _ = try await #require(refresh.load).value

        #expect(try await held(cache, changed.id) == Self.written, "memory holds the row from before the write")
        #expect(await cache.getCacheStats().contactCount == 3)
    }

    // The read that follows an overlapping load can fail, or be cancelled with its caller,
    // after the row is stored. The older row must not stay in memory for later reads.
    @Test("When the read after an overlapping load fails, the next read holds the row as written", arguments: [false, true])
    func failedReadAfterAnOverlappingLoadIsReadAgain(loadStillReading: Bool) async throws {
        let (store, changed) = storeHolding(3)
        let cache = SessionCache(store: store)
        let (tookRows, signalTookRows) = AsyncStream<Void>.makeStream()
        let (released, release) = AsyncStream<Void>.makeStream()
        let started = Started()
        store.beforeNextWrite = {
            if loadStillReading {
                // A load takes its rows, the row unchanged, and is still out when the write returns.
                store.afterNextRead[.contacts] = {
                    signalTookRows.yield()
                    // The write's own read of the list, the next one, fails.
                    store.afterNextRead[.contacts] = { throw ReadFailed() }
                    for await _ in released { break }
                }
                started.load = Task { try await cache.fetchContacts() }
                for await _ in tookRows { break }
            } else {
                // A load runs to its end during the write and holds the row as it was.
                _ = try await cache.fetchContacts()
                store.afterNextRead[.contacts] = { throw ReadFailed() }
            }
        }

        await #expect(throws: ReadFailed.self) { try await cache.updateContact(changed) }
        #expect(store.contacts.first { $0.id == changed.id }?.data == Self.written, "the row is stored")
        release.yield()
        _ = try await started.load?.value

        #expect(try await held(cache, changed.id) == Self.written, "later reads return the row from before the write")
        #expect(await cache.getCacheStats().contactCount == 3)
        // Read again once, not at every fetch from then on.
        let reads = store.reads[.contacts, default: 0]
        _ = try await cache.fetchContacts()
        #expect(store.reads[.contacts, default: 0] == reads, "the list is read from the store at every fetch")
    }

    @Test("After a load that failed, a write while no contact is in memory still reads none")
    func writeAfterAFailedLoadReadsNoContacts() async throws {
        let (store, changed) = storeHolding(3)
        let cache = SessionCache(store: store)
        store.afterNextRead[.contacts] = { throw ReadFailed() }
        await #expect(throws: ReadFailed.self) { _ = try await cache.fetchContacts() }

        try await cache.updateContact(changed)

        #expect(store.reads[.contacts, default: 0] == 1, "the write read the list; the one read is the load that failed")
        #expect(await cache.getCacheStats().contactCount == 0)
    }

    @Test("A store that refuses the write while no contact is in memory fails the write, and nothing is held")
    func refusedWriteBeforeLoadThrows() async throws {
        let (store, changed) = storeHolding(3)
        let cache = SessionCache(store: store)
        store.beforeNextWrite = { throw WriteFailed() }

        await #expect(throws: WriteFailed.self) { try await cache.updateContact(changed) }

        #expect(store.contacts.first { $0.id == changed.id }?.data != Self.written)
        #expect(await cache.getCacheStats().contactCount == 0)
        #expect(try await held(cache, changed.id) != Self.written)
    }
}
