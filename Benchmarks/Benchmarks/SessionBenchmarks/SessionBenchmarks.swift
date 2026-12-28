import Benchmark
import Foundation
import PQSSession
import SessionEvents
import SessionModels

struct NotDelivered: Error {}

/// Someone with one device, online.
final class Person: Sendable {
    let name: String
    let session: PQSSession
    let outgoing: AsyncStream<Letter>
    let read: AsyncStream<Void>

    init(_ name: String, server: KeyServer) async throws {
        self.name = name
        let (outgoing, connection) = AsyncStream<Letter>.makeStream(), (read, reader) = AsyncStream<Void>.makeStream()
        self.outgoing = outgoing
        self.read = read
        let app = App(read: reader), session = await PQSSession(configuration: SessionConfiguration(
            transport: Connection(server: server, outgoing: connection), store: MemoryStore(), observer: app, delegate: app, auditSink: NoAudit()))
        await session.setLogLevel(.error)
        await session.setConnectivity(true)
        _ = try await session.createAccount(secretName: name, appPassword: "password") {}
        self.session = try await session.unlock(appPassword: "password")
    }

    /// Hands `other` what this person sends, once the server has taken it.
    func deliver(to other: Person) -> Task<Void, any Error> {
        Task { [name, session, outgoing, receiver = other.session] in
            guard let device = await session.sessionContext?.sessionUser.deviceId else { throw NotDelivered() }
            for await letter in outgoing {
                await session.confirmServerAcceptedEnvelope(letter.metadata.envelopeMessageId)
                try await receiver.receiveMessage(
                    message: letter.message, sender: name, deviceId: device,
                    messageId: letter.metadata.envelopeMessageId, logicalMessageId: letter.metadata.sharedMessageId)
            }
        }
    }
}

/// Two people who have each other as contacts, and have not written yet.
actor Conversation {
    let alice: Person
    let bob: Person
    private let deliveries: [Task<Void, any Error>]

    init() async throws {
        let server = KeyServer()
        alice = try await Person("alice", server: server)
        bob = try await Person("bob", server: server)
        for (one, other) in [(alice, "bob"), (bob, "alice")] {
            _ = try await one.session.createContact(secretName: other, friendshipMetadata: FriendshipMetadata(), requestFriendship: false)
        }
        deliveries = [alice.deliver(to: bob), bob.deliver(to: alice)]
    }

    /// Returns once Bob has read and stored them all.
    func aliceWrites(_ count: Int = 1) async throws {
        try await write("Are we still on for lunch?", from: alice, to: bob, count: count)
    }

    func bobWrites() async throws {
        try await write("Yes, at noon.", from: bob, to: alice, count: 1)
    }

    private func write(_ text: String, from writer: Person, to reader: Person, count: Int) async throws {
        for _ in 0..<count { try await writer.session.send(recipient: .nickname(reader.name), text: text) }
        // The writer stores a row of their own for each message.
        for person in [reader, writer] {
            var stored = 0
            for await _ in person.read.prefix(count) { stored += 1 }
            guard stored == count else { throw NotDelivered() }
        }
    }

    func close() async {
        for delivery in deliveries { delivery.cancel() }
        for person in [alice, bob] { await person.session.shutdown() }
    }
}

/// Holds the conversation of the benchmark that runs, as the tool hands its teardown nothing.
actor Stage {
    static let shared = Stage()
    private var conversation: Conversation?

    /// Three rounds complete both handshakes, so that every message measured is an ordinary one.
    func open() async throws -> Conversation {
        let conversation = try await Conversation()
        self.conversation = conversation
        for _ in 0..<3 {
            try await conversation.aliceWrites()
            try await conversation.bobWrites()
        }
        return conversation
    }

    func close() async {
        await conversation?.close()
        conversation = nil
    }
}

let benchmarks: @Sendable () -> Void = {
    Benchmark.defaultConfiguration = .init(
        metrics: [.wallClock, .cpuTotal, .mallocCountTotal],
        warmupIterations: 2,
        maxDuration: .seconds(20)
    )

    // Everything that is written stays in the store, so the number of messages is fixed to keep two runs comparable.
    func times(_ count: Int) -> Benchmark.Configuration { .init(maxIterations: count) }

    Benchmark("Create an account and unlock it", configuration: times(5)) { _ in
        let person = try await Person("alice", server: KeyServer())
        await person.session.shutdown()
    }

    Benchmark("First message to a contact, until it is read", configuration: times(5)) { benchmark in
        let conversation = try await Conversation()
        benchmark.startMeasurement()
        try await conversation.aliceWrites()
        benchmark.stopMeasurement()
        await conversation.close()
    }

    Benchmark("A message, until it is read", configuration: times(300)) { (_: Benchmark, conversation: Conversation) in
        try await conversation.aliceWrites()
    } setup: {
        try await Stage.shared.open()
    } teardown: {
        await Stage.shared.close()
    }

    Benchmark("A message and its answer", configuration: times(200)) { (_: Benchmark, conversation: Conversation) in
        try await conversation.aliceWrites()
        try await conversation.bobWrites()
    } setup: {
        try await Stage.shared.open()
    } teardown: {
        await Stage.shared.close()
    }

    Benchmark("20 messages at once, until all are read", configuration: times(30)) { (_: Benchmark, conversation: Conversation) in
        try await conversation.aliceWrites(20)
    } setup: {
        try await Stage.shared.open()
    } teardown: {
        await Stage.shared.close()
    }
}
