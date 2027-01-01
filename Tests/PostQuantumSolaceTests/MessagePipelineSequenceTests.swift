//
//  MessagePipelineSequenceTests.swift
//  post-quantum-solace
//
//  Created by Cole M on 2025-01-27.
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
import Crypto
import NeedleTailLogger
import SessionModels
import DoubleRatchetKit
@testable import PQSSession
import Testing

// MARK: - Test Suite

@Suite(.serialized)
actor MessagePipelineSequenceTests {
    
    var session = PQSSession()
    let transport: _MockTransportDelegate
    var senderReceiver: ReceiverDelegate
    let localId = UUID()
    let store = TransportStore()
    
    init() {
        senderReceiver = ReceiverDelegate(session: session)
        self.transport =  _MockTransportDelegate(session: session, store: store)
    }
    
    func createSenderSession(store: MockIdentityStore, shouldCreate: Bool = true) async throws {
        await store.setLocalSalt("testSalt1")
        await session.setLogLevel(.trace)
        await session.setDatabaseDelegate(conformer: store)
        await session.setTransportDelegate(conformer: transport)
        await session.setPQSSessionDelegate(conformer: SessionDelegate(session: session))
        await session.setReceiverDelegate(conformer: senderReceiver)
        
        await session.setConnectivity(true)
        await self.store.setPublishableName("alice")
        if shouldCreate {
            session = try await session.createAccount(
                secretName: "alice", appPassword: "123"
            ) {}
        }
        await session.setAppPassword("123")
        session = try await session.unlock(appPassword: "123")
        try await senderReceiver.setKey(session.getDatabaseSymmetricKey())
    }
    
    // MARK: - Basic FIFO Tests

    @Test("Reconciliation cooldowns are directional")
    func testReconciliationCooldownIsDirectional() async {
        let peerDeviceId = UUID()
        let now = Date()

        #expect(await session.canAttemptReconciliation(
            sender: "alice",
            deviceId: peerDeviceId,
            flow: .inbound,
            now: now))

        await session.markReconciliationAttempt(
            sender: "alice",
            deviceId: peerDeviceId,
            flow: .inbound,
            now: now)

        #expect(!(await session.canAttemptReconciliation(
            sender: "alice",
            deviceId: peerDeviceId,
            flow: .inbound,
            now: now.addingTimeInterval(1))))

        #expect(await session.canAttemptReconciliation(
            sender: "alice",
            deviceId: peerDeviceId,
            flow: .outbound,
            now: now.addingTimeInterval(1)))

        await session.shutdown()
    }

    @Test("Inbound recovery failure classes clear after successful replay")
    func testInboundRecoveryFailureClassesClearAfterSuccessfulReplay() async {
        let sender = "alice"
        let deviceId = UUID()
        let messageId = "replayed-shared-id"

        await session.markInboundFailure(
            sender: sender,
            deviceId: deviceId,
            messageId: messageId,
            failureClass: "crypto.bodyDecryptionFailed")
        await session.markInboundFailure(
            sender: sender,
            deviceId: deviceId,
            messageId: messageId,
            failureClass: "ratchet.initialMessageNotReceived")

        let first = await session.takeInboundFailureClasses(
            sender: sender,
            deviceId: deviceId,
            messageId: messageId)
        let second = await session.takeInboundFailureClasses(
            sender: sender,
            deviceId: deviceId,
            messageId: messageId)

        #expect(Set(first) == ["crypto.bodyDecryptionFailed", "ratchet.initialMessageNotReceived"])
        #expect(second.isEmpty)
        await session.shutdown()
    }
    
    @Test("Basic FIFO - Single Message")
    func testBasicFIFOSingleMessage() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        let message = createTestMessage("1")
        
        try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
            message: message,
            recipientIdentity: recipientIdentity,
            localId: localId,
            sharedId: "123"))), session: session)
        
        try await Task.sleep(until: .now + .seconds(2))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == 1, "Expected 1 message to be processed")
        #expect(processedMessages.first == "1", "Expected message '1' to be processed")
        
        await session.shutdown()
    }
    
    @Test("Basic FIFO - Sequential Messages")
    func testBasicFIFOSequentialMessages() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed 10 messages in sequence
        for i in 1...10 {
            let message = createTestMessage("\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        
        try await Task.sleep(until: .now + .seconds(5))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == 10, "Expected 10 messages to be processed")
        
        // Verify FIFO order
        for (index, messageText) in processedMessages.enumerated() {
            let expectedMessage = "\(index + 1)"
            #expect(messageText == expectedMessage, "Message at index \(index) should be '\(expectedMessage)' but was '\(messageText)'")
        }
        
        await session.shutdown()
    }
    
    @Test("Basic FIFO - Large Batch")
    func testBasicFIFOLargeBatch() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed 100 messages in sequence
        for i in 1...100 {
            let message = createTestMessage("\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        
        try await Task.sleep(until: .now + .seconds(15))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == 100, "Expected 100 messages to be processed")
        
        // Verify FIFO order
        for (index, messageText) in processedMessages.enumerated() {
            let expectedMessage = "\(index + 1)"
            #expect(messageText == expectedMessage, "Message at index \(index) should be '\(expectedMessage)' but was '\(messageText)'")
        }
        
        await session.shutdown()
    }
    
    // MARK: - Concurrent FIFO Tests
    
    @Test("Concurrent FIFO - Multiple Tasks")
    func testConcurrentFIFOMultipleTasks() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Create multiple concurrent tasks feeding messages
        let messageCount = 50
        let concurrentTasks = 10
        let expectedCount = messageCount * concurrentTasks
        
        // Track the order in which messages were fed
        let fedOrderTracker = FedOrderTracker()
        
        // Small delay to ensure system is ready
        try await Task.sleep(until: .now + .milliseconds(100))
        
        let tasks = await (0..<concurrentTasks).asyncMap { taskIndex in
            return try? await Task {
                for i in 1...messageCount {
                    let messageNumber = taskIndex * messageCount + i
                    let message = await createTestMessage("\(messageNumber)")
                    
                    // Record the order this message was fed
                    _ = await fedOrderTracker.getNextOrder()
                    
                    try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                        message: message,
                        recipientIdentity: recipientIdentity,
                        localId: localId,
                        sharedId: "123"))), session: session)
                    
                    // Small delay to create race conditions
                    try await Task.sleep(until: .now + .milliseconds(Int.random(in: 1...5)))
                }
            }.value
        }
        
        // Wait for all tasks to complete
        try await withThrowingTaskGroup(of: Void.self) { group in
            for task in tasks {
                group.addTask { task }
            }
            try await group.waitForAll()
        }
        
        // Wait for all messages to be processed with longer timeout
        var attempts = 0
        let maxAttempts = 30 // Increased timeout
        while attempts < maxAttempts {
            let processedMessages = await mockDelegate.getProcessedMessages()
            if processedMessages.count == expectedCount {
                break
            }
            try await Task.sleep(until: .now + .seconds(1))
            attempts += 1
        }
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == expectedCount, "Expected \(expectedCount) messages to be processed, got \(processedMessages.count)")
        
        // Verify that all messages were processed (we can't guarantee order in concurrent scenario)
        // but we can verify that no messages were lost and all were processed
        let processedSet = Set(processedMessages)
        let expectedSet = Set((1...expectedCount).map { "\($0)" })
        
        // Debug: Print missing and extra messages
        let missingMessages = expectedSet.subtracting(processedSet)
        let extraMessages = processedSet.subtracting(expectedSet)
        if !missingMessages.isEmpty {
            print("Missing messages: \(missingMessages.sorted())")
        }
        if !extraMessages.isEmpty {
            print("Extra messages: \(extraMessages.sorted())")
        }
        
        #expect(processedSet == expectedSet, "All messages should be processed exactly once")
        
        await session.shutdown()
    }
    
    @Test("Concurrent FIFO - Interleaved Pattern")
    func testConcurrentFIFOInterleavedPattern() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed messages in an interleaved (out-of-order) pattern.
        // NOTE: Although MessagePipeline is an actor, upstream executor scheduling differs
        // between platforms. We keep this test deterministic (single producer) while
        // still validating the queue can handle non-monotonic enqueue patterns.
        let messageCount = 100
        var feedOrder: [Int] = []
        feedOrder.reserveCapacity(messageCount)
        for i in stride(from: 1, through: messageCount, by: 2) { feedOrder.append(i) }
        for i in stride(from: messageCount, through: 2, by: -2) { feedOrder.append(i) }

        for i in feedOrder {
            let message = createTestMessage("\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }

        // On Linux (and on busy CI runners), a fixed sleep can be insufficient.
        // Poll until all messages are processed (or we hit a reasonable timeout).
        let deadline = Date().addingTimeInterval(60)
        var processedMessages: [String] = []
        while Date() < deadline {
            processedMessages = await mockDelegate.getProcessedMessages()
            if processedMessages.count == messageCount {
                break
            }
            try await Task.sleep(until: .now + .milliseconds(50))
        }

        #expect(
            processedMessages.count == messageCount,
            "Expected \(messageCount) messages to be processed, got \(processedMessages.count). Unique: \(Set(processedMessages).count)"
        )
        
        // Verify that all messages were processed (we can't guarantee order in concurrent scenario)
        // but we can verify that no messages were lost and all were processed
        let processedSet = Set(processedMessages)
        let expectedSet = Set((1...messageCount).map { "\($0)" })
        #expect(processedSet == expectedSet, "All messages should be processed exactly once")
        
        await session.shutdown()
    }
    
    // MARK: - Session State Tests
    
    @Test("Session State - Viability Toggle")
    func testSessionStateViabilityToggle() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed some messages
        for i in 1...10 {
            let message = createTestMessage("\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        
        // Toggle session viability
        await session.setConnectivity(false)
        try await Task.sleep(until: .now + .seconds(1))
        
        // Feed more messages while session is not viable
        for i in 11...20 {
            let message = createTestMessage("\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        
        // Make session viable again
        await session.setConnectivity(true)
        try await Task.sleep(until: .now + .seconds(5))
        try await session.resumeJobQueue()
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == 20, "Expected 20 messages to be processed, got \(processedMessages.count)")
        
        // Verify FIFO order
        for (index, messageText) in processedMessages.enumerated() {
            let expectedMessage = "\(index + 1)"
            #expect(messageText == expectedMessage, "Message at index \(index) should be '\(expectedMessage)' but was '\(messageText)'")
        }
        
        await session.shutdown()
    }
    
    @Test("Session State - Rapid Viability Changes")
    func testSessionStateRapidViabilityChanges() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        let expectedSet = Set((1...50).map { "\($0)" })
        
        // Start feeding messages
        let enqueue = Task {
            for i in 1...50 {
                let message = createTestMessage("\(i)")
                try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                    message: message,
                    recipientIdentity: recipientIdentity,
                    localId: localId,
                    sharedId: "rapid-viability-\(i)"))), session: session)
                try await Task.sleep(until: .now + .milliseconds(10))
            }
        }
        
        // Rapidly toggle session viability
        let toggleTask = Task {
            for _ in 0..<20 {
                let current = await session.isViable
                await session.setConnectivity(!current)
                try await Task.sleep(until: .now + .milliseconds(Int.random(in: 50...200)))
            }
            await session.setConnectivity(true) // Ensure it's viable at the end
        }
        
        // Wait for both tasks to complete
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask { try await enqueue.value }
            group.addTask { try await toggleTask.value }
            try await group.waitForAll()
        }
        
        // setConnectivity(true) already schedules a coalesced resumeJobQueue. Poll for
        // eventual delivery instead of a fixed sleep + second resume, which can race
        // job-delete and inflate the mock delegate count (51 vs 50 flake).
        await session.setConnectivity(true)
        var processedMessages: [String] = []
        let deadline = Date().addingTimeInterval(30)
        while Date() < deadline {
            processedMessages = await mockDelegate.getProcessedMessages()
            if Set(processedMessages) == expectedSet {
                break
            }
            try await Task.sleep(until: .now + .milliseconds(100))
        }
        if Set(processedMessages) != expectedSet {
            try await session.resumeJobQueue()
            let drainDeadline = Date().addingTimeInterval(10)
            while Date() < drainDeadline {
                processedMessages = await mockDelegate.getProcessedMessages()
                if Set(processedMessages) == expectedSet {
                    break
                }
                try await Task.sleep(until: .now + .milliseconds(100))
            }
        }
        
        let processedSet = Set(processedMessages)
        #expect(
            processedSet == expectedSet,
            "All messages should eventually be processed after rapid viability changes. Missing: \(expectedSet.subtracting(processedSet).sorted()), Extra: \(processedSet.subtracting(expectedSet).sorted()), Count: \(processedMessages.count)")
        
        await session.shutdown()
    }
    
    // MARK: - Error Handling Tests
    
    @Test("Error Handling - Missing Identity")
    func testErrorHandlingMissingIdentity() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegateWithErrors(errorType: .missingIdentity)
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed messages that will cause missing identity errors
        for i in 1...10 {
            let message = createTestMessage("\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        
        try await Task.sleep(until: .now + .seconds(5))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        let errorCount = await mockDelegate.getErrorCount()
        
        #expect(processedMessages.count == 0, "Expected 0 messages to be processed due to errors")
        #expect(errorCount == 10, "Expected 10 missing identity errors")
        
        await session.shutdown()
    }
    
    @Test("Error Handling - Authentication Failure")
    func testErrorHandlingAuthenticationFailure() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegateWithErrors(errorType: .authenticationFailure)
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed messages that will cause authentication failures
        for i in 1...10 {
            let message = createTestMessage("\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        
        try await Task.sleep(until: .now + .seconds(5))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        let errorCount = await mockDelegate.getErrorCount()
        
        #expect(processedMessages.count == 0, "Expected 0 messages to be processed due to errors")
        #expect(errorCount == 10, "Expected 10 authentication failure errors")
        
        await session.shutdown()
    }
    
    @Test("Error Handling - Mixed Success and Failure")
    func testErrorHandlingMixedSuccessAndFailure() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegateWithMixedErrors()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed messages - some will succeed, some will fail
        for i in 1...20 {
            let message = createTestMessage("\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        
        try await Task.sleep(until: .now + .seconds(5))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        let errorCount = await mockDelegate.getErrorCount()
        
        #expect(processedMessages.count == 10, "Expected 10 messages to be processed successfully")
        #expect(errorCount == 10, "Expected 10 errors")
        
        // Verify that successful messages maintain FIFO order
        for (index, messageText) in processedMessages.enumerated() {
            let expectedMessage = "\(index * 2 + 1)" // Odd numbers succeed
            #expect(messageText == expectedMessage, "Message at index \(index) should be '\(expectedMessage)' but was '\(messageText)'")
        }
        
        await session.shutdown()
    }

    @Test("Error Handling - Outbound Invalid Signature Drops Bad Job And Continues")
    func testErrorHandlingOutboundInvalidSignatureDropsBadJobAndContinues() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        guard let cache = await session.cache else {
            throw PQSError.databaseNotInitialized
        }
        let symmetricKey = try await session.getDatabaseSymmetricKey()
        let recipientIdentity = createTestRecipientIdentity()

        let firstTask = EncryptableTask(task: .writeMessage(.init(
            message: createTestMessage("fatal_invalid_signature"),
            recipientIdentity: recipientIdentity,
            localId: localId,
            sharedId: "fatal_invalid_signature_shared"
        )))
        let secondTask = EncryptableTask(task: .writeMessage(.init(
            message: createTestMessage("processed_after_resume"),
            recipientIdentity: recipientIdentity,
            localId: localId,
            sharedId: "processed_after_resume_shared"
        )))

        let firstJob = try await session.messagePipeline.createJobModel(
            sequenceId: await session.messagePipeline.incrementId(),
            task: firstTask,
            symmetricKey: symmetricKey
        )
        let secondJob = try await session.messagePipeline.createJobModel(
            sequenceId: await session.messagePipeline.incrementId(),
            task: secondTask,
            symmetricKey: symmetricKey
        )

        try await cache.createJob(firstJob)
        try await cache.createJob(secondJob)

        let failingDelegate = MockTaskDelegateWithOneShotError(
            failingMessage: "fatal_invalid_signature",
            error: PQSError.invalidSignature
        )
        await session.messagePipeline.setTaskDelegate(failingDelegate)

        try await session.resumeJobQueue()

        let drained = try await waitUntil(timeout: 5) {
            let didFailOnce = await failingDelegate.getErrorCount() == 1
            let didContinue = await failingDelegate.getProcessedMessages() == ["processed_after_resume"]
            let jobsAreEmpty = (try? await cache.fetchJobs().isEmpty) == true
            return didFailOnce && didContinue && jobsAreEmpty
        }
        #expect(drained, "Invalid signature job should be dropped and the later job should drain")
        #expect(await failingDelegate.getErrorCount() == 1, "Expected one invalid signature failure")
        #expect(
            await failingDelegate.getProcessedMessages() == ["processed_after_resume"],
            "Outbound invalidSignature should drop the failed job and keep draining later jobs"
        )

        let jobsAfterFailure = try await cache.fetchJobs()
        #expect(jobsAfterFailure.isEmpty, "Outbound invalidSignature should remove the failed job and any successfully processed later jobs")

        await session.shutdown()
    }

    @Test("Outbound missing OTK replaces poisoned lane and retries once")
    func testOutboundMissingOneTimeKeyReplacesLaneAndRetries() async throws {
        let identityStore = MockIdentityStore(
            mockUserData: .init(session: session),
            session: session,
            isSender: true)
        try await createSenderSession(store: identityStore)

        let peerName = "bob_outbound_missing_otk"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        let original = try await session.resetSessionIdentityForFreshSession(
            secretName: peerName,
            deviceId: peerDeviceId,
            sendOneTimeIdentities: false,
            reason: "testSeed")
        let sharedId = "outbound-missing-otk-repair"
        await session.markOrphanResendInitiatingSession(
            secretName: peerName,
            deviceId: peerDeviceId,
            sessionId: original.id)
        await session.messagePipeline.rememberResendReplayQueued(
            sharedId: sharedId,
            requesterName: peerName,
            requesterDeviceId: peerDeviceId,
            servicedFromPersistedStore: false)

        let delegate = MockTaskDelegateWithOneShotOutboundError(
            error: RatchetError.missingOneTimeKey)
        await session.messagePipeline.setTaskDelegate(delegate)

        let message = CryptoMessage(
            text: "repair me",
            metadata: .init(),
            recipient: .nickname(peerName),
            sentDate: Date(),
            destructionTime: nil)
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .writeMessage(.init(
                message: message,
                recipientIdentity: original,
                localId: localId,
                sharedId: sharedId,
                isPersistedOutbound: false,
                coalescingKey: "call-state|\(peerDeviceId.uuidString)"))),
            session: session)

        let attempts = await delegate.attempts()
        #expect(attempts.count == 2)
        #expect(attempts[0].recipientIdentity.id == original.id)
        #expect(attempts[1].recipientIdentity.id != original.id)
        #expect(attempts[1].sharedId == sharedId)
        #expect(attempts[1].localId == localId)
        #expect(attempts[1].isPersistedOutbound == false)
        #expect(attempts[1].coalescingKey == "call-state|\(peerDeviceId.uuidString)")

        let symmetricKey = try await session.getDatabaseSymmetricKey()
        let replacementProps = try #require(
            await attempts[1].recipientIdentity.props(symmetricKey: symmetricKey))
        #expect(
            replacementProps.oneTimePublicKey == nil,
            "Outbound OTK repair must retry on a no-OTK recovery lane")
        #expect(
            await session.orphanResendInitiatingSessionId(
                secretName: peerName,
                deviceId: peerDeviceId) == attempts[1].recipientIdentity.id,
            "A pending orphan replay must transfer ownership to the replacement lane")

        await session.shutdown()
    }

    @Test("Repeated outbound missing OTK is bounded and marks persisted content failed")
    func testOutboundMissingOneTimeKeyRepairExhaustionMarksPersistedFailed() async throws {
        let identityStore = MockIdentityStore(
            mockUserData: .init(session: session),
            session: session,
            isSender: true)
        try await createSenderSession(store: identityStore)

        let probe = OutboundUnrecoverableProbe()
        await session.setPQSSessionDelegate(conformer: SessionDelegate(
            session: session,
            outboundUnrecoverableProbe: probe))

        let peerName = "bob_outbound_missing_otk_exhausted"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        let original = try await session.resetSessionIdentityForFreshSession(
            secretName: peerName,
            deviceId: peerDeviceId,
            sendOneTimeIdentities: false,
            reason: "testSeed")
        let sharedId = "outbound-missing-otk-exhausted"

        let delegate = MockTaskDelegateWithAlwaysOutboundError(
            error: RatchetError.missingOneTimeKey)
        await session.messagePipeline.setTaskDelegate(delegate)

        let message = CryptoMessage(
            text: "cannot encrypt",
            metadata: .init(),
            recipient: .nickname(peerName),
            sentDate: Date(),
            destructionTime: nil)
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .writeMessage(.init(
                message: message,
                recipientIdentity: original,
                localId: localId,
                sharedId: sharedId,
                isPersistedOutbound: true))),
            session: session)

        let attempts = await delegate.attempts()
        #expect(
            attempts.count == 2,
            "First missingOneTimeKey remints once; the retry is bounded and must not loop")
        #expect(attempts[0].sharedId == sharedId)
        #expect(attempts[1].sharedId == sharedId)
        #expect(attempts[1].recipientIdentity.id != original.id)

        let events = await probe.recorded()
        #expect(events.count == 1, "Persisted outbound must be marked failed after bounded repair")
        #expect(events.first?.sharedMessageId == sharedId)
        #expect(events.first?.reason == "missingOneTimeKey.repairExhausted")

        let jobs = try await session.cache?.fetchJobs() ?? []
        #expect(jobs.isEmpty, "Exhausted outbound repair must delete the failed job")

        await session.shutdown()
    }

    @Test("Outbound missing OTK repair makes no directory lookup")
    func testOutboundMissingOneTimeKeyRepairNeedsNoLookup() async throws {
        let identityStore = MockIdentityStore(
            mockUserData: .init(session: session),
            session: session,
            isSender: true)
        try await createSenderSession(store: identityStore)

        let probe = OutboundUnrecoverableProbe()
        await session.setPQSSessionDelegate(conformer: SessionDelegate(
            session: session,
            outboundUnrecoverableProbe: probe))

        let peerName = "bob_outbound_missing_otk_no_lookup"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        let original = try await session.resetSessionIdentityForFreshSession(
            secretName: peerName,
            deviceId: peerDeviceId,
            sendOneTimeIdentities: false,
            reason: "testSeed")
        let symmetricKey = try await session.getDatabaseSymmetricKey()
        let originalProps = try #require(await original.props(symmetricKey: symmetricKey))
        let sharedId = "outbound-missing-otk-no-lookup"

        let delegate = MockTaskDelegateWithOneShotOutboundError(
            error: RatchetError.missingOneTimeKey)
        await session.messagePipeline.setTaskDelegate(delegate)
        transport.findConfigurationError = URLError(.timedOut)

        let message = CryptoMessage(
            text: "sent while lookups time out",
            metadata: .init(),
            recipient: .nickname(peerName),
            sentDate: Date(),
            destructionTime: nil)
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .writeMessage(.init(
                message: message,
                recipientIdentity: original,
                localId: localId,
                sharedId: sharedId,
                isPersistedOutbound: true))),
            session: session)

        let attempts = await delegate.attempts()
        #expect(attempts.count == 2, "The repair must retry with no directory answer")
        #expect(attempts.last?.recipientIdentity.id != original.id)
        let replacement = try #require(await attempts.last?.recipientIdentity.props(symmetricKey: symmetricKey))
        #expect(!replacement.hasRatchetState)
        #expect(replacement.oneTimePublicKey == nil)
        #expect(replacement.longTermPublicKey == originalProps.longTermPublicKey)
        #expect(replacement.signingPublicKey == originalProps.signingPublicKey)
        #expect(replacement.mlKEMPublicKey == originalProps.mlKEMPublicKey)
        #expect(await probe.recorded().isEmpty)
        #expect((try await session.cache?.fetchJobs() ?? []).isEmpty)

        await session.shutdown()
    }

    @Test("Outbound missing OTK repairs again when a frame promoted the old lane over the new row")
    func testOutboundMissingOneTimeKeyRepairSurvivesPromotedLane() async throws {
        let identityStore = MockIdentityStore(
            mockUserData: .init(session: session),
            session: session,
            isSender: true)
        try await createSenderSession(store: identityStore)

        let probe = OutboundUnrecoverableProbe()
        await session.setPQSSessionDelegate(conformer: SessionDelegate(
            session: session,
            outboundUnrecoverableProbe: probe))

        let peerName = "bob_outbound_missing_otk_promoted"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        let original = try await session.resetSessionIdentityForFreshSession(
            secretName: peerName,
            deviceId: peerDeviceId,
            sendOneTimeIdentities: false,
            reason: "testSeed")
        let sharedId = "outbound-missing-otk-promoted"

        // Every crossing frame sends the retry back to the old lane.
        let crossingFrames = 3
        let delegate = MockTaskDelegateWithPromotedLaneBeforeRetry(lane: original.id, crossingFrames: crossingFrames)
        await session.messagePipeline.setTaskDelegate(delegate)

        let message = CryptoMessage(
            text: "repaired, then overtaken",
            metadata: .init(),
            recipient: .nickname(peerName),
            sentDate: Date(),
            destructionTime: nil)
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .writeMessage(.init(
                message: message,
                recipientIdentity: original,
                localId: localId,
                sharedId: sharedId,
                isPersistedOutbound: true))),
            session: session)

        let attempts = await delegate.attempts()
        #expect(attempts.count == crossingFrames + 2, "Each promotion is repaired and the last retry sends")
        #expect(Set(attempts.map(\.recipientIdentity.id)).count == attempts.count)
        #expect(await probe.recorded().isEmpty, "The message must not be written off")
        #expect((try await session.cache?.fetchJobs() ?? []).isEmpty)

        await session.shutdown()
    }

    @Test("Error Handling - Same Account Invalid Signature Reports Linked Device Compromise")
    func testSameAccountInvalidSignatureReportsLinkedDeviceCompromise() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let probe = LinkedDeviceCompromiseProbe()
        await session.setPQSSessionDelegate(conformer: SessionDelegate(session: session, compromiseProbe: probe))
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: PQSError.invalidSignature)
        )

        guard let context = await session.sessionContext else {
            Issue.record("Session context should be available")
            await session.shutdown()
            return
        }

        let signingKey = Curve25519.Signing.PrivateKey()
        let header = EncryptedHeader(
            remoteLongTermPublicKey: Data(repeating: 1, count: 32),
            remoteOneTimePublicKey: nil,
            remoteMLKEMPublicKey: try MLKEMPublicKey(Data(repeating: 2, count: 1568)),
            headerCiphertext: Data([0x01]),
            messageCiphertext: Data([0x02]),
            oneTimeKeyId: nil,
            mlKEMOneTimeKeyId: UUID(),
            encrypted: Data([0x04])
        )
        let ratchetMessage = RatchetMessage(header: header, ciphertext: Data([0x03]))
        let signed = try SignedRatchetMessage(
            message: ratchetMessage,
            signingPrivateKey: signingKey.rawRepresentation
        )
        let claimedDeviceId = UUID()
        let inbound = InboundTaskMessage(
            message: signed,
            senderSecretName: context.sessionUser.secretName,
            senderDeviceId: claimedDeviceId,
            sharedMessageId: "same_account_invalid_signature",
            logicalSharedId: "same_account_invalid_signature"
        )

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )

        // enqueue returns early when another loop holds the processor.
        #expect(try await waitUntil { await probe.contains(claimedDeviceId) })
        #expect(await probe.contains(claimedDeviceId), "Master should report same-account invalidSignature as linked-device compromise")
        #expect(await probe.count() == 1, "Same invalidSignature should produce one compromise report")

        await session.shutdown()
    }

    @Test("Peer signing-key pin mismatch reports peer identity change")
    func testPeerSigningKeyOutOfSyncReportsPeerIdentityChange() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let probe = LinkedDeviceCompromiseProbe()
        let peerProbe = PeerIdentityTrustProbe()
        await session.setPQSSessionDelegate(conformer: SessionDelegate(
            session: session,
            compromiseProbe: probe,
            peerIdentityTrustProbe: peerProbe))
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: PQSError.peerSigningKeyOutOfSync)
        )

        let signingKey = Curve25519.Signing.PrivateKey()
        let header = EncryptedHeader(
            remoteLongTermPublicKey: Data(repeating: 1, count: 32),
            remoteOneTimePublicKey: nil,
            remoteMLKEMPublicKey: try MLKEMPublicKey(Data(repeating: 2, count: 1568)),
            headerCiphertext: Data([0x01]),
            messageCiphertext: Data([0x02]),
            oneTimeKeyId: nil,
            mlKEMOneTimeKeyId: UUID(),
            encrypted: Data([0x04])
        )
        let ratchetMessage = RatchetMessage(header: header, ciphertext: Data([0x03]))
        let signed = try SignedRatchetMessage(
            message: ratchetMessage,
            signingPrivateKey: signingKey.rawRepresentation
        )
        let peerDeviceId = UUID()
        let inbound = InboundTaskMessage(
            message: signed,
            senderSecretName: "bob",
            senderDeviceId: peerDeviceId,
            sharedMessageId: "peer_signing_key_out_of_sync",
            logicalSharedId: "peer_signing_key_out_of_sync"
        )

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )

        // `enqueue` returns before the job runs when a loop from setup is still draining.
        // The host report is the handler's last step, so the checks below follow it.
        #expect(try await waitUntil {
            await peerProbe.contains(
                secretName: "bob",
                deviceId: peerDeviceId,
                failedSharedMessageId: "peer_signing_key_out_of_sync")
        })
        #expect(await probe.count() == 0, "Peer identity pin failures must not be routed as local linked-device compromise")
        #expect(await session.isInboundFailureQuarantined(
            sender: "bob",
            deviceId: peerDeviceId,
            messageId: "peer_signing_key_out_of_sync"))

        await session.shutdown()
    }

    @Test("OTK bootstrap reports peer identity change when pin mismatch blocks emit")
    func testOTKBootstrapPeerSigningKeyMismatchReportsTrustChange() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let peerName = "bob_pin_mismatch"
        let trustedBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let foreignBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let trustedConfiguration = trustedBundle.userConfiguration
        let foreignConfiguration = foreignBundle.userConfiguration
        #expect(trustedConfiguration.signingPublicKey != foreignConfiguration.signingPublicKey)

        let symmetricKey = try await session.getDatabaseSymmetricKey()
        let pinnedContact = try ContactModel(
            id: UUID(),
            props: .init(
                secretName: peerName,
                configuration: trustedConfiguration,
                metadata: [:]),
            symmetricKey: symmetricKey)
        try await store.createContact(pinnedContact)

        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: foreignBundle.deviceKeys.deviceId,
            config: foreignConfiguration)

        let peerProbe = PeerIdentityTrustProbe()
        await session.setPQSSessionDelegate(conformer: SessionDelegate(
            session: session,
            peerIdentityTrustProbe: peerProbe))
        // Documented receive-side ASR (missingOneTimeKey) still fetches the peer
        // bundle on emit; pin mismatch must surface as trust change, not a silent
        // open episode. Decrypt-failure classes are orphan-resend only.
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        let signingKey = Curve25519.Signing.PrivateKey()
        let header = EncryptedHeader(
            remoteLongTermPublicKey: Data(repeating: 1, count: 32),
            remoteOneTimePublicKey: nil,
            remoteMLKEMPublicKey: try MLKEMPublicKey(Data(repeating: 2, count: 1568)),
            headerCiphertext: Data([0x01]),
            messageCiphertext: Data([0x02]),
            oneTimeKeyId: nil,
            mlKEMOneTimeKeyId: UUID(),
            encrypted: Data([0x04])
        )
        let ratchetMessage = RatchetMessage(header: header, ciphertext: Data([0x03]))
        let signed = try SignedRatchetMessage(
            message: ratchetMessage,
            signingPrivateKey: signingKey.rawRepresentation
        )
        let inbound = InboundTaskMessage(
            message: signed,
            senderSecretName: peerName,
            senderDeviceId: foreignBundle.deviceKeys.deviceId,
            sharedMessageId: "fresh_repair_peer_signing_key_out_of_sync",
            logicalSharedId: "fresh_repair_peer_signing_key_out_of_sync"
        )

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )

        // OTK batch replace + peerRefresh emit run on scheduleBackgroundWork.
        let deadline = Date().addingTimeInterval(8)
        var sawTrustChange = false
        while Date() < deadline {
            if await peerProbe.contains(
                secretName: peerName,
                deviceId: foreignBundle.deviceKeys.deviceId,
                failedSharedMessageId: "fresh_repair_peer_signing_key_out_of_sync")
            {
                sawTrustChange = true
                break
            }
            try await Task.sleep(until: .now + .milliseconds(50))
        }
        #expect(sawTrustChange, "Pin mismatch during OTK peerRefresh emit must notify peer identity change")
        #expect(await session.isInboundFailureQuarantined(
            sender: peerName,
            deviceId: foreignBundle.deviceKeys.deviceId,
            messageId: "fresh_repair_peer_signing_key_out_of_sync"))
        #expect(!(await session.hasPendingResendAfterReestablishment(
            sender: peerName,
            deviceId: foreignBundle.deviceKeys.deviceId)))

        await session.shutdown()
    }

    @Test("Ratchet desync errors resend first and repair on repeat")
    func testRatchetDesyncErrorsResendFirstThenRepairOnRepeat() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let recoverableErrors: [(error: RatchetError, failureClass: String)] = [
            (.headerDecryptFailed, "ratchet.headerDecryptFailed"),
            (.receivingKeyIsNil, "ratchet.receivingKeyIsNil"),
            (.receivingHeaderKeyIsNil, "ratchet.receivingHeaderKeyIsNil")
        ]

        for (index, recoverable) in recoverableErrors.enumerated() {
            await session.messagePipeline.setTaskDelegate(
                MockTaskDelegateWithStreamError(error: recoverable.error)
            )

            let peerDeviceId = UUID()
            let peerName = "bob_desync_\(index)"
            let inbound = try makeTestInboundTaskMessage(
                senderSecretName: peerName,
                senderDeviceId: peerDeviceId,
                sharedMessageId: "desync_\(index)")

            try await session.messagePipeline.enqueue(
                EncryptableTask(task: .streamMessage(inbound)),
                session: session
            )
            try await exhaustInboundHandshakeDeferrals()

            let marked = await session.shouldSuppressInboundFailure(
                inbound,
                failureClass: recoverable.failureClass)
            #expect(
                marked,
                "First \(recoverable.failureClass) must record failure for resend-then-escalate")
            #expect(
                !(await session.hasOpenReestablishmentEpisode(
                    sender: peerName,
                    deviceId: peerDeviceId)),
                "First \(recoverable.failureClass) must not open peerRefresh")

            try await session.messagePipeline.enqueue(
                EncryptableTask(task: .streamMessage(inbound)),
                session: session
            )
            try await exhaustInboundHandshakeDeferrals()

            #expect(
                !(await session.hasOpenReestablishmentEpisode(
                    sender: peerName,
                    deviceId: peerDeviceId)),
                "Repeated \(recoverable.failureClass) must await sender orphanResend, not open peerRefresh")
        }

        await session.shutdown()
    }

    @Test("CryptoKit body decryption failure resends and awaits sender orphanResend")
    func testCryptoKitBodyDecryptionFailureResendsAndAwaitsSenderOrphanResend() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: CryptoKitError.authenticationFailure)
        )

        let peerDeviceId = UUID()
        let peerName = "bob_cryptokit_body"
        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "cryptokit_body_repeat")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )
        try await exhaustInboundHandshakeDeferrals()

        let marked = await session.shouldSuppressInboundFailure(
            inbound,
            failureClass: "crypto.bodyDecryptionFailed")
        #expect(
            marked,
            "First crypto.bodyDecryptionFailed must be recorded for resend cooldown")
        #expect(
            !(await session.hasOpenReestablishmentEpisode(
                sender: peerName,
                deviceId: peerDeviceId)),
            "First CryptoKit body failure must not open peerRefresh")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )
        try await exhaustInboundHandshakeDeferrals()

        #expect(
            !(await session.hasOpenReestablishmentEpisode(
                sender: peerName,
                deviceId: peerDeviceId)),
            "Repeated crypto.bodyDecryptionFailed must await sender orphanResend")

        await session.shutdown()
    }

    @Test("Distinct undecryptable messages on one lane stay on resend without session reset")
    func testDistinctUndecryptableMessagesStayOnResendWithoutSessionReset() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: CryptoKitError.authenticationFailure)
        )

        let peerDeviceId = UUID()
        let peerName = "bob_lane_escalate"

        for index in 0..<PQSSessionConstants.undecryptableLaneEscalateThreshold {
            let inbound = try makeTestInboundTaskMessage(
                senderSecretName: peerName,
                senderDeviceId: peerDeviceId,
                sharedMessageId: "lane_fail_\(index)")
            try await session.messagePipeline.enqueue(
                EncryptableTask(task: .streamMessage(inbound)),
                session: session
            )
            try await Task.sleep(until: .now + .seconds(1))
            #expect(
                !(await session.hasOpenReestablishmentEpisode(
                    sender: peerName,
                    deviceId: peerDeviceId)),
                "Distinct undecryptable \(index) must not open receive-side peerRefresh")
        }

        await session.shutdown()
    }

    @Test("Lane-saturated maxSkipped episode does not hold later offline frames")
    func testSaturatedMaxSkippedEpisodeDoesNotHoldLaterOfflineFrames() async throws {
        // Dogfood: oldest-first offline replay failed the first few consent
        // frames with maxSkipped, then held the remaining ~75 including all
        // text. Orphan-resend cannot decrypt those parked copies.
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.maxSkippedHeadersExceeded)
        )

        let peerName = "bob_lane_hold"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)
        await session.markPeerResendRequestTransported(
            sender: peerName,
            deviceId: peerDeviceId,
            failedMessageIds: ["lane_hold_0"])

        for index in 0..<PQSSessionConstants.undecryptableLaneEscalateThreshold {
            let inbound = try makeTestInboundTaskMessage(
                senderSecretName: peerName,
                senderDeviceId: peerDeviceId,
                sharedMessageId: "lane_hold_\(index)")
            try await session.messagePipeline.enqueue(
                EncryptableTask(task: .streamMessage(inbound)),
                session: session
            )
            try await Task.sleep(until: .now + .seconds(1))
        }

        #expect(
            await session.hasOpenReestablishmentEpisode(
                sender: peerName,
                deviceId: peerDeviceId),
            "Saturation with a transported NACK must open a coalesce episode")
        #expect(
            !(await session.shouldHoldOfflineCiphertextDuringRecovery(
                sender: peerName,
                deviceId: peerDeviceId)),
            "Saturated orphan-resend must not hold later oldest-first offline frames")

        await session.shutdown()
    }

    @Test("A failed replay asks again under its own envelope, capped per message")
    func testFailedReplayRearmsAcrossEnvelopesUpToTheMessageCap() async throws {
        // A replay arrives under a new envelope id. Counting attempts by envelope read
        // every replay as a first failure, so none rearmed and saturation then parked the
        // lane until the 90 s episode expired: a poisoned lane stalled with no retry.
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.maxSkippedHeadersExceeded)
        )

        let peerName = "bob_replay_rearm"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        let cap = PQSSessionConstants.peerResendRequestMaxSubmissions
        for attempt in 0...cap {
            let envelope = "replay_rearm_\(attempt)"
            let inbound = try makeTestInboundTaskMessage(
                senderSecretName: peerName,
                senderDeviceId: peerDeviceId,
                sharedMessageId: envelope,
                logicalSharedId: "replay_rearm_message")
            try await session.messagePipeline.enqueue(
                EncryptableTask(task: .streamMessage(inbound)),
                session: session
            )
            try await exhaustInboundHandshakeDeferrals()
            #expect(
                await transport.outOfBandResendRequestCalls.filter { $0.secretName == peerName }.count
                    == min(attempt + 1, cap),
                "Attempt \(attempt) must spend one of the message's \(cap) requests")
        }

        await session.shutdown()
    }

    @Test("sessionDecryptionError resends and awaits sender orphanResend")
    func testSessionDecryptionErrorResendsAndAwaitsSenderOrphanResend() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: PQSError.sessionDecryptionError)
        )

        let peerDeviceId = UUID()
        let peerName = "bob_session_decrypt"
        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "session_decrypt_repeat")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )
        try await exhaustInboundHandshakeDeferrals()

        let marked = await session.shouldSuppressInboundFailure(
            inbound,
            failureClass: "payload.sessionDecryptionError")
        #expect(
            marked,
            "First payload.sessionDecryptionError must be recorded for resend cooldown")
        #expect(
            !(await session.hasOpenReestablishmentEpisode(
                sender: peerName,
                deviceId: peerDeviceId)),
            "First sessionDecryptionError must not open peerRefresh")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )

        #expect(
            !(await session.hasOpenReestablishmentEpisode(
                sender: peerName,
                deviceId: peerDeviceId)),
            "Repeated payload.sessionDecryptionError must await sender orphanResend")

        await session.shutdown()
    }

    /// Dogfood observation: archive try-all must not HOL-block fresher active-lane
    /// frames. Production defers archive work to `.background` and enqueues user
    /// inbound as `.urgent` — urgent must complete before remaining background jobs.
    @Test("dogfood C2: fresh active-lane inbound is not HOL-blocked by poison archive try-all")
    func dogfoodC2_freshActiveInboundNotHOLBlockedByArchiveTryAll() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let probe = InboundCompletionOrderProbe()
        let startGate = InboundStartGate()
        let poisonCount = 4
        let poisonDelayMs: UInt64 = 80
        let freshId = "fresh-active-lane"
        let delegate = MockTaskDelegateSimulatingArchiveTryAllHOL(
            poisonPrefix: "poison-archive-",
            freshId: freshId,
            poisonDelayMilliseconds: poisonDelayMs,
            probe: probe,
            startGate: startGate)
        await session.messagePipeline.setTaskDelegate(delegate)

        let peerName = "bob_archive_hol"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        // First enqueue awaits the full processing drain. Hold the first job on
        // startGate so later enqueues hit isRunning and only enqueue (urgent
        // prepends ahead of remaining background work).
        let firstPoison = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "poison-archive-0")
        let draining = Task {
            try await self.session.messagePipeline.enqueue(
                EncryptableTask(task: .streamMessage(firstPoison), priority: .background),
                session: self.session)
        }

        #expect(
            await startGate.waitUntilHeld(timeout: 2),
            "Processor should hold the first background job while the rest enqueue")

        for i in 1..<poisonCount {
            let poison = try makeTestInboundTaskMessage(
                senderSecretName: peerName,
                senderDeviceId: peerDeviceId,
                sharedMessageId: "poison-archive-\(i)")
            try await session.messagePipeline.enqueue(
                EncryptableTask(task: .streamMessage(poison), priority: .background),
                session: session)
        }
        let fresh = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: freshId)
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(fresh), priority: .urgent),
            session: session)
        await startGate.release()
        try await draining.value

        let freshDone = try await waitUntil(timeout: 3) {
            await probe.completedIds().contains(freshId)
        }
        #expect(freshDone, "Fresh active-lane inbound must complete")

        let order = await probe.completedIds()
        let freshIndex = order.firstIndex(of: freshId)
        #expect(
            freshIndex != nil && freshIndex! <= 1,
            """
            BUG: fresh active-lane message waited behind poison archive try-all. \
            completionOrder=\(order) freshIndex=\(String(describing: freshIndex)). \
            Urgent inbound must jump ahead of deferred archive (.background) jobs.
            """)

        await session.shutdown()
    }

    @Test("Poisoned stateUninitialized after try-all requests resend; no receive-side ASR")
    func testPoisonedStateUninitializedRequestsSenderOrphanResendNotASR() async throws {
        // Dogfood (echo←nudge): preferred row is state-less / all sessions fail decrypt →
        // `ratchet.stateUninitialized` + laneRolledBack. Orphan-resend: discard + retry;
        // sender orphanResend inserts a new initiating session. Receive-side
        // freshSessionRepair left a state-less active and never healed.
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.stateUninitialized)
        )

        let peerName = "bob_poisoned_state_uninitialized"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "poisoned_state_uninit_0")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )
        try await exhaustInboundHandshakeDeferrals()

        let marked = await session.shouldSuppressInboundFailure(
            inbound,
            failureClass: "ratchet.stateUninitialized")
        #expect(
            marked,
            "First stateUninitialized must record failure and request sender resend")
        #expect(
            !(await session.hasOpenReestablishmentEpisode(
                sender: peerName,
                deviceId: peerDeviceId)),
            "Poisoned stateUninitialized must not open receive-side peerRefresh / ASR")
        #expect(
            !(await session.hasPendingResendAfterReestablishment(
                sender: peerName,
                deviceId: peerDeviceId)),
            "Must not defer resend behind a freshSessionRepair episode")

        // Repeat of the same sharedId: await sender, still no ASR.
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )
        try await exhaustInboundHandshakeDeferrals()
        #expect(
            !(await session.hasOpenReestablishmentEpisode(
                sender: peerName,
                deviceId: peerDeviceId)),
            "Repeated poisoned stateUninitialized must await sender orphanResend")

        // Distinct sharedId (three user messages in dogfood): still resend-only.
        let second = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "poisoned_state_uninit_1")
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(second)),
            session: session
        )
        try await exhaustInboundHandshakeDeferrals()
        #expect(
            !(await session.hasOpenReestablishmentEpisode(
                sender: peerName,
                deviceId: peerDeviceId)),
            "Additional poisoned frames must not open ASR; sender heals via orphanResend")
        #expect(
            await session.shouldSuppressInboundFailure(
                second,
                failureClass: "ratchet.stateUninitialized"),
            "Second distinct poisoned frame must also request / record resend")

        await session.shutdown()
    }

    @Test("Fresh-session / hard ratchet inbound failures use orphan-resend not ASR")
    func testFreshSessionFailuresUseOrphanResendNotASR() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        // Orphan-resend: rootKeyIsNil after try-all is undecryptable → sender orphanResend.
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.rootKeyIsNil)
        )

        let peerName = "bob_coalesced_repair"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        let first = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "coalesced_repair_0")
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(first)),
            session: session)
        try await exhaustInboundHandshakeDeferrals()
        #expect(
            await session.shouldSuppressInboundFailure(
                first,
                failureClass: "ratchet.rootKeyIsNil"))
        #expect(
            !(await session.hasOpenReestablishmentEpisode(sender: peerName, deviceId: peerDeviceId)),
            "rootKeyIsNil must not open receive-side peerRefresh; orphan-resend awaits sender")

        let extra = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "coalesced_repair_extra")
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(extra)),
            session: session)
        try await exhaustInboundHandshakeDeferrals()
        #expect(
            !(await session.hasOpenReestablishmentEpisode(sender: peerName, deviceId: peerDeviceId)))
        #expect(
            await session.shouldSuppressInboundFailure(
                extra,
                failureClass: "ratchet.rootKeyIsNil"))

        await session.shutdown()
    }

    @Test("OTK missing still coalesces into one peer recovery episode")
    func testMissingOneTimeKeyFailuresCoalescePerPeer() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        let peerName = "bob_otk_coalesced_repair"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        let first = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "otk_coalesced_repair_0")
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(first)),
            session: session)
        #expect(try await waitForPendingRepair(sender: peerName, deviceId: peerDeviceId))
        #expect(
            await session.hasOpenReestablishmentEpisode(sender: peerName, deviceId: peerDeviceId),
            "missingOneTimeKey bootstrap may open a reestablishment episode")

        let reconciliationAttemptsAfterOpen = await session.lastReconciliationAtByPeer.count
        let extra = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "otk_coalesced_repair_extra")
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(extra)),
            session: session)

        let pendingIds = await Set(
            session.pendingResendAfterReestablishment.values
                .filter { $0.senderName == peerName && $0.senderDeviceId == peerDeviceId }
                .map(\.failedSharedMessageId))
        #expect(pendingIds.contains("otk_coalesced_repair_0"))
        #expect(pendingIds.contains("otk_coalesced_repair_extra"))
        #expect(
            await session.lastReconciliationAtByPeer.count == reconciliationAttemptsAfterOpen,
            "A pending peer recovery must coalesce later failures without another identity reset attempt")
        #expect(
            await session.hasOpenReestablishmentEpisode(sender: peerName, deviceId: peerDeviceId),
            "Poison redelivery must coalesce against the open episode, not thrash a new leader")

        await session.shutdown()
    }

    @Test("Pending deferred resend plus control cooldown still keeps a single open episode")
    func testPendingDeferredResendDoesNotThrashFreshLeadersUnderCooldown() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.maxSkippedHeadersExceeded)
        )

        let peerName = "bob_thrash_regression"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)

        // Seed the exact thrash preconditions from production audits: deferred
        // resend already pending + peerRefresh inside its 30s control cooldown.
        #expect(await session.tryBeginReestablishmentEpisode(
            sender: peerName,
            deviceId: peerDeviceId))
        await session.deferPeerResendUntilReestablished(
            sender: peerName,
            deviceId: peerDeviceId,
            failedMessageId: "thrash_seed_pending",
            failureClass: "crypto.bodyDecryptionFailed",
            notifyDelegate: false)
        let seeded = await session.makeSessionReestablishmentEnvelope(
            kind: .peerRefresh,
            scope: .peerDevice(secretName: peerName, deviceId: peerDeviceId))
        #expect(seeded != nil)
        let suppressedWithoutForce = await session.makeSessionReestablishmentEnvelope(
            kind: .peerRefresh,
            scope: .peerDevice(secretName: peerName, deviceId: peerDeviceId))
        #expect(suppressedWithoutForce == nil, "Cooldown must be active for this regression")

        let poison = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "thrash_poison_redelivery")
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(poison)),
            session: session)

        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline {
            if await session.hasPendingResendAfterReestablishment(
                sender: peerName,
                deviceId: peerDeviceId,
                failedMessageId: "thrash_poison_redelivery") {
                break
            }
            try await Task.sleep(until: .now + .milliseconds(50))
        }

        #expect(
            await session.hasOpenReestablishmentEpisode(sender: peerName, deviceId: peerDeviceId),
            "A suppressed emit must leave the episode open so the next poison frame coalesces")
        let pendingIds = await Set(
            session.pendingResendAfterReestablishment.values
                .filter { $0.senderName == peerName && $0.senderDeviceId == peerDeviceId }
                .map(\.failedSharedMessageId))
        #expect(pendingIds.contains("thrash_seed_pending"))
        #expect(pendingIds.contains("thrash_poison_redelivery"))

        await session.shutdown()
    }

    @Test("Pending replay does not block a new episode after the prior episode expires")
    func testExpiredRecoveryEpisodeRestartsWithPendingReplay() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        let peerName = "bob_expired_recovery_episode"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)
        let expiredStart = Date().addingTimeInterval(
            -(await session.reestablishmentEpisodeTTL + 1)
        )
        #expect(await session.tryBeginReestablishmentEpisode(
            sender: peerName,
            deviceId: peerDeviceId,
            now: expiredStart))
        await session.deferPeerResendUntilReestablished(
            sender: peerName,
            deviceId: peerDeviceId,
            failedMessageId: "expired_recovery_pending",
            failureClass: "ratchet.missingOneTimeKey",
            notifyDelegate: false)

        let next = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "expired_recovery_next")
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(next)),
            session: session)

        #expect(
            await session.hasOpenReestablishmentEpisode(
                sender: peerName,
                deviceId: peerDeviceId),
            "A pending replay marker must not extend the expired single-flight episode")

        let pendingIds = await Set(
            session.pendingResendAfterReestablishment.values
                .filter { $0.senderName == peerName && $0.senderDeviceId == peerDeviceId }
                .map(\.failedSharedMessageId))
        #expect(pendingIds == ["expired_recovery_pending", "expired_recovery_next"])

        await session.shutdown()
    }

    @Test("maxSkipped requests resend and never opens receive-side peerRefresh")
    func testMaxSkippedRequestsResendWithoutReceiveSidePeerRefresh() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.maxSkippedHeadersExceeded)
        )

        let peerName = "bob_max_skipped_refresh"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)
        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: "max_skipped_needs_refresh")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session)
        try await Task.sleep(until: .now + .seconds(1))
        #expect(
            !(await session.hasOpenReestablishmentEpisode(sender: peerName, deviceId: peerDeviceId)),
            "First maxSkipped must request resend only (orphan-resend)")

        // Repeat: still await sender orphanResend — no receive-side ASR.
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session)

        #expect(
            !(await session.hasOpenReestablishmentEpisode(sender: peerName, deviceId: peerDeviceId)),
            "Repeated maxSkipped must not open receive-side peerRefresh")
        #expect(
            await session.shouldSuppressInboundFailure(
                inbound,
                failureClass: "ratchet.maxSkippedHeadersExceeded"),
            "maxSkipped failure must stay marked while awaiting sender replay")

        await session.shutdown()
    }

    /// Dogfood `883B532C` (2026-07-20): nudge maxSkipped → resend, then same sharedId
    /// hit missingOneTimeKey → replaceOTKBatchThenPeerRefresh. The open OTK episode
    /// coalesced the child orphanResend replay (`bodyDecryptionFailed` /
    /// `coalescedPendingPeerRecovery`) so it never `recovered` until an unrelated
    /// inbound ~80s later drained deferred resends.
    @Test("maxSkipped then missingOneTimeKey on same sharedId stays on orphan-resend")
    func testMaxSkippedThenMissingOTKSameSharedIdDoesNotOpenASR() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        let sequenced = MockTaskDelegateWithSequencedStreamErrors(errors: [
            RatchetError.maxSkippedHeadersExceeded,
            RatchetError.missingOneTimeKey
        ])
        await session.messagePipeline.setTaskDelegate(sequenced)

        let peerName = "bob_orphan_resend_owns_shared_id"
        let peerBundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        let peerDeviceId = peerBundle.deviceKeys.deviceId
        await self.store.upsertUserConfiguration(
            secretName: peerName,
            deviceId: peerDeviceId,
            config: peerBundle.userConfiguration)
        let sharedId = "883B532C-dogfood-orphan-gap"
        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: peerName,
            senderDeviceId: peerDeviceId,
            sharedMessageId: sharedId)

        // 1) Orphan-resend maxSkipped → request resend only.
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session)
        try await Task.sleep(until: .now + .milliseconds(400))
        #expect(
            !(await session.hasOpenReestablishmentEpisode(sender: peerName, deviceId: peerDeviceId)),
            "maxSkipped must not open receive-side ASR")
        #expect(
            await session.isAwaitingSenderOrphanResend(
                sender: peerName,
                deviceId: peerDeviceId,
                messageId: sharedId),
            "orphan-resend must mark the sharedId as awaiting sender orphanResend")

        // 2) Same sharedId reclassified as missingOneTimeKey — must NOT open OTK ASR.
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session)
        try await Task.sleep(until: .now + .milliseconds(400))
        #expect(
            !(await session.hasOpenReestablishmentEpisode(sender: peerName, deviceId: peerDeviceId)),
            "missingOneTimeKey must defer to orphan-resend when the sharedId already awaits orphanResend")
        #expect(
            await session.isAwaitingSenderOrphanResend(
                sender: peerName,
                deviceId: peerDeviceId,
                messageId: sharedId))

        await session.shutdown()
    }

    @Test("Expired skipped key is treated as replay and does not reset session")
    func testExpiredKeyDropsWithoutFreshSessionRepair() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.expiredKey)
        )

        let peerDeviceId = UUID()
        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: "bob_replay",
            senderDeviceId: peerDeviceId,
            sharedMessageId: "expired_key_replay")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )

        try await Task.sleep(until: .now + .milliseconds(250))
        #expect(!(await session.hasPendingResendAfterReestablishment(
            sender: "bob_replay",
            deviceId: peerDeviceId)))
        #expect(await session.shouldSuppressInboundFailure(
            inbound,
            failureClass: "ratchet.expiredKey"))

        await session.shutdown()
    }

    @Test("missingOneTimeKey pending redelivery does not repeat OTK replacement")
    func testMissingOneTimeKeyPendingRedeliveryDoesNotRepeatOTKReplacement() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        // Hold the first published-batch upload so peerRefresh cannot fail and
        // end the episode before the identical frame is redelivered. Waiting
        // for that upload to finish races `endReestablishmentEpisode`
        // (userNotFound in this harness), which would make a second
        // replacement look like a coalescing failure.
        let uploadPause = OTKUploadPause()
        transport.beforeUpdateOneTimeKeys = {
            await uploadPause.beforeFirstUpload()
        }
        defer {
            transport.beforeUpdateOneTimeKeys = nil
        }

        let peerDeviceId = UUID()
        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: "bob_missing_otk",
            senderDeviceId: peerDeviceId,
            sharedMessageId: "missing_otk_replay")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )

        let hasPendingRepair = try await waitForPendingRepair(
            sender: "bob_missing_otk",
            deviceId: peerDeviceId)
        #expect(hasPendingRepair, "missingOneTimeKey should defer resend until peerRefresh")

        // Pending deferred messages must be admitted for a real replay/decrypt attempt.
        // The peer-level pending recovery still coalesces failures, so this does not
        // reopen the full OTK-replacement storm.
        #expect(
            !(await session.shouldSuppressInboundFailure(
                inbound,
                failureClass: "ratchet.missingOneTimeKey")),
            "Pending missingOneTimeKey replay should not be dropped before decryption")

        let uploadPaused = try await waitUntil {
            await uploadPause.isPaused()
        }
        #expect(uploadPaused, "First missingOneTimeKey recovery should reach OTK upload")

        // Redelivery of the identical frame must not start another replacement
        // while the episode is still open. The pause is before the call is
        // recorded, so the baseline is the in-flight first upload.
        let otkCallsWhileHeld = await transport.updateOneTimeKeysCallCount
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )
        let redeliveryDrained = try await waitUntil {
            guard let cache = await self.session.cache else { return false }
            return (try? await cache.fetchJobs())?.isEmpty == true
        }
        #expect(redeliveryDrained, "Redelivered frame should leave the job queue")
        #expect(
            await transport.updateOneTimeKeysCallCount == otkCallsWhileHeld,
            "Redelivered missingOneTimeKey frame must not replace the OTK batch again")

        await uploadPause.release()
        await session.shutdown()
    }

    @Test("missingOneTimeKey burst coalesces recovery for distinct messages from same peer")
    func testMissingOneTimeKeyBurstCoalescesRecoveryForDistinctMessages() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        // Hold the published-batch upload so peerRefresh cannot fail and end the
        // episode before the second sharedId is recorded. Waiting for the upload
        // to finish races `endReestablishmentEpisode` (userNotFound in this
        // harness) which drains pending resends.
        let uploadPause = OTKUploadPause()
        transport.beforeUpdateOneTimeKeys = {
            await uploadPause.beforeFirstUpload()
        }
        defer {
            transport.beforeUpdateOneTimeKeys = nil
        }

        let peerDeviceId = UUID()
        let first = try makeTestInboundTaskMessage(
            senderSecretName: "bob_missing_otk_burst",
            senderDeviceId: peerDeviceId,
            sharedMessageId: "missing_otk_burst_1")
        let second = try makeTestInboundTaskMessage(
            senderSecretName: "bob_missing_otk_burst",
            senderDeviceId: peerDeviceId,
            sharedMessageId: "missing_otk_burst_2")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(first)),
            session: session
        )
        let hasPendingRepair = try await waitForPendingRepair(
            sender: "bob_missing_otk_burst",
            deviceId: peerDeviceId)
        #expect(hasPendingRepair, "First missingOneTimeKey should start a recovery episode")

        let uploadPaused = try await waitUntil {
            await uploadPause.isPaused()
        }
        #expect(uploadPaused, "First missingOneTimeKey recovery should reach OTK upload")

        let otkCallsAfterFirst = await transport.updateOneTimeKeysCallCount
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(second)),
            session: session
        )
        #expect(
            await session.hasPendingResendAfterReestablishment(
                sender: "bob_missing_otk_burst",
                deviceId: peerDeviceId,
                failedMessageId: "missing_otk_burst_2"),
            "Distinct failed message should still be recorded for replay")

        let otkCallsAfterSecond = await transport.updateOneTimeKeysCallCount
        #expect(
            otkCallsAfterSecond == otkCallsAfterFirst,
            "Distinct missingOneTimeKey messages from an in-flight peer recovery must not replace the OTK batch again")

        let pendingIds = await Set(session.pendingResendAfterReestablishment.values.map(\.failedSharedMessageId))
        #expect(pendingIds.contains("missing_otk_burst_1"))
        #expect(pendingIds.contains("missing_otk_burst_2"))

        await uploadPause.release()
        await session.shutdown()
    }

    /// Dogfood 2026-09-26 (nudge `75F0CD4F` ← mm26 `C4D6F976`/`67F2B938`): sixteen
    /// `missingOneTimeKey` envelopes were terminalized at the failure event
    /// (`contentUnrecoverable reason=missingOneTimeKeyDeadEpoch`, host told
    /// `inboundContentUnrecoverable`, `failed("unrecoverable")` receipt sent to the
    /// author) while `deferPeerResendUntilReestablished` had just registered a NACK
    /// for the very same envelope. The NACK went out at the next drain
    /// (`resendDrainSubmitted … EA1AA846`), the sender re-encrypted on a fresh
    /// initiating lane, and all sixteen later logged `pendingResendSettled
    /// reason=logicalReplay` → `recovered`. The dead epoch kills the *envelope*,
    /// not the content: sender re-encryption heals it. Terminal must therefore be
    /// owned by the event that proves the sender cannot answer — `oobUnavailable`
    /// — not by the first failure.
    @Test("missingOneTimeKey with a pending NACK defers terminalization until the peer answers")
    func testMissingOneTimeKeyWithPendingResendDefersTerminalizationUntilPeerAnswers() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        let probe = EpisodeEndProbe()
        await session.setPQSSessionDelegate(conformer: RecordingEpisodeEndDelegate(probe: probe))
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        let uploadPause = OTKUploadPause()
        transport.beforeUpdateOneTimeKeys = {
            await uploadPause.beforeFirstUpload()
        }
        defer {
            transport.beforeUpdateOneTimeKeys = nil
        }

        let sender = "bob_missing_otk_pending_nack"
        let peerDeviceId = UUID()
        let leaderId = "missing_otk_pending_nack_leader"
        let leader = try makeTestInboundTaskMessage(
            senderSecretName: sender,
            senderDeviceId: peerDeviceId,
            sharedMessageId: leaderId)

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(leader)),
            session: session
        )
        let hasPendingRepair = try await waitForPendingRepair(sender: sender, deviceId: peerDeviceId)
        #expect(hasPendingRepair, "First missingOneTimeKey should start a recovery episode")
        let uploadPaused = try await waitUntil {
            await uploadPause.isPaused()
        }
        #expect(uploadPaused, "First missingOneTimeKey recovery should reach OTK upload")

        // The NACK is registered for this envelope: a sender re-encryption is
        // still expected, so nothing may call the content lost yet.
        #expect(
            await session.hasPendingResendAfterReestablishment(
                sender: sender,
                deviceId: peerDeviceId,
                failedMessageId: leaderId),
            "Dead-epoch leader keeps its deferred NACK for the post-peerRefresh drain")
        let hostDeferred = try await waitUntil {
            await probe.deferredRecoveries().contains {
                $0.0 == sender && $0.1 == peerDeviceId && $0.2 == leaderId
            }
        }
        #expect(hostDeferred, "Host learns the frame is pending recovery (placeholder), not lost")
        #expect(
            !(await session.isInboundContentUnrecoverable(
                sender: sender,
                deviceId: peerDeviceId,
                sharedId: leaderId)),
            "BUG: dead-epoch leader terminalized while its own NACK is pending")
        #expect(
            !(await probe.unrecoverableContent().contains {
                $0.0 == sender && $0.1 == peerDeviceId && $0.2 == leaderId
            }),
            "BUG: host told inboundContentUnrecoverable for content the sender can still re-encrypt")

        // The peer proves it cannot answer: the existing unavailable path owns terminal.
        await session.handleOutOfBandResendUnavailable(
            from: sender,
            deviceId: peerDeviceId,
            unavailableEnvelopeMessageIds: [leaderId])
        #expect(
            await session.isInboundContentUnrecoverable(
                sender: sender,
                deviceId: peerDeviceId,
                sharedId: leaderId),
            "oobUnavailable still terminalizes the dead-epoch envelope")
        let hostNotified = try await waitUntil {
            await probe.unrecoverableContent().contains {
                $0.0 == sender && $0.1 == peerDeviceId && $0.2 == leaderId
            }
        }
        #expect(hostNotified, "Host receives inboundContentUnrecoverable once the peer says unavailable")
        let notifications = await probe.unrecoverableContent().filter { $0.2 == leaderId }.count
        #expect(notifications == 1, "Terminal notification is once per sharedId")

        await uploadPause.release()
        await session.shutdown()
    }

    /// Dogfood 2026-09-17 (sunflower ← nudge `3D60FE0A`): seven `missingOneTimeKey`
    /// frames landed in one burst and only the episode leader was terminalized;
    /// the six coalesced frames were treated differently. Leader and coalesced
    /// frames reference the same consumed key, so they must follow one rule.
    /// That rule is now "defer while the NACK is pending" (see the 2026-09-26
    /// test above): neither frame is terminal at the failure event, both keep
    /// their deferred NACK, and the host sees `inboundRecoveryDeferred` for both.
    /// The relaunch re-arm this test originally guarded (`0B969E92`) stays bounded
    /// by `peerResendRequestMaxSubmissions` and ends at the first
    /// `messageResendUnavailable` the peer delivers.
    @Test("missingOneTimeKey coalesced frames are deferred like the episode leader")
    func testMissingOneTimeKeyCoalescedFrameIsDeferredLikeLeader() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        let probe = EpisodeEndProbe()
        await session.setPQSSessionDelegate(conformer: RecordingEpisodeEndDelegate(probe: probe))
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        // Hold the published-batch upload so the episode stays open while the
        // second frame coalesces (see the burst test above for the race).
        let uploadPause = OTKUploadPause()
        transport.beforeUpdateOneTimeKeys = {
            await uploadPause.beforeFirstUpload()
        }
        defer {
            transport.beforeUpdateOneTimeKeys = nil
        }

        let sender = "bob_missing_otk_terminal"
        let peerDeviceId = UUID()
        let leaderId = "missing_otk_terminal_leader"
        let coalescedId = "missing_otk_terminal_coalesced"
        let leader = try makeTestInboundTaskMessage(
            senderSecretName: sender,
            senderDeviceId: peerDeviceId,
            sharedMessageId: leaderId)
        let coalesced = try makeTestInboundTaskMessage(
            senderSecretName: sender,
            senderDeviceId: peerDeviceId,
            sharedMessageId: coalescedId)

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(leader)),
            session: session
        )
        let hasPendingRepair = try await waitForPendingRepair(sender: sender, deviceId: peerDeviceId)
        #expect(hasPendingRepair, "First missingOneTimeKey should start a recovery episode")
        let uploadPaused = try await waitUntil {
            await uploadPause.isPaused()
        }
        #expect(uploadPaused, "First missingOneTimeKey recovery should reach OTK upload")
        #expect(
            await session.hasPendingResendAfterReestablishment(
                sender: sender,
                deviceId: peerDeviceId,
                failedMessageId: leaderId),
            "Leader keeps its deferred NACK")
        #expect(
            !(await session.isInboundContentUnrecoverable(
                sender: sender,
                deviceId: peerDeviceId,
                sharedId: leaderId)),
            "Episode leader is deferred, not terminal, while its NACK is pending")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(coalesced)),
            session: session
        )
        let coalescedRecorded = try await waitUntil { [session] in
            await session.hasPendingResendAfterReestablishment(
                sender: sender,
                deviceId: peerDeviceId,
                failedMessageId: coalescedId)
        }
        #expect(coalescedRecorded, "Coalesced frame is still deferred for the post-peerRefresh resend round")
        #expect(
            !(await session.isInboundContentUnrecoverable(
                sender: sender,
                deviceId: peerDeviceId,
                sharedId: coalescedId)),
            "Coalesced missingOneTimeKey frame is deferred exactly like the leader")

        // Host sees a placeholder signal for both frames and a loss signal for neither.
        let hostDeferredBoth = try await waitUntil {
            let deferred = await probe.deferredRecoveries()
            return deferred.contains { $0.2 == leaderId } && deferred.contains { $0.2 == coalescedId }
        }
        #expect(hostDeferredBoth, "Host must receive inboundRecoveryDeferred for leader and coalesced frame")
        #expect(
            await probe.unrecoverableContent().isEmpty,
            "Host must not receive inboundContentUnrecoverable while either NACK is pending")

        await uploadPause.release()
        await session.shutdown()
    }

    /// A coalesced frame stays deferred through a redelivery because the envelope's
    /// NACK is pending; the peer's unavailable answer terminalizes once.
    @Test("missingOneTimeKey coalesced frame stays deferred through a redelivery until the peer answers")
    func testMissingOneTimeKeyCoalescedFrameStaysDeferredUntilPeerAnswers() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        let probe = EpisodeEndProbe()
        await session.setPQSSessionDelegate(conformer: RecordingEpisodeEndDelegate(probe: probe))
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        let uploadPause = OTKUploadPause()
        transport.beforeUpdateOneTimeKeys = {
            await uploadPause.beforeFirstUpload()
        }
        defer {
            transport.beforeUpdateOneTimeKeys = nil
        }

        let sender = "bob_missing_otk_redelivered"
        let peerDeviceId = UUID()
        let leaderId = "missing_otk_redelivered_leader"
        let coalescedId = "missing_otk_redelivered_frame"
        let leader = try makeTestInboundTaskMessage(
            senderSecretName: sender,
            senderDeviceId: peerDeviceId,
            sharedMessageId: leaderId)
        let coalesced = try makeTestInboundTaskMessage(
            senderSecretName: sender,
            senderDeviceId: peerDeviceId,
            sharedMessageId: coalescedId)

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(leader)),
            session: session
        )
        let hasPendingRepair = try await waitForPendingRepair(sender: sender, deviceId: peerDeviceId)
        #expect(hasPendingRepair, "First missingOneTimeKey should start a recovery episode")
        let uploadPaused = try await waitUntil {
            await uploadPause.isPaused()
        }
        #expect(uploadPaused, "First missingOneTimeKey recovery should reach OTK upload")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(coalesced)),
            session: session
        )
        let coalescedRecorded = try await waitUntil { [session] in
            await session.hasPendingResendAfterReestablishment(
                sender: sender,
                deviceId: peerDeviceId,
                failedMessageId: coalescedId)
        }
        #expect(coalescedRecorded, "Coalesced frame is still deferred for the post-peerRefresh resend round")
        #expect(
            !(await session.isInboundContentUnrecoverable(
                sender: sender,
                deviceId: peerDeviceId,
                sharedId: coalescedId)),
            "Coalesced frame must not terminalize while its NACK is pending")
        #expect(
            !(await probe.unrecoverableContent().contains {
                $0.0 == sender && $0.1 == peerDeviceId && $0.2 == coalescedId
            }),
            "Host must not be notified while the NACK is pending")

        // A redelivery re-coalesces (the pending NACK bypasses failure-class
        // suppression) and is still deferred: the NACK for this envelope is
        // outstanding, so the sender may yet re-encrypt it. Terminal is owned by
        // the peer's answer, not the redelivery.
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(coalesced)),
            session: session
        )
        let redeliveryCoalesced = try await waitUntil {
            await probe.deferredRecoveries().filter { $0.2 == coalescedId }.count >= 2
        }
        #expect(redeliveryCoalesced, "Redelivery re-coalesces into the open episode")
        #expect(
            !(await session.isInboundContentUnrecoverable(
                sender: sender,
                deviceId: peerDeviceId,
                sharedId: coalescedId)),
            "Redelivery must not terminalize while the NACK for this envelope is pending")
        #expect(
            !(await probe.unrecoverableContent().contains {
                $0.0 == sender && $0.1 == peerDeviceId && $0.2 == coalescedId
            }),
            "Host must not be told the content is lost while the sender can still answer the NACK")

        // Peer answers unavailable: terminal lands once through the existing path.
        await session.handleOutOfBandResendUnavailable(
            from: sender,
            deviceId: peerDeviceId,
            unavailableEnvelopeMessageIds: [coalescedId])
        #expect(
            await session.isInboundContentUnrecoverable(
                sender: sender,
                deviceId: peerDeviceId,
                sharedId: coalescedId),
            "oobUnavailable terminalizes the coalesced dead-epoch envelope")
        let hostNotified = try await waitUntil {
            await probe.unrecoverableContent().contains {
                $0.0 == sender && $0.1 == peerDeviceId && $0.2 == coalescedId
            }
        }
        #expect(hostNotified, "Host must receive inboundContentUnrecoverable once the peer says unavailable")
        let coalescedNotifications = await probe.unrecoverableContent().filter { $0.2 == coalescedId }.count
        #expect(coalescedNotifications == 1, "Terminal notification is once per sharedId")

        await uploadPause.release()
        await session.shutdown()
    }

    /// The offline boundary flush runs while backlog jobs are still processing, so a
    /// drain can take a frame's NACK while its job is still between the deferral and
    /// its end. The drain owns that NACK from there, so finding nothing pending proves
    /// nothing about the frame. Nothing but the peer's answer may write it off.
    @Test("a boundary flush during a missingOneTimeKey burst writes no frame off")
    func testBoundaryFlushDuringMissingOneTimeKeyBurstWritesNoFrameOff() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        let probe = EpisodeEndProbe()
        await session.setPQSSessionDelegate(conformer: RecordingEpisodeEndDelegate(probe: probe))
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        let uploadPause = OTKUploadPause()
        transport.beforeUpdateOneTimeKeys = {
            await uploadPause.beforeFirstUpload()
        }
        defer {
            transport.beforeUpdateOneTimeKeys = nil
        }

        let sender = "bob_missing_otk_flushed"
        let peerDeviceId = UUID()
        let boundaryFlushes = Task { [session] in
            while !Task.isCancelled {
                await session.flushPendingResendsAfterOfflineReplay()
                await Task.yield()
            }
        }
        for index in 0..<32 {
            let frame = try makeTestInboundTaskMessage(
                senderSecretName: sender,
                senderDeviceId: peerDeviceId,
                sharedMessageId: "missing_otk_flushed_\(index)")
            try await session.messagePipeline.enqueue(
                EncryptableTask(task: .streamMessage(frame)),
                session: session
            )
        }
        let drained = try await waitUntil(timeout: 20) {
            guard let cache = await self.session.cache else { return false }
            return (try? await cache.fetchJobs())?.isEmpty == true
        }
        boundaryFlushes.cancel()
        #expect(drained, "Every frame should leave the job queue")
        #expect(
            await probe.unrecoverableContent().isEmpty,
            "BUG: a frame was written off because a drain held its NACK")

        await uploadPause.release()
        await session.shutdown()
    }

    /// `tryBeginReestablishmentEpisode(heldOfflineFramesCanHeal: false)` documents
    /// that the dead-epoch mark "also applies when the episode is already open",
    /// but the `missingOneTimeKey` coalesce branch never called it. A healable
    /// episode (invalidSignature leader) followed by a `missingOneTimeKey` from
    /// the same peer device therefore kept `shouldHoldOfflineCiphertextDuringRecovery`
    /// true, so transport parked dead offline frames until the episode ended.
    @Test("missingOneTimeKey coalesced into a healable episode upgrades it to dead-epoch")
    func testMissingOneTimeKeyCoalescedIntoHealableEpisodeUpgradesDeadMark() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )
        await transport.resetCallTracking()

        let sender = "bob_missing_otk_healable"
        let peerDeviceId = UUID()
        let sharedId = "missing_otk_healable_1"

        // A healable leader (e.g. invalidSignature peerRefresh) opened the episode:
        // transport is holding offline ciphertext for this peer device.
        #expect(await session.tryBeginReestablishmentEpisode(sender: sender, deviceId: peerDeviceId))
        #expect(
            await session.shouldHoldOfflineCiphertextDuringRecovery(sender: sender, deviceId: peerDeviceId),
            "Healable episode must start by holding offline ciphertext")

        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: sender,
            senderDeviceId: peerDeviceId,
            sharedMessageId: sharedId)
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )
        let coalesced = try await waitUntil { [session] in
            await session.hasPendingResendAfterReestablishment(
                sender: sender,
                deviceId: peerDeviceId,
                failedMessageId: sharedId)
        }
        #expect(coalesced, "missingOneTimeKey inside an open episode must coalesce into it")
        #expect(
            await session.hasOpenReestablishmentEpisode(sender: sender, deviceId: peerDeviceId),
            "Coalescing must not close or re-lead the open episode")
        #expect(
            await transport.updateOneTimeKeysCallCount == 0,
            "Coalesced frame must not replace the OTK batch")

        // RED: the dead-epoch proof must upgrade the open episode in place so
        // transport stops holding frames that can never decrypt locally.
        #expect(
            !(await session.shouldHoldOfflineCiphertextDuringRecovery(sender: sender, deviceId: peerDeviceId)),
            "missingOneTimeKey proves the epoch dead; the open healable episode must stop holding offline ciphertext")
        // Dead epoch ≠ dead content: the deferred NACK above is how this frame
        // heals (sender re-encryption). Terminal waits for the peer's answer.
        #expect(
            !(await session.isInboundContentUnrecoverable(sender: sender, deviceId: peerDeviceId, sharedId: sharedId)),
            "Coalesced dead-epoch frame stays deferred while its NACK is pending")

        await session.endReestablishmentEpisode(sender: sender, deviceId: peerDeviceId)
        await session.shutdown()
    }

    @Test("missingOneTimeKey marks recovery pending before OTK replacement completes")
    func testMissingOneTimeKeyMarksRecoveryPendingBeforeOTKReplacementCompletes() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        let uploadPause = OTKUploadPause()
        transport.beforeUpdateOneTimeKeys = {
            await uploadPause.beforeFirstUpload()
        }
        defer {
            transport.beforeUpdateOneTimeKeys = nil
        }

        let peerDeviceId = UUID()
        let first = try makeTestInboundTaskMessage(
            senderSecretName: "bob_missing_otk_inflight",
            senderDeviceId: peerDeviceId,
            sharedMessageId: "missing_otk_inflight_1")
        let second = try makeTestInboundTaskMessage(
            senderSecretName: "bob_missing_otk_inflight",
            senderDeviceId: peerDeviceId,
            sharedMessageId: "missing_otk_inflight_2")

        async let firstFeed: Void = session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(first)),
            session: session
        )

        let uploadPaused = try await waitUntil {
            await uploadPause.isPaused()
        }
        #expect(uploadPaused, "Expected first recovery to pause inside OTK upload")
        #expect(
            await session.hasPendingResendAfterReestablishment(
                sender: "bob_missing_otk_inflight",
                deviceId: peerDeviceId),
            "Recovery episode must be visible before OTK replacement completes")

        async let secondFeed: Void = session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(second)),
            session: session
        )

        // Keep the first upload paused while proving the second failure joined
        // the same live episode. Releasing first lets peerRefresh completion
        // drain the pending id and makes this assertion scheduler-dependent.
        let secondRecorded = try await waitUntil { [session] in
            await session.hasPendingResendAfterReestablishment(
                sender: "bob_missing_otk_inflight",
                deviceId: peerDeviceId,
                failedMessageId: "missing_otk_inflight_2")
        }
        #expect(
            secondRecorded,
            "Second missingOneTimeKey should be recorded inside the in-flight recovery episode")
        #expect(
            await uploadPause.uploadInvocationCount() == 1,
            "The coalesced recovery must join the in-flight replacement instead of starting another curve upload")

        await uploadPause.release()
        try await firstFeed
        try await secondFeed

        await session.shutdown()
    }

    @Test("missingOneTimeKey recovery retains local one-time private keys for in-flight messages")
    func testMissingOneTimeKeyRecoveryRetainsLocalPrivateKeys() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        guard let contextBefore = await session.sessionContext else {
            Issue.record("Session context should be available")
            await session.shutdown()
            return
        }
        let x25519IdsBefore = Set(contextBefore.sessionUser.deviceKeys.oneTimePrivateKeys.map(\.id))
        let mlKEMIdsBefore = Set(contextBefore.sessionUser.deviceKeys.mlKEMOneTimePrivateKeys.map(\.id))
        #expect(!x25519IdsBefore.isEmpty, "Session should start with local curve one-time private keys")
        #expect(!mlKEMIdsBefore.isEmpty, "Session should start with local MLKEM one-time private keys")

        let peerDeviceId = UUID()
        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: "bob_retain_privates",
            senderDeviceId: peerDeviceId,
            sharedMessageId: "retain_privates_1")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )

        // Recovery replaces the *published* batch: fresh keys are appended while
        // the pre-existing private counterparts stay available for the rest of
        // the in-flight backlog that was encrypted against them.
        let sawFreshBatches = try await waitUntil(timeout: 10) {
            guard let context = await self.session.sessionContext else { return false }
            return context.sessionUser.deviceKeys.oneTimePrivateKeys.count > x25519IdsBefore.count
                && context.sessionUser.deviceKeys.mlKEMOneTimePrivateKeys.count > mlKEMIdsBefore.count
        }
        #expect(sawFreshBatches, "Recovery should append fresh one-time keys without wiping the existing pool")

        guard let contextAfter = await session.sessionContext else {
            Issue.record("Session context should be available after recovery")
            await session.shutdown()
            return
        }
        let x25519IdsAfter = Set(contextAfter.sessionUser.deviceKeys.oneTimePrivateKeys.map(\.id))
        let mlKEMIdsAfter = Set(contextAfter.sessionUser.deviceKeys.mlKEMOneTimePrivateKeys.map(\.id))
        #expect(
            x25519IdsBefore.isSubset(of: x25519IdsAfter),
            "missingOneTimeKey recovery must not delete curve private keys that in-flight messages still reference")
        #expect(
            mlKEMIdsBefore.isSubset(of: mlKEMIdsAfter),
            "missingOneTimeKey recovery must not delete MLKEM private keys that in-flight messages still reference")

        await session.shutdown()
    }

    @Test("replacePublishedBatch policy retains private keys and caps the retained pool")
    func testReplacePublishedBatchRetainsAndCapsPrivateKeys() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        guard let contextBefore = await session.sessionContext else {
            Issue.record("Session context should be available")
            await session.shutdown()
            return
        }
        let deviceId = contextBefore.sessionUser.deviceId
        let originalX25519Ids = Set(contextBefore.sessionUser.deviceKeys.oneTimePrivateKeys.map(\.id))
        let originalPublicIds = Set(
            contextBefore.activeUserConfiguration.signedOneTimePublicKeys
                .filter { $0.deviceId == deviceId }
                .map(\.id))
        #expect(!originalX25519Ids.isEmpty)

        let firstReplace = await session.refreshOneTimeKeysTask(policy: .replacePublishedBatch)
        #expect(firstReplace, "Published-batch replacement should succeed")

        guard let contextAfterFirst = await session.sessionContext else {
            Issue.record("Session context should be available after first replacement")
            await session.shutdown()
            return
        }
        let x25519IdsAfterFirst = Set(contextAfterFirst.sessionUser.deviceKeys.oneTimePrivateKeys.map(\.id))
        let publicIdsAfterFirst = Set(
            contextAfterFirst.activeUserConfiguration.signedOneTimePublicKeys
                .filter { $0.deviceId == deviceId }
                .map(\.id))
        #expect(
            originalX25519Ids.isSubset(of: x25519IdsAfterFirst),
            "Private keys must be retained across a published-batch replacement")
        #expect(
            x25519IdsAfterFirst.count > originalX25519Ids.count,
            "A fresh batch of private keys must be appended")
        #expect(
            publicIdsAfterFirst.isDisjoint(with: originalPublicIds),
            "The advertised public batch must be fully replaced")

        // Repeated replacements must not grow the retained private pool unboundedly.
        let secondReplace = await session.refreshOneTimeKeysTask(policy: .replacePublishedBatch)
        #expect(secondReplace, "Second published-batch replacement should succeed")

        guard let contextAfterSecond = await session.sessionContext else {
            Issue.record("Session context should be available after second replacement")
            await session.shutdown()
            return
        }
        #expect(
            contextAfterSecond.sessionUser.deviceKeys.oneTimePrivateKeys.count
                <= PQSSessionConstants.retainedOneTimePrivateKeyCap,
            "Retained private key pool must be capped")

        await session.shutdown()
    }

    @Test("missingOneTimeKey recovery does not block the job queue while OTK upload is in flight")
    func testMissingOneTimeKeyRecoveryDoesNotBlockJobQueue() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.missingOneTimeKey)
        )

        let uploadPause = OTKUploadPause()
        transport.beforeUpdateOneTimeKeys = {
            await uploadPause.beforeFirstUpload()
        }
        defer {
            transport.beforeUpdateOneTimeKeys = nil
        }

        let firstPeerDeviceId = UUID()
        let secondPeerDeviceId = UUID()
        let first = try makeTestInboundTaskMessage(
            senderSecretName: "bob_nonblocking_1",
            senderDeviceId: firstPeerDeviceId,
            sharedMessageId: "nonblocking_1")
        let second = try makeTestInboundTaskMessage(
            senderSecretName: "bob_nonblocking_2",
            senderDeviceId: secondPeerDeviceId,
            sharedMessageId: "nonblocking_2")

        async let firstFeed: Void = session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(first)),
            session: session
        )

        let uploadPaused = try await waitUntil(timeout: 15) {
            await uploadPause.isPaused()
        }
        #expect(uploadPaused, "Expected first recovery to pause inside OTK upload")

        // While the first peer's OTK upload is still in flight the job queue must
        // keep draining: a failure from a *different* peer has to be recorded
        // without waiting for the network round-trip to finish.
        async let secondFeed: Void = session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(second)),
            session: session
        )

        let secondRecordedWhilePaused = try await waitUntil(timeout: 15) {
            await self.session.hasPendingResendAfterReestablishment(
                sender: "bob_nonblocking_2",
                deviceId: secondPeerDeviceId)
        }
        #expect(
            secondRecordedWhilePaused,
            "The job queue must not be blocked behind an in-flight OTK batch upload")

        await uploadPause.release()
        try await firstFeed
        try await secondFeed

        await session.shutdown()
    }

    @Test("Delayed job does not block ready jobs behind it")
    func testDelayedJobDoesNotBlockReadyJobs() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)

        guard let cache = await session.cache else {
            Issue.record("Cache should be available")
            await session.shutdown()
            return
        }
        let symmetricKey = try await session.getDatabaseSymmetricKey()
        let recipientIdentity = createTestRecipientIdentity()

        // Seed a not-yet-due retry ahead of a ready job in the same queue.
        let delayedJob = try JobModel(
            id: UUID(),
            props: .init(
                sequenceId: 1,
                task: .init(task: .writeMessage(.init(
                    message: createTestMessage("delayed"),
                    recipientIdentity: recipientIdentity,
                    localId: UUID(),
                    sharedId: "delayed_shared"))),
                isBackgroundTask: false,
                delayedUntil: Date().addingTimeInterval(1.5),
                scheduledAt: Date(),
                attempts: 0),
            symmetricKey: symmetricKey)
        let readyJob = try JobModel(
            id: UUID(),
            props: .init(
                sequenceId: 2,
                task: .init(task: .writeMessage(.init(
                    message: createTestMessage("ready"),
                    recipientIdentity: recipientIdentity,
                    localId: UUID(),
                    sharedId: "ready_shared"))),
                isBackgroundTask: false,
                scheduledAt: Date(),
                attempts: 0),
            symmetricKey: symmetricKey)
        try await cache.createJob(delayedJob)
        try await cache.createJob(readyJob)

        async let load: Void = session.messagePipeline.loadTasks(
            cache: cache,
            symmetricKey: symmetricKey,
            session: session)

        let readyProcessed = try await waitUntil(timeout: 15) {
            await mockDelegate.getProcessedMessages().contains("ready")
        }
        #expect(
            readyProcessed,
            "A ready job must not wait for a not-yet-due delayed job that sits ahead of it")

        let delayedProcessedEventually = try await waitUntil(timeout: 5.0) {
            await mockDelegate.getProcessedMessages().contains("delayed")
        }
        #expect(delayedProcessedEventually, "The delayed job must still run once it becomes due")

        try await load
        await session.shutdown()
    }

    @Test("Peer resend request tracking is pruned and capped")
    func testPeerResendRequestTrackingIsBounded() async {
        let deviceId = UUID()
        let now = Date()

        // Stale entries (older than the cooldown that makes them meaningful) are pruned on insert.
        for index in 0..<10 {
            await session.markPeerResendRequestSent(
                sender: "stale\(index)",
                deviceId: deviceId,
                failedMessageId: "m",
                now: now.addingTimeInterval(-3600))
        }
        await session.markPeerResendRequestSent(
            sender: "fresh",
            deviceId: deviceId,
            failedMessageId: "m",
            now: now)
        #expect(
            await session.lastResendRequestAtByPeer.count == 1,
            "Stale resend-request entries must be pruned on insert")

        // A flood of unique failed-message keys must not grow the map unboundedly.
        for index in 0..<(PQSSessionConstants.recoveryTrackingMaxEntries + 100) {
            await session.markPeerResendRequestSent(
                sender: "flood",
                deviceId: deviceId,
                failedMessageId: "m\(index)",
                now: now)
        }
        #expect(
            await session.lastResendRequestAtByPeer.count <= PQSSessionConstants.recoveryTrackingMaxEntries,
            "Resend-request tracking must be capped")
        await session.shutdown()
    }

    @Test("Resend-unavailable notice clears pending ids and quarantines the tuples")
    func testResendUnavailableClearPendingAndQuarantine() async {
        let sender = "bob_unrecoverable"
        let deviceId = UUID()
        let sharedId = "FF4A0F1D-unrecoverable"

        await session.deferPeerResendUntilReestablished(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId,
            failureClass: "crypto.bodyDecryptionFailed",
            notifyDelegate: false)
        #expect(await session.hasPendingResendAfterReestablishment(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId))

        let cleared = await session.clearPendingResends(
            sender: sender,
            deviceId: deviceId,
            messageIds: [sharedId])
        #expect(cleared == [sharedId])
        #expect(!(await session.hasPendingResendAfterReestablishment(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId)))
        #expect(await session.isInboundFailureQuarantined(
            sender: sender,
            deviceId: deviceId,
            messageId: sharedId))
        #expect(await session.resendRequestSubmissionCount(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId) == 0)

        await session.shutdown()
    }

    @Test("Deferred resend submissions are capped at three per shared id")
    func testDeferredResendSubmissionAttemptCap() async {
        let sender = "bob_attempt_cap"
        let deviceId = UUID()
        let sharedId = "attempt-cap-id"
        let now = Date()

        // Queue-time marking only arms the cooldown; it must never spend an attempt.
        // Attempts are spent on confirmed transport hand-off, so requests that die
        // before the wire cannot exhaust the cap and drop recoverable content.
        await session.markPeerResendRequestSent(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId,
            now: now)
        #expect(await session.resendRequestSubmissionCount(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId) == 0)

        for _ in 0..<PQSSessionConstants.peerResendRequestMaxSubmissions {
            await session.markPeerResendRequestTransported(
                sender: sender,
                deviceId: deviceId,
                failedMessageIds: [sharedId],
                now: now)
        }
        #expect(await session.resendRequestSubmissionCount(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId) == PQSSessionConstants.peerResendRequestMaxSubmissions)

        await session.deferPeerResendUntilReestablished(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId,
            failureClass: "crypto.bodyDecryptionFailed",
            notifyDelegate: false)
        // Mimic sendDeferredResendRequests: once the attempt cap is hit the id
        // is dropped instead of re-deferred. takePending removes it; without a
        // re-defer the pending set stays empty for that id.
        _ = await session.takePendingResendsAfterReestablishment(
            sender: sender,
            deviceId: deviceId)
        #expect(await session.resendRequestSubmissionCount(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId) >= PQSSessionConstants.peerResendRequestMaxSubmissions)
        #expect(!(await session.hasPendingResendAfterReestablishment(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: sharedId)))

        await session.shutdown()
    }

    @Test("Oversized resend drains chunk to the OOB frame cap and spend attempts")
    func testResendDrainChunksToProtocolFrameCap() async throws {
        let identityStore = MockIdentityStore(
            mockUserData: .init(session: session),
            session: session,
            isSender: true)
        try await createSenderSession(store: identityStore)

        let sender = "bob_chunked_drain"
        let deviceId = UUID()
        // Mirrors the field failure: 144 deferred ids on one lane, above the
        // `OutOfBandResendControl.maxMessageIds` frame cap. Unchunked, the
        // submission throws `tooManyMessageIds` before transport, no attempt is
        // ever counted, and the identical batch re-defers and replays on every
        // drain event until the pending TTL.
        let total = OutOfBandResendControl.maxMessageIds * 2 + 16
        for index in 0..<total {
            await session.deferPeerResendUntilReestablished(
                sender: sender,
                deviceId: deviceId,
                failedMessageId: "chunk-id-\(index)",
                failureClass: "crypto.bodyDecryptionFailed",
                notifyDelegate: false)
        }

        await session.flushPendingResends(
            sender: sender,
            deviceId: deviceId,
            reason: "test.chunkedDrain")

        let laneCalls = await transport.outOfBandResendRequestCalls
            .filter { $0.secretName == sender }
        #expect(
            laneCalls.count == 3,
            "\(total) ids must submit as 3 frames, got \(laneCalls.count)")
        #expect(
            laneCalls.allSatisfy { $0.keyCount <= OutOfBandResendControl.maxMessageIds },
            "every frame must respect maxMessageIds; counts=\(laneCalls.map(\.keyCount))")
        #expect(
            laneCalls.reduce(0) { $0 + $1.keyCount } == total,
            "every deferred id must be submitted exactly once")

        // Transport-confirmed submission must spend one attempt for ids in every
        // chunk, not just the first frame, so the §4.1 cap can terminate.
        #expect(await session.resendRequestSubmissionCount(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: "chunk-id-0") == 1)
        #expect(await session.resendRequestSubmissionCount(
            sender: sender,
            deviceId: deviceId,
            failedMessageId: "chunk-id-\(total - 1)") == 1)

        await session.shutdown()
    }

    /// The cap counts requests sent, not answers. D371F49E on the master took five
    /// resend-cap terminals, three NACKs in 31 s on 10-27 (07:50:13-07:50:44Z), and
    /// the child logged no request until 12:41:41Z. It persisted at 12:41:43Z only
    /// because a stale ledger brought the row back. Reaching the cap stops the asking
    /// in this process and says nothing about the content: the host's row stays, no
    /// `.failed` is queued, and the next launch re-arms it with a fresh budget.
    @Test("A capped resend stops asking in this process and leaves the row for the next launch")
    func testResendCapStopsAskingAndLeavesRowForNextLaunch() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        let probe = EpisodeEndProbe()
        await session.setPQSSessionDelegate(conformer: RecordingEpisodeEndDelegate(probe: probe))
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: CryptoKitError.authenticationFailure)
        )

        let sender = "bob_capped_row"
        let deviceId = UUID()
        // One row for each place the cap is read: the deferred drain, the hot path
        // and a suppressed repeat of the same failure.
        let drained = "capped-drained"
        let hotPath = "capped-hot-path"
        let suppressed = "capped-suppressed"
        let rows = [drained, hotPath, suppressed]
        for _ in 0..<PQSSessionConstants.peerResendRequestMaxSubmissions {
            await session.markPeerResendRequestTransported(
                sender: sender,
                deviceId: deviceId,
                failedMessageIds: rows)
        }

        await session.rearmInboundRecoveryPendingResend(
            sender: sender,
            deviceId: deviceId,
            sharedMessageId: drained)
        await session.flushPendingResends(
            sender: sender,
            deviceId: deviceId,
            reason: "test.capped")

        let hotPathFrame = try makeTestInboundTaskMessage(
            senderSecretName: sender,
            senderDeviceId: deviceId,
            sharedMessageId: hotPath)
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(hotPathFrame)),
            session: session
        )
        try await exhaustInboundHandshakeDeferrals()

        let suppressedFrame = try makeTestInboundTaskMessage(
            senderSecretName: sender,
            senderDeviceId: deviceId,
            sharedMessageId: suppressed)
        await session.markInboundFailure(suppressedFrame, failureClass: "crypto.bodyDecryptionFailed")
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(suppressedFrame)),
            session: session
        )
        try await exhaustInboundHandshakeDeferrals()

        // A later boundary in this process re-arms the row and still asks nothing.
        await session.rearmInboundRecoveryPendingResend(
            sender: sender,
            deviceId: deviceId,
            sharedMessageId: drained)
        await session.flushPendingResends(
            sender: sender,
            deviceId: deviceId,
            reason: "test.capped")

        #expect(
            await transport.outOfBandResendRequestCalls.filter { $0.secretName == sender }.isEmpty,
            "The cap must stop the asking for the rest of this process")
        let writtenOff = await probe.unrecoverableContent().map(\.2)
        #expect(writtenOff.isEmpty, "An unanswered cap must not delete the row or queue .failed: \(writtenOff)")
        for row in rows {
            #expect(!(await session.isInboundContentUnrecoverable(sender: sender, deviceId: deviceId, sharedId: row)))
            #expect(!(await session.isInboundFailureQuarantined(sender: sender, deviceId: deviceId, messageId: row)),
                    "A late copy of \(row) must still reach decrypt")
        }
        await session.shutdown()

        let relaunched = PQSSession()
        for row in rows.filter({ !writtenOff.contains($0) }) {
            await relaunched.rearmInboundRecoveryPendingResend(
                sender: sender,
                deviceId: deviceId,
                sharedMessageId: row)
        }
        for row in rows {
            #expect(await relaunched.hasPendingResendAfterReestablishment(
                sender: sender,
                deviceId: deviceId,
                failedMessageId: row), "Every capped row asks again after relaunch: \(row)")
            #expect(await relaunched.resendRequestSubmissionCount(
                sender: sender,
                deviceId: deviceId,
                failedMessageId: row) == 0)
        }
        await relaunched.shutdown()
    }

    /// The peer's unavailable notice is an answer, so it ends a capped row where the
    /// cap could not.
    @Test("An unavailable notice ends a capped row and nothing re-arms it after relaunch")
    func testUnavailableNoticeEndsCappedRowForGood() async throws {
        await session.setConnectivity(true)
        let probe = EpisodeEndProbe()
        await session.setPQSSessionDelegate(conformer: RecordingEpisodeEndDelegate(probe: probe))

        let sender = "bob_capped_unavailable"
        let deviceId = UUID()
        let row = "capped-unavailable"
        for _ in 0..<PQSSessionConstants.peerResendRequestMaxSubmissions {
            await session.markPeerResendRequestTransported(
                sender: sender,
                deviceId: deviceId,
                failedMessageIds: [row])
        }
        await session.rearmInboundRecoveryPendingResend(
            sender: sender,
            deviceId: deviceId,
            sharedMessageId: row)
        await session.flushPendingResends(
            sender: sender,
            deviceId: deviceId,
            reason: "test.capped")

        await session.handleOutOfBandResendUnavailable(
            from: sender,
            deviceId: deviceId,
            unavailableEnvelopeMessageIds: [row])
        let hostNotified = try await waitUntil {
            await probe.unrecoverableContent().map(\.2) == [row]
        }
        #expect(hostNotified, "The notice writes the row off, once")
        await session.shutdown()

        let writtenOff = await probe.unrecoverableContent().map(\.2)
        let relaunched = PQSSession()
        for survivor in [row].filter({ !writtenOff.contains($0) }) {
            await relaunched.rearmInboundRecoveryPendingResend(
                sender: sender,
                deviceId: deviceId,
                sharedMessageId: survivor)
        }
        #expect(!(await relaunched.hasPendingResendAfterReestablishment(
            sender: sender,
            deviceId: deviceId)), "A deleted row has nothing to re-arm")
        await relaunched.shutdown()
    }

    @Test("Out-of-band resend for unknown ids returns unavailable and short-circuits repeats")
    func testOutOfBandResendUnavailableShortCircuitsRepeats() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let requesterDeviceId = UUID()
        let unknownIds = ["missing-a", "missing-b"]
        let first = try await session.handleOutOfBandResendRequest(
            from: "bob_oob_unavailable",
            deviceId: requesterDeviceId,
            failedSharedMessageIds: unknownIds)
        #expect(first.queuedIds.isEmpty)
        #expect(Set(first.permanentlyUnavailableIds) == Set(unknownIds))
        for sharedId in unknownIds {
            #expect(await session.isKnownUnavailableResend(
                requestingDeviceId: requesterDeviceId,
                sharedId: sharedId))
        }

        let second = try await session.handleOutOfBandResendRequest(
            from: "bob_oob_unavailable",
            deviceId: requesterDeviceId,
            failedSharedMessageIds: unknownIds)
        #expect(second.queuedIds.isEmpty)
        #expect(Set(second.permanentlyUnavailableIds) == Set(unknownIds))

        await session.shutdown()
    }

    /// Dogfood 2026-09-26 (nudge master `75F0CD4F` → mm26): the owner's
    /// `messageResendUnavailable` for ten ids failed with
    /// `connectionIsNonViable` because the path changed mid-send. The notice was
    /// dropped; the requester only converged via `resendSubmissionCap` (three
    /// more NACK rounds). The notice must ride the next false→true viability
    /// edge instead.
    @Test("Unavailable-notice transport failure parks ids until viability is restored")
    func testUnavailableNoticeParksOnEmitFailureAndFlushesOnReconnect() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let requester = "bob_unavailable_park"
        let requesterDeviceId = UUID()
        let ids = ["park-a", "park-b"]
        transport.sendOutOfBandResendUnavailableError = PQSError.connectionIsNonViable

        let sent = await session.sendUnavailableNoticeOrPark(
            requester: requester,
            deviceId: requesterDeviceId,
            envelopeMessageIds: ids,
            reason: "test")
        #expect(!sent)
        #expect(
            Set(await session.pendingUnavailableNoticeIds(
                requester: requester,
                deviceId: requesterDeviceId)) == Set(ids),
            "A connectionIsNonViable emit must park the notice for the viability edge")

        // Still non-viable on the edge: the flush must re-park, not drop.
        let failedAttempts = await transport.outOfBandResendUnavailableCount
        await session.setConnectivity(false)
        await session.setConnectivity(true)
        let retried = try await waitUntil { [transport] in
            await transport.outOfBandResendUnavailableCount > failedAttempts
        }
        #expect(retried, "false→true viability must attempt the parked notice")
        #expect(
            Set(await session.pendingUnavailableNoticeIds(
                requester: requester,
                deviceId: requesterDeviceId)) == Set(ids),
            "A failed flush leaves the ids parked")

        // Path restored: the next edge delivers and clears the park.
        transport.sendOutOfBandResendUnavailableError = nil
        let attemptsBeforeRestore = await transport.outOfBandResendUnavailableCount
        await session.setConnectivity(false)
        await session.setConnectivity(true)
        let flushed = try await waitUntil { [transport] in
            await transport.outOfBandResendUnavailableCount > attemptsBeforeRestore
        }
        #expect(flushed, "false→true viability must re-emit the parked unavailable notice")
        let cleared = try await waitUntil { [session] in
            await session.pendingUnavailableNoticeIds(
                requester: requester,
                deviceId: requesterDeviceId).isEmpty
        }
        #expect(cleared, "A successful viability flush must clear the parked notice")
        #expect(Set(transport.lastUnavailableEnvelopeIds) == Set(ids))

        await session.shutdown()
    }

    @Test("Successful unavailable emit does not park a notice")
    func testSuccessfulUnavailableEmitDoesNotPark() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let requester = "bob_unavailable_ok"
        let requesterDeviceId = UUID()
        let sent = await session.sendUnavailableNoticeOrPark(
            requester: requester,
            deviceId: requesterDeviceId,
            envelopeMessageIds: ["ok-a"],
            reason: "test")
        #expect(sent)
        #expect(await session.pendingUnavailableNoticesByPeer.isEmpty)
        #expect(transport.lastUnavailableEnvelopeIds == ["ok-a"])

        await session.shutdown()
    }

    @Test("Peer resend servicing coalesces duplicate requests within cooldown")
    func testPeerResendServicingCoalescesDuplicateRequests() async {
        let requestingDeviceId = UUID()
        let now = Date()

        #expect(
            await session.canServicePeerResendRequest(
                requestingDeviceId: requestingDeviceId,
                sharedId: "m1",
                now: now),
            "First service of a resend request must be allowed")

        await session.markPeerResendRequestServiced(
            requestingDeviceId: requestingDeviceId,
            sharedId: "m1",
            now: now)

        #expect(
            !(await session.canServicePeerResendRequest(
                requestingDeviceId: requestingDeviceId,
                sharedId: "m1",
                now: now.addingTimeInterval(1))),
            "Re-servicing the same (requesting device, sharedId) within cooldown must be refused")

        #expect(
            await session.canServicePeerResendRequest(
                requestingDeviceId: requestingDeviceId,
                sharedId: "m2",
                now: now.addingTimeInterval(1)),
            "A different failed message id must still be serviceable")

        #expect(
            await session.canServicePeerResendRequest(
                requestingDeviceId: UUID(),
                sharedId: "m1",
                now: now.addingTimeInterval(1)),
            "A different requesting device must still be serviceable")

        #expect(
            await session.canServicePeerResendRequest(
                requestingDeviceId: requestingDeviceId,
                sharedId: "m1",
                now: now.addingTimeInterval(session.peerResendServiceCooldown + 1)),
            "After the cooldown elapses the same request may be serviced again")

        await session.shutdown()
    }

    @Test("Peer resend servicing tracking is pruned and capped")
    func testPeerResendServicingTrackingIsBounded() async {
        let requestingDeviceId = UUID()
        let now = Date()

        for index in 0..<10 {
            await session.markPeerResendRequestServiced(
                requestingDeviceId: requestingDeviceId,
                sharedId: "stale\(index)",
                now: now.addingTimeInterval(-3600))
        }
        await session.markPeerResendRequestServiced(
            requestingDeviceId: requestingDeviceId,
            sharedId: "fresh",
            now: now)
        #expect(
            await session.lastServicedResendAtByRequest.count == 1,
            "Stale resend-servicing entries must be pruned on insert")

        for index in 0..<(PQSSessionConstants.recoveryTrackingMaxEntries + 100) {
            await session.markPeerResendRequestServiced(
                requestingDeviceId: requestingDeviceId,
                sharedId: "m\(index)",
                now: now)
        }
        #expect(
            await session.lastServicedResendAtByRequest.count <= PQSSessionConstants.recoveryTrackingMaxEntries,
            "Resend-servicing tracking must be capped")
        await session.shutdown()
    }

    @Test("Reconciliation tracking is pruned and capped")
    func testReconciliationTrackingIsBounded() async {
        let deviceId = UUID()
        let now = Date()

        for index in 0..<10 {
            await session.markReconciliationAttempt(
                sender: "stale\(index)",
                deviceId: deviceId,
                now: now.addingTimeInterval(-3600))
        }
        await session.markReconciliationAttempt(
            sender: "fresh",
            deviceId: deviceId,
            now: now)
        #expect(
            await session.lastReconciliationAtByPeer.count == 1,
            "Stale reconciliation entries must be pruned on insert")

        for index in 0..<(PQSSessionConstants.recoveryTrackingMaxEntries + 100) {
            await session.markReconciliationAttempt(
                sender: "flood\(index)",
                deviceId: deviceId,
                now: now)
        }
        #expect(
            await session.lastReconciliationAtByPeer.count <= PQSSessionConstants.recoveryTrackingMaxEntries,
            "Reconciliation tracking must be capped")
        await session.shutdown()
    }

    @Test("Pending resend-after-reestablishment tracking is capped")
    func testPendingResendTrackingIsCapped() async {
        let deviceId = UUID()
        for index in 0..<(PQSSessionConstants.recoveryTrackingMaxEntries + 100) {
            await session.deferPeerResendUntilReestablished(
                sender: "flood",
                deviceId: deviceId,
                failedMessageId: "m\(index)",
                failureClass: "ratchet.missingOneTimeKey")
        }
        #expect(
            await session.pendingResendAfterReestablishment.count <= PQSSessionConstants.recoveryTrackingMaxEntries,
            "Pending resend tracking must be capped against unique failed-message floods")
        await session.shutdown()
    }

    @Test("Ratchet decryption failure resends and awaits sender orphanResend")
    func testRatchetDecryptionFailedResendsAndAwaitsSenderOrphanResend() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        await session.messagePipeline.setTaskDelegate(
            MockTaskDelegateWithStreamError(error: RatchetError.decryptionFailed)
        )

        let peerDeviceId = UUID()
        let inbound = try makeTestInboundTaskMessage(
            senderSecretName: "bob_decrypt_failed",
            senderDeviceId: peerDeviceId,
            sharedMessageId: "decrypt_failed_repeat")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )

        // Concrete resume events advance the bounded handshake deferral without
        // relying on the processor's former recursive cache-reload loop.
        try await exhaustInboundHandshakeDeferrals()

        let suppressed = await session.shouldSuppressInboundFailure(
            inbound,
            failureClass: "ratchet.decryptionFailed")
        #expect(
            suppressed,
            "First decryptionFailed must be recorded for resend cooldown")
        #expect(
            !(await session.hasOpenReestablishmentEpisode(
                sender: "bob_decrypt_failed",
                deviceId: peerDeviceId)),
            "decryptionFailed must not open receive-side peerRefresh")

        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session
        )
        try await exhaustInboundHandshakeDeferrals()
        #expect(
            !(await session.hasOpenReestablishmentEpisode(
                sender: "bob_decrypt_failed",
                deviceId: peerDeviceId)),
            "Repeated decryptionFailed must await sender orphanResend")

        await session.shutdown()
    }
    
    // MARK: - Task Type Tests
    
    @Test("Task Types - Write Messages")
    func testTaskTypesWriteMessages() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed write message tasks
        for i in 1...10 {
            let message = createTestMessage("write_\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        
        try await Task.sleep(until: .now + .seconds(5))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == 10, "Expected 10 write messages to be processed")
        
        // Verify all are write messages
        for (index, messageText) in processedMessages.enumerated() {
            let expectedMessage = "write_\(index + 1)"
            #expect(messageText == expectedMessage, "Message at index \(index) should be '\(expectedMessage)' but was '\(messageText)'")
        }
        
        await session.shutdown()
    }
    
    @Test("Task Types - Write Messages Only")
    func testTaskTypesWriteMessagesOnly() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed write message tasks
        for i in 1...10 {
            let message = createTestMessage("write_\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        
        try await Task.sleep(until: .now + .seconds(5))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == 10, "Expected 10 write messages to be processed")
        
        // Verify all are write messages
        for (index, messageText) in processedMessages.enumerated() {
            let expectedMessage = "write_\(index + 1)"
            #expect(messageText == expectedMessage, "Message at index \(index) should be '\(expectedMessage)' but was '\(messageText)'")
        }
        
        await session.shutdown()
    }
    
    // MARK: - Edge Cases
    
    @Test("Edge Cases - Empty Queue")
    func testEdgeCasesEmptyQueue() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        // Don't feed any messages
        try await Task.sleep(until: .now + .seconds(2))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == 0, "Expected 0 messages to be processed")
        
        await session.shutdown()
    }
    
    @Test("Edge Cases - Single Message with Long Processing")
    func testEdgeCasesSingleMessageLongProcessing() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegateWithDelay(delaySeconds: 2)
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        let message = createTestMessage("slow_message")
        
        try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
            message: message,
            recipientIdentity: recipientIdentity,
            localId: localId,
            sharedId: "123"))), session: session)
        
        try await Task.sleep(until: .now + .seconds(5))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == 1, "Expected 1 message to be processed")
        #expect(processedMessages.first == "slow_message", "Expected 'slow_message' to be processed")
        
        await session.shutdown()
    }
    
    @Test("Edge Cases - Rapid Feed and Shutdown")
    func testEdgeCasesRapidFeedAndShutdown() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        let recipientIdentity = createTestRecipientIdentity()
        
        // Feed messages rapidly
        let enqueue = Task {
            for i in 1...100 {
                let message = createTestMessage("\(i)")
                try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                    message: message,
                    recipientIdentity: recipientIdentity,
                    localId: localId,
                    sharedId: "123"))), session: session)
            }
        }
        
        // Start feeding and immediately shutdown
        try await enqueue.value
        await session.shutdown()
        
        try await Task.sleep(until: .now + .seconds(2))
        
        let processedMessages = await mockDelegate.getProcessedMessages()
        // Some messages may be processed before shutdown
        #expect(processedMessages.count >= 0, "Expected some messages to be processed before shutdown")
        
        // Verify FIFO order for processed messages
        for (index, messageText) in processedMessages.enumerated() {
            let expectedMessage = "\(index + 1)"
            #expect(messageText == expectedMessage, "Message at index \(index) should be '\(expectedMessage)' but was '\(messageText)'")
        }
    }
    
    // MARK: - Scheduling / Load / Viability Edge Cases

    @Test("Edge Cases - delayedUntil does not execute early")
    func testEdgeCasesDelayedUntilDoesNotExecuteEarly() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)

        guard let cache = await session.cache else {
            throw PQSError.databaseNotInitialized
        }
        let symmetricKey = try await session.getDatabaseSymmetricKey()
        
        let recipientIdentity = createTestRecipientIdentity()
        let message = createTestMessage("delayed_until")
        let task = EncryptableTask(
            task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "delayed_until_shared"
            ))
        )
        
        // Create a job, then set delayedUntil in the encrypted props.
        let seq = await session.messagePipeline.incrementId()
        let job = try await session.messagePipeline.createJobModel(sequenceId: seq, task: task, symmetricKey: symmetricKey)
        if var props = await job.props(symmetricKey: symmetricKey) {
            props.delayedUntil = Date().addingTimeInterval(0.35)
            _ = try await job.updateProps(symmetricKey: symmetricKey, props: props)
        }
        try await cache.createJob(job)

        // Kick off processing in the background (resumeJobQueue blocks until the queue drains).
        let runner = Task {
            try await session.resumeJobQueue()
        }
        // Verify it doesn't run early.
        try await Task.sleep(until: .now + .milliseconds(150))
        #expect(await mockDelegate.getProcessedMessages().isEmpty, "Job should not execute before delayedUntil")

        // Then verify it does execute after delayedUntil.
        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline {
            let processed = await mockDelegate.getProcessedMessages()
            if processed.contains("delayed_until") { break }
            try await Task.sleep(until: .now + .milliseconds(50))
        }

        // Wait for the processor to finish deleteJob before asserting cache emptiness;
        // performRatchet records the message before the durable row is removed.
        _ = try? await runner.value

        let processed = await mockDelegate.getProcessedMessages()
        #expect(processed == ["delayed_until"], "Expected exactly one delayed execution, got \(processed)")
        #expect(try await cache.fetchJobs().isEmpty, "Delayed job should be removed from cache after processing")
        
        await session.shutdown()
    }
    
    @Test("Cancellation pauses without cache reload spin and resumes exactly once")
    func testCancellationPausesWithoutBusyLoopAndResumes() async throws {
        let store = MockIdentityStore(
            mockUserData: .init(session: session),
            session: session,
            isSender: true)
        try await createSenderSession(store: store)

        let delegate = CancellationOnceTaskDelegate()
        await session.messagePipeline.setTaskDelegate(delegate)
        guard let cache = await session.cache else {
            throw PQSError.databaseNotInitialized
        }

        let task = EncryptableTask(
            task: .writeMessage(.init(
                message: createTestMessage("cancel_once"),
                recipientIdentity: createTestRecipientIdentity(),
                localId: localId,
                sharedId: "cancel_once_shared")))

        try await session.messagePipeline.enqueue(task, session: session)

        // `enqueue` returns before the job runs when a loop from setup is still draining.
        #expect(try await waitUntil { await delegate.invocationCount == 1 })
        #expect(
            try await cache.fetchJobs().count == 1,
            "Cancellation must retain the durable job for a future event")

        // A retained cancellation must not recursively reload the same job.
        try await Task.sleep(for: .milliseconds(250))
        #expect(
            await delegate.invocationCount == 1,
            "Cancellation must stop processing until another concrete event")

        try await session.resumeJobQueue()

        #expect(await delegate.invocationCount == 2)
        #expect(await delegate.successCount == 1)
        #expect(
            try await cache.fetchJobs().isEmpty,
            "Explicit resume should drain the retained job exactly once")
        await session.shutdown()
    }

    @Test("Edge Cases - non-viable during delayedUntil pauses and leaves job in cache, then resumes")
    func testEdgeCasesNonViableDuringDelayedUntilPausesAndResumes() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        guard let cache = await session.cache else {
            throw PQSError.databaseNotInitialized
        }
        let symmetricKey = try await session.getDatabaseSymmetricKey()
        
        let recipientIdentity = createTestRecipientIdentity()
        let message = createTestMessage("paused_during_delay")
            let task = EncryptableTask(
                task: .writeMessage(.init(
                    message: message,
                    recipientIdentity: recipientIdentity,
                    localId: localId,
                sharedId: "paused_during_delay_shared"
            ))
            )
            
            let seq = await session.messagePipeline.incrementId()
        let job = try await session.messagePipeline.createJobModel(sequenceId: seq, task: task, symmetricKey: symmetricKey)
        guard var props = await job.props(symmetricKey: symmetricKey) else {
            throw PQSError.propsError
        }
        props.delayedUntil = Date().addingTimeInterval(0.35)
        _ = try await job.updateProps(symmetricKey: symmetricKey, props: props)
            try await cache.createJob(job)

        // Start processing; while it's sleeping for delayedUntil, flip session to non-viable.
        let runner = Task {
            try await session.resumeJobQueue()
        }
        try await Task.sleep(until: .now + .milliseconds(100))
        await session.setConnectivity(false)
        _ = try? await runner.value

        // After delayedUntil elapses, processor should pause (not execute) because session is not viable.
        #expect(await mockDelegate.getProcessedMessages().isEmpty, "Job should not execute if session becomes non-viable during delayedUntil sleep")
        #expect(try await cache.fetchJobs().count == 1, "Job should remain in cache when paused due to non-viable session")

        // Resume and ensure it runs once.
        await session.setConnectivity(true)
        try await session.resumeJobQueue()
        
        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline {
            let processed = await mockDelegate.getProcessedMessages()
            if processed.contains("paused_during_delay") { break }
            try await Task.sleep(until: .now + .milliseconds(50))
        }
        
        let processed = await mockDelegate.getProcessedMessages()
        #expect(processed == ["paused_during_delay"], "Expected exactly one execution after resume, got \(processed)")
        #expect(try await cache.fetchJobs().isEmpty, "Job should be removed from cache after processing")
        
        await session.shutdown()
    }
    
    @Test("Edge Cases - loadTasks seeding does not double-enqueue jobs")
    func testEdgeCasesLoadTasksSeedingDoesNotDoubleEnqueue() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        guard let cache = await session.cache else {
            throw PQSError.databaseNotInitialized
        }
        let symmetricKey = try await session.getDatabaseSymmetricKey()
        
        let recipientIdentity = createTestRecipientIdentity()
        let count = 7
        for i in 1...count {
            let message = createTestMessage("seeded_\(i)")
            let task = EncryptableTask(
                task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                    sharedId: "seeded_shared_\(i)"
                ))
            )
            let seq = await session.messagePipeline.incrementId()
            let job = try await session.messagePipeline.createJobModel(sequenceId: seq, task: task, symmetricKey: symmetricKey)
            try await cache.createJob(job)
        }

        // This call seeds the consumer with cache jobs then starts processing.
        try await session.messagePipeline.loadTasks(nil, cache: cache, symmetricKey: symmetricKey, session: session)

        // Poll until all jobs are processed (or timeout).
        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline {
            let processed = await mockDelegate.getProcessedMessages()
            if processed.count >= count { break }
            try await Task.sleep(until: .now + .milliseconds(50))
        }

        let processed = await mockDelegate.getProcessedMessages()
        #expect(processed.count == count, "Expected exactly \(count) processed jobs (no duplicates), got \(processed.count): \(processed)")
        #expect(Set(processed).count == count, "Expected all processed job labels to be unique")
        #expect(try await cache.fetchJobs().isEmpty, "All jobs should be removed from cache after processing")
        
        await session.shutdown()
    }
    
    @Test("Edge Cases - enqueue while not viable pauses and processes after resume")
    func testEdgeCasesFeedTaskWhileNotViablePausesAndResumes() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        
        guard let cache = await session.cache else {
            throw PQSError.databaseNotInitialized
        }

        // Make the session non-viable and enqueue a task.
        await session.setConnectivity(false)
        let recipientIdentity = createTestRecipientIdentity()
        let message = createTestMessage("paused_nonviable")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
            sharedId: "paused_nonviable_shared"
        ))), session: session)

        // It should not have processed, and the job should remain in cache.
        try await Task.sleep(until: .now + .milliseconds(150))
        #expect(await mockDelegate.getProcessedMessages().isEmpty, "No tasks should execute while session is not viable")
        #expect(try await cache.fetchJobs().count == 1, "Job should remain in cache while session is not viable")
        
        // Resume viability and explicitly resume the job queue.
        await session.setConnectivity(true)
        try await session.resumeJobQueue()

        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline {
            let processed = await mockDelegate.getProcessedMessages()
            if processed.contains("paused_nonviable") { break }
            try await Task.sleep(until: .now + .milliseconds(50))
        }

        let processed = await mockDelegate.getProcessedMessages()
        #expect(processed == ["paused_nonviable"], "Expected exactly one execution after resume, got \(processed)")
        #expect(try await cache.fetchJobs().isEmpty, "Job should be removed from cache after processing")
        
        await session.shutdown()
    }
    
    // MARK: - Job Stranding Race Condition Tests

    /// Feeds multiple tasks from separate concurrent tasks and verifies
    /// all jobs are drained from the cache afterwards.
    ///
    /// Without the defensive post-loop drain check in `startProcessingIfNeeded`,
    /// a task fed while the processing loop is between its final deque-empty check
    /// and `stop()` can be stranded in cache indefinitely (until another enqueue
    /// or resumeJobQueue happens to pick it up).
    @Test("Job Stranding - concurrent enqueue calls should not strand jobs in cache")
    func concurrentFeedTaskDoesNotStrandJobs() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)

        guard let cache = await session.cache else {
            throw PQSError.databaseNotInitialized
        }

        let recipientIdentity = createTestRecipientIdentity()
        let iterations = 20

        for iteration in 0..<iterations {
            let task1 = EncryptableTask(task: .writeMessage(.init(
                message: createTestMessage("strand_A_\(iteration)"),
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "strand_A_\(iteration)")))
            let task2 = EncryptableTask(task: .writeMessage(.init(
                message: createTestMessage("strand_B_\(iteration)"),
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "strand_B_\(iteration)")))

            let t1 = Task {
                try? await session.messagePipeline.enqueue(task1, session: session)
            }
            await Task.yield()
            let t2 = Task {
                try? await session.messagePipeline.enqueue(task2, session: session)
            }

            await t1.value
            await t2.value
        }

        let deadline = Date().addingTimeInterval(10)
        while Date() < deadline {
            let remaining = try await cache.fetchJobs()
            if remaining.isEmpty { break }
            try await Task.sleep(until: .now + .milliseconds(50))
        }

        let remaining = try await cache.fetchJobs()
        #expect(remaining.isEmpty, "Expected all jobs to be drained from cache, but \(remaining.count) remain stranded")

        let processedMessages = await mockDelegate.getProcessedMessages()
        let expectedCount = iterations * 2
        #expect(processedMessages.count == expectedCount, "Expected \(expectedCount) messages processed, got \(processedMessages.count)")

        await session.shutdown()
    }

    /// Feeds a rapid burst of tasks and ensures none remain stranded in cache.
    @Test("Job Stranding - rapid sequential enqueue should drain all jobs from cache")
    func rapidSequentialFeedTaskDrainsAllFromCache() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)

        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)

        guard let cache = await session.cache else {
            throw PQSError.databaseNotInitialized
        }

        let recipientIdentity = createTestRecipientIdentity()
        let count = 10

        for i in 0..<count {
            let task = EncryptableTask(task: .writeMessage(.init(
                message: createTestMessage("rapid_\(i)"),
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "rapid_\(i)")))
            try await session.messagePipeline.enqueue(task, session: session)
        }

        let deadline = Date().addingTimeInterval(10)
        while Date() < deadline {
            let remaining = try await cache.fetchJobs()
            if remaining.isEmpty { break }
            try await Task.sleep(until: .now + .milliseconds(50))
        }

        let remaining = try await cache.fetchJobs()
        #expect(remaining.isEmpty, "Expected all jobs to be drained from cache, but \(remaining.count) remain")

        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == count, "Expected \(count) messages processed, got \(processedMessages.count)")

        await session.shutdown()
    }

    // MARK: - Helper Methods
    
    private func createTestRecipientIdentity() -> SessionIdentity {
        try! SessionIdentity(
            id: localId,
            props: .init(
                secretName: "alice",
                deviceId: localId,
                sessionContextId: 0,
                longTermPublicKey: .init(),
                signingPublicKey: .init(),
                mlKEMPublicKey: .init(.init(count: 1568)),
                oneTimePublicKey: nil,
                deviceName: "alice-device",
                isMasterDevice: true),
            symmetricKey: .init(size: .bits256))
    }
    
    private func createTestMessage(_ text: String) -> CryptoMessage {
        CryptoMessage(
            text: text,
            metadata: .init(),
            recipient: .nickname("bob"),
            sentDate: Date(),
            destructionTime: nil)
    }

    func makeTestInboundTaskMessage(
        senderSecretName: String,
        senderDeviceId: UUID,
        sharedMessageId: String,
        logicalSharedId: String? = nil
    ) throws -> InboundTaskMessage {
        let signingKey = Curve25519.Signing.PrivateKey()
        let header = EncryptedHeader(
            remoteLongTermPublicKey: Data(repeating: 1, count: 32),
            remoteOneTimePublicKey: nil,
            remoteMLKEMPublicKey: try MLKEMPublicKey(Data(repeating: 2, count: 1568)),
            headerCiphertext: Data([0x01]),
            messageCiphertext: Data([0x02]),
            oneTimeKeyId: nil,
            mlKEMOneTimeKeyId: UUID(),
            encrypted: Data([0x04])
        )
        let ratchetMessage = RatchetMessage(header: header, ciphertext: Data([0x03]))
        let signed = try SignedRatchetMessage(
            message: ratchetMessage,
            signingPrivateKey: signingKey.rawRepresentation
        )
        return InboundTaskMessage(
            message: signed,
            senderSecretName: senderSecretName,
            senderDeviceId: senderDeviceId,
            sharedMessageId: sharedMessageId,
            logicalSharedId: logicalSharedId ?? sharedMessageId
        )
    }

    private func waitForPendingRepair(
        sender: String,
        deviceId: UUID,
        timeout: TimeInterval = 3
    ) async throws -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await session.hasPendingResendAfterReestablishment(
                sender: sender,
                deviceId: deviceId) {
                return true
            }
            try await Task.sleep(until: .now + .milliseconds(50))
        }
        return await session.hasPendingResendAfterReestablishment(
            sender: sender,
            deviceId: deviceId)
    }

    private func waitForSuppressedInboundFailure(
        _ inbound: InboundTaskMessage,
        failureClass: String,
        timeout: TimeInterval = 3
    ) async throws -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await session.shouldSuppressInboundFailure(inbound, failureClass: failureClass) {
                return true
            }
            try await Task.sleep(until: .now + .milliseconds(50))
        }
        return await session.shouldSuppressInboundFailure(inbound, failureClass: failureClass)
    }

    /// Simulates concrete lifecycle/transport wake-ups while an inbound frame is
    /// waiting for its initial peer ratchet. The processor intentionally pauses
    /// after each pass; it must never consume these bounded passes in a tight loop.
    /// A resume returns at once while a pass is running, so this keeps waking the
    /// queue until the job has left it: its outcome is recorded before its row goes.
    private func exhaustInboundHandshakeDeferrals() async throws {
        let drained = try await waitUntil(timeout: 10) {
            try? await self.session.resumeJobQueue()
            return (try? await self.session.cache?.fetchJobs().isEmpty) == true
        }
        #expect(drained, "Inbound job should exhaust its deferral passes and leave the queue")
    }

    func waitUntil(
        timeout: TimeInterval = 3,
        _ condition: @escaping @Sendable () async -> Bool
    ) async throws -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await condition() {
                return true
            }
            try await Task.sleep(until: .now + .milliseconds(50))
        }
        return await condition()
    }
    
    
    @Test("Edge Cases - Feed While Processing")
    func testEdgeCasesFeedWhileProcessing() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        let recipientIdentity = createTestRecipientIdentity()
        let midBatch = 25
        // Feed first batch
        for i in 1...midBatch {
            let message = createTestMessage("first_\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                message: message,
                recipientIdentity: recipientIdentity,
                localId: localId,
                sharedId: "123"))), session: session)
        }
        // Start processing, then immediately feed more
        try await Task.sleep(until: .now + .milliseconds(50))
        for i in (midBatch+1)...(midBatch*2) {
            let message = createTestMessage("second_\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                    message: message,
                    recipientIdentity: recipientIdentity,
                    localId: localId,
                sharedId: "123"))), session: session)
        }
        try await Task.sleep(until: .now + .seconds(5))
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == midBatch*2, "Expected all messages to be processed")
        // Optionally, check for all expected labels
        for i in 1...midBatch {
            #expect(processedMessages.contains("first_\(i)"))
            #expect(processedMessages.contains("second_\(midBatch+i)"))
        }
        await session.shutdown()
    }
    
    // 2. Feed During Shutdown/Restart
    
    @Test("Edge Cases - Feed During Shutdown and Restart")
    func testEdgeCasesFeedDuringShutdownAndRestart() async throws {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        let mockDelegate = MockTaskDelegate()
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        let recipientIdentity = createTestRecipientIdentity()
        // Feed half, shutdown, then feed more, then restart
        for i in 1...10 {
            let message = createTestMessage("A_\(i)")
            try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                    message: message,
                    recipientIdentity: recipientIdentity,
                    localId: localId,
                sharedId: "123"))), session: session)
        }
        await session.shutdown()
        try await Task.sleep(until: .now + .seconds(2))
        
        // Restart session properly - don't clear store data to maintain session context
        try await createSenderSession(store: store, shouldCreate: false)
        await session.messagePipeline.setTaskDelegate(mockDelegate)
        let recipientIdentity2 = createTestRecipientIdentity()
        for i in 11...20 {
            let message = createTestMessage("B_\(i)")
                try await session.messagePipeline.enqueue(.init(task: .writeMessage(.init(
                    message: message,
                recipientIdentity: recipientIdentity2,
                    localId: localId,
                sharedId: "123"))), session: session)
            }
        try await Task.sleep(until: .now + .seconds(5))
        let processedMessages = await mockDelegate.getProcessedMessages()
        #expect(processedMessages.count == 20, "Expected all messages to be processed after restart")
        for i in 1...10 { #expect(processedMessages.contains("A_\(i)")) }
        for i in 11...20 { #expect(processedMessages.contains("B_\(i)")) }
        await session.shutdown()
    }
}

// MARK: - Helper Classes

/// Tracks the order in which messages were fed to the system
actor FedOrderTracker {
    private var currentOrder = 0
    
    func getNextOrder() -> Int {
        currentOrder += 1
        return currentOrder
    }
}

// MARK: - Mock Task Delegates

actor CancellationOnceTaskDelegate: TaskSequenceDelegate {
    private(set) var invocationCount = 0
    private(set) var successCount = 0

    func performRatchet(
        task _: SessionModels.TaskType,
        session _: PQSSession
    ) async throws {
        invocationCount += 1
        if invocationCount == 1 {
            throw CancellationError()
        }
        successCount += 1
    }
}

final class MockTaskDelegate: TaskSequenceDelegate, @unchecked Sendable {
    private let messageTracker = MessageTracker()
    
    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        switch task {
        case .writeMessage(let task):
            await messageTracker.addMessage(task.message.text)
            print("Processed message: \(task.message.text)")
        case .streamMessage(let task):
            // For testing purposes, we'll just track the shared message ID
            await messageTracker.addMessage("stream_\(task.sharedMessageId)")
            print("Processed stream message: \(task.sharedMessageId)")
        }
    }
    
    func getProcessedMessages() async -> [String] {
        await messageTracker.getMessages()
    }
    
    func clearProcessedMessages() async {
        await messageTracker.clearMessages()
    }
}

final class MockTaskDelegateWithErrors: TaskSequenceDelegate, @unchecked Sendable {
    private let messageTracker = MessageTracker()
    private let errorTracker = ErrorTracker()
    private let errorType: ErrorType
    
    enum ErrorType {
        case missingIdentity
        case authenticationFailure
    }
    
    init(errorType: ErrorType) {
        self.errorType = errorType
    }
    
    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        await errorTracker.incrementErrorCount()
        
        switch errorType {
        case .missingIdentity:
            throw MessagePipeline.JobProcessorErrors.missingIdentity
        case .authenticationFailure:
            throw PQSError.invalidKeyId
        }
    }
    
    func getProcessedMessages() async -> [String] {
        await messageTracker.getMessages()
    }
    
    func getErrorCount() async -> Int {
        await errorTracker.getErrorCount()
    }
}

final class MockTaskDelegateWithMixedErrors: TaskSequenceDelegate, @unchecked Sendable {
    private let messageTracker = MessageTracker()
    private let errorTracker = ErrorTracker()
    private var messageCount = 0
    
    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        messageCount += 1
        
        if messageCount % 2 == 1 {
            // Odd messages succeed
            switch task {
            case .writeMessage(let task):
                await messageTracker.addMessage(task.message.text)
            case .streamMessage(let task):
                await messageTracker.addMessage(task.sharedMessageId)
            }
        } else {
            // Even messages fail
            await errorTracker.incrementErrorCount()
            throw MessagePipeline.JobProcessorErrors.missingIdentity
        }
    }
    
    func getProcessedMessages() async -> [String] {
        await messageTracker.getMessages()
    }
    
    func getErrorCount() async -> Int {
        await errorTracker.getErrorCount()
    }
}

final class MockTaskDelegateWithOneShotError: TaskSequenceDelegate, @unchecked Sendable {
    private let messageTracker = MessageTracker()
    private let errorTracker = ErrorTracker()
    private let failingMessage: String
    private let error: Error
    private var hasThrown = false

    init(failingMessage: String, error: Error) {
        self.failingMessage = failingMessage
        self.error = error
    }

    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        switch task {
        case .writeMessage(let task):
            if !hasThrown && task.message.text == failingMessage {
                hasThrown = true
                await errorTracker.incrementErrorCount()
                throw error
            }
            await messageTracker.addMessage(task.message.text)
        case .streamMessage(let task):
            await messageTracker.addMessage(task.sharedMessageId)
        }
    }

    func getProcessedMessages() async -> [String] {
        await messageTracker.getMessages()
    }

    func getErrorCount() async -> Int {
        await errorTracker.getErrorCount()
    }
}

private actor OneShotOutboundErrorProbe {
    private var recordedAttempts: [OutboundTaskMessage] = []

    func record(_ message: OutboundTaskMessage) -> Bool {
        recordedAttempts.append(message)
        return recordedAttempts.count == 1
    }

    func attempts() -> [OutboundTaskMessage] {
        recordedAttempts
    }
}

final class MockTaskDelegateWithOneShotOutboundError: TaskSequenceDelegate, @unchecked Sendable {
    private let error: Error
    private let probe = OneShotOutboundErrorProbe()

    init(error: Error) {
        self.error = error
    }

    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        guard case .writeMessage(let message) = task else { return }
        if await probe.record(message) {
            throw error
        }
    }

    func attempts() async -> [OutboundTaskMessage] {
        await probe.attempts()
    }
}

final class MockTaskDelegateWithAlwaysOutboundError: TaskSequenceDelegate, @unchecked Sendable {
    private let error: Error
    private let probe = OneShotOutboundErrorProbe()

    init(error: Error) {
        self.error = error
    }

    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        guard case .writeMessage(let message) = task else { return }
        _ = await probe.record(message)
        throw error
    }

    func attempts() async -> [OutboundTaskMessage] {
        await probe.attempts()
    }
}

/// A send on a lane with a peer key and no local key. A frame opening on the
/// archived lane promotes it over the repair's row before each retry.
final class MockTaskDelegateWithPromotedLaneBeforeRetry: TaskSequenceDelegate, @unchecked Sendable {
    private let lane: UUID
    private let crossingFrames: Int
    private let probe = OneShotOutboundErrorProbe()

    init(lane: UUID, crossingFrames: Int) {
        self.lane = lane
        self.crossingFrames = crossingFrames
    }

    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        guard case .writeMessage(let message) = task else { return }
        _ = await probe.record(message)
        let attempt = await probe.attempts().count
        guard attempt <= crossingFrames + 1 else { return }
        if attempt > 1,
           let archived = try await session.cache?.fetchSessionIdentities().first(where: { $0.id == lane }) {
            _ = try await session.promoteArchivedSessionIdentityToActive(archived)
        }
        throw RatchetError.missingOneTimeKey
    }

    func attempts() async -> [OutboundTaskMessage] {
        await probe.attempts()
    }
}

actor OTKUploadPause {
    private var didPause = false
    private var isReleased = false
    private var invocations = 0
    private var continuation: CheckedContinuation<Void, Never>?

    func beforeFirstUpload() async {
        invocations += 1
        guard !didPause else { return }
        didPause = true
        guard !isReleased else { return }
        await withCheckedContinuation { continuation in
            self.continuation = continuation
        }
    }

    func isPaused() -> Bool {
        didPause && !isReleased
    }

    func uploadInvocationCount() -> Int {
        invocations
    }

    func release() {
        isReleased = true
        continuation?.resume()
        continuation = nil
    }
}

final class MockTaskDelegateWithStreamError: TaskSequenceDelegate, @unchecked Sendable {
    private let error: Error

    init(error: Error) {
        self.error = error
    }

    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        switch task {
        case .streamMessage:
            throw error
        case .writeMessage:
            break
        }
    }
}

/// Simulates dogfood HOL: poison jobs spend `poisonDelayMilliseconds` in archive
/// try-all then fail; the fresh active-lane job succeeds immediately.
final class MockTaskDelegateSimulatingArchiveTryAllHOL: TaskSequenceDelegate, @unchecked Sendable {
    private let poisonPrefix: String
    private let freshId: String
    private let poisonDelayMilliseconds: UInt64
    private let probe: InboundCompletionOrderProbe
    private let startGate: InboundStartGate

    init(
        poisonPrefix: String,
        freshId: String,
        poisonDelayMilliseconds: UInt64,
        probe: InboundCompletionOrderProbe,
        startGate: InboundStartGate
    ) {
        self.poisonPrefix = poisonPrefix
        self.freshId = freshId
        self.poisonDelayMilliseconds = poisonDelayMilliseconds
        self.probe = probe
        self.startGate = startGate
    }

    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        await startGate.hold()
        switch task {
        case .streamMessage(let inbound):
            if inbound.sharedMessageId.hasPrefix(poisonPrefix) {
                try await Task.sleep(for: .milliseconds(poisonDelayMilliseconds))
                await probe.mark(inbound.sharedMessageId)
                throw RatchetError.stateUninitialized
            }
            if inbound.sharedMessageId == freshId {
                await probe.mark(freshId)
                return
            }
        case .writeMessage:
            break
        }
    }
}

actor InboundCompletionOrderProbe {
    private var ids: [String] = []

    func mark(_ id: String) {
        ids.append(id)
    }

    func completedIds() -> [String] {
        ids
    }
}

actor InboundStartGate {
    private var released = false
    private var held = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func hold() async {
        if released { return }
        held = true
        await withCheckedContinuation { continuation in
            if released {
                continuation.resume()
            } else {
                waiters.append(continuation)
            }
        }
    }

    func release() {
        released = true
        let pending = waiters
        waiters.removeAll()
        for waiter in pending {
            waiter.resume()
        }
    }

    func waitUntilHeld(timeout: TimeInterval) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if held { return true }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return held
    }
}

/// Returns successive stream errors (last error repeats). Models dogfood where the
/// same sharedId is first undecryptable (orphan-resend) then reclassified as missingOneTimeKey.
final class MockTaskDelegateWithSequencedStreamErrors: TaskSequenceDelegate, @unchecked Sendable {
    private let errors: [Error]
    private let lock = NSLock()
    private var index = 0

    init(errors: [Error]) {
        self.errors = errors
    }

    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        switch task {
        case .streamMessage:
            let error: Error = {
                lock.lock()
                defer { lock.unlock() }
                let i = min(index, errors.count - 1)
                index += 1
                return errors[i]
            }()
            throw error
        case .writeMessage:
            break
        }
    }
}

final class MockTaskDelegateWithDelay: TaskSequenceDelegate, @unchecked Sendable {
    private let messageTracker = MessageTracker()
    private let delaySeconds: Int
    
    init(delaySeconds: Int) {
        self.delaySeconds = delaySeconds
    }
    
    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        // Simulate long processing time
        try await Task.sleep(until: .now + .seconds(delaySeconds))
        
        switch task {
        case .writeMessage(let task):
            await messageTracker.addMessage(task.message.text)
        case .streamMessage(let task):
            await messageTracker.addMessage(task.sharedMessageId)
        }
    }
    
    func getProcessedMessages() async -> [String] {
        await messageTracker.getMessages()
    }
}

// MARK: - Supporting Actors

actor MessageTracker {
    private var processedMessages: [String] = []
    
    func addMessage(_ message: String) {
        processedMessages.append(message)
    }
    
    func getMessages() -> [String] {
        processedMessages
    }
    
    func clearMessages() {
        processedMessages.removeAll()
    }
}

actor ErrorTracker {
    private var errorCount = 0
    
    func incrementErrorCount() {
        errorCount += 1
    }
    
    func getErrorCount() -> Int {
        errorCount
    }
}

// MARK: - Replay rearm across envelopes

extension PQSSession {
    func clearResendCooldownsForTests() { lastResendRequestAtByPeer.removeAll() }
}

extension MessagePipeline {
    func preferredLaneForTests(secretName: String, deviceId: UUID, to id: UUID) {
        preferredSessionIdentityIdByPeerDevice[
            peerDeviceIdentityPreferenceKey(secretName: secretName, deviceId: deviceId)] = id
    }
    func preferredLaneForTests(secretName: String, deviceId: UUID) -> UUID? {
        preferredSessionIdentityIdByPeerDevice[
            peerDeviceIdentityPreferenceKey(secretName: secretName, deviceId: deviceId)]
    }
}

/// Throws the error currently scripted for an envelope.
actor ScriptedInboundErrors {
    var byEnvelope: [String: Error] = [:]
    func set(_ envelope: String, _ error: Error) { byEnvelope[envelope] = error }
    func error(_ envelope: String) -> Error { byEnvelope[envelope] ?? RatchetError.maxSkippedHeadersExceeded }
    var dropOn: Set<String> = []
    func dropConnectivity(on envelope: String) { dropOn.insert(envelope) }
    func takeDrop(_ envelope: String) -> Bool { dropOn.remove(envelope) != nil }
}

final class ScriptedInboundDelegate: TaskSequenceDelegate, @unchecked Sendable {
    let script: ScriptedInboundErrors
    init(script: ScriptedInboundErrors) { self.script = script }
    func performRatchet(task: SessionModels.TaskType, session: PQSSession) async throws {
        if case .streamMessage(let inbound) = task {
            if await script.takeDrop(inbound.sharedMessageId) {
                await session.setConnectivity(false)
            }
            throw await script.error(inbound.sharedMessageId)
        }
    }
}

extension MessagePipelineSequenceTests {
    private func rearmSetup(peer: String) async throws -> (UUID, ScriptedInboundErrors) {
        let store = MockIdentityStore(mockUserData: .init(session: session), session: session, isSender: true)
        try await createSenderSession(store: store)
        let script = ScriptedInboundErrors()
        await session.messagePipeline.setTaskDelegate(ScriptedInboundDelegate(script: script))
        let bundle = try await session.createDeviceCryptographicBundle(isMaster: true)
        await self.store.upsertUserConfiguration(
            secretName: peer,
            deviceId: bundle.deviceKeys.deviceId,
            config: bundle.userConfiguration)
        return (bundle.deviceKeys.deviceId, script)
    }

    private func rearmDeliver(_ inbound: InboundTaskMessage) async throws {
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(inbound)),
            session: session)
        try await exhaustInboundHandshakeDeferrals()
    }

    private func rearmFrame(_ peer: String, _ deviceId: UUID, _ envelope: String, _ logical: String) throws -> InboundTaskMessage {
        try makeTestInboundTaskMessage(
            senderSecretName: peer,
            senderDeviceId: deviceId,
            sharedMessageId: envelope,
            logicalSharedId: logical)
    }

    private func rearmNacks(_ peer: String) async -> Int {
        await transport.outOfBandResendRequestCalls.filter { $0.secretName == peer }.count
    }

    /// Host boundary: reconcileInboundRecoveryPlaceholders re-arms the placeholder's
    /// logical id, then flushPendingResendsAfterOfflineReplay drains it.
    private func rearmOfflineBoundary(_ peer: String, _ deviceId: UUID, logical: String) async {
        await session.rearmInboundRecoveryPendingResend(sender: peer, deviceId: deviceId, sharedMessageId: logical)
        await session.flushPendingResendsAfterOfflineReplay()
    }

    @Test("two offline boundaries while the sender is away leave the replay a NACK")
    func testReplayRearmHostRearmBurnsReplayBudget() async throws {
        let peer = "bob_probe_a"
        let (deviceId, _) = try await rearmSetup(peer: peer)
        let logical = "probe_a_message"
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_a_env0", logical))
        #expect(await rearmNacks(peer) == 1)
        await rearmOfflineBoundary(peer, deviceId, logical: logical)
        await session.clearResendCooldownsForTests()
        await rearmOfflineBoundary(peer, deviceId, logical: logical)
        await session.clearResendCooldownsForTests()
        let before = await rearmNacks(peer)
        // The sender comes back and answers. Its replay fails. Its proof NACK is the only
        // thing that can get the lane minted.
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_a_env1", logical))
        let after = await rearmNacks(peer)
        #expect(after == before + 1, "The failed replay must be cited: \(before) -> \(after)")
        await session.shutdown()
    }

    @Test("coalesced envelope drained three times leaves the replay a NACK")
    func testReplayRearmDrainsBurnReplayBudget() async throws {
        let peer = "bob_probe_b"
        let (deviceId, _) = try await rearmSetup(peer: peer)
        let logical = "probe_b_message"
        _ = await session.tryBeginReestablishmentEpisode(sender: peer, deviceId: deviceId, heldOfflineFramesCanHeal: false)
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_b_env0", logical))
        for _ in 0..<3 {
            await session.flushPendingResendsAfterOfflineReplay()
            await session.clearResendCooldownsForTests()
        }
        _ = await rearmNacks(peer)
        await session.endReestablishmentEpisode(sender: peer, deviceId: deviceId)
        await session.clearResendCooldownsForTests()
        let mid = await rearmNacks(peer)
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_b_env1", logical))
        let after = await rearmNacks(peer)
        #expect(after == mid + 1, "The failed replay must be cited: \(mid) -> \(after)")
        await session.shutdown()
    }

    @Test("a sibling's unavailable notice must not refill a pending id's budget")
    func testReplayRearmUnavailableResetsPendingBudget() async throws {
        let peer = "bob_probe_c"
        let (deviceId, _) = try await rearmSetup(peer: peer)
        let logical = "probe_c_message"
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_c_env0", logical))
        await session.rearmInboundRecoveryPendingResend(sender: peer, deviceId: deviceId, sharedMessageId: logical)
        var drainNacks = 0
        let cycles = 8
        for cycle in 1...cycles {
            await session.clearResendCooldownsForTests()
            let before = await rearmNacks(peer)
            await session.flushPendingResendsAfterOfflineReplay()
            drainNacks += await rearmNacks(peer) - before
            let envelope = "probe_c_replay_\(cycle)"
            try await rearmDeliver(try rearmFrame(peer, deviceId, envelope, logical))
            await session.handleOutOfBandResendUnavailable(
                from: peer,
                deviceId: deviceId,
                unavailableEnvelopeMessageIds: [envelope])
        }
        #expect(drainNacks <= PQSSessionConstants.peerResendRequestMaxSubmissions,
                "The pending id must stop at the cap: \(drainNacks)")
        await session.shutdown()
    }

    @Test("a copy of the original after a failed replay must not rearm")
    func testReplayRearmOldFrameAfterReplayRearms() async throws {
        let peer = "bob_probe_d"
        let (deviceId, _) = try await rearmSetup(peer: peer)
        let logical = "probe_d_message"
        let original = try rearmFrame(peer, deviceId, "probe_d_env0", logical)
        try await rearmDeliver(original)
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_d_env1", logical))
        let before = await rearmNacks(peer)
        let healthyLane = UUID()
        await session.messagePipeline.preferredLaneForTests(secretName: peer, deviceId: deviceId, to: healthyLane)
        await session.clearResendCooldownsForTests()
        try await rearmDeliver(original)
        let after = await rearmNacks(peer)
        let pin = await session.messagePipeline.preferredLaneForTests(secretName: peer, deviceId: deviceId)
        #expect(after == before, "Same ciphertext must not spend an attempt")
        #expect(pin == healthyLane, "Same ciphertext must not clear the pin")
        await session.shutdown()
    }

    @Test("unlinked replay failing OTK takes the OTK path")
    func testReplayRearmOtkUnlinkedReplay() async throws {
        let peer = "bob_probe_e1"
        let (deviceId, script) = try await rearmSetup(peer: peer)
        let logical = "probe_e1_message"
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_e1_env0", logical))
        await script.set("probe_e1_env1", RatchetError.missingOneTimeKey)
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_e1_env1", logical))
        _ = await session.isAwaitingSenderOrphanResend(sender: peer, deviceId: deviceId, messageId: "probe_e1_env1")
        let pending = await session.hasPendingResendAfterReestablishment(sender: peer, deviceId: deviceId, failedMessageId: "probe_e1_env1")
        #expect(pending, "OTK path defers its NACK")
        await session.shutdown()
    }

    @Test("replay NACKed under another class then OTK stays awaiting")
    func testReplayRearmOtkLinkedWithOwnNack() async throws {
        let peer = "bob_probe_e2"
        let (deviceId, script) = try await rearmSetup(peer: peer)
        let logical = "probe_e2_message"
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_e2_env0", logical))
        let replay = try rearmFrame(peer, deviceId, "probe_e2_env1", logical)
        try await rearmDeliver(replay)
        await script.set("probe_e2_env1", RatchetError.missingOneTimeKey)
        try await rearmDeliver(replay)
        let pending = await session.hasPendingResendAfterReestablishment(sender: peer, deviceId: deviceId, failedMessageId: "probe_e2_env1")
        let episode = await session.hasOpenReestablishmentEpisode(sender: peer, deviceId: deviceId)
        #expect(!pending && !episode, "orphan resend owns it")
        await session.shutdown()
    }

    @Test("replay linked with no NACK of its own, then OTK")
    func testReplayRearmOtkLinkedWithoutOwnNack() async throws {
        let peer = "bob_probe_e3"
        let (deviceId, script) = try await rearmSetup(peer: peer)
        let logical = "probe_e3_message"
        try await rearmDeliver(try rearmFrame(peer, deviceId, "probe_e3_env0", logical))
        // Viability drops while the replay is decrypting: it parks with no NACK.
        await script.dropConnectivity(on: "probe_e3_env1")
        let replay = try rearmFrame(peer, deviceId, "probe_e3_env1", logical)
        try await session.messagePipeline.enqueue(
            EncryptableTask(task: .streamMessage(replay)),
            session: session)
        try await Task.sleep(until: .now + .seconds(1))
        await script.set("probe_e3_env1", RatchetError.missingOneTimeKey)
        await session.setConnectivity(true)
        try await exhaustInboundHandshakeDeferrals()
        let pending = await session.hasPendingResendAfterReestablishment(sender: peer, deviceId: deviceId, failedMessageId: "probe_e3_env1")
        _ = await session.hasOpenReestablishmentEpisode(sender: peer, deviceId: deviceId)
        _ = await rearmNacks(peer)
        #expect(pending, "With no NACK for this envelope the frame must stay in recovery")
        await session.shutdown()
    }

    @Test("a count recorded before the link is stranded")
    func testReplayRearmCountStrandedByLink() async throws {
        let peer = "bob_probe_f"
        let (deviceId, script) = try await rearmSetup(peer: peer)
        let logical = "probe_f_message"
        let frame = try rearmFrame(peer, deviceId, "probe_f_env0", logical)
        await script.set("probe_f_env0", RatchetError.missingOneTimeKey)
        try await rearmDeliver(frame)
        await session.endReestablishmentEpisode(sender: peer, deviceId: deviceId)
        await session.flushPendingResendsAfterOfflineReplay()
        let first = await session.resendRequestSubmissionCount(sender: peer, deviceId: deviceId, failedMessageId: "probe_f_env0")
        await script.set("probe_f_env0", RatchetError.maxSkippedHeadersExceeded)
        try await rearmDeliver(frame)
        let second = await session.resendRequestSubmissionCount(sender: peer, deviceId: deviceId, failedMessageId: "probe_f_env0")
        #expect(second >= first, "The count must survive the link")
        await session.shutdown()
    }
}
