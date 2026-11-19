//
//  MessagePipeline.swift
//  post-quantum-solace
//
//  Created by Cole M on 2025-04-08.
//
//  Copyright (c) 2025 NeedleTails Organization.
//
//  This project is licensed under the AGPL-3.0 License.
//
//  See the LICENSE file for more information.
//
//  This file is part of the Post-Quantum Solace SDK, which provides
//  post-quantum cryptographic session management capabilities.

import DoubleRatchetKit
import Foundation
import NeedleTailAsyncSequence
import SessionEvents
import SessionModels
import Crypto
import BinaryCodable
import AsyncAlgorithms
import NeedleTailLogger

enum DeviceTargetedIdentityFilter {
    static func select(
        _ identities: [SessionIdentity],
        targetDeviceId: UUID?,
        symmetricKey: SymmetricKey
    ) async -> [SessionIdentity] {
        guard let targetDeviceId else { return identities }
        return await identities.asyncFilter {
            await $0.props(symmetricKey: symmetricKey)?.deviceId == targetDeviceId
        }
    }
}

/// `MessagePipeline` manages the asynchronous execution of encryption and decryption tasks
/// using Double Ratchet and other cryptographic mechanisms. It handles inbound and outbound
/// messaging for sessions, including persistence, identity resolution, and communication state.
///
/// This actor uses custom executors to ensure cryptographic operations are performed serially
/// on dedicated queues, preventing timing attacks and maintaining security properties.
///
/// ## Key Features
/// - **Actor Isolation**: Uses Swift's actor model for thread-safe access to mutable state
/// - **Custom Executors**: Dedicated serial queues for cryptographic and key transport operations
/// - **Double Ratchet**: Implements secure messaging with post-quantum cryptography
/// - **Message Persistence**: Optional local storage of encrypted messages
/// - **Identity Management**: Automatic resolution and refresh of session identities
/// - **Job Queue**: Asynchronous task processing with proper sequencing
///
/// ## Concurrency Model
/// - All actor methods run on the actor's serial executor by default
/// - Cryptographic operations use `cryptoExecutor` (serial queue)
/// - Key transport operations use `keyTransportExecutor` (separate serial queue)
/// - External code can access async capabilities via `unownedExecutor`
///
/// ## Usage
/// ```swift
/// let processor = MessagePipeline(logger: customLogger)
/// try await processor.outboundTask(message, cache: cache, symmetricKey: key, ...)
/// ```
///
/// ## Security Considerations
/// - Cryptographic operations are performed on dedicated serial queues to prevent timing attacks
/// - Sensitive data is never logged or exposed in error messages
/// - Keys are managed securely and never persisted in plain text
/// - Message ordering is preserved to maintain cryptographic properties
/// - Actor isolation prevents concurrent access to mutable state
actor MessagePipeline {
    // MARK: - Properties

    /// Executor for running cryptographic tasks on a serial queue.
    /// Used for message encryption/decryption and ratchet operations.
    /// All cryptographic work is serialized to prevent timing attacks.
    private let cryptoExecutor = CryptoExecutor(
        queue: DispatchQueue(label: "com.needletails.crypto-executor-queue"),
        shouldExecuteAsTask: false
    )

    /// Executor for key transport operations on a separate serial queue.
    /// Used for key exchange, rotation, and deletion operations.
    /// Separated from message processing to prevent blocking.
    let keyTransportExecutor = CryptoExecutor(
        queue: DispatchQueue(label: "com.needletails.key-transport-executor-queue"),
        shouldExecuteAsTask: false
    )

    /// In-flight one-time-key replacement uploads, keyed so each task retires only
    /// itself on completion. Consumptions burst (several ratchet handshakes in one
    /// second), and the tasks finish out of order; a FIFO pop here cancelled an
    /// older sibling's PUT mid-flight and lost its replacement key.
    var updateKeyTasks: [UUID: Task<Void, Never>] = [:]

    /// The serial executor exposed to allow `Sendable` access to async work.
    /// External code can use this to schedule work on the cryptographic executor
    /// while maintaining actor isolation for the processor's state.
    nonisolated var unownedExecutor: UnownedSerialExecutor {
        cryptoExecutor.asUnownedSerialExecutor()
    }

    /// The currently active session.
    /// This is set by the session manager and contains the current cryptographic context.
    var session: PQSSession?

    /// The owning session's audit sink, bound at construction so lines written
    /// before the first ratchet call sets ``session`` still reach the audit files.
    let auditSink: any PQSAuditSink

    func audit(
        _ channel: PQSAuditLog.Channel,
        _ message: @autoclosure () -> String,
        level: Level = .warning
    ) {
        auditSink.log(channel, message(), level: level)
    }

    /// Handles cryptographic operations (e.g. encryption/decryption).
    /// Provides a unified interface for all cryptographic primitives used by the processor.
    let crypto = NeedleTailCrypto()

    /// Logger for debugging, telemetry, and audit trails.
    /// All sensitive data is filtered before logging to prevent information leakage.
    var logger: NeedleTailLogger

    /// Consumer that asynchronously receives and handles jobs for processing.
    /// Manages the job queue with proper sequencing and error handling.
    let jobConsumer: NeedleTailAsyncConsumer<JobModel>

    /// Manages the Double Ratchet state for secure messaging.
    /// Handles key derivation, message encryption/decryption, and ratchet advancement.
    let ratchetManager: MessageRatchet

    /// Internal message sequence tracker for job ordering.
    /// Ensures that jobs are processed in the correct order to maintain cryptographic properties.
    var sequenceId = 0

    /// Indicates if the processor is actively running jobs.
    /// Used to prevent multiple concurrent job processing loops.
    var isRunning = false

    /// A prepared frame failed at the transport boundary and must remain parked
    /// until a concrete registration/writer-ready event calls `loadTasks`.
    /// This prevents the processing-loop tail from immediately retrying without
    /// any state transition.
    var isPausedUntilTransportReady = false

    /// Explicit resumes so far (`loadTasks(..., session:)`), and the count when the job in
    /// hand started. A resume that arrives while a job runs finds the loop busy and starts
    /// nothing; if that job is a send that then fails, the pause it would set waits for a
    /// resume that has already happened, so the loop restarts once instead.
    var transportResumeCount = 0
    var transportResumeCountAtJobStart = 0
    var restartAfterMissedResume = false

    /// Event-driven shutdown waiters resumed when the active processing loop exits.
    var processingIdleWaiters: [CheckedContinuation<Void, Never>] = []

    /// Delayed (not-yet-due) jobs that were skipped ahead of once in the current
    /// processing pass so ready work behind them is not head-of-line blocked.
    /// When a job id is already recorded here and is popped again while still
    /// not due, the queue has cycled back to it and the loop waits it out
    /// instead of busy-spinning. Cleared as jobs become due or the loop restarts.
    var deferredDelayedJobIds: Set<UUID> = []

    /// Serialization for bulk job reloads (`loadFromCache`). Reconnect can trigger
    /// the reload from more than one place (host `resumeJobQueue`, the
    /// viability-transition auto-drain, the processing loop's refill); overlapping
    /// bulk reloads could enqueue the same persisted job twice, and duplicate
    /// enqueues send duplicate frames. Later reloads wait rather than skip so a
    /// caller's drain request is never silently dropped if the active reload throws.
    var isBulkReloadingJobs = false
    var bulkReloadWaiters: [CheckedContinuation<Void, Never>] = []

    /// Jobs currently executing in the processing loop. A job's cache row is only
    /// deleted after it completes, so a bulk reload racing an executing job would
    /// otherwise re-enqueue (and re-send) it from cache during that window.
    var inFlightJobIds: Set<UUID> = []

    /// One lane use at a time (`beginRatchetLaneUse`): from the call that loads a lane
    /// into the ratchet manager (`initiateSession`, `respondToSession`) to the last call
    /// that reads that snapshot (`encrypt`, `decrypt`). `discardCachedLanes` takes the
    /// same turn, so a lane is never evicted between its load and its use. Evicted
    /// there, the use throws `missingConfiguration` and the job loop deletes the job:
    /// the frame is never sent, or the received one is dropped.
    var isUsingRatchetLane = false
    var ratchetLaneUseWaiters: [CheckedContinuation<Void, Never>] = []

    /// Archive-fallback pending tokens (`ArchivedInboundFallbackToken.storageKey`), each
    /// with the active-first verdicts its pass needs. A relaunch re-runs active-first.
    var archivedInboundFallbackPasses: [String: [InboundAttemptFailure]] = [:]

    /// Completed archive-pass tokens. Blocks same-token re-defer storms.
    var archivedInboundFallbackExhausted: Set<String> = []

    /// Maps exhausted token → peer episode key (`secretName|deviceId`).
    var archivedInboundFallbackExhaustedPeerKey: [String: String] = [:]

    /// Negative decrypt cache: `(lane id, frame fingerprint)` → failure, gated on
    /// the lane's row bytes. A redelivered copy of the same ciphertext skips
    /// lanes that already rejected it under unchanged ratchet state.
    var inboundNegativeDecryptCache = InboundNegativeDecryptCache(
        maxEntries: PQSSessionConstants.recoveryTrackingMaxEntries)

#if DEBUG
    /// Per-frame lane-selection accounting, newest last (test seam; bounded).
    var inboundLaneSelectionStatsLog: [InboundLaneSelectionStats] = []
#endif

    /// Delegate responsible for transport-level session communication.
    /// Handles the actual sending and receiving of encrypted messages over the network.
    var delegate: (any PQSNetworkHost)?
    
    var taskDelegate: TaskSequenceDelegate?

    /// Last time we sent a peer `refreshOneTimeKeys` control message for a given peer secret name.
    /// Used to debounce control-plane churn during reconnect bursts.
    var lastPeerRefreshRequestAt: [String: Date] = [:]

    /// Ephemerals of lanes that have not started, until the lane's ratchet state holds one.
    var handshakeEphemeralByLane: [UUID: X25519PrivateKey] = [:]

    /// The active identity row that most recently decrypted traffic for a concrete peer device.
    /// Legacy persistence races can leave more than one active row for the same device; retaining
    /// the cryptographically proven row prevents alternating between divergent ratchet states.
    var preferredSessionIdentityIdByPeerDevice: [String: UUID] = [:]

    /// Peer-device episodes that already submitted one surgical resend-control lane.
    /// Try-all failure is real evidence that recovery control must not ride the selected
    /// active, but minting once per failed sharedId recreated blank/archive storms. This
    /// reservation is cleared only by a successful inbound decrypt (or process restart);
    /// failed orphan replay may explicitly earn one bounded remint.
    var surgicalControlEscapeAttemptedPeerDevices: Set<String> = []

    /// Live surgical control `SessionIdentity.id` owned by the current peer-device NACK
    /// episode. Later same-episode NACKs reuse this row instead of minting per sharedId.
    /// Cleared with ``surgicalControlEscapeAttemptedPeerDevices`` after successful inbound
    /// decrypt; explicit prove-fail rearm (`forceFreshInitiating`) replaces it once.
    /// Recovery-control ownership only — not orphan-resend ownership.
    var surgicalControlSessionIdentityIdByPeerDevice: [String: UUID] = [:]

    /// Monotonic process-local generation for each peer-device NACK episode.
    /// Successful inbound decrypt advances the generation so a surgical mint that
    /// was already suspended on `PQSSession` cannot re-own the converged episode.
    var surgicalControlEpisodeGenerationByPeerDevice: [String: UInt64] = [:]

    struct SurgicalControlEpisodeMintCompletion {
        let episodeGeneration: UInt64
        let result: Result<UUID, Error>
    }

    /// Peer-devices currently awaiting ``resetSessionIdentityForFreshSession`` for a
    /// surgical control mint. Prevents actor-reentrant concurrent resolvers from each
    /// minting a blank while the first mint is suspended on `PQSSession`.
    var surgicalControlEpisodeMintInFlight: Set<String> = []

    /// Waiters parked until an in-flight surgical control mint finishes for a peer-device.
    var surgicalControlEpisodeMintWaiters: [
        String: [CheckedContinuation<SurgicalControlEpisodeMintCompletion, Never>]
    ] = [:]

    /// Minimum interval between peer refresh control messages for the same peer.
    /// Keeps recovery behavior while reducing startup storms that can race with live traffic.
    let peerRefreshRequestCooldown: TimeInterval = 15

    /// Recovery-critical control messages and a locally proven outbound OTK invariant
    /// failure may need one retry even when a recent outbound reconciliation already
    /// set the peer cooldown. Keyed by outbound shared id so the bypass is bounded.
    var outboundRepairBypassAtBySharedId: [String: Date] = [:]
    let outboundRepairBypassTTL: TimeInterval = 60 * 10

    struct PendingOutboundTransport: Sendable {
        let message: SignedRatchetMessage
        let metadata: SignedRatchetMessageMetadata
        let sessionIdentityId: UUID
        let x25519OneTimeKeyId: String?
        let mlKEMOneTimeKeyId: String
        var createdAt: Date
    }

    /// Recent non-persistent SDK control payloads, keyed by shared id.
    /// Persisted user messages are replayed from the app store; this covers the
    /// Session recovery controls that intentionally do not create UI rows.
    var recentOutboundReplayStore = RecentOutboundReplayStore<CryptoMessage>(
        ttl: 60 * 10,
        limit: 256,
        maxReplays: 5)

    /// Signed ratchet frames whose encryption succeeded but whose transport send has not.
    /// Retrying these frames avoids advancing the outbound ratchet a second time for the same
    /// logical message, which is especially important for first messages in a session.
    var pendingOutboundTransportBySharedId: [String: PendingOutboundTransport] = [:]
    let pendingOutboundTransportTTL: TimeInterval = 60 * 10
    let pendingOutboundTransportLimit = 256

    /// A durable outbound envelope that has reached the local transport but has
    /// not yet been accepted by the server.
    struct UnackedOutboundEnvelope: Sendable {
        var pending: PendingOutboundTransport
        let localId: UUID
        let sharedId: String
        /// When false, `localId` is not a message-store row (control / ephemeral traffic).
        let isPersistedOutbound: Bool
        var connectionEpoch: UInt64
        var resendAttempts: Int
        /// True after a registration replayed this envelope following a silent
        /// accept window. The next exhausted budget fails the bubble.
        var readSideRecycleConsumed: Bool = false
    }

    var unackedServerAcceptByEnvelopeId: [String: UnackedOutboundEnvelope] = [:]
    var unackedServerAcceptDeadlineTasks: [String: Task<Void, Never>] = [:]
    var messagingConnectionEpoch: UInt64 = 0
    let unackedServerAcceptTTL: TimeInterval = 60 * 10
    let unackedServerAcceptLimit = 256
    /// Overridable internally so tests can exercise the deadline without waiting ten seconds.
    var serverAcceptAckDeadlineNanosecondsOverride: UInt64?
    let serverAcceptAckDeadlineNanoseconds: UInt64 = 10_000_000_000
    let maxServerAcceptResendAttempts = 5
    /// See `withExclusiveDeliveryStateWrite`.
    var deliveryStateWriteInProgress = false
    var deliveryStateWriteWaiters: [CheckedContinuation<Void, Never>] = []

    /// Jobs currently entering the ratchet, keyed by their logical shared id.
    var processingOutboundJobBySharedId: [String: JobModel] = [:]
    /// Outbound identities whose DRK delegate persistence is deferred until the
    /// prepared job can be committed in the same store transaction.
    var atomicOutboundPreparationIdentityIds = Set<UUID>()

    /// Last successfully transported orphan-resend ciphertext per
    /// `(requesterDeviceId|sharedId)`. Used when MessageRecord already names the
    /// recovery SessionID so rearmNack retransports instead of reminting (dogfood C3).
    var orphanResendTransportByServiceKey: [String: PendingOutboundTransport] = [:]
    /// Retransports completed for a settled orphan MessageRecord (serviceKey).
    /// First rearm → retransport; after ≥1, peer NACK may trigger one escape remint.
    var orphanResendRetransportCountByServiceKey: [String: Int] = [:]
    /// Escape-hatch remints after retransport prove-fail (capped by policy, default 1).
    var orphanResendRemintsAfterProveFailByServiceKey: [String: Int] = [:]
    let orphanResendTransportTTL: TimeInterval = 60 * 30
    let orphanResendTransportLimit = 256

    /// Rate-limit repeated outbound transport-retry warnings (esp. non-viable reconnect storms).
    var lastOutboundTransportRetryLogAt: Date = .distantPast
    var lastOutboundTransportRetryLogMessage: String = ""
    var suppressedOutboundTransportRetryLogCount: Int = 0
    let outboundTransportRetryLogCooldown: TimeInterval = 5

    /// Replay jobs queued to service a peer's resend request, keyed by shared id.
    /// A resend replay that dies before transport is invisible to the requester (it
    /// just never receives the frame), so every terminal outcome of these jobs is
    /// audited: transported, or dropped with the reason that killed the job.
    ///
    /// `servicedFromPersistedStore` delays the responder servicing cooldown until
    /// transport hand-off — arming it at queue time let dropped replays silence the
    /// next request via coalesce-with-no-reply.
    struct PendingResendReplay: Sendable {
        let requesterName: String
        let requesterDeviceId: UUID
        let servicedFromPersistedStore: Bool
        let queuedAt: Date
    }

    var pendingResendReplayBySharedId: [String: PendingResendReplay] = [:]
    let pendingResendReplayTTL: TimeInterval = 60 * 10
    let pendingResendReplayLimit = 256
    
    /// Represents a stashed inbound task for later processing.
    ///
    /// This struct is used to temporarily store inbound messages that cannot be processed
    /// immediately, typically due to missing cryptographic context or identity information.
    /// The tasks are processed later when the required context becomes available.
    ///
    /// - Note: This struct is `Sendable` and `Hashable` for safe use in concurrent collections.
    /// - Warning: Stashed tasks should be processed promptly to avoid memory accumulation.
    struct StashedTask: Hashable, Sendable {
        /// Unique identifier for the stashed task.
        /// Used for deduplication and task tracking.
        let id = UUID()

        /// The inbound task message to be processed.
        /// Contains the encrypted message and metadata needed for decryption.
        let task: InboundTaskMessage

        /// Equality comparison based on task ID.
        /// - Parameters:
        ///   - lhs: Left-hand side of the comparison
        ///   - rhs: Right-hand side of the comparison
        /// - Returns: `true` if the tasks have the same ID, `false` otherwise
        static func == (lhs: MessagePipeline.StashedTask, rhs: MessagePipeline.StashedTask) -> Bool {
            lhs.id == rhs.id
        }

        /// Generates a hash value for the task.
        /// - Parameter hasher: The hasher to use for generating the hash value
        func hash(into hasher: inout Hasher) {
            hasher.combine(id)
        }
    }

    // MARK: - Initialization

    /// Creates a new task processor with optional logger injection.
    ///
    /// The processor is initialized with custom executors and a job queue
    /// ready to handle message processing tasks. The ratchet manager and job consumer
    /// are configured to use the cryptographic executor for serialized operations.
    ///
    /// - Parameters:
    ///   - logger: Custom logger instance, defaults to a basic logger.
    ///     The logger is used for debugging, telemetry, and audit trails.
    ///   - auditSink: The owning session's audit sink. Defaults to a new file-backed sink.
    /// - Note: The processor is not ready for use until a session is set and the delegate is configured.
    init(
        logger: NeedleTailLogger = NeedleTailLogger(),
        ratchetConfiguration: RatchetConfiguration? = nil,
        auditSink: any PQSAuditSink = FilePQSAuditSink()
    ) {
        self.logger = logger
        self.auditSink = auditSink
        ratchetManager = MessageRatchet(
            executor: cryptoExecutor,
            logger: logger,
            ratchetConfiguration: ratchetConfiguration)
        jobConsumer = NeedleTailAsyncConsumer<JobModel>(logger: logger, executor: cryptoExecutor)
    }

    /// Sets the session transport delegate.
    ///
    /// The transport delegate is responsible for handling the actual network communication
    /// of encrypted messages. This must be set before the processor can send or receive messages.
    ///
    /// - Parameter delegate: An object conforming to `PQSNetworkHost` for handling transport-level communication.
    ///   Pass `nil` to remove the current delegate.
    func setDelegate(_ delegate: (any PQSNetworkHost)?) {
        self.delegate = delegate
    }
    
    func setTaskDelegate(_ delegate: TaskSequenceDelegate) {
        self.taskDelegate = delegate
    }
    
    func setLogLevel(_ level: Level) async {
        logger.setLogLevel(level)
        await ratchetManager.setLogLevel(level)
    }


    // MARK: - Outbound Messaging

    /// Handles outbound message encryption and task dispatch.
    ///
    /// This function performs the complete outbound message processing pipeline:
    /// 1. Resolves the appropriate session identities for the recipients
    /// 2. Filters and prioritizes recipient identities based on the message type
    /// 3. Constructs and persists encrypted tasks for delivery
    /// 4. Schedules the tasks for processing by the job queue
    ///
    /// The function handles different message types (personal, nickname, channel, broadcast)
    /// and ensures that each recipient receives a properly encrypted message with the correct
    /// cryptographic context.
    ///
    /// ## Message Types
    /// - **Personal**: Messages sent to the sender's own devices
    /// - **Nickname**: Private messages between two users
    /// - **Channel**: Messages sent to a group of users
    /// - **Broadcast**: Fan-out to every contact plus existing ratchet peers (excluding self), after per-peer `refreshIdentities`; one ciphertext per device via `.nickname` transports.
    ///
    /// ## Security Features
    /// - All messages are encrypted using Double Ratchet protocol
    /// - Identity resolution ensures messages only go to intended recipients
    /// - Optional persistence provides message history and delivery confirmation
    /// - Cryptographic operations are performed serially on dedicated queues
    ///
    /// - Parameters:
    ///   - message: The message to encrypt and send. Contains the plaintext content and metadata.
    ///   - cache: A reference to the session's cache for communications. Used for persistence and identity lookup.
    ///   - symmetricKey: Key used for encrypting communication metadata. Must be kept secure.
    ///   - session: The active session context. Contains user identity and cryptographic state.
    ///   - sender: Sender's identifier (typically their secret name). Used for identity resolution.
    ///   - type: The recipient category (e.g., personal, nickname, channel). Determines routing logic.
    ///   - shouldPersist: Whether the message should be stored locally. Enables message history and delivery tracking.
    ///   - logger: Logger instance for debug logging. Sensitive data is filtered before logging.
    /// - Throws: Errors related to identity resolution, encryption, persistence, or job scheduling.
    ///   Common errors include missing identities, encryption failures, and database errors.
    func outboundTask(
        message: CryptoMessage,
        cache: SessionCache,
        symmetricKey: SymmetricKey,
        session: PQSSession,
        sender: String,
        type: MessageRecipient,
        sharedIdOverride: String? = nil,
        targetDeviceId: UUID? = nil,
        shouldPersist: Bool,
        coalescingKey: String? = nil,
        logger: NeedleTailLogger
    ) async throws {
        var identities = [SessionIdentity]()
        var recipients = Set<String>()
        var prePersistedMessage: EncryptedMessage?
        // Friendship / OTK bootstrap must avoid ghost non-master rows in published
        // peer configs. Normal DMs, channels, and sibling sync must keep every
        // linked device — otherwise child devices can send but never receive.
        var restrictPeerFanoutToMasterDevices = false

        defer {
            identities.removeAll()
            recipients.removeAll()
        }

        switch type {
        case .personalMessage:
            
            identities = try await gatherPersonalIdentities(session: session, sender: sender, logger: logger)
            recipients.insert(sender)
            
        case .nickname(let nickname):
            
            var sendOneTimeIdentities = false
            var createIdentity = true
            
            var forceIdentityRefresh = false
            if let state = try? BinaryDecoder().decode(FriendshipMetadata.self, from: message.metadata) {
                if state.myState == .requested {
                    // Bootstrap OTK when the master peer identity has no initialized ratchet
                    // yet. Callers that pre-bootstrap via `bootstrapPeerContactSession`
                    // must not burn another OTK on friendship.
                    sendOneTimeIdentities = try await session.peerNeedsOutboundBootstrap(nickname)
                }
                if state.myState == .pending && state.theirState == .pending {
                    createIdentity = false
                }
                // Friendship controls must not fan out to ghost device rows left after
                // peer reinstall / device rotation; force a prune against published devices.
                forceIdentityRefresh = true
                restrictPeerFanoutToMasterDevices = true
            }
            // OTK handshake fan-out has the same ghost-device risk as friendship.
            if sendOneTimeIdentities {
                forceIdentityRefresh = true
                restrictPeerFanoutToMasterDevices = true
            }

            recipients.formUnion([sender, nickname])

            let hasTargetedTransportIdentity: Bool
            if let (_, deviceId) = await session.sessionDelegate?.retrieveUserInfo(message.transportInfo) {
                hasTargetedTransportIdentity = !deviceId.isEmpty
            } else {
                hasTargetedTransportIdentity = false
            }
            let hasActiveLocalLane =
                try await session.hasActiveChatLane(secretName: nickname)
            let canPersistBeforeRemoteLookup = shouldPersist
                && targetDeviceId == nil
                && !hasTargetedTransportIdentity
                && !forceIdentityRefresh
                && !sendOneTimeIdentities
                && createIdentity
                && hasActiveLocalLane
            if canPersistBeforeRemoteLookup {
                prePersistedMessage = try await persistOutboundMessage(
                    message: message,
                    cache: cache,
                    session: session,
                    symmetricKey: symmetricKey,
                    recipients: recipients,
                    sharedIdOverride: sharedIdOverride)
            }

            // Friendship / OTK bootstrap keep the master-scoped gather path.
            // Persistable chat uses verified-device fan-out: one active lane per device.
            if forceIdentityRefresh || sendOneTimeIdentities || !createIdentity {
                identities = try await gatherPrivateMessageIdentities(
                    session: session,
                    target: nickname,
                    logger: logger,
                    createIdentity: createIdentity,
                    sendOneTimeIdentities: sendOneTimeIdentities,
                    forceRefresh: forceIdentityRefresh)
            } else {
                // offlineOutboundPersist / queueOutboundDespiteConfigurationLookupFailure:
                // chat fan-out falls back to local lanes when live findConfiguration fails
                // so compose can persist and drain on resume (offline-first).
                do {
                    identities = try await session.sessionIdentitiesForChatFanout(
                        secretName: nickname)
                } catch {
                    await markPrePersistedIdentityResolutionFailure(
                        prePersistedMessage,
                        recipient: message.recipient,
                        session: session)
                    throw error
                }
                logger.log(
                    level: .info,
                    message: "Gathered \(identities.count) chat fan-out Session Identities for \(nickname)")
            }

            // OTK handshake notify must encrypt to the bootstrap-target device
            // (online / OTK-capable), not every master-flagged row. Ghost devices
            // left in published configs after reinstall are often still marked master.
            if let transportInfo = message.transportInfo,
               let event = try? BinaryDecoder().decode(TransportEvent.self, from: transportInfo),
               case .synchronizeOneTimeKeys = event,
               let targetDevice = try? await session.peerMasterDevice(for: nickname) {
                let beforeCount = identities.count
                await identities.asyncRemoveAll { identity in
                    guard let props = await identity.props(symmetricKey: symmetricKey) else { return true }
                    return props.deviceId != targetDevice.deviceId
                }
                if identities.isEmpty {
                    logger.log(
                        level: .warning,
                        message: "OTK handshake: no SessionIdentity for bootstrap target \(nickname) deviceId=\(targetDevice.deviceId); gathered=\(beforeCount)")
                } else {
                    logger.log(
                        level: .info,
                        message: "OTK handshake: scoped to bootstrap target \(nickname) deviceId=\(targetDevice.deviceId)")
                }
            }

            // Prune peer ghosts before appending sibling identities so linked-device
            // sync is not stripped by the master-only friendship/OTK filter.
            if restrictPeerFanoutToMasterDevices {
                let hadMaster = await identities.asyncContains {
                    await ($0.props(symmetricKey: symmetricKey)?.isMasterDevice == true)
                }
                if hadMaster {
                    await identities.asyncRemoveAll {
                        await ($0.props(symmetricKey: symmetricKey)?.isMasterDevice == false)
                    }
                }
                // If the published config has no master flag (or only ghosts are
                // flagged), keep the gathered identities rather than dropping all
                // recipients and silently no-op'ing OTK / friendship delivery.
            }
            
            // Sibling fan-out is its own host decision: non-persisted controls such
            // as edits and reactions must still reach the sender's linked devices.
            let syncsToSiblings = await session.sessionDelegate?.shouldSyncToSiblings(transportInfo: message.transportInfo) != false
            if syncsToSiblings && !sendOneTimeIdentities {
                // Sibling sync must not block or fail the peer DM fan-out. A missing
                // personal SessionIdentity (SESSIONIDENTITYNOTFOUND) is recovered
                // best-effort after the peer ciphertext jobs are already queued.
                do {
                    let personalIdentities = try await gatherPersonalIdentities(session: session, sender: sender, logger: logger)
                    identities.append(contentsOf: personalIdentities)
                } catch {
                    logger.log(
                        level: .warning,
                        message: "Sibling identity gather failed for \(sender); continuing peer fan-out without linked-device sync: \(error)")
                }
            }
            
        case .channel:
            do {
                if shouldPersist, targetDeviceId == nil {
                    let communication = try await conversation(
                        cache: cache,
                        communicationType: type,
                        session: session)
                    if let props = await communication.props(symmetricKey: symmetricKey) {
                        let peerMembers = props.members.filter { $0 != sender }
                        var hasLocalLanesForEveryPeer = !peerMembers.isEmpty
                        for member in peerMembers where hasLocalLanesForEveryPeer {
                            hasLocalLanesForEveryPeer =
                                try await session.hasActiveChatLane(secretName: member)
                        }
                        if hasLocalLanesForEveryPeer {
                            recipients.formUnion(props.members)
                            prePersistedMessage = try await persistOutboundMessage(
                                message: message,
                                cache: cache,
                                session: session,
                                symmetricKey: symmetricKey,
                                recipients: recipients,
                                sharedIdOverride: sharedIdOverride)
                        }
                    }
                }

                let (channelIdentities, members) = try await gatherChannelIdentities(
                    cache: cache,
                    session: session,
                    symmetricKey: symmetricKey,
                    type: type,
                    logger: logger
                )
                identities = channelIdentities
                recipients.formUnion(members)
                
            } catch let sessionError as PQSError where
                sessionError == .cannotFindCommunication && prePersistedMessage == nil {
                
                let info = try BinaryDecoder().decode(ChannelInfo.self, from: message.metadata)

                try await createChannelCommunication(
                    sender: sender,
                    recipient: type,
                    channelName: info.name,
                    administrator: info.administrator,
                    members: info.members,
                    operators: info.operators,
                    symmetricKey: symmetricKey,
                    session: session,
                    cache: cache,
                    metadata: message.metadata)
                
                let (channelIdentities, gatheredMembers) = try await gatherChannelIdentities(
                    cache: cache,
                    session: session,
                    symmetricKey: symmetricKey,
                    type: type,
                    logger: logger)
                
                identities = channelIdentities
                recipients.formUnion(gatheredMembers)
                
            } catch {
                await markPrePersistedIdentityResolutionFailure(
                    prePersistedMessage,
                    recipient: message.recipient,
                    session: session)
                throw error
            }
        case .broadcast:
            identities = try await gatherBroadcastIdentities(
                session: session,
                cache: cache,
                symmetricKey: symmetricKey,
                sender: sender,
                logger: logger)
            for identity in identities {
                if let peer = await identity.props(symmetricKey: symmetricKey)?.secretName {
                    recipients.insert(peer)
                }
            }
            recipients.insert(sender)
        }

        identities = await DeviceTargetedIdentityFilter.select(
            identities,
            targetDeviceId: targetDeviceId,
            symmetricKey: symmetricKey)
        if targetDeviceId != nil, identities.isEmpty {
            throw PQSError.invalidDeviceIdentity
        }

        /// Utility for selecting matching identities by secret name and device ID.
        /// This function searches through the available identities to find one that matches
        /// the specified secret name and device ID combination.
        ///
        /// - Parameters:
        ///   - secretName: The secret name to match. Used for user identification.
        ///   - deviceId: The device UUID string to match. Used for device-specific routing.
        /// - Returns: The matching `SessionIdentity` if found, else `nil`.
        ///   Returns `nil` if no identity matches or if the device ID is invalid.
        func getIdentity(secretName: String, deviceId: String) async -> SessionIdentity? {
            await identities.asyncFirst { identity in
                guard let props = await identity.props(symmetricKey: symmetricKey) else { return false }
                return props.secretName == secretName && props.deviceId == UUID(uuidString: deviceId)
            }
        }

        let targetedPersonalDeviceId: UUID? = {
            guard type == .personalMessage else { return nil }
            guard let transportInfo = message.transportInfo else { return nil }
            guard let event = try? BinaryDecoder().decode(TransportEvent.self, from: transportInfo) else { return nil }
            switch event {
            case .linkedDeviceReprovisioning(let bundle):
                return bundle.targetDeviceId
            default:
                return nil
            }
        }()

        if let targetedPersonalDeviceId {
            await identities.asyncRemoveAll { identity in
                guard let props = await identity.props(symmetricKey: symmetricKey) else { return true }
                return props.secretName != sender || props.deviceId != targetedPersonalDeviceId
            }
        }

        // Filter identities based on delegate-supplied info
        if let sessionDelegate = await session.sessionDelegate {
            if let (secretName, deviceId) = await sessionDelegate.retrieveUserInfo(message.transportInfo),
               !deviceId.isEmpty {
                let lookupSecretName: String?
                if secretName.isEmpty {
                    switch type {
                    case let .nickname(name), let .channel(name):
                        lookupSecretName = name
                    case .personalMessage:
                        lookupSecretName = sender
                    case .broadcast:
                        lookupSecretName = nil
                    }
                } else {
                    lookupSecretName = secretName
                }
                if let lookupSecretName {
                    let resolvedIdentity = await getIdentity(secretName: lookupSecretName, deviceId: deviceId)
                    if let offerIdentity = resolvedIdentity {
                        identities = [offerIdentity]
                    } else {
                        logger.log(level: .error, message: "Missing Offer Identity: \(lookupSecretName)")
                        // Never report success with zero jobs when a targeted device was required.
                        throw PQSError.missingSessionIdentity
                    }
                }
            }
        }

        if case .broadcast = type {
            let identitiesByPeer = await BroadcastRecipientDiscovery.groupIdentitiesByPeerSecretName(
                identities,
                symmetricKey: symmetricKey)
            for peer in identitiesByPeer.keys.sorted() {
                guard let peerIdentities = identitiesByPeer[peer], !peerIdentities.isEmpty else { continue }
                var peerMessage = message
                peerMessage.recipient = .nickname(peer)
                try await createEncryptableTask(
                    for: peerIdentities,
                    message: peerMessage,
                    cache: cache,
                    session: session,
                    symmetricKey: symmetricKey,
                    sender: sender,
                    recipients: Set([sender, peer]),
                    sharedIdOverride: sharedIdOverride,
                    shouldPersist: shouldPersist,
                    coalescingKey: coalescingKey,
                    logger: logger)
            }
            return
        }

        try await createEncryptableTask(
            for: identities,
            message: message,
            cache: cache,
            session: session,
            symmetricKey: symmetricKey,
            sender: sender,
            recipients: recipients,
            sharedIdOverride: sharedIdOverride,
            shouldPersist: shouldPersist,
            prePersistedMessage: prePersistedMessage,
            coalescingKey: coalescingKey,
            logger: logger)
    }

    /// Persists a user-visible outbound row before remote identity refresh.
    ///
    /// This is used only when active local recipient lanes already prove the chat is
    /// established. Encryption and durable per-device jobs still use the normal
    /// `createEncryptableTask` path after fan-out resolution.
    private func persistOutboundMessage(
        message: CryptoMessage,
        cache: SessionCache,
        session: PQSSession,
        symmetricKey: SymmetricKey,
        recipients: Set<String>,
        sharedIdOverride: String?
    ) async throws -> EncryptedMessage {
        var communicationModel: BaseCommunication
        var shouldUpdateCommunication: Bool

        do {
            communicationModel = try await conversation(
                cache: cache,
                communicationType: message.recipient,
                session: session)
            guard var props = await communicationModel.props(symmetricKey: symmetricKey) else {
                throw PQSError.propsError
            }
            props.messageCount += 1
            _ = try await communicationModel.updateProps(symmetricKey: symmetricKey, props: props)
            shouldUpdateCommunication = true
        } catch {
            communicationModel = try await createCommunicationModel(
                recipients: recipients,
                communicationType: message.recipient,
                metadata: message.metadata,
                symmetricKey: symmetricKey)
            shouldUpdateCommunication = false
            await session.receiverDelegate?.updatedCommunication(
                communicationModel,
                members: recipients)
        }

        let savedMessage = try await createOutboundMessageModel(
            message: message,
            communication: communicationModel,
            session: session,
            symmetricKey: symmetricKey,
            members: recipients,
            sharedId: sharedIdOverride ?? UUID().uuidString,
            shouldUpdateCommunication: shouldUpdateCommunication)
        await session.receiverDelegate?.createdMessage(savedMessage)
        return savedMessage
    }

    private func markPrePersistedIdentityResolutionFailure(
        _ message: EncryptedMessage?,
        recipient: MessageRecipient,
        session: PQSSession
    ) async {
        guard let message else { return }
        try? await session.updateMessageDeliveryState(
            message,
            deliveryState: .failed("identityResolution"),
            messageRecipient: recipient)
    }
    
    func createChannelCommunication(
        sender: String,
        recipient: MessageRecipient,
        channelName: String,
        administrator: String,
        members: Set<String>,
        operators: Set<String>,
        symmetricKey: SymmetricKey,
        session: PQSSession,
        cache: SessionCache,
        metadata: Data,
        shouldSynchronize: Bool = true
    ) async throws {
        var members = members
        var operators = operators
        members.insert(sender)
        operators.insert(sender)
        guard !members.isEmpty else {
            throw PQSError.missingMetadata
        }
        guard !operators.isEmpty else {
            throw PQSError.missingMetadata
        }

        guard operators.count >= PQSSessionConstants.minimumChannelOperators else {
            throw PQSError.invalidOperatorCount
        }
        guard members.count >= PQSSessionConstants.minimumChannelMembers else {
            throw PQSError.invalidMemberCount
        }

        if try await cache.fetchCommunications().async.first(where: {
            await $0.props(symmetricKey: symmetricKey)?.communicationType == .channel(channelName)
        }) == nil {
            let communicationModel = try await createCommunicationModel(
                administrator: administrator,
                operators: operators,
                recipients: members,
                communicationType: .channel(channelName),
                metadata: metadata,
                symmetricKey: symmetricKey)

            try await cache.createCommunication(communicationModel)

            await session.receiverDelegate?.updatedCommunication(
                communicationModel,
                members: members)

            await session.receiverDelegate?.createdChannel(communicationModel)
        }
        
        if shouldSynchronize {
            let params = try await session.requireSessionParametersWithoutTransportDelegate()
            
            try await session.sendCommunicationSynchronization(
                recipient: recipient,
                metadata: metadata,
                sessionContext: params.sessionContext,
                sessionDelegate: params.sessionDelegate,
                cache: params.cache,
                receiver: params.receiverDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger)
        }
    }

    /// Expands an existing channel communication roster and optionally re-synchronizes encryption state.
    func updateChannelMembership(
        channelName: String,
        administrator: String,
        members: Set<String>,
        operators: Set<String>,
        title: String? = nil,
        image: Data? = nil,
        imageVersion: UInt64? = nil,
        symmetricKey: SymmetricKey,
        session: PQSSession,
        cache: SessionCache,
        shouldSynchronize: Bool
    ) async throws {
        var members = members
        var operators = operators
        members.insert(administrator)
        operators.insert(administrator)

        let communicationModel = try await conversation(
            cache: cache,
            communicationType: .channel(channelName),
            session: session)

        guard var props = await communicationModel.props(symmetricKey: symmetricKey) else {
            throw PQSError.missingMetadata
        }

        let existingStored = ChannelStoredMetadata.migrating(from: props.metadata)
        let existingInfo = existingStored?.core
        let currentInfo = ChannelInfo(
            name: channelName,
            administrator: administrator,
            members: members,
            operators: operators,
            enabledBotNames: existingInfo?.enabledBotNames,
            botMemberWelcome: existingInfo?.botMemberWelcome,
            botOperatorWelcome: existingInfo?.botOperatorWelcome,
            botIdleHint: existingInfo?.botIdleHint,
            title: title ?? existingInfo?.title,
            image: existingInfo?.image,
            imageVersion: existingInfo?.imageVersion)
        let wireMetadata = try BinaryEncoder().encode(
            currentInfo.carryingImageUpdate(image, version: imageVersion))
        let localMetadata = try BinaryEncoder().encode(
            ChannelStoredMetadata(
                core: currentInfo.updatingImage(image, version: imageVersion),
                overlay: existingStored?.overlay))

        props.administrator = administrator
        props.members = members
        props.operators = operators
        props.metadata = localMetadata

        _ = try await communicationModel.updateProps(symmetricKey: symmetricKey, props: props)
        try await cache.updateCommunication(communicationModel)

        await session.receiverDelegate?.updatedCommunication(communicationModel, members: members)

        if shouldSynchronize {
            let params = try await session.requireSessionParametersWithoutTransportDelegate()
            try await session.sendCommunicationSynchronization(
                recipient: .channel(channelName),
                metadata: wireMetadata,
                sessionContext: params.sessionContext,
                sessionDelegate: params.sessionDelegate,
                cache: params.cache,
                receiver: params.receiverDelegate,
                symmetricKey: params.symmetricKey,
                logger: logger)
        }
    }

    // MARK: - Identity Resolution

    /// Fetches personal identities for the sender.
    ///
    /// Retrieves all session identities associated with the sender's secret name.
    /// These identities represent the sender's devices and are used for personal messages
    /// (messages sent to the sender's own devices).
    ///
    /// - Parameters:
    ///   - session: The current session containing user context and identity management.
    ///   - sender: The sender's secret name used for identity lookup.
    ///   - logger: Logger for debug output and identity resolution tracking.
    /// - Returns: An array of `SessionIdentity` objects for the sender's devices.
    /// - Throws: Errors from identity refresh, typically network or cryptographic errors.
    private func gatherPersonalIdentities(session: PQSSession, sender: String, logger: NeedleTailLogger) async throws -> [SessionIdentity] {
        // Local lanes only. Never forceRefresh / findConfiguration here: sibling sync
        // is best-effort and must not HOL-block a peer DM that already resolved
        // (dogfood N1 — hang on find-configuration/alice after bob fan-out succeeded).
        let identities = try await session.refreshIdentities(secretName: sender)
        logger.log(level: .info, message: "Gathered \(identities.count) Personal Session Identities")
        return identities
    }

    /// Fetches identities for private (1:1) messages.
    ///
    /// Retrieves all session identities associated with the target recipient's secret name.
    /// These identities represent the recipient's devices and are used for private messages
    /// between two users.
    ///
    /// - Parameters:
    ///   - session: The current session containing user context and identity management.
    ///   - target: The target recipient's secret name used for identity lookup.
    ///   - logger: Logger for debug output and identity resolution tracking.
    /// - Returns: An array of `SessionIdentity` objects for the target's devices.
    /// - Throws: Errors from identity refresh, typically network or cryptographic errors.
    private func gatherPrivateMessageIdentities(
        session: PQSSession,
        target: String,
        logger: NeedleTailLogger,
        createIdentity: Bool = true,
        sendOneTimeIdentities: Bool,
        forceRefresh: Bool = false
    ) async throws -> [SessionIdentity] {
        let identities = try await session.refreshIdentities(
            secretName: target,
            createIdentity: createIdentity,
            forceRefresh: forceRefresh,
            sendOneTimeIdentities: sendOneTimeIdentities)
        logger.log(level: .info, message: "Gathered \(identities.count) Private Message Session Identities")
        return identities
    }

    /// Peer devices for broadcast: union of contacts and existing session identities, then `refreshIdentities` per peer
    /// so missing or stale ratchet rows are filled before encrypting (same pattern as channel member gathering).
    private func gatherBroadcastIdentities(
        session: PQSSession,
        cache: SessionCache,
        symmetricKey: SymmetricKey,
        sender: String,
        logger: NeedleTailLogger
    ) async throws -> [SessionIdentity] {
        let stored = try await cache.fetchSessionIdentities()
        let contacts = try await cache.fetchContacts()
        let peerNames = await BroadcastRecipientDiscovery.collectPeerSecretNames(
            sender: sender,
            sessionIdentities: stored,
            contacts: contacts,
            symmetricKey: symmetricKey
        )

        logger.log(level: .info, message: "Broadcast: resolving identities for \(peerNames.count) peer(s)")

        for peer in peerNames.sorted() {
            do {
                _ = try await session.refreshIdentities(secretName: peer)
            } catch {
                // Do not log peer identifiers in production logs.
                logger.log(level: .error, message: "Broadcast: refreshIdentities failed for a peer: \(error)")
            }
        }

        let refreshed = try await cache.fetchSessionIdentities()
        var result: [SessionIdentity] = []
        result.reserveCapacity(refreshed.count)
        for identity in refreshed {
            guard let props = await identity.props(symmetricKey: symmetricKey) else { continue }
            guard props.secretName != sender else { continue }
            result.append(identity)
        }
        logger.log(level: .info, message: "Gathered \(result.count) broadcast session identities (peers only)")
        return result
    }

    /// Fetches all identities for channel messages.
    ///
    /// Retrieves session identities for all members of a channel. This function also
    /// updates the channel's message count and handles communication model creation
    /// if needed.
    ///
    /// The function processes channel members sequentially to maintain cryptographic
    /// ordering and prevent race conditions. Each member's identities are fetched
    /// individually to ensure proper error isolation.
    ///
    /// - Parameters:
    ///   - cache: The session cache containing communication models and metadata.
    ///   - session: The current session containing user context and identity management.
    ///   - symmetricKey: The symmetric key used for decrypting communication metadata.
    ///   - type: The message recipient type (should be a channel type).
    ///   - logger: Logger for debug output and identity resolution tracking.
    /// - Returns: A tuple containing all `SessionIdentity` objects for channel members
    ///   and the set of member names.
    /// - Throws: Errors from communication lookup, identity refresh, or metadata decryption.
    private func gatherChannelIdentities(
        cache: SessionCache,
        session: PQSSession,
        symmetricKey: SymmetricKey,
        type: MessageRecipient,
        logger: NeedleTailLogger
    ) async throws -> ([SessionIdentity], Set<String>) {
        let communicationModel = try await conversation(cache: cache, communicationType: type, session: session)
        guard let props = await communicationModel.props(symmetricKey: symmetricKey) else {
            throw PQSError.propsError
        }

        let members = props.members
        var identities = Set<SessionIdentity>()
        var activeMembers = Set<String>()
        for member in members {
            do {
                // Same device-coverage rules as a direct message: a member's device
                // linked after the first lane existed must still get a lane.
                let memberIdentities = try await session.sessionIdentitiesForChatFanout(secretName: member)
                // Deleted accounts linger in channel `members` until roster repair.
                // Tombstoned accounts yield no lanes; exclude them from activeMembers
                // too so recipients metadata does not carry ghost names. Members with
                // empty lanes for any *other* reason (e.g. transient refresh failure)
                // keep the legacy behavior.
                if memberIdentities.isEmpty,
                   await session.knownDeletedAccountSecretNames.contains(member) {
                    logger.log(
                        level: .info,
                        message: "Skipping channel member with deleted account secretName=\(member)")
                    continue
                }
                identities.formUnion(memberIdentities)
                activeMembers.insert(member)
            } catch PQSError.userNotFound {
                // Defense-in-depth if a future refresh path surfaces userNotFound again.
                logger.log(
                    level: .info,
                    message: "Skipping channel member with deleted account secretName=\(member)")
                continue
            } catch {
                // Legacy graceful contract: one member's lookup failure (offline, no
                // lanes yet) must not abort the channel send for everyone else.
                logger.log(
                    level: .warning,
                    message: "Channel fan-out could not resolve lanes for member \(member): \(error)")
                let fallback = try await session.refreshIdentities(secretName: member)
                identities.formUnion(fallback)
                if !fallback.isEmpty {
                    activeMembers.insert(member)
                }
            }
        }
        logger.log(level: .info, message: "Gathered \(identities.count) Channel Session Identities")
        return (Array(identities), activeMembers)
    }

    // MARK: - Message Encryption

    /// Encrypts and schedules a task for each recipient identity.
    ///
    /// This function creates encrypted tasks for each recipient and schedules them for processing.
    /// It handles both persistent and non-persistent messages, updating communication models
    /// and creating message records as needed.
    ///
    /// For persistent messages, the function:
    /// - Creates or updates communication models
    /// - Saves encrypted message records
    /// - Updates message counts and metadata
    ///
    /// For non-persistent messages, the function:
    /// - Creates temporary tasks for immediate processing
    /// - Handles communication synchronization if needed
    ///
    /// ## Security Features
    /// - Each recipient gets a uniquely encrypted message
    /// - Message metadata is updated per recipient
    /// - Cryptographic operations are performed serially on dedicated queues
    /// - Sensitive data is never logged
    ///
    /// - Parameters:
    ///   - sessionIdentities: The recipient identities to encrypt for.
    ///   - message: The message to encrypt and send.
    ///   - cache: The session cache for persistence and metadata.
    ///   - session: The current session context.
    ///   - symmetricKey: The symmetric key for encryption and metadata.
    ///   - sender: The sender's identifier.
    ///   - recipients: The set of recipient names.
    ///   - shouldPersist: Whether to persist the message locally.
    ///   - logger: Logger for debug output.
    /// - Throws: Errors from encryption, persistence, or task scheduling.
    private func createEncryptableTask(
        for sessionIdentities: [SessionIdentity],
        message: CryptoMessage,
        cache: SessionCache,
        session: PQSSession,
        symmetricKey: SymmetricKey,
        sender: String,
        recipients: Set<String>,
        sharedIdOverride: String? = nil,
        shouldPersist: Bool,
        prePersistedMessage: EncryptedMessage? = nil,
        coalescingKey: String? = nil,
        logger: NeedleTailLogger
    ) async throws {

        let hasRecipientIdentities = !sessionIdentities.isEmpty
        if !hasRecipientIdentities {
            logger.log(
                level: .warning,
                message: "No recipient session identities resolved for outbound message recipient \(message.recipient)")
            // Personal messages are encrypted only for the account's *other* devices.
            // A single-device account legitimately resolves zero identities here:
            // control events (non-persisted) are a no-op, and persisted notes-to-self
            // fall through below so they are stored locally and marked delivered.
            guard message.recipient == .personalMessage else {
                await markPrePersistedIdentityResolutionFailure(
                    prePersistedMessage,
                    recipient: message.recipient,
                    session: session)
                throw PQSError.missingSessionIdentity
            }
            guard shouldPersist else { return }
        }

        var task: EncryptableTask
        var encryptableMessage = prePersistedMessage

        if shouldPersist, encryptableMessage == nil {
            encryptableMessage = try await persistOutboundMessage(
                message: message,
                cache: cache,
                session: session,
                symmetricKey: symmetricKey,
                recipients: recipients,
                sharedIdOverride: sharedIdOverride)
        }

        if !hasRecipientIdentities {
            // Single-device personal message: nothing to encrypt or transmit. The
            // note already lives on the only device, so it is delivered by definition.
            if let savedMessage = encryptableMessage {
                try await session.updateMessageDeliveryState(
                    savedMessage,
                    deliveryState: .delivered,
                    messageRecipient: message.recipient)
            }
            return
        }

        // When persisting, fetch message props once and reuse for all identities to avoid per-identity
        // decrypt/props failures (e.g. PROPSERROR on second identity) which would skip recipients.
        var persistedMessageProps: EncryptedMessage.UnwrappedProps?
        if shouldPersist, let encryptableMessage {
            persistedMessageProps = await encryptableMessage.props(symmetricKey: symmetricKey)
            if persistedMessageProps == nil {
                logger.log(level: .error, message: "Obtained encryptable message props failed for initial message")
            }
        }

        if shouldPersist {
            guard encryptableMessage != nil else {
                throw PQSError.missingMessage
            }
            guard persistedMessageProps != nil else {
                if let savedMessage = encryptableMessage {
                    try? await session.updateMessageDeliveryState(
                        savedMessage,
                        deliveryState: .failed("propsError"),
                        messageRecipient: message.recipient)
                }
                throw PQSError.propsError
            }
        }

        let fanoutSharedId = encryptableMessage?.sharedId ?? sharedIdOverride ?? "ephemeral"
        audit(.send, "pqs.send.attempt sharedId=\(fanoutSharedId) recipient=\(message.recipient.auditRecipientTag) deviceCount=\(sessionIdentities.count) persist=\(shouldPersist) members=\(recipients.sorted().joined(separator: ","))",
            level: .info)

        var queuedRequiredDeviceIds = Set<UUID>()
        var queuedOptionalSiblingDeviceIds = Set<UUID>()
        var failedRequiredDevices: [(deviceId: UUID, sessionIdentityId: UUID, error: String)] = []
        var failedOptionalSiblingDevices: [(deviceId: UUID, sessionIdentityId: UUID, error: String)] = []
        var requiredTargetDeviceIds = Set<UUID>()
        
        for identity in sessionIdentities {
            do {
                if let unwrappedEncryptableMessage = encryptableMessage {
                    encryptableMessage = await session.sessionDelegate?.updateEncryptableMessageMetadata(
                        unwrappedEncryptableMessage,
                        transportInfo: message.transportInfo,
                        identity: identity,
                        recipient: message.recipient
                    )
                }

                guard let identityProps = await identity.props(symmetricKey: symmetricKey) else {
                    logger.log(level: .warning, message: "Skipping outbound task for unreadable recipient identity \(identity.id)")
                    audit(.send, "pqs.send.deviceSkipped sharedId=\(fanoutSharedId) sessionIdentityId=\(identity.id.uuidString) reason=unreadableIdentity",
                        level: .info)
                    if shouldPersist {
                        // Without props we cannot classify sibling vs peer; persistable fan-out
                        // must not succeed while silently dropping an identity slot.
                        failedRequiredDevices.append((
                            deviceId: identity.id,
                            sessionIdentityId: identity.id,
                            error: "unreadableIdentity"
                        ))
                    }
                    continue
                }

                // User-visible ciphertext to peers is urgent. Sibling sync and
                // non-persisted control/repair frames stay lower so they cannot
                // starve the conversation path (see production multi-device delay).
                let isSelfRecipient = identityProps.secretName == sender
                // Persistable DMs require every peer device job. Sibling sync is best-effort.
                // Persistable personal messages require every other local device.
                let isRequiredTarget: Bool = {
                    if case .personalMessage = message.recipient { return true }
                    return !isSelfRecipient
                }()
                if isRequiredTarget {
                    requiredTargetDeviceIds.insert(identityProps.deviceId)
                }

                let taskPriority: Priority = {
                    if shouldPersist {
                        return isSelfRecipient ? .standard : .urgent
                    }
                    return .background
                }()

                let queuedSharedId: String
                if shouldPersist {
                    guard let encryptableMessage else {
                        throw PQSError.missingMessage
                    }
                    guard let messageProps = persistedMessageProps else {
                        throw PQSError.propsError
                    }
                    logger.log(level: .debug, message: "Obtained encryptable message props for recipient \(identity)")
                    queuedSharedId = encryptableMessage.sharedId

                    task = EncryptableTask(
                        task: .writeMessage(OutboundTaskMessage(
                            message: messageProps.message,
                            recipientIdentity: identity,
                            localId: encryptableMessage.id,
                            sharedId: encryptableMessage.sharedId
                        )),
                        priority: taskPriority)
                } else {
                    if await session.sessionDelegate?.shouldFinishCommunicationSynchronization(message.transportInfo) == true {
                        guard !message.text.isEmpty else { return }

                        logger.log(level: .debug, message: "Requester Synchronizing Communication Message")
                        let communicationModel = try await conversation(
                            cache: cache,
                            communicationType: message.recipient,
                            session: session)

                        var props = await communicationModel.props(symmetricKey: symmetricKey)
                        props?.sharedId = UUID(uuidString: message.text)
                        _ = try await communicationModel.updateProps(symmetricKey: symmetricKey, props: props)
                        try await cache.updateCommunication(communicationModel)

                        logger.log(level: .debug, message: "Updated Communication Model with Shared ID: \(String(describing: props?.sharedId))")
                    }

                    queuedSharedId = sharedIdOverride ?? UUID().uuidString
                    // Coalescing applies only to ephemeral state publishes; persisted
                    // user messages above never carry a key and are never superseded.
                    task = EncryptableTask(
                        task: .writeMessage(OutboundTaskMessage(
                            message: message,
                            recipientIdentity: identity,
                            localId: UUID(),
                            sharedId: queuedSharedId,
                            isPersistedOutbound: false,
                            coalescingKey: coalescingKey
                        )),
                        priority: taskPriority
                    )
                }
                audit(.send, "pqs.send.deviceQueued sharedId=\(queuedSharedId) recipientSecret=\(identityProps.secretName) recipientDeviceId=\(identityProps.deviceId.uuidString) sessionIdentityId=\(identity.id.uuidString) self=\(isSelfRecipient) priority=\(String(describing: taskPriority))",
                    level: .info)
                // Count queued only after enqueue returns (proves cache.createJob completed).
                try await enqueue(task, session: session)
                if isRequiredTarget {
                    queuedRequiredDeviceIds.insert(identityProps.deviceId)
                } else {
                    queuedOptionalSiblingDeviceIds.insert(identityProps.deviceId)
                }
            } catch {
                // One device's prep/encrypt failure must not abort fan-out to others.
                logger.log(
                    level: .warning,
                    message: "pqs.send.deviceSkipped recipientDevice=\(identity.id) error=\(error)")
                audit(.send, "pqs.send.deviceSkipped sharedId=\(fanoutSharedId) sessionIdentityId=\(identity.id.uuidString) error=\(String(describing: error))")
                if let identityProps = await identity.props(symmetricKey: symmetricKey) {
                    let isSelfRecipient = identityProps.secretName == sender
                    let isRequiredTarget: Bool = {
                        if case .personalMessage = message.recipient { return true }
                        return !isSelfRecipient
                    }()
                    let failure = (
                        deviceId: identityProps.deviceId,
                        sessionIdentityId: identity.id,
                        error: String(describing: error)
                    )
                    if isRequiredTarget {
                        failedRequiredDevices.append(failure)
                    } else {
                        failedOptionalSiblingDevices.append(failure)
                    }
                }
            }
        }

        if !failedOptionalSiblingDevices.isEmpty {
            let detail = failedOptionalSiblingDevices
                .map { "\($0.deviceId.uuidString):\($0.error)" }
                .joined(separator: ",")
            logger.log(
                level: .warning,
                message: "pqs.send.siblingEnqueuePartial sharedId=\(fanoutSharedId) failures=\(detail) queuedSiblings=\(queuedOptionalSiblingDeviceIds.count)")
        }

        // Persistable user messages may return success only when every required target
        // has a durable job. Partial sibling-sync failures stay observable above.
        if shouldPersist {
            let missingRequired = requiredTargetDeviceIds.subtracting(queuedRequiredDeviceIds)
            let incomplete: Bool = {
                if !failedRequiredDevices.isEmpty { return true }
                if !missingRequired.isEmpty { return true }
                switch message.recipient {
                case .personalMessage:
                    // Multi-device notes: identities were present but none queued.
                    return !sessionIdentities.isEmpty && queuedRequiredDeviceIds.isEmpty
                case .nickname, .channel, .broadcast:
                    // Peer-facing persistable sends must create at least one required peer job.
                    return queuedRequiredDeviceIds.isEmpty
                }
            }()

            if incomplete {
                let failureDetail: String
                if !failedRequiredDevices.isEmpty {
                    failureDetail = failedRequiredDevices
                        .map { "\($0.deviceId.uuidString):\($0.error)" }
                        .joined(separator: ",")
                } else if !missingRequired.isEmpty {
                    failureDetail = missingRequired.map(\.uuidString).joined(separator: ",")
                } else {
                    failureDetail = "zeroRequiredJobs"
                }
                audit(.send, "pqs.send.enqueueIncomplete sharedId=\(fanoutSharedId) queued=\(queuedRequiredDeviceIds.count) required=\(requiredTargetDeviceIds.count) detail=\(failureDetail)",
                    level: .error)
                if let savedMessage = encryptableMessage {
                    try? await session.updateMessageDeliveryState(
                        savedMessage,
                        deliveryState: .failed("outboundEnqueueIncomplete:\(failureDetail)"),
                        messageRecipient: message.recipient)
                }
                throw PQSError.outboundEnqueueIncomplete
            }
        }
    }


    // MARK: - Inbound Messaging

    /// Handles an inbound encrypted message by enqueuing it for decryption.
    ///
    /// This function receives an encrypted message from the transport layer and schedules
    /// it for decryption and processing by the job queue. The actual decryption and
    /// message handling is performed asynchronously by the job processor.
    ///
    /// ## Processing Pipeline
    /// 1. Message is received and wrapped in an `EncryptableTask`
    /// 2. Task is scheduled for processing by the job queue
    /// 3. Job processor decrypts the message using Double Ratchet
    /// 4. Message is validated and processed according to its type
    /// 5. Recipients are notified of the new message
    ///
    /// ## Security Features
    /// - Messages are processed in order to maintain cryptographic properties
    /// - Decryption is performed on dedicated cryptographic queues
    /// - Message validation prevents malicious content from being processed
    /// - Identity verification ensures messages come from known senders
    ///
    /// - Parameters:
    ///   - message: The message received from the transport layer.
    ///     Contains the encrypted payload and sender metadata.
    ///   - session: The current crypto session used to decrypt and dispatch.
    ///     Provides the cryptographic context needed for decryption.
    /// - Throws: Errors from task scheduling or job queue management.
    ///   Decryption errors are handled by the job processor.
    func inboundTask(_ message: InboundTaskMessage, session: PQSSession) async throws {
        // User ciphertext is urgent so deferred archive try-all (.background) cannot
        // head-of-line block fresher active-lane frames (dogfood C2).
        try await enqueue(
            EncryptableTask(task: .streamMessage(message), priority: .urgent),
            session: session
        )
    }
}
