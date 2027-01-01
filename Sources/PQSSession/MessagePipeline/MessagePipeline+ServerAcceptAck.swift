//
//  MessagePipeline+ServerAcceptAck.swift
//  post-quantum-solace
//

import Foundation
import NeedleTailLogger

extension MessagePipeline {
    func registerUnackedServerAccept(
        pending: PendingOutboundTransport,
        localId: UUID,
        sharedId: String,
        isPersistedOutbound: Bool,
        session: PQSSession
    ) async {
        let envelopeMessageId = pending.metadata.envelopeMessageId
        // The ledger's TTL is a wait for the server's accept, so it counts from this send. An
        // envelope kept from a send that failed at the transport still carries the time it
        // was encrypted, which can be more than the TTL ago.
        var pending = pending
        pending.createdAt = Date()
        unackedServerAcceptDeadlineTasks.removeValue(forKey: envelopeMessageId)?.cancel()
        await cleanupUnackedServerAccept(session: session)
        unackedServerAcceptByEnvelopeId[envelopeMessageId] = UnackedOutboundEnvelope(
            pending: pending,
            localId: localId,
            sharedId: sharedId,
            isPersistedOutbound: isPersistedOutbound,
            connectionEpoch: messagingConnectionEpoch,
            resendAttempts: 0)
        startServerAcceptDeadline(envelopeMessageId: envelopeMessageId, session: session)
    }

    func takeUnackedOutboundEnvelope(_ envelopeMessageId: String) -> UnackedOutboundEnvelope? {
        unackedServerAcceptDeadlineTasks.removeValue(forKey: envelopeMessageId)?.cancel()
        return unackedServerAcceptByEnvelopeId.removeValue(forKey: envelopeMessageId)
    }

    /// Whether this envelope participates in the bubble's `.sending` → sent transition.
    ///
    /// Only persisted envelopes addressed to the peer's devices gate "sent" (Signal
    /// semantics). Copies to the sender's own linked devices are sibling sync: they
    /// are still sent, resent, and acked, but never hold or fail the bubble.
    /// Notes-to-self (`.personalMessage`) have no peer, so every copy gates.
    /// When `mySecretName` is unknown, fall back to gating on every persisted copy.
    private func gatesSentState(
        _ entry: UnackedOutboundEnvelope,
        mySecretName: String?
    ) -> Bool {
        guard entry.isPersistedOutbound else { return false }
        guard let mySecretName else { return true }
        if case .personalMessage = entry.pending.metadata.recipient {
            return true
        }
        return entry.pending.metadata.secretName != mySecretName
    }

    /// Marks the persisted row failed only when this envelope gates the bubble.
    private func failPersistedOutboundIfGating(
        _ entry: UnackedOutboundEnvelope,
        reason: String,
        session: PQSSession
    ) async {
        let mySecretName = await session.sessionContext?.sessionUser.secretName
        guard gatesSentState(entry, mySecretName: mySecretName) else { return }
        await markPersistedOutboundFailed(
            session: session,
            localMessageId: entry.localId,
            reason: reason)
    }

    func confirmServerAcceptedEnvelope(_ envelopeMessageId: String, session: PQSSession) async {
        guard let entry = unackedServerAcceptByEnvelopeId.removeValue(forKey: envelopeMessageId) else {
            return
        }
        unackedServerAcceptDeadlineTasks.removeValue(forKey: envelopeMessageId)?.cancel()
        audit(
            .send,
            "pqs.send.serverAccepted envelopeMessageId=\(envelopeMessageId) sharedId=\(entry.sharedId)",
            level: .info)

        guard entry.isPersistedOutbound else { return }
        let mySecretName = await session.sessionContext?.sessionUser.secretName
        let stillAwaitingAnotherDevice = unackedServerAcceptByEnvelopeId.values.contains {
            $0.localId == entry.localId && gatesSentState($0, mySecretName: mySecretName)
        }
        if !stillAwaitingAnotherDevice {
            await markPersistedOutboundPastSendingIfNeeded(
                session: session,
                localMessageId: entry.localId)
        }
    }

    /// True while this envelope still awaits `privateMessageAccepted`.
    func isAwaitingServerAccept(_ envelopeMessageId: String) -> Bool {
        unackedServerAcceptByEnvelopeId[envelopeMessageId] != nil
    }

    /// Restart the accept deadline for one envelope (e.g. backlog still draining).
    /// A silent-window entry is waiting for registration replay, not another timer
    /// on the socket that stopped delivering accepts.
    func rearmServerAcceptDeadline(envelopeMessageId: String, session: PQSSession) {
        guard let entry = unackedServerAcceptByEnvelopeId[envelopeMessageId] else { return }
        if entry.resendAttempts >= maxServerAcceptResendAttempts, !entry.readSideRecycleConsumed {
            return
        }
        unackedServerAcceptDeadlineTasks.removeValue(forKey: envelopeMessageId)?.cancel()
        startServerAcceptDeadline(envelopeMessageId: envelopeMessageId, session: session)
    }

    /// Fresh accept window for every pending envelope after offline backlog settles.
    func rearmAllServerAcceptDeadlines(session: PQSSession) {
        for envelopeMessageId in Array(unackedServerAcceptByEnvelopeId.keys) {
            rearmServerAcceptDeadline(envelopeMessageId: envelopeMessageId, session: session)
        }
    }

    /// Stops every accept deadline without forgetting the envelopes. Shutdown calls this: a
    /// session without a transport cannot answer a deadline, and the timers otherwise fired
    /// every period for as long as the process lived.
    func cancelServerAcceptDeadlines() {
        for task in unackedServerAcceptDeadlineTasks.values {
            task.cancel()
        }
        unackedServerAcceptDeadlineTasks.removeAll()
    }

    func resendUnackedOutboundEnvelopes(reason: String, session: PQSSession) async {
        messagingConnectionEpoch &+= 1
        let currentEpoch = messagingConnectionEpoch
        await cleanupUnackedServerAccept(session: session)

        for envelopeMessageId in Array(unackedServerAcceptByEnvelopeId.keys) {
            guard var entry = unackedServerAcceptByEnvelopeId[envelopeMessageId],
                  entry.connectionEpoch < currentEpoch
            else {
                continue
            }

            if entry.resendAttempts >= maxServerAcceptResendAttempts, entry.readSideRecycleConsumed {
                // Registration already replayed this envelope and the accept is still missing.
                unackedServerAcceptDeadlineTasks.removeValue(forKey: envelopeMessageId)?.cancel()
                entry.connectionEpoch = currentEpoch
                unackedServerAcceptByEnvelopeId[envelopeMessageId] = entry
                await failPersistedOutboundIfGating(
                    entry,
                    reason: "serverAcceptExhausted",
                    session: session)
                continue
            }

            let replayingSilentWindow = entry.resendAttempts >= maxServerAcceptResendAttempts

            guard let transportDelegate = await session.transportDelegate else {
                audit(
                    .send,
                    "pqs.send.resendEpoch transportMissing envelopeMessageId=\(envelopeMessageId) reason=\(reason)",
                    level: .error)
                continue
            }

            do {
                try await transportDelegate.sendMessage(entry.pending.message, metadata: entry.pending.metadata)
                // An accept or another resend may have run during the send: drop an
                // accepted envelope, and count onto the entry the ledger holds now.
                guard let current = unackedServerAcceptByEnvelopeId[envelopeMessageId] else { continue }
                entry = current
                if replayingSilentWindow {
                    // One accept window on the new connection. The next miss fails the bubble.
                    entry.readSideRecycleConsumed = true
                    entry.resendAttempts = maxServerAcceptResendAttempts
                } else {
                    entry.resendAttempts += 1
                }
                entry.connectionEpoch = currentEpoch
                unackedServerAcceptByEnvelopeId[envelopeMessageId] = entry
                unackedServerAcceptDeadlineTasks.removeValue(forKey: envelopeMessageId)?.cancel()
                startServerAcceptDeadline(envelopeMessageId: envelopeMessageId, session: session)
                audit(
                    .send,
                    "pqs.send.resendEpoch envelopeMessageId=\(envelopeMessageId) sharedId=\(entry.sharedId) epoch=\(currentEpoch) attempt=\(entry.resendAttempts) reason=\(reason)",
                    level: .info)
            } catch {
                audit(
                    .send,
                    "pqs.send.resendEpoch failed envelopeMessageId=\(envelopeMessageId) reason=\(reason) error=\(PQSAuditRedaction.describe(error))",
                    level: .error)
            }
        }
    }

    /// Resend identical ciphertext while the accept budget remains.
    /// Spending that budget on the current connection asks the host to recycle
    /// the socket instead of failing the bubble. The bubble fails only after a
    /// post-recycle registration replay is also unacknowledged.
    func handleServerAcceptAckOverdue(
        envelopeMessageId: String,
        session: PQSSession
    ) async {
        guard var entry = unackedServerAcceptByEnvelopeId[envelopeMessageId] else { return }
        // Detach the map slot only — do **not** cancel. This function runs inside that
        // deadline Task; cancelling it makes the in-place resend throw CancellationError.
        _ = unackedServerAcceptDeadlineTasks.removeValue(forKey: envelopeMessageId)
        audit(
            .send,
            "pqs.send.ackOverdue envelopeMessageId=\(envelopeMessageId) sharedId=\(entry.sharedId) attempt=\(entry.resendAttempts)",
            level: .warning)
        await session.notifyServerAcceptAckOverdue(envelopeMessageId: envelopeMessageId)

        // Accept may have landed while notifying the owner.
        guard unackedServerAcceptByEnvelopeId[envelopeMessageId] != nil else { return }
        entry = unackedServerAcceptByEnvelopeId[envelopeMessageId] ?? entry

        if entry.resendAttempts >= maxServerAcceptResendAttempts {
            unackedServerAcceptByEnvelopeId[envelopeMessageId] = entry
            guard entry.readSideRecycleConsumed else {
                // Budget spent on one connection with no accept: the read side is
                // silent, not the server. Keep the ciphertext; the host recycles.
                audit(
                    .send,
                    "pqs.send.ackOverdueReadSideSilent envelopeMessageId=\(envelopeMessageId) sharedId=\(entry.sharedId) epoch=\(entry.connectionEpoch)",
                    level: .warning)
                await session.notifyServerAcceptReadSideSilent(envelopeMessageId: envelopeMessageId)
                return
            }
            await failPersistedOutboundIfGating(
                entry,
                reason: "serverAcceptExhausted",
                session: session)
            audit(
                .send,
                "pqs.send.ackOverdueExhausted envelopeMessageId=\(envelopeMessageId) sharedId=\(entry.sharedId)",
                level: .warning)
            return
        }

        guard let transportDelegate = await session.transportDelegate else {
            // No transport, so nothing to resend on and no deadline to run: the envelope
            // stays in the map, parked. The next transport (`setTransportDelegate`) or
            // connection epoch (`resendUnackedOutboundEnvelopes`) arms it again. Re-arming
            // here made every unacked envelope of a shut-down session fire every period
            // for as long as the process lived.
            audit(
                .send,
                "pqs.send.ackOverdueResend transportMissing envelopeMessageId=\(envelopeMessageId)",
                level: .error)
            return
        }

        do {
            try await transportDelegate.sendMessage(entry.pending.message, metadata: entry.pending.metadata)
            // Dropped if accept won the race during send; otherwise count onto the entry
            // the ledger holds now, which another resend may have changed meanwhile.
            guard let current = unackedServerAcceptByEnvelopeId[envelopeMessageId] else { return }
            entry = current
            entry.resendAttempts += 1
            unackedServerAcceptByEnvelopeId[envelopeMessageId] = entry
            startServerAcceptDeadline(envelopeMessageId: envelopeMessageId, session: session)
            audit(
                .send,
                "pqs.send.ackOverdueResend envelopeMessageId=\(envelopeMessageId) sharedId=\(entry.sharedId) attempt=\(entry.resendAttempts)",
                level: .info)
        } catch is CancellationError {
            // External cancel (e.g. teardown) — only re-arm if still awaiting accept and a
            // transport remains; teardown drops the transport and cancelled these on purpose.
            guard unackedServerAcceptByEnvelopeId[envelopeMessageId] != nil,
                  !isPausedUntilTransportReady,
                  await session.transportDelegate != nil else { return }
            startServerAcceptDeadline(envelopeMessageId: envelopeMessageId, session: session)
            audit(
                .send,
                "pqs.send.ackOverdueResend cancelled envelopeMessageId=\(envelopeMessageId)",
                level: .info)
        } catch {
            guard unackedServerAcceptByEnvelopeId[envelopeMessageId] != nil else { return }
            startServerAcceptDeadline(envelopeMessageId: envelopeMessageId, session: session)
            audit(
                .send,
                "pqs.send.ackOverdueResend failed envelopeMessageId=\(envelopeMessageId) error=\(PQSAuditRedaction.describe(error))",
                level: .error)
        }
    }

    /// User-initiated retry after ``serverAcceptExhausted``: reset attempts, return to
    /// `.sending`, and resend the identical ciphertext on the current epoch.
    @discardableResult
    func retryFailedServerAcceptOutbound(
        localMessageId: UUID,
        session: PQSSession
    ) async -> Bool {
        let matching = unackedServerAcceptByEnvelopeId.filter { $0.value.localId == localMessageId }
        guard !matching.isEmpty else { return false }

        // The retry starts a new wait for the accept. Reset the entries before the row write:
        // a registration or cleanup that runs during it must see the retried entries (the
        // ledger's TTL counts from here), not exhausted ones it would fail again.
        let retriedAt = Date()
        func retried(_ entry: UnackedOutboundEnvelope) -> UnackedOutboundEnvelope {
            var entry = entry
            entry.resendAttempts = 0
            entry.readSideRecycleConsumed = false
            entry.connectionEpoch = messagingConnectionEpoch
            entry.pending.createdAt = retriedAt
            return entry
        }
        for envelopeMessageId in matching.keys {
            if let entry = unackedServerAcceptByEnvelopeId[envelopeMessageId] {
                unackedServerAcceptByEnvelopeId[envelopeMessageId] = retried(entry)
            }
        }

        await markPersistedOutboundSending(session: session, localMessageId: localMessageId)

        var didSend = false
        for (envelopeMessageId, snapshot) in matching {
            // The user asked for this resend, so it goes out even when the entry left the
            // ledger while the row was written (an accept then found the row still failed
            // and left it; the server's answer to this resend moves it on).
            let entry = unackedServerAcceptByEnvelopeId[envelopeMessageId] ?? retried(snapshot)
            unackedServerAcceptByEnvelopeId[envelopeMessageId] = entry
            guard let transportDelegate = await session.transportDelegate else { continue }
            do {
                try await transportDelegate.sendMessage(entry.pending.message, metadata: entry.pending.metadata)
                didSend = true
                // Dropped if the accept landed during the send.
                guard unackedServerAcceptByEnvelopeId[envelopeMessageId] != nil else { continue }
                unackedServerAcceptDeadlineTasks.removeValue(forKey: envelopeMessageId)?.cancel()
                startServerAcceptDeadline(envelopeMessageId: envelopeMessageId, session: session)
                audit(
                    .send,
                    "pqs.send.retryFailedServerAccept envelopeMessageId=\(envelopeMessageId) sharedId=\(entry.sharedId)",
                    level: .info)
            } catch {
                audit(
                    .send,
                    "pqs.send.retryFailedServerAccept failed envelopeMessageId=\(envelopeMessageId) error=\(PQSAuditRedaction.describe(error))",
                    level: .error)
            }
        }
        return didSend
    }

    /// Runs `body` as the only delivery-state write in flight (FIFO).
    ///
    /// A message's delivery state changes by reading its stored row and writing it back: here
    /// for an accept, a failure and a retry, and in the host, which applies a peer's receipt
    /// inside `processMessage`. Two of those that overlap both read the old state, and the
    /// later write replaces the earlier one (an accept wrote "waiting for delivery" over a
    /// read receipt). Nothing called in `body` may wait for another call of this function.
    func withExclusiveDeliveryStateWrite<T>(_ body: () async throws -> T) async rethrows -> T {
        if deliveryStateWriteInProgress {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                deliveryStateWriteWaiters.append(continuation)
            }
        }
        deliveryStateWriteInProgress = true
        defer {
            if deliveryStateWriteWaiters.isEmpty {
                deliveryStateWriteInProgress = false
            } else {
                // Ownership passes directly to the next waiter.
                deliveryStateWriteWaiters.removeFirst().resume()
            }
        }
        return try await body()
    }

    func markPersistedOutboundSending(session: PQSSession, localMessageId: UUID) async {
        guard let cache = await session.cache else { return }
        do {
            let updated: EncryptedMessage? = try await withExclusiveDeliveryStateWrite {
                let persisted = try await cache.fetchMessage(id: localMessageId)
                let symmetricKey = try await session.getDatabaseSymmetricKey()
                guard var props = await persisted.props(symmetricKey: symmetricKey) else { return nil }
                guard case .failed = props.deliveryState else { return nil }
                props.deliveryState = .sending
                let updated = try await persisted.updateMessage(with: props, symmetricKey: symmetricKey)
                try await cache.updateMessage(updated, symmetricKey: symmetricKey)
                return updated
            }
            if let updated {
                await session.receiverDelegate?.updatedMessage(updated)
            }
        } catch {
            logger.log(level: .debug, message: "markPersistedOutboundSending failed: \(error)")
        }
    }

    func markPersistedOutboundFailed(
        session: PQSSession,
        localMessageId: UUID,
        reason: String
    ) async {
        guard let cache = await session.cache else { return }
        do {
            let updated: EncryptedMessage? = try await withExclusiveDeliveryStateWrite {
                let persisted = try await cache.fetchMessage(id: localMessageId)
                let symmetricKey = try await session.getDatabaseSymmetricKey()
                guard var props = await persisted.props(symmetricKey: symmetricKey) else { return nil }
                // A peer's receipt outranks a missing server accept.
                if props.deliveryState == .delivered || props.deliveryState == .read { return nil }
                props.deliveryState = .failed(reason)
                let updated = try await persisted.updateMessage(with: props, symmetricKey: symmetricKey)
                try await cache.updateMessage(updated, symmetricKey: symmetricKey)
                return updated
            }
            if let updated {
                await session.receiverDelegate?.updatedMessage(updated)
            }
        } catch {
            logger.log(level: .debug, message: "markPersistedOutboundFailed failed: \(error)")
        }
    }

    func testInsertUnackedForTests(
        envelopeMessageId: String,
        entry: UnackedOutboundEnvelope
    ) {
        unackedServerAcceptByEnvelopeId[envelopeMessageId] = entry
    }

    func testUnackedCountForTests() -> Int {
        unackedServerAcceptByEnvelopeId.count
    }

    func testSetAckDeadlineNanosecondsForTests(_ nanoseconds: UInt64?) {
        serverAcceptAckDeadlineNanosecondsOverride = nanoseconds
    }

    func testGatesSentStateForTests(
        _ entry: UnackedOutboundEnvelope,
        mySecretName: String?
    ) -> Bool {
        gatesSentState(entry, mySecretName: mySecretName)
    }

    private func startServerAcceptDeadline(envelopeMessageId: String, session: PQSSession) {
        let deadline = serverAcceptAckDeadlineNanosecondsOverride ?? serverAcceptAckDeadlineNanoseconds
        // One deadline per envelope. A handler that is running has already left the slot, so
        // whatever still sits here is a timer that would fire a second resend (a rearm that
        // landed while the handler awaited its send, for example).
        unackedServerAcceptDeadlineTasks[envelopeMessageId]?.cancel()
        unackedServerAcceptDeadlineTasks[envelopeMessageId] = Task { [weak self, weak session] in
            do {
                try await Task.sleep(nanoseconds: deadline)
            } catch {
                return
            }
            guard !Task.isCancelled, let self, let session else { return }
            await self.handleServerAcceptAckOverdue(
                envelopeMessageId: envelopeMessageId,
                session: session)
        }
    }

    private func cleanupUnackedServerAccept(session: PQSSession, now: Date = Date()) async {
        let cutoff = now.addingTimeInterval(-unackedServerAcceptTTL)
        let expired = unackedServerAcceptByEnvelopeId.compactMap { envelopeMessageId, entry in
            entry.pending.createdAt <= cutoff ? envelopeMessageId : nil
        }
        for envelopeMessageId in expired {
            guard let entry = unackedServerAcceptByEnvelopeId.removeValue(forKey: envelopeMessageId) else {
                continue
            }
            unackedServerAcceptDeadlineTasks.removeValue(forKey: envelopeMessageId)?.cancel()
            await failPersistedOutboundIfGating(
                entry,
                reason: "serverAcceptTTL",
                session: session)
        }

        while unackedServerAcceptByEnvelopeId.count >= unackedServerAcceptLimit,
              let oldest = unackedServerAcceptByEnvelopeId.min(by: {
                  $0.value.pending.createdAt < $1.value.pending.createdAt
              })?.key {
            guard let entry = unackedServerAcceptByEnvelopeId.removeValue(forKey: oldest) else {
                break
            }
            unackedServerAcceptDeadlineTasks.removeValue(forKey: oldest)?.cancel()
            await failPersistedOutboundIfGating(
                entry,
                reason: "serverAcceptLimit",
                session: session)
        }
    }
}
