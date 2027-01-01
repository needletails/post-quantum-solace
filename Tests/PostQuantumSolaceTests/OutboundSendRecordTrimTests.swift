//
//  OutboundSendRecordTrimTests.swift
//  post-quantum-solace
//

import Foundation
import Testing
@testable import PQSSession
@testable import SessionModels

@Suite("Outbound send record trimming")
struct OutboundSendRecordTrimTests {
    @Test("Past the cap the table holds exactly the cap, and only the oldest keys have gone")
    func keepsExactlyTheNewest() async {
        let session = PQSSession()
        let device = UUID(), identity = UUID()
        let cap = PQSSessionConstants.outboundDeviceSendRecordMaxCount
        var everStored: [String: Date] = [:]
        let clock = ContinuousClock()
        var atTheCap = Duration.zero
        // Two keys a send, and every seventh message is sent again under a new envelope,
        // which adds one key and marks the earlier envelope as replaced.
        for index in 0..<1_500 {
            let shared = index.isMultiple(of: 7) && index > 0 ? "shared-\(index - 1)" : "shared-\(index)"
            let before = await session.outboundDeviceSendRecordsByKey.count
            let started = clock.now
            await session.recordOutboundDeviceSend(
                sharedId: shared,
                recipientSecretName: "bob",
                recipientDeviceId: device,
                sessionIdentityId: identity,
                envelopeMessageId: "envelope-\(index)")
            if before >= cap { atTheCap += clock.now - started }
            let table = await session.outboundDeviceSendRecordsByKey
            #expect(table.count <= cap, "send \(index)")
            if before >= cap { #expect(table.count == cap, "send \(index)") }
            for (key, record) in table { everStored[key] = record.createdAt }
            // Nothing that went is newer than anything that stayed.
            let gone = everStored.filter { table[$0.key] == nil }.values.max()
            let kept = table.values.map(\.createdAt).min()
            if let gone, let kept { #expect(gone <= kept, "send \(index)") }
            // The send just made is found by envelope and by message.
            #expect(table[OutboundDeviceSendRecord.key(envelopeMessageId: "envelope-\(index)")] != nil)
            #expect(table[OutboundDeviceSendRecord.logicalKey(sharedId: shared, recipientDeviceId: device)]?.envelopeMessageId == "envelope-\(index)")
        }
        print("TRIM time at the cap, all sends together: \(atTheCap)")
    }
}
