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
    @Test("The table stays under its cap, keeps the newest records and is not trimmed on every send")
    func trimsInBatches() async {
        let session = PQSSession()
        let device = UUID(), identity = UUID()
        let cap = PQSSessionConstants.outboundDeviceSendRecordMaxCount
        var trims = 0
        var envelopes: [String] = []
        // Two keys a send: 1,500 sends pass the cap several times.
        for index in 0..<1_500 {
            let before = await session.outboundDeviceSendRecordsByKey.count
            let envelope = "envelope-\(index)"
            envelopes.append(envelope)
            await session.recordOutboundDeviceSend(
                sharedId: "shared-\(index)",
                recipientSecretName: "bob",
                recipientDeviceId: device,
                sessionIdentityId: identity,
                envelopeMessageId: envelope)
            let after = await session.outboundDeviceSendRecordsByKey.count
            #expect(after <= cap)
            if after < before + 2 { trims += 1 }
        }
        #expect(trims >= 2)
        #expect(trims <= 15, "trimmed \(trims) times in 1,500 sends")
        let table = await session.outboundDeviceSendRecordsByKey
        #expect(table.count > cap / 2)
        // The latest 400 sends are all still found by envelope and by message.
        for index in 1_100..<1_500 {
            #expect(table[OutboundDeviceSendRecord.key(envelopeMessageId: envelopes[index])] != nil)
            #expect(table[OutboundDeviceSendRecord.logicalKey(sharedId: "shared-\(index)", recipientDeviceId: device)] != nil)
        }
        #expect(table[OutboundDeviceSendRecord.key(envelopeMessageId: envelopes[0])] == nil)
    }
}
