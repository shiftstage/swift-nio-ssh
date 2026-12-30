//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

/// Strict key exchange, the countermeasure to the Terrapin attack, and key material longer than one digest.
final class StrictKeyExchangeTests: XCTestCase {
    private let allocator = ByteBufferAllocator()
    private let loop = EmbeddedEventLoop()

    private var clientRole: SSHConnectionRole {
        .client(.init(userAuthDelegate: ExplodingAuthDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate()))
    }

    private var serverRole: SSHConnectionRole {
        .server(.init(hostKeys: [.init(ed25519Key: .init())], userAuthDelegate: DenyAllServerAuthDelegate()))
    }

    private func keyExchange(
        _ role: SSHConnectionRole,
        schemes: [NIOSSHTransportProtection.Type] = [AES256GCMOpenSSHTransportProtection.self],
        previousSessionIdentifier: ByteBuffer? = nil
    ) -> SSHKeyExchangeStateMachine {
        SSHKeyExchangeStateMachine(
            allocator: self.allocator,
            loop: self.loop,
            role: role,
            remoteVersion: Constants.version,
            protectionSchemes: schemes,
            previousSessionIdentifier: previousSessionIdentifier
        )
    }

    func testMarkersAreOfferedLastAndOnlyInTheInitialKeyExchange() {
        XCTAssertEqual(
            self.keyExchange(self.clientRole).createKeyExchangeMessage().keyExchangeAlgorithms.last,
            "kex-strict-c-v00@openssh.com"
        )
        XCTAssertEqual(
            self.keyExchange(self.serverRole).createKeyExchangeMessage().keyExchangeAlgorithms.last,
            "kex-strict-s-v00@openssh.com"
        )
        for role in [self.clientRole, self.serverRole] {
            let rekey = self.keyExchange(role, previousSessionIdentifier: ByteBuffer(bytes: [1, 2, 3]))
            XCTAssertEqual(
                rekey.createKeyExchangeMessage().keyExchangeAlgorithms,
                SSHKeyExchangeStateMachine.supportedKeyExchangeAlgorithms
            )
        }
    }

    func testStrictKeyExchangeNeedsTheMarkerOfTheOtherRole() throws {
        for (marker, strict) in [
            ("kex-strict-s-v00@openssh.com", true), ("kex-strict-c-v00@openssh.com", false), (nil, false),
        ] as [(Substring?, Bool)] {
            var client = self.keyExchange(self.clientRole)
            client.send(keyExchange: client.createKeyExchangeMessage())
            var message = self.keyExchange(self.serverRole).createKeyExchangeMessage()
            message.keyExchangeAlgorithms.removeLast()
            if let marker = marker { message.keyExchangeAlgorithms.append(marker) }
            XCTAssertNoThrow(try client.handle(keyExchange: message))
            XCTAssertEqual(client.negotiatedStrictKeyExchange, strict)
        }
    }

    /// Feeds a client what a server would send, up to and including the server's KEXINIT.
    private func client(
        serverOffersStrict: Bool,
        before: [SSHMessage] = [],
        after: [SSHMessage] = []
    ) throws {
        var client = SSHConnectionStateMachine(role: self.clientRole)
        var ignored = self.allocator.buffer(capacity: 1024)
        for message in client.start()! {
            try client.processOutboundMessage(message, buffer: &ignored, allocator: self.allocator, loop: self.loop)
        }

        var hello = self.keyExchange(self.serverRole).createKeyExchangeMessage()
        if !serverOffersStrict { hello.keyExchangeAlgorithms.removeLast() }

        var serializer = SSHPacketSerializer()
        var bytes = self.allocator.buffer(capacity: 1024)
        for message in [.version(Constants.version)] + before + [.keyExchange(hello)] + after {
            try serializer.serialize(message: message, to: &bytes)
        }
        client.bufferInboundData(&bytes)

        while let result = try client.processInboundMessage(allocator: self.allocator, loop: self.loop) {
            guard case .emitMessage(let messages) = result else { continue }
            for message in messages {
                try client.processOutboundMessage(message, buffer: &ignored, allocator: self.allocator, loop: self.loop)
            }
        }
    }

    func testInjectedMessagesEndAStrictKeyExchange() {
        let ignore = SSHMessage.ignore(.init(data: ByteBuffer(string: "terrapin")))
        let debug = SSHMessage.debug(.init(alwaysDisplay: false, message: "terrapin", language: ""))

        XCTAssertNoThrow(try self.client(serverOffersStrict: true))
        for injected in [ignore, debug] {
            for (before, after) in [([injected], []), ([], [injected])] {
                XCTAssertThrowsError(try self.client(serverOffersStrict: true, before: before, after: after)) {
                    XCTAssertEqual(($0 as? NIOSSHError)?.type, .protocolViolation)
                }
                // Servers without strict key exchange may still send them.
                XCTAssertNoThrow(try self.client(serverOffersStrict: false, before: before, after: after))
            }
        }
    }

    func testNewKeysResetSequenceNumbersOnlyWhenStrict() throws {
        let keys = NIOSSHSessionKeys(
            initialInboundIV: Array(repeating: 1, count: 12),
            initialOutboundIV: Array(repeating: 1, count: 12),
            inboundEncryptionKey: SymmetricKey(size: .bits256),
            outboundEncryptionKey: SymmetricKey(size: .bits256),
            inboundMACKey: SymmetricKey(size: .bits256),
            outboundMACKey: SymmetricKey(size: .bits256)
        )
        for strict in [true, false] {
            var serializer = SSHPacketSerializer()
            var parser = SSHPacketParser(isServer: false, allocator: self.allocator)
            serializer.isStrictKeyExchange = strict
            parser.isStrictKeyExchange = strict
            var bytes = self.allocator.buffer(capacity: 1024)
            for message in [SSHMessage.version(Constants.version), .newKeys, .newKeys] {
                try serializer.serialize(message: message, to: &bytes)
            }
            parser.append(bytes: &bytes)
            while try parser.nextPacket() != nil {}
            XCTAssertEqual(serializer.sequenceNumber, 2)
            XCTAssertEqual(parser.sequenceNumber, 2)

            // The first keys and every later ones.
            for _ in 0..<2 {
                let protection = try AES256GCMOpenSSHTransportProtection(initialKeys: keys)
                serializer.addEncryption(protection)
                try parser.addEncryption(protection)
                XCTAssertEqual(serializer.sequenceNumber, strict ? 0 : 2)
                XCTAssertEqual(parser.sequenceNumber, strict ? 0 : 2)
            }
        }
    }

    func testKeyMaterialLongerThanTheDigest() throws {
        // Curve25519 comes with SHA-256: 32 bytes of digest for a 64 byte key.
        typealias Exchange = EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>
        var client = Exchange(ourRole: self.clientRole, previousSessionIdentifier: nil)
        var server = Exchange(ourRole: self.serverRole, previousSessionIdentifier: nil)
        var serverBytes = self.allocator.buffer(capacity: 1024)
        var clientBytes = serverBytes
        let (result, reply) = try server.completeKeyExchangeServerSide(
            clientKeyExchangeMessage: client.initiateKeyExchangeClientSide(allocator: self.allocator),
            serverHostKey: .init(ed25519Key: .init()),
            initialExchangeBytes: &serverBytes,
            allocator: self.allocator,
            expectedKeySizes: LongKeysProtection.keySizes
        )
        let clientResult = try client.receiveServerKeyExchangePayload(
            serverKeyExchangeMessage: reply,
            initialExchangeBytes: &clientBytes,
            allocator: self.allocator,
            expectedKeySizes: LongKeysProtection.keySizes
        )
        XCTAssertEqual(result.keys.inboundMACKey, clientResult.keys.outboundMACKey)
        XCTAssertEqual(result.keys.outboundMACKey, clientResult.keys.inboundMACKey)

        for key in [result.keys.inboundMACKey, result.keys.outboundMACKey] {
            let bytes = key.withUnsafeBytes { Array($0) }
            XCTAssertEqual(bytes.count, 64)
            XCTAssertNotEqual(Array(bytes[..<32]), Array(bytes[32...]))
        }
        XCTAssertEqual(result.keys.inboundEncryptionKey.bitCount, 256)
        XCTAssertEqual(result.keys.initialInboundIV.count, 16)
    }
}

/// Asks for the key sizes of AES-256-CTR with HMAC-SHA2-512.
private final class LongKeysProtection: NIOSSHTransportProtection {
    static let cipherBlockSize = 16
    static let cipherName = "aes256-ctr"
    static let macName: String? = "hmac-sha2-512"
    static let keySizes = ExpectedKeySizes(ivSize: 16, encryptionKeySize: 32, macKeySize: 64)

    let macBytes = 64
    let lengthEncrypted = true

    init(initialKeys: NIOSSHSessionKeys) throws {}
    func updateKeys(_ newKeys: NIOSSHSessionKeys) throws {}
    func decryptFirstBlock(_ source: inout ByteBuffer) throws {}
    func decryptAndVerifyRemainingPacket(_ source: inout ByteBuffer, sequenceNumber: UInt32) throws -> ByteBuffer {
        source
    }
    func encryptPacket(_ destination: inout ByteBuffer, sequenceNumber: UInt32) throws {}
}
