//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2019 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

#if canImport(Security)
import Crypto
import Foundation
import NIOCore
import NIOEmbedded
import Security
import XCTest

@testable import NIOSSH

final class RSAKeyTests: XCTestCase {
    private static func makeKey(bits: Int = 2048) throws -> SecKey {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: bits]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return key
    }

    func testSignaturesSurviveTheWire() throws {
        let key = try Self.makeKey()
        for algorithm in NIOSSHRSASignatureAlgorithm.allCases {
            let privateKey = try NIOSSHPrivateKey(rsaKey: key, signatureAlgorithm: algorithm)
            let digest = SHA256.hash(data: Data("hello".utf8))
            var buffer = ByteBuffer()
            buffer.writeSSHSignature(try privateKey.sign(digest: digest))
            let signature = try XCTUnwrap(buffer.readSSHSignature())
            XCTAssertTrue(privateKey.publicKey.isValidSignature(signature, for: digest))
            XCTAssertFalse(privateKey.publicKey.isValidSignature(signature, for: SHA256.hash(data: Data("bye".utf8))))
            let other = try NIOSSHPrivateKey(rsaKey: Self.makeKey())
            XCTAssertFalse(other.publicKey.isValidSignature(signature, for: digest))
        }
    }

    func testOpenSSHRepresentationRoundTrips() throws {
        let key = try NIOSSHPrivateKey(rsaKey: Self.makeKey(bits: 3072)).publicKey
        let string = String(openSSHPublicKey: key)
        XCTAssertTrue(string.hasPrefix("ssh-rsa "))
        XCTAssertEqual(try NIOSSHPublicKey(openSSHPublicKey: string), key)
    }

    func testTheAlgorithmIsNotAPartOfTheIdentity() throws {
        let key = try Self.makeKey()
        let sha512 = try NIOSSHPrivateKey(rsaKey: key, signatureAlgorithm: .sha512).publicKey
        let sha256 = try NIOSSHPrivateKey(rsaKey: key, signatureAlgorithm: .sha256).publicKey
        XCTAssertEqual(sha512, sha256)
        XCTAssertEqual(sha512.hashValue, sha256.hashValue)
    }

    func testUserAuthSignatureIsBoundToTheNamedAlgorithm() throws {
        let key = try Self.makeKey()
        let sha256 = try NIOSSHPrivateKey(rsaKey: key, signatureAlgorithm: .sha256)
        let payload = UserAuthSignablePayload(
            sessionIdentifier: ByteBuffer(string: "id"),
            userName: "foo",
            serviceName: "ssh-connection",
            publicKey: sha256.publicKey
        )
        XCTAssertTrue(payload.bytes.readableBytesView.containsSequence("rsa-sha2-256".utf8))
        let signature = try sha256.sign(payload)
        XCTAssertTrue(sha256.publicKey.isValidSignature(signature, for: payload))
        var other = sha256.publicKey
        XCTAssertTrue(other.selectAlgorithm("rsa-sha2-512".utf8))
        XCTAssertFalse(other.isValidSignature(signature, for: payload))
    }

    func testUserAuthMessageRoundTrips() throws {
        for algorithm in NIOSSHRSASignatureAlgorithm.allCases {
            let key = try NIOSSHPrivateKey(rsaKey: Self.makeKey(), signatureAlgorithm: algorithm)
            let offer = NIOSSHUserAuthenticationOffer(
                username: "foo",
                serviceName: "",
                offer: .privateKey(.init(privateKey: key))
            )
            let message = try SSHMessage.UserAuthRequestMessage(request: offer, sessionID: ByteBuffer(string: "id"))
            var buffer = ByteBuffer()
            _ = buffer.writeUserAuthRequestMessage(message)
            let read = try XCTUnwrap(buffer.readUserAuthRequestMessage())
            guard case .publicKey(.known(let readKey, .some)) = read.method else {
                return XCTFail("the key was not recognised")
            }
            XCTAssertTrue(readKey.algorithmName.elementsEqual(algorithm.name))
        }
    }

    func testSHA1IsRejected() throws {
        var buffer = ByteBuffer()
        buffer.writeSSHString("ssh-rsa".utf8)
        buffer.writeSSHString([UInt8](repeating: 1, count: 256))
        XCTAssertThrowsError(try buffer.readSSHSignature())
        XCTAssertFalse(NIOSSHPublicKey.knownAlgorithms.contains { $0.elementsEqual("ssh-rsa".utf8) })
        XCTAssertFalse(SSHKeyExchangeStateMachine.supportedServerHostKeyAlgorithms.contains("ssh-rsa"))
        var key = try NIOSSHPrivateKey(rsaKey: Self.makeKey()).publicKey
        XCTAssertFalse(key.selectAlgorithm("ssh-rsa".utf8))
    }

    func testUnsafeKeysAreRejected() throws {
        XCTAssertThrowsError(try NIOSSHPrivateKey(rsaKey: Self.makeKey(bits: 1024)))
        let modulus = Data([0xC0]) + Data(repeating: 1, count: 255)
        XCTAssertNoThrow(try RSAPublicKey(modulus: modulus, exponent: Data([1, 0, 1])))
        for exponent in [Data(), Data([0]), Data([1]), Data([2]), Data(repeating: 3, count: 9)] {
            XCTAssertThrowsError(try RSAPublicKey(modulus: modulus, exponent: exponent))
        }
        XCTAssertThrowsError(try RSAPublicKey(modulus: Data(repeating: 0xFF, count: 4096), exponent: Data([3])))
        XCTAssertThrowsError(try RSAPublicKey(modulus: Data(), exponent: Data([3])))
        // A negative modulus.
        var buffer = ByteBuffer()
        buffer.writeSSHString("ssh-rsa".utf8)
        buffer.writeSSHString([1, 0, 1] as [UInt8])
        buffer.writeSSHString(modulus)
        XCTAssertThrowsError(try buffer.readSSHHostKey())
    }

    func testTruncatedInputNeverCrashes() throws {
        let key = try NIOSSHPrivateKey(rsaKey: Self.makeKey())
        var keyBytes = ByteBuffer()
        keyBytes.writeSSHHostKey(key.publicKey)
        for length in 0..<keyBytes.readableBytes {
            var slice = keyBytes.getSlice(at: 0, length: length)!
            XCTAssertNil(try? slice.readSSHHostKey())
        }
        let der = RSAPublicKeyDER.encode(modulus: Data(repeating: 0xAB, count: 256), exponent: Data([1, 0, 1]))
        XCTAssertNotNil(RSAPublicKeyDER.decode(der))
        for length in 0..<der.count { XCTAssertNil(RSAPublicKeyDER.decode(der.prefix(length))) }
        let digest = SHA256.hash(data: Data())
        for count in [0, 1, 255, 257, 10_000] {
            let signature = NIOSSHSignature(
                backingSignature: .rsa(.init(algorithm: .sha512, bytes: Data(repeating: 0xFF, count: count)))
            )
            XCTAssertFalse(key.publicKey.isValidSignature(signature, for: digest))
        }
    }

    func testKeyExchangeWithAnRSAHostKey() throws {
        for algorithm in NIOSSHRSASignatureAlgorithm.allCases {
            var (client, reply) = try Self.exchange(serverAlgorithm: algorithm)
            XCTAssertNoThrow(try client.handle(keyExchangeReply: reply))
        }
    }

    func testServerCannotSignWithAnAlgorithmItDidNotNegotiate() throws {
        var (client, reply) = try Self.exchange(serverAlgorithm: .sha512)
        guard case .rsa(var signature) = reply.signature.backingSignature else { return XCTFail("not RSA") }
        signature.algorithm = .sha256
        reply.signature = NIOSSHSignature(backingSignature: .rsa(signature))
        XCTAssertThrowsError(try client.handle(keyExchangeReply: reply)) {
            XCTAssertEqual(($0 as? NIOSSHError)?.type, .invalidExchangeHashSignature)
        }
    }

    /// Drives both sides up to the server's reply.
    private static func exchange(
        serverAlgorithm: NIOSSHRSASignatureAlgorithm
    ) throws -> (SSHKeyExchangeStateMachine, SSHMessage.KeyExchangeECDHReplyMessage) {
        func machine(_ role: SSHConnectionRole) -> SSHKeyExchangeStateMachine {
            SSHKeyExchangeStateMachine(
                allocator: ByteBufferAllocator(),
                loop: EmbeddedEventLoop(),
                role: role,
                remoteVersion: Constants.version,
                protectionSchemes: [AES256GCMOpenSSHTransportProtection.self],
                previousSessionIdentifier: nil
            )
        }
        let hostKey = try NIOSSHPrivateKey(rsaKey: Self.makeKey(), signatureAlgorithm: serverAlgorithm)
        var client = machine(
            .client(.init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate()))
        )
        var server = machine(
            .server(.init(hostKeys: [hostKey], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 0)))
        )
        let (serverMessage, clientMessage) = (server.createKeyExchangeMessage(), client.createKeyExchangeMessage())
        server.send(keyExchange: serverMessage)
        client.send(keyExchange: clientMessage)
        _ = try server.handle(keyExchange: clientMessage)
        guard case .keyExchangeInit(let initMessage) = try client.handle(keyExchange: serverMessage)?.first else {
            throw NIOSSHError.keyExchangeNegotiationFailure
        }
        client.send(keyExchangeInit: initMessage)
        guard case .keyExchangeReply(let reply) = try server.handle(keyExchangeInit: initMessage)?.first else {
            throw NIOSSHError.keyExchangeNegotiationFailure
        }
        return (client, reply)
    }
}

extension ByteBufferView {
    fileprivate func containsSequence<Other: Collection>(_ other: Other) -> Bool where Other.Element == UInt8 {
        self.indices.contains { self[$0...].starts(with: other) }
    }
}
#endif
