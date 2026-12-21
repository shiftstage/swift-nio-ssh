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

import Crypto
import Foundation
import NIOCore

#if canImport(Security)
import Security
#endif

/// The signature algorithms NIOSSH can use with an RSA key (RFC 8332).
///
/// The original `ssh-rsa` algorithm signs with SHA-1 and is deliberately not supported.
public enum NIOSSHRSASignatureAlgorithm: Hashable, Sendable, CaseIterable {
    case sha512
    case sha256

    /// The name of the algorithm on the wire. Unlike every other key type, this is not the name of the key format.
    internal var name: String.UTF8View {
        switch self {
        case .sha512:
            return "rsa-sha2-512".utf8
        case .sha256:
            return "rsa-sha2-256".utf8
        }
    }

    internal init?<Bytes: Collection>(name: Bytes) where Bytes.Element == UInt8 {
        guard let match = Self.allCases.first(where: { name.elementsEqual($0.name) }) else {
            return nil
        }
        self = match
    }
}

/// An RSA public key. All arithmetic is delegated to Security.framework.
internal struct RSAPublicKey: @unchecked Sendable {
    // @unchecked: `SecKey` is an immutable, thread-safe reference that is not annotated as `Sendable`.

    /// The keys we accept. The lower bound is a security decision, the upper bound limits the work an
    /// unauthenticated peer can make us do.
    static let supportedModulusBits = 2048...16384

    /// Big-endian magnitudes, without leading zeros.
    let modulus: Data
    let exponent: Data

    /// The algorithm this key is used with. This is not a part of the key's identity.
    var algorithm: NIOSSHRSASignatureAlgorithm

    #if canImport(Security)
    private let key: SecKey
    #endif

    init(modulus: Data, exponent: Data, algorithm: NIOSSHRSASignatureAlgorithm = .sha512) throws {
        let modulus = Data(modulus.drop(while: { $0 == 0 }))
        let exponent = Data(exponent.drop(while: { $0 == 0 }))
        let bits = modulus.count * 8 - (modulus.first?.leadingZeroBitCount ?? 0)

        guard Self.supportedModulusBits.contains(bits) else {
            throw NIOSSHError.invalidSSHMessage(reason: "unsupported RSA key size: \(bits) bits")
        }
        guard (1...8).contains(exponent.count), exponent.last! & 1 == 1, exponent != Data([1]) else {
            throw NIOSSHError.invalidSSHMessage(reason: "invalid RSA public exponent")
        }

        self.modulus = modulus
        self.exponent = exponent
        self.algorithm = algorithm

        #if canImport(Security)
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic,
        ]
        let encoded = RSAPublicKeyDER.encode(modulus: modulus, exponent: exponent)
        guard let key = SecKeyCreateWithData(encoded as CFData, attributes as CFDictionary, nil) else {
            throw NIOSSHError.invalidSSHMessage(reason: "invalid RSA public key")
        }
        self.key = key
        #else
        throw NIOSSHError.unknownPublicKey(algorithm: "ssh-rsa")
        #endif
    }

    func isValidSignature<Bytes: DataProtocol>(_ signature: RSASignature, for bytes: Bytes) -> Bool {
        #if canImport(Security)
        // Some implementations strip leading zeros from the signature: RFC 8332 section 3 asks for a fixed width.
        guard signature.bytes.count <= self.modulus.count else { return false }
        let padded = Data(repeating: 0, count: self.modulus.count - signature.bytes.count) + signature.bytes
        return SecKeyVerifySignature(
            self.key,
            signature.algorithm.secKeyAlgorithm,
            Data(bytes) as CFData,
            padded as CFData,
            nil
        )
        #else
        return false
        #endif
    }
}

extension RSAPublicKey: Hashable {
    static func == (lhs: RSAPublicKey, rhs: RSAPublicKey) -> Bool {
        lhs.modulus == rhs.modulus && lhs.exponent == rhs.exponent
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(self.modulus)
        hasher.combine(self.exponent)
    }
}

internal struct RSASignature: Hashable, Sendable {
    var algorithm: NIOSSHRSASignatureAlgorithm
    var bytes: Data
}

#if canImport(Security)
extension NIOSSHRSASignatureAlgorithm {
    fileprivate var secKeyAlgorithm: SecKeyAlgorithm {
        switch self {
        case .sha512:
            return .rsaSignatureMessagePKCS1v15SHA512
        case .sha256:
            return .rsaSignatureMessagePKCS1v15SHA256
        }
    }
}

/// An RSA private key held by Security.framework.
internal struct RSAPrivateKey: @unchecked Sendable {
    // @unchecked: see `RSAPublicKey`.
    private let key: SecKey
    let publicKey: RSAPublicKey

    init(_ key: SecKey, algorithm: NIOSSHRSASignatureAlgorithm) throws {
        guard SecKeyIsAlgorithmSupported(key, .sign, algorithm.secKeyAlgorithm),
            let publicKey = SecKeyCopyPublicKey(key),
            let encoded = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
            let (modulus, exponent) = RSAPublicKeyDER.decode(encoded)
        else {
            throw NIOSSHError.unknownPublicKey(algorithm: "the key is not an RSA private key")
        }
        self.key = key
        self.publicKey = try RSAPublicKey(modulus: modulus, exponent: exponent, algorithm: algorithm)
    }

    func signature<Bytes: DataProtocol>(for bytes: Bytes) throws -> RSASignature {
        let algorithm = self.publicKey.algorithm
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, algorithm.secKeyAlgorithm, Data(bytes) as CFData, &error)
        else {
            throw error!.takeRetainedValue() as Error
        }
        return RSASignature(algorithm: algorithm, bytes: signature as Data)
    }
}

extension NIOSSHPrivateKey {
    /// Creates a private key from an RSA key held by Security.framework.
    ///
    /// A server that rejects `rsa-sha2-512` may still accept `rsa-sha2-256`: offer the same key once more with the
    /// other algorithm.
    public init(rsaKey key: SecKey, signatureAlgorithm: NIOSSHRSASignatureAlgorithm = .sha512) throws {
        self.init(backingKey: .rsa(try RSAPrivateKey(key, algorithm: signatureAlgorithm)))
    }
}
#endif

/// The PKCS#1 `RSAPublicKey` structure: `SEQUENCE { INTEGER n, INTEGER e }`.
internal enum RSAPublicKeyDER {
    static func encode(modulus: Data, exponent: Data) -> Data {
        self.element(0x30, self.integer(modulus) + self.integer(exponent))
    }

    static func decode(_ der: Data) -> (modulus: Data, exponent: Data)? {
        var outer = der[...]
        guard var body = self.read(0x30, from: &outer), outer.isEmpty,
            let modulus = self.read(0x02, from: &body),
            let exponent = self.read(0x02, from: &body), body.isEmpty
        else {
            return nil
        }
        return (Data(modulus), Data(exponent))
    }

    private static func integer(_ magnitude: Data) -> Data {
        // A leading zero keeps the integer positive.
        self.element(0x02, (magnitude.first ?? 0) & 0x80 == 0 ? magnitude : Data([0]) + magnitude)
    }

    private static func element(_ tag: UInt8, _ content: Data) -> Data {
        var result = Data([tag])
        if content.count < 0x80 {
            result.append(UInt8(content.count))
        } else {
            let length = withUnsafeBytes(of: UInt32(content.count).bigEndian) { Data($0.drop(while: { $0 == 0 })) }
            result.append(0x80 | UInt8(length.count))
            result.append(length)
        }
        return result + content
    }

    private static func read(_ tag: UInt8, from data: inout Data.SubSequence) -> Data.SubSequence? {
        guard data.popFirst() == tag, let first = data.popFirst() else { return nil }
        var length = Int(first)
        if first & 0x80 != 0 {
            let count = Int(first & 0x7f)
            guard (1...4).contains(count), data.count >= count else { return nil }
            length = data.prefix(count).reduce(0) { $0 << 8 | Int($1) }
            data = data.dropFirst(count)
        }
        guard data.count >= length else { return nil }
        defer { data = data.dropFirst(length) }
        return data.prefix(length)
    }
}

extension ByteBuffer {
    mutating func writeRSAPublicKey(_ key: RSAPublicKey) -> Int {
        // For RSA the key format is `mpint e` followed by `mpint n`.
        self.writePositiveMPInt(key.exponent) + self.writePositiveMPInt(key.modulus)
    }

    /// Not safe to call from arbitrary code as this does not return the reader index on failure: it relies on the
    /// caller performing the rewind.
    mutating func readRSAPublicKey() throws -> NIOSSHPublicKey? {
        guard let exponent = self.readSSHString(), let modulus = self.readSSHString() else {
            return nil
        }
        for value in [exponent, modulus] where (value.readableBytesView.first ?? 0) & 0x80 != 0 {
            throw NIOSSHError.invalidSSHMessage(reason: "negative RSA key component")
        }
        return NIOSSHPublicKey(
            backingKey: .rsa(
                try RSAPublicKey(modulus: Data(modulus.readableBytesView), exponent: Data(exponent.readableBytesView))
            )
        )
    }

    mutating func writeRSASignature(_ signature: RSASignature) -> Int {
        self.writeSSHString(signature.algorithm.name) + self.writeSSHString(signature.bytes)
    }
}
