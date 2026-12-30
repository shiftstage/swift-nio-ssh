//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2020 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

protocol AcceptsKeyExchangeMessages {
    var keyExchangeStateMachine: SSHKeyExchangeStateMachine { get set }

    var parser: SSHPacketParser { get set }
}

extension AcceptsKeyExchangeMessages {
    mutating func receiveKeyExchangeMessage(
        _ message: SSHMessage.KeyExchangeMessage
    ) throws -> SSHConnectionStateMachine.StateMachineInboundProcessResult {
        let message = try self.keyExchangeStateMachine.handle(keyExchange: message)

        if self.keyExchangeStateMachine.negotiatedStrictKeyExchange {
            // Strict key exchange requires SSH_MSG_KEXINIT to be the very first packet. The parser has
            // already counted this one.
            guard self.parser.sequenceNumber == 1 else {
                throw NIOSSHError.protocolViolation(
                    protocolName: "key exchange",
                    violation: "Received a message before the initial key exchange message"
                )
            }
            self.parser.isStrictKeyExchange = true
        }

        if let message = message {
            return .emitMessage(message)
        } else {
            return .noMessage
        }
    }

    mutating func receiveKeyExchangeInitMessage(
        _ message: SSHMessage.KeyExchangeECDHInitMessage
    ) throws -> SSHConnectionStateMachine.StateMachineInboundProcessResult {
        let message = try self.keyExchangeStateMachine.handle(keyExchangeInit: message)

        if let message = message {
            return .emitMessage(message)
        } else {
            return .noMessage
        }
    }

    mutating func receiveKeyExchangeReplyMessage(
        _ message: SSHMessage.KeyExchangeECDHReplyMessage
    ) throws -> SSHConnectionStateMachine.StateMachineInboundProcessResult {
        let message = try self.keyExchangeStateMachine.handle(keyExchangeReply: message)
        return .possibleFutureMessage(message)
    }

    /// `SSH_MSG_IGNORE` and `SSH_MSG_DEBUG` are harmless, except in the unauthenticated part of a strict key
    /// exchange: there an attacker could have injected them to shift the sequence numbers.
    func receiveIgnorableKeyExchangeMessage(_ message: SSHMessage) throws {
        if self.parser.isStrictKeyExchange {
            throw NIOSSHError.protocolViolation(
                protocolName: "key exchange",
                violation: "Unexpected message during strict key exchange: \(message)"
            )
        }
    }

    mutating func receiveNewKeysMessage() throws {
        // Received a new keys message. Apply the encryption keys to the parser.
        let result = try self.keyExchangeStateMachine.handleNewKeys()
        try self.parser.addEncryption(result)
    }
}
