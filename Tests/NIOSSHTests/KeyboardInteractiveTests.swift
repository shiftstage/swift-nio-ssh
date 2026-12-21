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

import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

private final class AnsweringDelegate: NIOSSHClientUserAuthenticationDelegate {
    var answers: [[String]]
    var challenges: [NIOSSHKeyboardInteractiveChallenge] = []
    var availableMethods: [NIOSSHAvailableUserAuthenticationMethods] = []

    init(answers: [[String]]) {
        self.answers = answers
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        self.availableMethods.append(availableMethods)
        nextChallengePromise.succeed(.init(username: "foo", serviceName: "", offer: .keyboardInteractive))
    }

    func respondToChallenge(
        _ challenge: NIOSSHKeyboardInteractiveChallenge,
        responsePromise: EventLoopPromise<[String]>
    ) {
        self.challenges.append(challenge)
        // An empty list stands for a user who is still typing.
        if self.answers.isEmpty {
            responsePromise.futureResult.whenFailure { _ in }
            self.pending = responsePromise
        } else {
            responsePromise.succeed(self.answers.removeFirst())
        }
    }

    var pending: EventLoopPromise<[String]>?
}

final class KeyboardInteractiveTests: XCTestCase {
    private var loop: EmbeddedEventLoop!

    private static let request = SSHMessage.UserAuthRequestMessage(
        username: "foo",
        service: "ssh-connection",
        method: .keyboardInteractive
    )

    private static let password = SSHMessage.UserAuthInfoRequestMessage(
        challenge: .init(name: "", instruction: "", prompts: [.init(text: "Password: ", echo: false)])
    )

    override func setUp() {
        self.loop = EmbeddedEventLoop()
    }

    override func tearDown() {
        XCTAssertNoThrow(try self.loop.syncShutdownGracefully())
        self.loop = nil
    }

    private func machine(
        _ delegate: NIOSSHClientUserAuthenticationDelegate,
        sent request: SSHMessage.UserAuthRequestMessage = KeyboardInteractiveTests.request
    ) throws -> UserAuthenticationStateMachine {
        var machine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: ByteBuffer(repeating: 0, count: 32)
        )
        machine.sendServiceRequest(machine.beginAuthentication()!)
        let first = try machine.receiveServiceAccept(.init(service: "ssh-userauth"))
        XCTAssertNotNil(try first?.wait())
        machine.sendUserAuthRequest(request)
        return machine
    }

    private func assertViolation(_ body: @autoclosure () throws -> Void, line: UInt = #line) {
        XCTAssertThrowsError(try body(), line: line) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation, line: line)
        }
    }

    // MARK: Messages

    func testRequestOnTheWire() {
        var buffer = ByteBuffer()
        buffer.writeSSHMessage(.userAuthRequest(Self.request))

        var expected = ByteBuffer()
        expected.writeInteger(UInt8(50))
        for field in ["foo", "ssh-connection", "keyboard-interactive", "", ""] {
            expected.writeSSHString(field.utf8)
        }
        XCTAssertEqual(buffer, expected)
    }

    func testResponseOnTheWire() {
        var buffer = ByteBuffer()
        buffer.writeSSHMessage(.userAuthInfoResponse(.init(responses: ["пароль", ""])))

        var expected = ByteBuffer()
        expected.writeInteger(UInt8(61))
        expected.writeInteger(UInt32(2))
        expected.writeSSHString("пароль".utf8)
        expected.writeSSHString("".utf8)
        XCTAssertEqual(buffer, expected)
    }

    private func infoRequest(promptCount: UInt32) -> ByteBuffer {
        var buffer = ByteBuffer()
        buffer.writeInteger(UInt8(60))
        for field in ["Title", "Read me", "en"] {
            buffer.writeSSHString(field.utf8)
        }
        buffer.writeInteger(promptCount)
        buffer.writeSSHString("Password: ".utf8)
        buffer.writeSSHBoolean(false)
        buffer.writeSSHString("Code: ".utf8)
        buffer.writeSSHBoolean(true)
        return buffer
    }

    func testReadingInfoRequest() throws {
        let bytes = self.infoRequest(promptCount: 2)
        var buffer = bytes
        XCTAssertEqual(
            try buffer.readSSHMessage(expectingInfoRequest: true),
            .userAuthInfoRequest(
                .init(
                    challenge: .init(
                        name: "Title",
                        instruction: "Read me",
                        prompts: [.init(text: "Password: ", echo: false), .init(text: "Code: ", echo: true)]
                    )
                )
            )
        )
        XCTAssertEqual(buffer.readableBytes, 0)

        for length in 0..<bytes.readableBytes {
            var partial = bytes.getSlice(at: 0, length: length)!
            XCTAssertNil(try partial.readSSHMessage(expectingInfoRequest: true))
            XCTAssertEqual(partial.readableBytes, length)
        }
    }

    func testPromptCountIsNotTrusted() throws {
        var buffer = self.infoRequest(promptCount: .max)
        XCTAssertNil(try buffer.readSSHMessage(expectingInfoRequest: true))
    }

    func testInfoRequestIsNotReadUnlessExpected() {
        var buffer = self.infoRequest(promptCount: 2)
        XCTAssertThrowsError(try buffer.readSSHMessage())
    }

    // MARK: Methods

    func testMethodIsReportedToTheDelegate() throws {
        let delegate = AnsweringDelegate(answers: [])
        var machine = try self.machine(delegate)
        _ = try machine.receiveUserAuthFailure(
            .init(authentications: ["publickey", "keyboard-interactive"], partialSuccess: false)
        )
        XCTAssertEqual(delegate.availableMethods, [.all, [.publicKey, .keyboardInteractive]])
    }

    func testServersDoNotAdvertiseTheMethod() {
        XCTAssertFalse(NIOSSHAvailableUserAuthenticationMethods.all.contains(.keyboardInteractive))
        XCTAssertEqual(NIOSSHAvailableUserAuthenticationMethods.all.strings, ["password", "publickey", "hostbased"])
    }

    // MARK: State machine

    func testPasswordThenCodeThenNotice() throws {
        let delegate = AnsweringDelegate(answers: [["secret"], ["123456"], []])
        var machine = try self.machine(delegate)
        let challenges: [NIOSSHKeyboardInteractiveChallenge] = [
            Self.password.challenge,
            .init(name: "", instruction: "", prompts: [.init(text: "Code: ", echo: true)]),
            .init(name: "", instruction: "Your password expires tomorrow", prompts: []),
        ]
        for (challenge, answer) in zip(challenges, delegate.answers) {
            let response = try machine.receiveUserAuthInfoRequest(.init(challenge: challenge)).wait()
            XCTAssertEqual(response.responses, answer)
            machine.sendUserAuthInfoResponse(response)
        }
        XCTAssertEqual(delegate.challenges, challenges)
        XCTAssertNoThrow(try machine.receiveUserAuthSuccess())
    }

    func testRejectedAnswerAllowsAnotherAttempt() throws {
        let delegate = AnsweringDelegate(answers: [["wrong"], ["secret"]])
        var machine = try self.machine(delegate)
        machine.sendUserAuthInfoResponse(try machine.receiveUserAuthInfoRequest(Self.password).wait())

        let next = try machine.receiveUserAuthFailure(
            .init(authentications: ["keyboard-interactive"], partialSuccess: false)
        )
        XCTAssertEqual(try next?.wait(), Self.request)
        machine.sendUserAuthRequest(Self.request)
        machine.sendUserAuthInfoResponse(try machine.receiveUserAuthInfoRequest(Self.password).wait())
        XCTAssertNoThrow(try machine.receiveUserAuthSuccess())
    }

    func testWrongNumberOfAnswersIsAnError() throws {
        for answers in [[], ["one", "two"]] {
            var machine = try self.machine(AnsweringDelegate(answers: [answers]))
            XCTAssertThrowsError(try machine.receiveUserAuthInfoRequest(Self.password).wait()) { error in
                XCTAssertEqual((error as? NIOSSHError)?.type, .unansweredChallenge)
            }
        }
    }

    func testDelegateWithoutAnswersFails() throws {
        var machine = try self.machine(InfinitePasswordDelegate())
        XCTAssertThrowsError(try machine.receiveUserAuthInfoRequest(Self.password).wait()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .unansweredChallenge)
        }
    }

    func testQuestionsAreOnlyAllowedWhenOffered() throws {
        // A server that asks questions in response to a password must not have them shown to the user.
        let delegate = AnsweringDelegate(answers: [["secret"]])
        var machine = try self.machine(
            delegate,
            sent: .init(username: "foo", service: "ssh-connection", method: .password("bar"))
        )
        self.assertViolation(_ = try machine.receiveUserAuthInfoRequest(Self.password))
        XCTAssertEqual(delegate.challenges, [])
    }

    func testServerMustWaitForTheAnswer() throws {
        let delegate = AnsweringDelegate(answers: [])
        var machine = try self.machine(delegate)
        let response = try machine.receiveUserAuthInfoRequest(Self.password)

        self.assertViolation(_ = try machine.receiveUserAuthInfoRequest(Self.password))
        self.assertViolation(try machine.receiveUserAuthSuccess())
        self.assertViolation(
            _ = try machine.receiveUserAuthFailure(.init(authentications: [], partialSuccess: false))
        )

        // The user's answer is still delivered once: the machine has not moved on without it.
        delegate.pending?.succeed(["secret"])
        XCTAssertEqual(try response.wait().responses, ["secret"])
    }

    func testServerRejectsTheMethod() throws {
        var machine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 0))),
            loop: self.loop,
            sessionID: ByteBuffer(repeating: 0, count: 32)
        )
        machine.sendServiceAccept(try machine.receiveServiceRequest(.init(service: "ssh-userauth"))!)
        guard case .failure? = try machine.receiveUserAuthRequest(Self.request)?.wait() else {
            return XCTFail("Expected a failure")
        }
        self.assertViolation(_ = try machine.receiveUserAuthInfoRequest(Self.password))
    }
}
