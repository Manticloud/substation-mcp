import Testing
import Foundation
import NIOCore
import NIOPosix
import NIOSSL
import NIOTLS
import Logging
@testable import OpenStackClient

/// A cloud whose endpoints are signed by a private authority is reachable
/// only when the `cacert` its clouds.yaml entry names is loaded. Before this
/// suite the entry was parsed and logged, and never used.
@Suite("Transport TLS")
struct TransportTLSTests {
    /// A server that presents `leaf`, which only `authority` vouches for.
    private func makeServer() throws -> TestServer {
        var config = TLSConfiguration.makeServerConfiguration(
            certificateChain: try NIOSSLCertificate.fromPEMBytes(Array(Fixture.leaf.utf8)).map { .certificate($0) },
            privateKey: .privateKey(try NIOSSLPrivateKey(bytes: Array(Fixture.leafKey.utf8), format: .pem))
        )
        config.applicationProtocols = ["http/1.1"]
        let server = TestServer(tls: try NIOSSLContext(configuration: config))
        try server.start()
        server.addHandler("/ok") { _ in (200, #"{"ok":true}"#, [("Content-Type", "application/json")]) }
        return server
    }

    private func makeTransport(_ cloud: CloudEntry) -> Transport {
        Transport(cloud: cloud, tokenSource: { "tok" }, maxConnectionsPerHost: 2,
                  requestTimeout: .seconds(10), logger: logger)
    }

    private let logger = Logger(label: "test-transport-tls")

    /// One TLS handshake with the server under `config`, as the transport's client makes it. Made here without
    /// that client, which retries a refused handshake until its connect timeout: a refusal would take 30 seconds.
    private func handshake(_ config: TLSConfiguration, port: Int) async throws {
        let context = try NIOSSLContext(configuration: config)
        let group = MultiThreadedEventLoopGroup.singleton
        let done = group.any().makePromise(of: Void.self)
        let channel = try await ClientBootstrap(group: group)
            .channelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    // No name given: the certificate is checked against the address, as for an https://127.0.0.1 URL.
                    try channel.pipeline.syncOperations.addHandler(NIOSSLClientHandler(context: context, serverHostname: nil))
                    try channel.pipeline.syncOperations.addHandler(HandshakeWaiter(done: done))
                }
            }
            .connect(host: "127.0.0.1", port: port).get()
        defer { channel.close(promise: nil) }
        try await done.futureResult.get()
    }

    /// A file holding `pem`, removed when the test ends.
    private func file(_ pem: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("cacert-\(UUID().uuidString).pem")
        try pem.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    @Test func aCloudIsReachedThroughTheAuthorityItsCacertNames() async throws {
        let server = try makeServer()
        defer { server.stop() }
        let cacert = try file(Fixture.authority)
        defer { try? FileManager.default.removeItem(at: cacert) }

        let transport = makeTransport(CloudEntry(name: "private", authURL: server.baseURL, cacert: cacert.path))
        defer { transport.syncShutdown() }
        // POST: a transport error on a GET is retried with backoff, which only slows a test.
        let (status, body, _) = try await transport.request(method: "POST", service: "test", path: "/ok")
        #expect(status == 200)
        #expect(String(decoding: body, as: UTF8.self).contains("ok"))
    }

    @Test func aCloudWithNoCacertIsRefusedWhenOnlyAPrivateAuthorityVouchesForIt() async throws {
        let server = try makeServer()
        defer { server.stop() }

        let config = Transport.tlsConfiguration(for: CloudEntry(name: "private"), logger: logger)
        await #expect(throws: (any Error).self) { try await handshake(config, port: server.port) }
    }

    @Test func anAuthorityThatDidNotSignTheServerIsNoHelp() async throws {
        let server = try makeServer()
        defer { server.stop() }
        let stranger = try file(Fixture.stranger)
        defer { try? FileManager.default.removeItem(at: stranger) }
        let authority = try file(Fixture.authority)
        defer { try? FileManager.default.removeItem(at: authority) }

        let wrong = Transport.tlsConfiguration(for: CloudEntry(name: "private", cacert: stranger.path), logger: logger)
        await #expect(throws: (any Error).self) { try await handshake(wrong, port: server.port) }
        // The same handshake with the authority that did sign it, so the refusals above are the certificate's.
        let right = Transport.tlsConfiguration(for: CloudEntry(name: "private", cacert: authority.path), logger: logger)
        try await handshake(right, port: server.port)
    }

    @Test func everyCertificateInABundleIsTrustedBesideTheSystems() throws {
        let cacert = try file(Fixture.stranger + Fixture.authority)
        defer { try? FileManager.default.removeItem(at: cacert) }

        let config = Transport.tlsConfiguration(for: CloudEntry(name: "private", cacert: cacert.path), logger: logger)
        let expected = try NIOSSLCertificate.fromPEMBytes(Array((Fixture.stranger + Fixture.authority).utf8))
        #expect(expected.count == 2)
        #expect(config.additionalTrustRoots == [.certificates(expected)])
        #expect(config.trustRoots == TLSConfiguration.makeClientConfiguration().trustRoots)   // added to, not replaced
        #expect(config.certificateVerification == .fullVerification)
    }

    @Test func aCacertThatCannotBeReadAddsNothingAndStopsNothing() throws {
        let missing = Transport.tlsConfiguration(
            for: CloudEntry(name: "private", cacert: "/nonexistent/\(UUID().uuidString).pem"), logger: logger)
        #expect(missing.additionalTrustRoots.isEmpty)
        #expect(missing.certificateVerification == .fullVerification)

        let junk = try file("not a certificate\n")
        defer { try? FileManager.default.removeItem(at: junk) }
        #expect(Transport.tlsConfiguration(for: CloudEntry(name: "private", cacert: junk.path), logger: logger)
            .additionalTrustRoots.isEmpty)
        #expect(Transport.tlsConfiguration(for: CloudEntry(name: "private", cacert: ""), logger: logger)
            .additionalTrustRoots.isEmpty)
    }

    @Test func verifyFalseStillTurnsVerificationOffForThatCloudOnly() {
        #expect(Transport.tlsConfiguration(for: CloudEntry(name: "lab", verify: false), logger: logger)
            .certificateVerification == .none)
        #expect(Transport.tlsConfiguration(for: CloudEntry(name: "prod"), logger: logger)
            .certificateVerification == .fullVerification)
    }
}

/// Completes `done` when the TLS handshake does, or fails it with what stopped the handshake.
private final class HandshakeWaiter: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    private let done: EventLoopPromise<Void>

    init(done: EventLoopPromise<Void>) { self.done = done }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if case .handshakeCompleted = event as? TLSUserEvent { done.succeed(()) }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        done.fail(error)
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        done.fail(ChannelError.eof)         // ignored once the handshake has completed
        context.fireChannelInactive()
    }
}

/// Certificates made for these tests alone, good until 2126: an authority, a
/// server certificate it signed for 127.0.0.1, and an authority that signed
/// nothing. The key is the server certificate's and guards nothing.
private enum Fixture {
    static let authority = """
    -----BEGIN CERTIFICATE-----
    MIIBlTCCATygAwIBAgIUHKMvPDhDzSzCs4WrKe/0FBD/8RIwCgYIKoZIzj0EAwIw
    KDEmMCQGA1UEAwwdc3Vic3RhdGlvbi1tY3AgdGVzdCBhdXRob3JpdHkwIBcNMjYx
    MjA0MDUwOTIyWhgPMjEyNjExMTAwNTA5MjJaMCgxJjAkBgNVBAMMHXN1YnN0YXRp
    b24tbWNwIHRlc3QgYXV0aG9yaXR5MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
    y8I4zQQzVE5CMpi4UQaK3fmR+r+ispiqmEu3vPrQX1dSw2c8decqp9B8kTDOgi9k
    pdtgfKqrcw0Jm1Se1s5SCKNCMEAwHQYDVR0OBBYEFK+vM9tiYVdtX3nULoAbamJG
    NgCRMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMC
    A0cAMEQCICFMByZh06TGYJmTU5gT/7UB9GK2yTzeZWZ00yNfXK0vAiBeaXgLKf8i
    HOBfvupB9BqEIDoGTGl6VzxbiIM+w30NGg==
    -----END CERTIFICATE-----
    """ + "\n"

    static let leaf = """
    -----BEGIN CERTIFICATE-----
    MIIBjTCCATSgAwIBAgIUBPLd+94Stau0JnjpGueS4waaOg8wCgYIKoZIzj0EAwIw
    KDEmMCQGA1UEAwwdc3Vic3RhdGlvbi1tY3AgdGVzdCBhdXRob3JpdHkwIBcNMjYx
    MjA0MDUwOTIyWhgPMjEyNjExMTAwNTA5MjJaMBQxEjAQBgNVBAMMCTEyNy4wLjAu
    MTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKIrf2aCkglmK0DRj4lEViqnjrUh
    s8TdNOBl3M+xWB6Qy6OggMsUzc1ugqMDM+aGnclFlRV4sCewwyy/lZFpfuSjTjBM
    MBoGA1UdEQQTMBGHBH8AAAGCCWxvY2FsaG9zdDAJBgNVHRMEAjAAMA4GA1UdDwEB
    /wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAKBggqhkjOPQQDAgNHADBEAiA/
    lbhi/BBgQxD8zVh4sxbPankXqOmmf5osSJFYCnHUyAIgR8jPzEJDjRlBullOg/PZ
    aAPomyliY2CcHJtFtaSkK9I=
    -----END CERTIFICATE-----
    """ + "\n"

    static let leafKey = """
    -----BEGIN PRIVATE KEY-----
    MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgRWbB1nikAPSdtlmr
    rgOCVdjNn+w90h8oC6bZLTNjz66hRANCAASiK39mgpIJZitA0Y+JRFYqp461IbPE
    3TTgZdzPsVgekMujoIDLFM3NboKjAzPmhp3JRZUVeLAnsMMsv5WRaX7k
    -----END PRIVATE KEY-----
    """ + "\n"

    static let stranger = """
    -----BEGIN CERTIFICATE-----
    MIIBgzCCASqgAwIBAgIUAIuHymATJLIp6JcomcXA0cpIN7UwCgYIKoZIzj0EAwIw
    JzElMCMGA1UEAwwcc3Vic3RhdGlvbi1tY3AgdGVzdCBzdHJhbmdlcjAgFw0yNjEy
    MDQwNTEwMDNaGA8yMTI2MTExMDA1MTAwM1owJzElMCMGA1UEAwwcc3Vic3RhdGlv
    bi1tY3AgdGVzdCBzdHJhbmdlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIET
    To/6BB9Z3Evg6dlR0NZdRAgvve8nliA1oTYc5L/qjfbMHJxrJkk2Y2KhbQzQdN/6
    x4iPt3h/yHw0XuvQvEKjMjAwMB0GA1UdDgQWBBQqSelQkuHuy4VsHGRwIWqLGY/g
    MzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIGCuIdj9KUynWl1Y
    RRiSWGfk/FWOa9Wkp79mEDIkJoeAAiApUVJaHNjZh+uoo95POle/Q73gcnRT3QSA
    XMvDL2v/rA==
    -----END CERTIFICATE-----
    """ + "\n"
}
