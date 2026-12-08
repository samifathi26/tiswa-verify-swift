import Foundation
import XCTest
@testable import TiswaVerify

final class TiswaVerifyTests: XCTestCase {
    private let config = TiswaVerifyConfiguration(publishableKey: "tsw_pk_test_x", program: "prg_1",
                                                  redirectURI: URL(string: "shopexample://tiswa/return")!,
                                                  apiBase: URL(string: "https://api.example.test/v1")!)

    func testPKCEMatchesRFC7636AppendixB() {
        let pkce = TiswaPKCE(verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        XCTAssertEqual(pkce.challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        let fresh = TiswaPKCE.generate()
        XCTAssertEqual(fresh.verifier.count, 43)
        XCTAssertNotNil(fresh.challenge.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression))
        XCTAssertNotEqual(fresh.verifier, TiswaPKCE.generate().verifier)
    }

    func testStartSendsAnAppCheckWithPKCEAndSheetURLIncludesFragmentSecret() async throws {
        let sent = Box<URLRequest>()
        let client = TiswaVerifyClient(configuration: config) { request in
            sent.value = request
            return Self.reply(200, #"{"request_id":"9b1c","env":"test","expires_at":"2027-01-01T00:00:00Z","app_link":"https://tiswa.app/v/#r=9b1c"}"#)
        }
        let check = try await client.start(nonce: "cart_1")
        let request = try XCTUnwrap(sent.value)
        XCTAssertEqual(request.url?.absoluteString, "https://api.example.test/v1/authorize/start")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Tiswa-Publishable-Key"), "tsw_pk_test_x")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Accept"), "application/json")
        XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "tiswa-verify-swift/\(tiswaVerifySwiftVersion)")
        XCTAssertEqual(request.timeoutInterval, 3)
        let idempotencyKey = try XCTUnwrap(request.value(forHTTPHeaderField: "Idempotency-Key"))
        XCTAssertNotNil(
            idempotencyKey.range(of: "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", options: .regularExpression),
            "Idempotency-Key must be a lowercase RFC 4122 UUID v4, got \(idempotencyKey)"
        )
        XCTAssertNotEqual(idempotencyKey, check.state)
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: try XCTUnwrap(request.httpBody)) as? [String: String])
        XCTAssertEqual(body["surface"], "app_link")
        XCTAssertEqual(body["redirect_uri"], "shopexample://tiswa/return")
        XCTAssertEqual(body["code_challenge"], check.pkce.challenge)
        XCTAssertEqual(body["code_challenge_method"], "S256")
        XCTAssertEqual(body["state"], check.state)
        XCTAssertEqual(body["nonce"], "cart_1")
        XCTAssertNil(body["code_verifier"], "the verifier never leaves the app")
        XCTAssertGreaterThanOrEqual(try XCTUnwrap(body["browser_secret"]).count, 32)
        XCTAssertEqual(check.appLink.absoluteString, "https://tiswa.app/v/#r=9b1c")
        XCTAssertEqual(check.env, "test")
        XCTAssertEqual(check.expiresAt, "2027-01-01T00:00:00Z")
        XCTAssertEqual(try check.sheetURL(base: config.sheetBase).absoluteString, "https://verify.tiswa.app/r/9b1c#s=\(check.browserSecret)")
        XCTAssertEqual(try check.sheetURL(base: config.sheetBase, lang: "ar").absoluteString, "https://verify.tiswa.app/r/9b1c?lang=ar#s=\(check.browserSecret)")
    }

    func testStartRetriesTransientErrorWithSameIdempotencyKey() async throws {
        let keys = Box<[String]>([])
        let count = Box<Int>(0)
        let client = TiswaVerifyClient(configuration: config) { request in
            keys.value?.append(request.value(forHTTPHeaderField: "Idempotency-Key") ?? "")
            let n = count.value ?? 0
            count.value = n + 1
            if n == 0 {
                return Self.reply(503, #"{"error":{"code":"internal_error","message":"Busy"}}"#, headers: ["Retry-After": "0"])
            }
            return Self.reply(200, #"{"request_id":"9b1c","env":"test","app_link":"https://tiswa.app/v/#r=9b1c"}"#)
        }
        let check = try await client.start()
        XCTAssertEqual(check.requestID, "9b1c")
        XCTAssertEqual(keys.value?.count, 2)
        XCTAssertEqual(keys.value?.first, keys.value?.last)
    }

    func testAPIErrorsCarryTheirCodeAndRequestIDAndRefuseRedirects() async {
        let client = TiswaVerifyClient(configuration: config) { _ in
            Self.reply(400, #"{"error":{"code":"invalid_redirect_uri","message":"Register it first."}}"#, headers: ["Tiswa-Request-Id": "req_abc"])
        }
        do {
            _ = try await client.start()
            XCTFail("should throw")
        } catch {
            XCTAssertEqual(error as? TiswaVerifyError, .api(status: 400, code: "invalid_redirect_uri", message: "Register it first.", requestID: "req_abc", retryAfter: nil))
        }

        let redirectClient = TiswaVerifyClient(configuration: config) { _ in
            Self.reply(302, "", headers: ["Location": "https://evil.example/steal"])
        }
        do {
            _ = try await redirectClient.start()
            XCTFail("should throw redirectRefused")
        } catch {
            XCTAssertEqual(error as? TiswaVerifyError, .redirectRefused)
        }
    }

    func testPollOmitsIdempotencyKeyHandles429AndStates() async throws {
        let answers = Box<[(Int, String, [String: String])]>([
            (200, #"{"status":"open"}"#, [:]),
            (429, #"{"error":{"code":"rate_limited"}}"#, ["RateLimit-Reset": "4"]),
            (200, #"{"status":"approved","code_already_issued":true,"state":"s"}"#, [:]),
            (200, #"{"status":"approved","code":"vc_ab","state":"st 1&x"}"#, [:]),
            (200, #"{"status":"declined"}"#, [:]),
            (200, #"{"status":"expired"}"#, [:]),
            (200, #"{"status":"approved","code":"vc_cd","state":"other"}"#, [:]),
        ])
        let client = TiswaVerifyClient(configuration: config) { request in
            XCTAssertTrue(request.url!.path.hasSuffix("/authorize/9b1c/result"))
            XCTAssertNil(request.value(forHTTPHeaderField: "Idempotency-Key"), "result polls must not send Idempotency-Key")
            let next = answers.value!.removeFirst()
            return Self.reply(next.0, next.1, headers: next.2)
        }
        let check = Self.check()
        let polls = [try await client.poll(check), try await client.poll(check), try await client.poll(check),
                     try await client.poll(check), try await client.poll(check), try await client.poll(check),
                     try await client.poll(check)]
        XCTAssertEqual(polls, [.waiting, .rateLimited(retryAfter: 4), .returning, .code("vc_ab"), .failed(.notEligible), .failed(.expired), .failed(.stateMismatch)])
    }

    func testAuthorizeURLBuilder() throws {
        let pkce = TiswaPKCE.generate()
        let url = try TiswaVerifyClient.authorizeURL(
            clientID: "cli_0123456789abcdef01234567",
            redirectURI: URL(string: "shopexample://tiswa/return")!,
            codeChallenge: pkce.challenge,
            state: "st_1",
            nonce: "cart_1",
            program: "prg_1",
            lang: "ar"
        )
        let comps = try XCTUnwrap(URLComponents(url: url, resolvingAgainstBaseURL: false))
        XCTAssertEqual(comps.scheme, "https")
        XCTAssertEqual(comps.host, "verify.tiswa.app")
        XCTAssertEqual(comps.path, "/authorize")
        let q = Dictionary(uniqueKeysWithValues: (comps.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(q["client_id"], "cli_0123456789abcdef01234567")
        XCTAssertEqual(q["code_challenge"], pkce.challenge)
        XCTAssertEqual(q["code_challenge_method"], "S256")
        XCTAssertEqual(q["scope"], "openid verify:student")
        XCTAssertEqual(q["lang"], "ar")

        XCTAssertThrowsError(try TiswaVerifyClient.authorizeURL(
            clientID: "cli_1",
            redirectURI: URL(string: "javascript:alert(1)")!,
            codeChallenge: pkce.challenge
        ))
    }

    func testOnlyTiswaLinksOpen() {
        XCTAssertTrue(TiswaVerifyClient.isTiswaLink(URL(string: "https://tiswa.app/v/#r=1")!))
        XCTAssertTrue(TiswaVerifyClient.isTiswaLink(URL(string: "https://verify.tiswa.app/x")!))
        XCTAssertFalse(TiswaVerifyClient.isTiswaLink(URL(string: "http://tiswa.app/v")!))
        XCTAssertFalse(TiswaVerifyClient.isTiswaLink(URL(string: "https://eviltiswa.app/v")!))
        XCTAssertFalse(TiswaVerifyClient.isTiswaLink(URL(string: "https://tiswa.app.evil.test/v")!))
        XCTAssertFalse(TiswaVerifyClient.isTiswaLink(URL(string: "https://user@tiswa.app/v")!))
    }

    func testReturnURLParsingRejectsDuplicatesAndMismatches() throws {
        let check = Self.check()
        let ok = TiswaVerifyReturn.parse(URL(string: "shopexample://tiswa/return?code=vc_0a1b&state=st%201%26x")!, check: check)
        XCTAssertEqual(try ok?.get(), TiswaVerifyResult(code: "vc_0a1b", codeVerifier: check.pkce.verifier,
                                                        redirectURI: "shopexample://tiswa/return", state: "st 1&x", requestID: "9b1c"))
        XCTAssertEqual(parseError("shopexample://tiswa/return?code=vc_1&state=other", check), .stateMismatch)
        XCTAssertEqual(parseError("shopexample://tiswa/return?code=vc_1&code=vc_2&state=st%201%26x", check), .invalidResponse)
        XCTAssertEqual(parseError("shopexample://tiswa/return?code=vc_1&state=st%201%26x&state=other", check), .invalidResponse)
        XCTAssertEqual(parseError("shopexample://tiswa/return?error=access_denied&state=st%201%26x", check), .cancelled)
        XCTAssertEqual(parseError("shopexample://tiswa/return?code=nope&state=st%201%26x", check), .invalidResponse)
        XCTAssertNil(TiswaVerifyReturn.parse(URL(string: "shopexample://orders/12?code=vc_1")!, check: check), "another deep link is not ours")
        XCTAssertNil(TiswaVerifyReturn.parse(URL(string: "otherapp://tiswa/return?code=vc_1")!, check: check))

        let link = URL(string: "https://shop.example.sa/tiswa/app-callback?from=tiswa")!
        XCTAssertTrue(TiswaVerifyReturn.matches(URL(string: "https://SHOP.example.sa/tiswa/app-callback?from=tiswa&code=vc_1")!, redirect: link))
        XCTAssertFalse(TiswaVerifyReturn.matches(URL(string: "https://shop.example.sa/tiswa/other?code=vc_1")!, redirect: link))
    }

    func testRedirectIsRejected() async throws {
        let delegate = TiswaNoRedirectDelegate()
        let session = URLSession(configuration: .ephemeral)
        let task = session.dataTask(with: URL(string: "https://api.example.test/v1/authorize/start")!)
        let response = HTTPURLResponse(
            url: URL(string: "https://api.example.test/v1/authorize/start")!,
            statusCode: 302,
            httpVersion: nil,
            headerFields: ["Location": "https://evil.example/steal"]
        )!
        let next = URLRequest(url: URL(string: "https://evil.example/steal")!)
        let redirected = await delegate.urlSession(session, task: task, willPerformHTTPRedirection: response, newRequest: next)
        XCTAssertNil(redirected, "HTTP redirects must never be followed")
        session.invalidateAndCancel()
    }

    func testConfigEnforcesHTTPSRejectsSecretKeyBadProgramRedirectTimingsAndPKCE() async throws {
        let badKeyConfig = TiswaVerifyConfiguration(
            publishableKey: "tsw_sk_live_secret",
            program: "prg_1",
            redirectURI: URL(string: "shopexample://tiswa/return")!
        )
        XCTAssertThrowsError(try badKeyConfig.validate())
        do {
            _ = try await TiswaVerifyClient(configuration: badKeyConfig) { _ in Self.reply(200, "{}") }.start()
            XCTFail("Expected invalidConfiguration")
        } catch {
            XCTAssertEqual(error as? TiswaVerifyError, .invalidConfiguration)
        }

        XCTAssertThrowsError(try TiswaVerifyConfiguration(publishableKey: "tsw_pk_test_x", program: "  ", redirectURI: URL(string: "shopexample://tiswa/return")!).validate())
        XCTAssertThrowsError(try TiswaVerifyConfiguration(publishableKey: "tsw_pk_test_x", program: "prg_1", redirectURI: URL(string: "http://evil.example/cb")!).validate())
        XCTAssertThrowsError(try TiswaVerifyConfiguration(publishableKey: "tsw_pk_test_x", program: "prg_1", redirectURI: URL(string: "javascript:alert(1)")!).validate())
        XCTAssertThrowsError(try TiswaVerifyConfiguration(publishableKey: "tsw_pk_test_x", program: "prg_1", redirectURI: URL(string: "shopexample://tiswa/return")!, pollInterval: 0).validate())
        XCTAssertThrowsError(try TiswaVerifyConfiguration(publishableKey: "tsw_pk_test_x", program: "prg_1", redirectURI: URL(string: "shopexample://tiswa/return")!, deadline: -1).validate())
        XCTAssertThrowsError(try Self.check().sheetURL(base: URL(string: "http://verify.tiswa.app")!))

        let loopbackConfig = TiswaVerifyConfiguration(
            publishableKey: "tsw_pk_test_x",
            program: "prg_1",
            redirectURI: URL(string: "shopexample://tiswa/return")!,
            apiBase: URL(string: "http://127.0.0.1:4800/v1")!,
            sheetBase: URL(string: "http://localhost:4800")!
        )
        XCTAssertNoThrow(try loopbackConfig.validate())

        for badVerifier in ["short", String(repeating: "a", count: 42), String(repeating: "a", count: 129), String(repeating: "a", count: 43) + "!"] {
            XCTAssertFalse(TiswaPKCE.isValidVerifier(badVerifier))
            XCTAssertThrowsError(try TiswaPKCE(validating: badVerifier))
        }
        XCTAssertNoThrow(try TiswaPKCE(validating: String(repeating: "aZ09._~-", count: 16)))
    }

    // MARK: Helpers

    private func parseError(_ url: String, _ check: TiswaVerifyCheck) -> TiswaVerifyError? {
        guard case .failure(let error)? = TiswaVerifyReturn.parse(URL(string: url)!, check: check) else { return nil }
        return error
    }

    private static func check() -> TiswaVerifyCheck {
        TiswaVerifyCheck(requestID: "9b1c", appLink: URL(string: "https://tiswa.app/v/#r=9b1c")!, pkce: .generate(), state: "st 1&x",
                         browserSecret: String(repeating: "b", count: 43), nonce: nil, redirectURI: URL(string: "shopexample://tiswa/return")!)
    }

    private static func reply(_ status: Int, _ json: String, headers: [String: String] = [:]) -> (Data, HTTPURLResponse) {
        (Data(json.utf8), HTTPURLResponse(url: URL(string: "https://api.example.test")!, statusCode: status, httpVersion: nil, headerFields: headers)!)
    }
}

private final class Box<T>: @unchecked Sendable {
    var value: T?
    init(_ value: T? = nil) { self.value = value }
}
