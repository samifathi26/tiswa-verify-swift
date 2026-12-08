import Foundation

public let tiswaVerifySwiftVersion = "0.1.0"

/// Your app's Verify with tiswa setup. Use the publishable key (`tsw_pk_…`), never the secret one.
public struct TiswaVerifyConfiguration: Sendable {
    public var publishableKey: String
    public var program: String
    /// Registered in the console for this client: a universal link you own
    /// (`https://shop.example.sa/tiswa/app-callback`) or a custom scheme (`shopexample://tiswa`).
    public var redirectURI: URL
    public var apiBase: URL
    public var sheetBase: URL
    /// Optional sheet language override (`"en"` or `"ar"`).
    public var lang: String?
    /// Per-request network timeout in seconds. Defaults to 3 s so checkout never stalls.
    public var timeout: TimeInterval
    /// Maximum retries for `start()` on transient 5xx / 429 / network errors (reusing the same Idempotency-Key). Default 1.
    public var maxRetries: Int
    /// How often the check is polled while the shopper is away (the backstop for a lost return).
    public var pollInterval: TimeInterval
    /// A check lasts 10 minutes on the server; the SDK gives up a little after that, offline or not.
    public var deadline: TimeInterval

    public init(publishableKey: String, program: String, redirectURI: URL,
                apiBase: URL = URL(string: "https://api.tiswa.app/v1")!,
                sheetBase: URL = URL(string: "https://verify.tiswa.app")!,
                lang: String? = nil,
                timeout: TimeInterval = 3,
                maxRetries: Int = 1,
                pollInterval: TimeInterval = 2, deadline: TimeInterval = 660) {
        self.publishableKey = publishableKey
        self.program = program
        self.redirectURI = redirectURI
        self.apiBase = apiBase
        self.sheetBase = sheetBase
        self.lang = lang
        self.timeout = timeout
        self.maxRetries = maxRetries
        self.pollInterval = pollInterval
        self.deadline = deadline
    }

    /// Validates `publishableKey` (rejecting `tsw_sk_*` secret keys), `program`, `redirectURI`,
    /// timing bounds, and enforces `https://` (or loopback `http://`) on `apiBase` and `sheetBase`.
    public func validate() throws {
        let trimmedKey = publishableKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedProgram = program.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedKey.isEmpty, !trimmedKey.hasPrefix("tsw_sk_"),
              !trimmedProgram.isEmpty,
              Self.isValidRedirectURI(redirectURI),
              Self.isSecureOrLoopbackURL(apiBase),
              Self.isSecureOrLoopbackURL(sheetBase),
              timeout > 0, timeout.isFinite,
              maxRetries >= 0,
              pollInterval > 0, pollInterval.isFinite,
              deadline > 0, deadline.isFinite else {
            throw TiswaVerifyError.invalidConfiguration
        }
    }

    /// True when `url` uses `https://` (or `http://` on `localhost` / `127.0.0.1` / `::1`) with no credentials.
    public static func isSecureOrLoopbackURL(_ url: URL) -> Bool {
        guard url.user == nil, url.password == nil,
              let scheme = url.scheme?.lowercased(),
              let host = url.host?.lowercased(), !host.isEmpty else {
            return false
        }
        if scheme == "https" { return true }
        if scheme == "http" {
            return host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
        }
        return false
    }

    /// True when `url` is an `https://` universal link, loopback `http://`, or RFC 8252 private-use app scheme (no fragment/credentials).
    public static func isValidRedirectURI(_ url: URL) -> Bool {
        guard url.user == nil, url.password == nil, url.fragment == nil,
              let scheme = url.scheme?.lowercased(), !scheme.isEmpty else {
            return false
        }
        if scheme == "https" || scheme == "http" {
            return isSecureOrLoopbackURL(url)
        }
        let blocked: Set<String> = ["javascript", "data", "file", "about", "blob", "vbscript", "tel", "mailto", "sms"]
        guard !blocked.contains(scheme),
              scheme.range(of: "^[a-z][a-z0-9+.-]*$", options: .regularExpression) != nil else {
            return false
        }
        return true
    }
}

/// What your backend needs for `POST /v1/oauth/token`: the code, the verifier and the redirect.
public struct TiswaVerifyResult: Equatable, Sendable {
    public let code: String
    public let codeVerifier: String
    public let redirectURI: String
    public let state: String
    public let requestID: String
}

/// Verified university membership role returned by Verify with tiswa.
public enum TiswaMemberRole: String, Codable, Equatable, Sendable {
    case student
    case faculty
    case staff
    case highSchool = "high_school"
}

public enum TiswaVerifyError: Error, Equatable, Sendable {
    /// The shopper closed the sheet or said not now. Carry on at full price.
    case cancelled
    /// Not eligible for this offer (the reason stays with the shopper).
    case notEligible
    /// The check's 10 minutes ran out.
    case expired
    /// A return URL whose state is not this check's. Ignore it.
    case stateMismatch
    /// tiswa approved and sent the shopper back, but the return URL never reached the app
    /// (`handle(_:)` not wired up?). The code is spent; start a new check.
    case returnNotReceived
    /// tiswa answered with an error: `code` is the API's error code (`invalid_redirect_uri`, …).
    case api(status: Int, code: String, message: String, requestID: String? = nil, retryAfter: TimeInterval? = nil)
    /// An unexpected HTTP 3xx redirect was refused so keys and secrets never leak.
    case redirectRefused
    case invalidResponse
    /// The app link tiswa answered with is not a tiswa https address; nothing was opened.
    case unsafeLink
    /// Unsafe configuration (`http://` non-loopback `apiBase`/`sheetBase`, `tsw_sk_*` key, invalid redirect/program, or invalid PKCE verifier).
    case invalidConfiguration
}

/// A started check.
public struct TiswaVerifyCheck: Equatable, Sendable {
    public let requestID: String
    /// `https://tiswa.app/v/#r=<id>`: opens the tiswa app when it is installed.
    public let appLink: URL
    public let pkce: TiswaPKCE
    public let state: String
    public let browserSecret: String
    public let nonce: String?
    public let redirectURI: URL
    public let expiresAt: String?
    public let env: String?

    public init(requestID: String, appLink: URL, pkce: TiswaPKCE, state: String, browserSecret: String,
                nonce: String?, redirectURI: URL, expiresAt: String? = nil, env: String? = nil) {
        self.requestID = requestID
        self.appLink = appLink
        self.pkce = pkce
        self.state = state
        self.browserSecret = browserSecret
        self.nonce = nonce
        self.redirectURI = redirectURI
        self.expiresAt = expiresAt
        self.env = env
    }

    /// The hosted web sheet for phones without the tiswa app.
    /// Carries `#s=<browserSecret>` in the URL fragment so the sheet can hand the shopper back to `redirectURI`.
    public func sheetURL(base: URL, lang: String? = nil) throws -> URL {
        guard TiswaVerifyConfiguration.isSecureOrLoopbackURL(base),
              requestID.range(of: "^[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil else {
            throw TiswaVerifyError.invalidConfiguration
        }
        var components = URLComponents(url: base.appendingPathComponent("r").appendingPathComponent(requestID), resolvingAgainstBaseURL: false)
        if let lang = lang?.lowercased(), lang == "ar" || lang == "en" {
            if lang == "ar" {
                components?.queryItems = [URLQueryItem(name: "lang", value: "ar")]
            }
        }
        let encodedSecret = browserSecret.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed.subtracting(CharacterSet(charactersIn: "&=#+"))) ?? browserSecret
        components?.percentEncodedFragment = "s=\(encodedSecret)"
        guard let url = components?.url else { throw TiswaVerifyError.invalidConfiguration }
        return url
    }

    func result(code: String) -> TiswaVerifyResult {
        TiswaVerifyResult(code: code, codeVerifier: pkce.verifier, redirectURI: redirectURI.absoluteString, state: state, requestID: requestID)
    }
}

/// What a poll said.
public enum TiswaVerifyPoll: Equatable, Sendable {
    case waiting
    case rateLimited(retryAfter: TimeInterval)
    case code(String)
    /// Approved, and the code already went out through the return URL.
    case returning
    case failed(TiswaVerifyError)
}

/// Rejects HTTP redirects so `Tiswa-Publishable-Key` and `browser_secret` never leak to a redirect target.
final class TiswaNoRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? {
        nil
    }
}

/// The network half: start the check, poll it, or build standard OAuth 2.0 / OIDC authorize URLs.
public struct TiswaVerifyClient: Sendable {
    private static let noRedirectDelegate = TiswaNoRedirectDelegate()

    public let configuration: TiswaVerifyConfiguration
    let send: @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

    public init(configuration: TiswaVerifyConfiguration, session: URLSession = .shared) {
        self.init(configuration: configuration) { request in
            let (data, response) = try await session.data(for: request, delegate: Self.noRedirectDelegate)
            guard let http = response as? HTTPURLResponse else { throw TiswaVerifyError.invalidResponse }
            return (data, http)
        }
    }

    init(configuration: TiswaVerifyConfiguration, send: @escaping @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)) {
        self.configuration = configuration
        self.send = send
    }

    /// Builds a standard OAuth 2.0 / OIDC Authorization Code + PKCE S256 URL on `https://verify.tiswa.app/authorize`.
    public static func authorizeURL(
        clientID: String,
        redirectURI: URL,
        codeChallenge: String,
        state: String? = nil,
        nonce: String? = nil,
        program: String? = nil,
        scope: String = "openid verify:student",
        env: String? = nil,
        lang: String? = nil,
        sheetBase: URL = URL(string: "https://verify.tiswa.app")!
    ) throws -> URL {
        let trimmedClient = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedChallenge = codeChallenge.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedClient.isEmpty,
              trimmedChallenge.range(of: "^[A-Za-z0-9_-]{43,128}$", options: .regularExpression) != nil,
              TiswaVerifyConfiguration.isValidRedirectURI(redirectURI),
              TiswaVerifyConfiguration.isSecureOrLoopbackURL(sheetBase) else {
            throw TiswaVerifyError.invalidConfiguration
        }
        var components = URLComponents(url: sheetBase.appendingPathComponent("authorize"), resolvingAgainstBaseURL: false)
        var items: [URLQueryItem] = [
            URLQueryItem(name: "client_id", value: trimmedClient),
            URLQueryItem(name: "redirect_uri", value: redirectURI.absoluteString),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "code_challenge", value: trimmedChallenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "scope", value: scope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "openid verify:student" : scope),
        ]
        if let state, !state.isEmpty { items.append(URLQueryItem(name: "state", value: state)) }
        if let nonce, !nonce.isEmpty { items.append(URLQueryItem(name: "nonce", value: nonce)) }
        if let program, !program.isEmpty { items.append(URLQueryItem(name: "program", value: program)) }
        if let env, env == "test" || env == "live" { items.append(URLQueryItem(name: "env", value: env)) }
        if let lang, lang == "ar" || lang == "en" { items.append(URLQueryItem(name: "lang", value: lang)) }
        components?.queryItems = items
        guard let url = components?.url else { throw TiswaVerifyError.invalidConfiguration }
        return url
    }

    /// `POST /authorize/start` with surface `app_link`, the app redirect and a PKCE challenge.
    /// Retries transient 5xx / 429 / network errors up to `configuration.maxRetries` reusing one `Idempotency-Key`.
    public func start(nonce: String? = nil) async throws -> TiswaVerifyCheck {
        try configuration.validate()
        let pkce = TiswaPKCE.generate()
        let state = TiswaPKCE.randomToken(bytes: 16)
        let secret = TiswaPKCE.randomToken(bytes: 32)
        let idempotencyKey = UUID().uuidString.lowercased()
        var body: [String: String] = [
            "program": configuration.program, "surface": "app_link", "redirect_uri": configuration.redirectURI.absoluteString,
            "code_challenge": pkce.challenge, "code_challenge_method": "S256", "state": state, "browser_secret": secret,
        ]
        if let nonce { body["nonce"] = nonce }

        var attempt = 0
        while true {
            do {
                let reply = try await post("authorize/start", body, idempotencyKey: idempotencyKey)
                guard let id = reply["request_id"] as? String, id.range(of: "^[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil,
                      let link = (reply["app_link"] as? String).flatMap(URL.init(string:)) else {
                    throw TiswaVerifyError.invalidResponse
                }
                guard Self.isTiswaLink(link) else { throw TiswaVerifyError.unsafeLink }
                return TiswaVerifyCheck(
                    requestID: id, appLink: link, pkce: pkce, state: state, browserSecret: secret,
                    nonce: nonce, redirectURI: configuration.redirectURI,
                    expiresAt: reply["expires_at"] as? String, env: reply["env"] as? String
                )
            } catch let error as TiswaVerifyError {
                guard attempt < configuration.maxRetries, let delay = retryDelay(for: error, attempt: attempt) else {
                    throw error
                }
                attempt += 1
                try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            } catch {
                guard attempt < configuration.maxRetries else { throw error }
                attempt += 1
                try await Task.sleep(nanoseconds: UInt64(min(1.0, 0.25 * pow(2.0, Double(attempt - 1))) * 1_000_000_000))
            }
        }
    }

    /// `POST /authorize/{id}/result` (no Idempotency-Key sent on read-only polls).
    public func poll(_ check: TiswaVerifyCheck) async throws -> TiswaVerifyPoll {
        try configuration.validate()
        guard check.requestID.range(of: "^[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil else {
            throw TiswaVerifyError.invalidResponse
        }
        let reply: [String: Any]
        do {
            reply = try await post("authorize/\(check.requestID)/result", ["browser_secret": check.browserSecret], idempotencyKey: nil)
        } catch TiswaVerifyError.api(status: 429, _, _, _, let retryAfter) {
            return .rateLimited(retryAfter: min(30.0, max(0.5, retryAfter ?? 2.0)))
        }
        switch reply["status"] as? String {
        case "open": return .waiting
        case "approved":
            if let code = reply["code"] as? String, code.hasPrefix("vc_") {
                // A code is this check's only when it carries this check's state, as on the return URL (audit H10).
                guard reply["state"] as? String == check.state else { return .failed(.stateMismatch) }
                return .code(code)
            }
            return .returning
        case "declined": return .failed(.notEligible)
        case "expired": return .failed(.expired)
        default: throw TiswaVerifyError.invalidResponse
        }
    }

    /// `https://tiswa.app/…` or `https://<name>.tiswa.app/…` only.
    public static func isTiswaLink(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https", url.user == nil, let host = url.host?.lowercased() else { return false }
        return host == "tiswa.app" || host.hasSuffix(".tiswa.app")
    }

    private func retryDelay(for error: TiswaVerifyError, attempt: Int) -> TimeInterval? {
        switch error {
        case .api(let status, _, _, _, let retryAfter) where status == 429 || status >= 500 || (status == 409 && retryAfter != nil):
            let fallback = min(2.0, 0.25 * pow(2.0, Double(attempt)))
            return min(5.0, max(0.0, retryAfter ?? fallback))
        default:
            return nil
        }
    }

    private static func parseRetryAfter(from response: HTTPURLResponse) -> TimeInterval? {
        let raw = response.value(forHTTPHeaderField: "Retry-After")
            ?? (response.statusCode == 429 ? response.value(forHTTPHeaderField: "RateLimit-Reset") : nil)
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else { return nil }
        if let seconds = Double(trimmed), seconds.isFinite, seconds >= 0 {
            return seconds
        }
        return nil
    }

    private func post(_ path: String, _ body: [String: String], idempotencyKey: String? = nil) async throws -> [String: Any] {
        try configuration.validate()
        let url = configuration.apiBase.appendingPathComponent(path)
        guard TiswaVerifyConfiguration.isSecureOrLoopbackURL(url) else {
            throw TiswaVerifyError.invalidConfiguration
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("tiswa-verify-swift/\(tiswaVerifySwiftVersion)", forHTTPHeaderField: "User-Agent")
        request.setValue(configuration.publishableKey, forHTTPHeaderField: "Tiswa-Publishable-Key")
        if let idempotencyKey { request.setValue(idempotencyKey, forHTTPHeaderField: "Idempotency-Key") }
        request.httpBody = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        request.timeoutInterval = configuration.timeout
        let (data, response) = try await send(request)
        if (300..<400).contains(response.statusCode) {
            throw TiswaVerifyError.redirectRefused
        }
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200..<300).contains(response.statusCode) else {
            let error = json["error"] as? [String: Any]
            let requestID = (error?["request_id"] as? String) ?? response.value(forHTTPHeaderField: "Tiswa-Request-Id")
            let retryAfter = Self.parseRetryAfter(from: response)
            throw TiswaVerifyError.api(
                status: response.statusCode,
                code: error?["code"] as? String ?? (response.statusCode == 429 ? "rate_limited" : "http_\(response.statusCode)"),
                message: error?["message"] as? String ?? "",
                requestID: requestID,
                retryAfter: retryAfter
            )
        }
        return json
    }
}

/// Reads the URL tiswa sends the shopper back with: `<redirect>?code=vc_…&state=…`
/// (or `?error=access_denied&state=…` from the web sheet).
public enum TiswaVerifyReturn {
    /// Nil when the URL is not for this redirect at all (leave it to the rest of your app).
    public static func parse(_ url: URL, check: TiswaVerifyCheck) -> Result<TiswaVerifyResult, TiswaVerifyError>? {
        guard matches(url, redirect: check.redirectURI),
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems else { return nil }
        func uniqueValue(_ name: String) -> (found: Bool, value: String?, duplicate: Bool) {
            let matches = items.filter { $0.name == name }
            if matches.count > 1 { return (true, nil, true) }
            return (!matches.isEmpty, matches.first?.value, false)
        }
        let stateItem = uniqueValue("state")
        let codeItem = uniqueValue("code")
        let errorItem = uniqueValue("error")
        if stateItem.duplicate || codeItem.duplicate || errorItem.duplicate {
            return .failure(.invalidResponse)
        }
        guard stateItem.value == check.state else { return .failure(.stateMismatch) }
        if let error = errorItem.value {
            let desc = uniqueValue("error_description").value ?? ""
            return .failure(error == "access_denied" ? .cancelled : .api(status: 0, code: error, message: desc))
        }
        guard let code = codeItem.value, code.hasPrefix("vc_") else { return .failure(.invalidResponse) }
        return .success(check.result(code: code))
    }

    /// Same scheme, host and path as the registered redirect; its own query is allowed.
    public static func matches(_ url: URL, redirect: URL) -> Bool {
        guard let a = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let b = URLComponents(url: redirect, resolvingAgainstBaseURL: false) else { return false }
        return a.scheme?.lowercased() == b.scheme?.lowercased() && a.host?.lowercased() == b.host?.lowercased()
            && a.path == b.path && a.port == b.port
    }
}
