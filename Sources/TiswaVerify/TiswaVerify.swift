#if canImport(UIKit) && canImport(AuthenticationServices)
import AuthenticationServices
import UIKit

/// Verify with tiswa from an iPhone app, RFC 8252 style.
///
/// 1. Starts the check with your publishable key, your app redirect and a PKCE challenge.
/// 2. Opens the tiswa app (universal link) when it is installed; otherwise the web sheet in an
///    `ASWebAuthenticationSession`.
/// 3. tiswa sends the shopper back to your redirect with `?code=vc_…&state=…`. Pass every URL your
///    app opens to `TiswaVerify.handle(_:)`; the session's own callback and a poll of the check
///    are the backstops.
///
/// Send the result's `code`, `codeVerifier` and `redirectURI` to your backend, which calls
/// `POST /v1/oauth/token` with the secret key. If this throws, carry on at full price.
@MainActor
public final class TiswaVerify: NSObject {
    public let client: TiswaVerifyClient
    /// Checks waiting for the shopper to come back.
    private static var runs: [Run] = []

    public init(configuration: TiswaVerifyConfiguration) {
        client = TiswaVerifyClient(configuration: configuration)
    }

    /// Runs one check. Cancel the calling task to give up (the shopper keeps the full price).
    /// - Parameters:
    ///   - nonce: your cart or order id; it comes back to your server as `verification.nonce`.
    ///   - anchor: the window the web sheet is shown over (default: the key window).
    public func verify(nonce: String? = nil, anchor: ASPresentationAnchor? = nil) async throws -> TiswaVerifyResult {
        let check = try await client.start(nonce: nonce)
        let run = Run(check: check, anchor: anchor)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard !run.isFinished else { return continuation.resume(throwing: TiswaVerifyError.cancelled) }
                run.continuation = continuation
                Self.runs.append(run)
                Task { await self.begin(run) }
            }
        } onCancel: {
            Task { @MainActor in run.finish(.failure(.cancelled)) }
        }
    }

    /// Call from `onOpenURL`, `scene(_:openURLContexts:)` or `scene(_:continue:)` (universal
    /// links). True when the URL was tiswa's return for a running check.
    @discardableResult
    public static func handle(_ url: URL) -> Bool {
        for run in runs {
            guard let parsed = TiswaVerifyReturn.parse(url, check: run.check) else { continue }
            if case .failure(.stateMismatch) = parsed { continue }
            run.finish(parsed)
            return true
        }
        return false
    }

    // MARK: Running a check

    private func begin(_ run: Run) async {
        run.poll = Task { [client] in
            var returningSince: Date?
            var failuresInARow = 0
            let startedAt = Date()
            var nextDelay = max(0.25, client.configuration.pollInterval)
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: UInt64(nextDelay * 1_000_000_000))
                nextDelay = max(0.25, client.configuration.pollInterval)
                guard !Task.isCancelled else { return }
                // Offline or never answered: stop after the check's own lifetime, or 30 failed polls in a row,
                // instead of waiting forever (audit 2026-11-26, H10).
                if Date().timeIntervalSince(startedAt) > client.configuration.deadline { run.finish(.failure(.expired)); return }
                do {
                    let answer = try await client.poll(run.check)
                    failuresInARow = 0
                    switch answer {
                    case .code(let code):
                        run.finish(.success(run.check.result(code: code)))
                        return
                    case .failed(let error):
                        run.finish(.failure(error))
                        return
                    case .rateLimited(let retryAfter):
                        let remaining = max(0, client.configuration.deadline - Date().timeIntervalSince(startedAt))
                        if remaining <= 0 { run.finish(.failure(.expired)); return }
                        nextDelay = min(retryAfter, remaining)
                    case .returning:
                        // Approved in tiswa, which opened the return URL. Give it time to arrive.
                        let since = returningSince ?? Date()
                        returningSince = since
                        if Date().timeIntervalSince(since) > 30 {
                            run.finish(.failure(.returnNotReceived))
                            return
                        }
                    case .waiting:
                        break
                    }
                } catch let error as TiswaVerifyError {
                    switch error {
                    case .api(let status, _, _, _, _) where (400..<500).contains(status) && status != 429:
                        run.finish(.failure(error))
                        return
                    case .invalidConfiguration, .redirectRefused:
                        run.finish(.failure(error))
                        return
                    default:
                        failuresInARow += 1
                        if failuresInARow >= 30 { run.finish(.failure(.expired)); return }
                    }
                } catch {
                    failuresInARow += 1
                    if failuresInARow >= 30 { run.finish(.failure(.expired)); return }
                }
            }
        }
        let openedTiswa = await UIApplication.shared.open(run.check.appLink, options: [.universalLinksOnly: true])
        if !openedTiswa, !run.isFinished { present(run) }
    }

    private func present(_ run: Run) {
        let redirect = run.check.redirectURI
        let url: URL
        do {
            url = try run.check.sheetURL(base: client.configuration.sheetBase, lang: client.configuration.lang)
        } catch let err as TiswaVerifyError {
            run.finish(.failure(err))
            return
        } catch {
            run.finish(.failure(.invalidConfiguration))
            return
        }
        let done: ASWebAuthenticationSession.CompletionHandler = { callbackURL, error in
            Task { @MainActor in
                if let callbackURL, let parsed = TiswaVerifyReturn.parse(callbackURL, check: run.check) {
                    run.finish(parsed)
                } else if error != nil {
                    // Closed by the shopper, presentation failed, or cancelled once the tiswa app's return arrived.
                    run.finish(.failure(.cancelled))
                }
            }
        }
        let isHttps = redirect.scheme?.lowercased() == "https"
        let session: ASWebAuthenticationSession
        if #available(iOS 17.4, *) {
            let callback: ASWebAuthenticationSession.Callback = isHttps
                ? .https(host: redirect.host ?? "", path: redirect.path)
                : .customScheme(redirect.scheme ?? "")
            session = ASWebAuthenticationSession(url: url, callback: callback, completionHandler: done)
        } else {
            // Before iOS 17.4 a universal-link redirect is not caught here: use a custom scheme
            // there, or rely on the tiswa app's return and the poll.
            session = ASWebAuthenticationSession(url: url, callbackURLScheme: isHttps ? nil : redirect.scheme,
                                                 completionHandler: done)
        }
        let window = run.anchor ?? UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows).first(where: \.isKeyWindow) ?? ASPresentationAnchor()
        run.anchorProvider = AnchorProvider(window: window)
        session.presentationContextProvider = run.anchorProvider
        session.prefersEphemeralWebBrowserSession = false
        run.session = session
        // start() says false when the sheet cannot be shown (no window, another session up): end the check
        // instead of waiting on a sheet that never opened (audit 2026-11-26, H10).
        if !session.start() { run.finish(.failure(.cancelled)) }
    }

    // MARK: One check

    @MainActor
    final class Run {
        let check: TiswaVerifyCheck
        let anchor: ASPresentationAnchor?
        var continuation: CheckedContinuation<TiswaVerifyResult, Error>?
        var session: ASWebAuthenticationSession?
        var poll: Task<Void, Never>?
        var anchorProvider: AnchorProvider?
        private(set) var isFinished = false

        init(check: TiswaVerifyCheck, anchor: ASPresentationAnchor?) {
            self.check = check
            self.anchor = anchor
        }

        /// The first answer wins; the rest are ignored.
        func finish(_ result: Result<TiswaVerifyResult, TiswaVerifyError>) {
            guard !isFinished else { return }
            isFinished = true
            poll?.cancel()
            session?.cancel()
            TiswaVerify.runs.removeAll { $0 === self }
            continuation?.resume(with: result.mapError { $0 as Error })
            continuation = nil
        }
    }

    final class AnchorProvider: NSObject, ASWebAuthenticationPresentationContextProviding {
        let window: ASPresentationAnchor
        init(window: ASPresentationAnchor) { self.window = window }
        func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { window }
    }
}
#endif
