import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Keeps the issuer's signing keys.
///
/// - Concurrent callers share one in-flight fetch (no stampede).
/// - Keys are refreshed after `cacheSeconds`; if the refresh fails the cached
///   keys keep being used (for at most a day).
/// - A token naming an unknown `kid` triggers at most one refresh per
///   `cooldownSeconds`.
/// - With no cached keys, a failed fetch is an API error (fail closed).
actor JWKSStore {
    private static let maxStale: TimeInterval = 24 * 60 * 60

    private let jwksURI: String
    private let timeout: TimeInterval
    private let cacheSeconds: TimeInterval
    private let cooldownSeconds: TimeInterval
    private let http: HTTPClient
    private let now: @Sendable () -> Date

    private var keys: [JWK]?
    private var fetchedAt = Date.distantPast
    private var lastAttempt = Date.distantPast
    private var inflight: Task<Void, Error>?

    init(jwksURI: String, timeout: TimeInterval, cacheSeconds: TimeInterval,
         cooldownSeconds: TimeInterval, http: HTTPClient, now: @escaping @Sendable () -> Date) {
        self.jwksURI = jwksURI
        self.timeout = timeout
        self.cacheSeconds = cacheSeconds
        self.cooldownSeconds = cooldownSeconds
        self.http = http
        self.now = now
    }

    func keys(for kid: String?) async throws -> [JWK] {
        let current = now()
        guard let cached = keys else {
            try await refresh()
            return keys ?? []
        }
        let stale = current.timeIntervalSince(fetchedAt) >= cacheSeconds
        let unknownKid = kid != nil && !cached.contains(where: { $0.kid == kid })
        if (stale || unknownKid) && current.timeIntervalSince(lastAttempt) >= cooldownSeconds {
            do {
                try await refresh()
            } catch {
                if current.timeIntervalSince(fetchedAt) > Self.maxStale { throw error }
                // Otherwise keep serving the cached keys.
            }
        }
        return keys ?? cached
    }

    private func refresh() async throws {
        if let task = inflight { return try await task.value }
        lastAttempt = now()
        let task = Task<Void, Error> {
            do {
                let fetched = try await self.fetch()
                self.keys = fetched
                self.fetchedAt = self.now()
                self.inflight = nil
            } catch {
                self.inflight = nil
                throw error
            }
        }
        inflight = task
        try await task.value
    }

    private func fetch() async throws -> [JWK] {
        let failure = AuthdogError.api(
            "Token verification failed: could not reach the JWKS endpoint or it returned an invalid response")
        guard let url = URL(string: jwksURI) else { throw failure }
        var request = URLRequest(url: url)
        request.timeoutInterval = timeout
        do {
            let (data, response) = try await http.send(request, retry: true)
            guard (200...299).contains(response.statusCode),
                  let list = JSONValue.parse(data)?.objectValue?["keys"]?.arrayValue else { throw failure }
            return list.compactMap { JWK($0) }
        } catch {
            throw failure
        }
    }
}
