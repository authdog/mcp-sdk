import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Thin wrapper over URLSession adding opt-in retry of idempotent requests.
struct HTTPClient {
    let session: URLSession
    let maxRetries: Int
    let retryBaseDelay: TimeInterval

    private static let retryableStatuses: Set<Int> = [502, 503, 504]

    /// Send a request. With `retry`, timeouts and 502/503/504 are retried up to
    /// `maxRetries` times with jittered exponential backoff. Never retries 401
    /// or any other status. After the last attempt the final response is
    /// returned (or the final error thrown) for the caller to classify.
    func send(_ request: URLRequest, retry: Bool) async throws -> (Data, HTTPURLResponse) {
        let retries = retry ? max(0, maxRetries) : 0
        var attempt = 0
        while true {
            do {
                let (data, response) = try await session.data(for: request)
                guard let http = response as? HTTPURLResponse else {
                    throw AuthdogError.api("Invalid response")
                }
                if attempt < retries, Self.retryableStatuses.contains(http.statusCode) {
                    try await backoff(attempt)
                    attempt += 1
                    continue
                }
                return (data, http)
            } catch let error as URLError where error.code == .timedOut && attempt < retries {
                try await backoff(attempt)
                attempt += 1
            }
        }
    }

    private func backoff(_ attempt: Int) async throws {
        let delay = retryBaseDelay * pow(2, Double(attempt)) * (0.5 + Double.random(in: 0..<1) / 2)
        try await Task.sleep(nanoseconds: UInt64(max(0, delay) * 1_000_000_000))
    }
}
