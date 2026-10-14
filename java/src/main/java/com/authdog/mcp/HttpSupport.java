package com.authdog.mcp;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.time.Duration;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Shared HTTP plumbing: one client and bounded, jittered retries for
 * idempotent requests.
 */
final class HttpSupport {
    /**
     * Bad gateway.
     */
    private static final int BAD_GATEWAY = 502;

    /**
     * Service unavailable.
     */
    private static final int SERVICE_UNAVAILABLE = 503;

    /**
     * Gateway timeout.
     */
    private static final int GATEWAY_TIMEOUT = 504;

    /**
     * Cap on the backoff exponent so the delay cannot overflow.
     */
    private static final int MAX_EXPONENT = 20;

    /**
     * Lower bound of the jitter factor; the factor spans [0.5, 1).
     */
    private static final double JITTER_FLOOR = 0.5;

    /**
     * The client.
     */
    private final OkHttpClient client;

    /**
     * Retries after the first attempt.
     */
    private final int maxRetries;

    /**
     * Base backoff.
     */
    private final Duration baseDelay;

    HttpSupport(final OkHttpClient clientParam, final int maxRetriesParam,
                final Duration baseDelayParam) {
        this.client = clientParam;
        this.maxRetries = maxRetriesParam;
        this.baseDelay = baseDelayParam;
    }

    /**
     * Run a request once, without retries.
     * @param request The request
     * @return The response; the caller closes it
     * @throws IOException On transport failure
     */
    Response executeOnce(final Request request) throws IOException {
        return client.newCall(request).execute();
    }

    /**
     * Run an idempotent request, retrying timeouts, 502, 503 and 504.
     * Other statuses, including 401, are returned immediately.
     * @param request The request
     * @return The final response; the caller closes it
     * @throws IOException When the final attempt fails at transport level
     */
    Response executeWithRetry(final Request request) throws IOException {
        for (int attempt = 0;; attempt++) {
            try {
                Response response = client.newCall(request).execute();
                if (attempt >= maxRetries || !retryable(response.code())) {
                    return response;
                }
                response.close();
            } catch (InterruptedIOException e) {
                if (attempt >= maxRetries || !isTimeout(e)) {
                    throw e;
                }
            }
            pause(attempt);
        }
    }

    /**
     * Release the client's resources.
     */
    void close() {
        client.dispatcher().executorService().shutdown();
        client.connectionPool().evictAll();
    }

    private static boolean retryable(final int status) {
        return status == BAD_GATEWAY || status == SERVICE_UNAVAILABLE
                || status == GATEWAY_TIMEOUT;
    }

    private static boolean isTimeout(final InterruptedIOException e) {
        // A genuine thread interrupt is not a timeout and is not retried.
        return !Thread.currentThread().isInterrupted()
                && (e instanceof java.net.SocketTimeoutException
                || "timeout".equals(e.getMessage())
                || "Read timed out".equals(e.getMessage()));
    }

    private void pause(final int attempt) throws IOException {
        double jitter = JITTER_FLOOR
                + ThreadLocalRandom.current().nextDouble() * JITTER_FLOOR;
        long delay = (long) (baseDelay.toMillis()
                * (1L << Math.min(attempt, MAX_EXPONENT)) * jitter);
        try {
            Thread.sleep(delay);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("interrupted during retry");
        }
    }
}
