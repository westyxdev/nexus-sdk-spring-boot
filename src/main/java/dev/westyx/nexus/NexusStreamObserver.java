package dev.westyx.nexus;

/**
 * Stream observer hooks - opt-in structured callbacks for SSE lifecycle events.
 *
 * <p>The observer is the canonical source of SSE state for ops dashboards,
 * custom telemetry, and load-test tooling. It is independent of
 * {@link NexusLogger}: the logger carries human-readable text, the observer
 * carries structured metrics. A consumer can set both, neither, or just one.
 *
 * <p>The observer is <strong>opt-in</strong>. When
 * {@code NexusConfig.observer()} is {@code null} the SDK uses
 * {@link #NOOP} at zero overhead.
 *
 * <h2>Contract</h2>
 *
 * <p>The SDK calls observer methods synchronously from the SSE reader thread.
 * They MUST return promptly - the SDK does not protect against blocking
 * observers. If your observer needs to do anything substantial, copy the
 * argument and dispatch the work to your own executor before returning.
 * Exceptions thrown by observer methods are caught and logged; they never
 * abort the stream lifecycle.
 *
 * <p>All methods have empty {@code default} bodies so consumers can
 * implement only the hooks they care about.
 */
public interface NexusStreamObserver {

    /** Reason passed to {@link #onFallback(String)} when the SDK gives up after 3 transport errors. */
    String FALLBACK_REASON_MAX_ERRORS = "max-errors";

    /** Reason passed to {@link #onFallback(String)} when the server closed the stream with HTTP 429. */
    String FALLBACK_REASON_RATE_LIMITED = "rate-limited";

    /** The environment is switched off in the console; the stream retries on the cooldown schedule. */
    String FALLBACK_REASON_ENVIRONMENT_DISABLED = "environment-disabled";

    /** The service is locked down in the console (HTTP 423); the stream stops reconnecting. */
    String FALLBACK_REASON_SERVICE_LOCKED = "service-locked";

    /** No-op observer - used by the SDK when {@code NexusConfig.observer()} is {@code null}. */
    NexusStreamObserver NOOP = new NexusStreamObserver() { };

    /** Fired once after the SSE connection has been successfully established. */
    default void onConnected() { }

    /**
     * Fired when the connection drops.
     *
     * @param cause the underlying error, or {@code null} for an orderly close
     */
    default void onDisconnected(Throwable cause) { }

    /** Fired for every recognised SSE event (resync, config.*, flag.*, secret.*, auth_expiring). */
    default void onEvent(String name) { }

    /**
     * Fired before each reconnect attempt.
     *
     * @param attempt 1-based attempt counter
     */
    default void onReconnectAttempt(int attempt) { }

    /**
     * Fired when the SDK gives up on the stream and falls back to TTL polling.
     *
     * @param reason one of {@link #FALLBACK_REASON_MAX_ERRORS}, {@link #FALLBACK_REASON_RATE_LIMITED},
     *               {@link #FALLBACK_REASON_ENVIRONMENT_DISABLED}, or {@link #FALLBACK_REASON_SERVICE_LOCKED}
     */
    default void onFallback(String reason) { }

    /**
     * Fired when the backend returns HTTP 429 with a quarantine body
     * ({@code {"error":"quarantined",...}}). The SDK pauses sync until
     * {@code expiresAt} and serves cached values.
     *
     * @param reason    server-supplied quarantine reason
     * @param expiresAt when the SDK may retry sync
     */
    default void onQuarantined(String reason, java.time.Instant expiresAt) { }
}
