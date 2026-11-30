package dev.westyx.nexus;

import java.time.Duration;
import java.util.Optional;

/**
 * Thrown when the server returns HTTP 429 Too Many Requests without a quarantine body.
 */
public final class NexusRateLimitedException extends NexusException {

    private final Duration retryAfter;

    public NexusRateLimitedException() {
        this(null);
    }

    public NexusRateLimitedException(Duration retryAfter) {
        super(retryAfter != null
                ? "Rate limit exceeded (retry after " + retryAfter.toSeconds() + "s)."
                : "Rate limit exceeded.");
        this.retryAfter = retryAfter;
    }

    /** Server-supplied {@code Retry-After} delay when present and valid. */
    public Optional<Duration> retryAfter() {
        return Optional.ofNullable(retryAfter);
    }
}
