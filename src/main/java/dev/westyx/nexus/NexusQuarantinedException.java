package dev.westyx.nexus;

import java.time.Instant;

/**
 * Thrown when the backend returns HTTP 429 with a quarantine body
 * ({@code {"error":"quarantined","reason":"<kind>","expires_at":"<RFC3339>"}}).
 *
 * <p>The SDK pauses background sync until {@link #expiresAt()} and continues
 * serving cached values. Distinct from a regular rate-limit 429 which carries
 * no quarantine body.
 */
public final class NexusQuarantinedException extends NexusException {

    private final String reason;
    private final Instant expiresAt;

    public NexusQuarantinedException(String reason, Instant expiresAt) {
        super("nexus: service quarantined until " + expiresAt + " (reason: " + reason + ")");
        this.reason = reason;
        this.expiresAt = expiresAt;
    }

    /** Server-supplied quarantine reason (e.g. {@code "abuse"}, {@code "overdue"}). */
    public String reason() { return reason; }

    /** The instant after which the SDK will retry sync. */
    public Instant expiresAt() { return expiresAt; }
}
