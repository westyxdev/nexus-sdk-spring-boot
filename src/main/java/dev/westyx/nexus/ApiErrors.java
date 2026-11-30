package dev.westyx.nexus;

import dev.westyx.nexus.json.JsonValue;
import dev.westyx.nexus.json.NexusJsonCodec;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Optional;

/** Maps a refused request to the exception it raises, and tells the client which throttle the status arms. */
final class ApiErrors {

    /** Error bodies are read only this far: enough for the JSON error code, never the whole body. */
    static final int ERROR_BODY_BYTES = 4096;
    // Ceiling on a server-supplied quarantine deadline.
    private static final Duration QUARANTINE_MAX = Duration.ofHours(24);
    private static final String AB_ADDON_BACKEND_ERROR = "ab_testing add-on not active";
    private static final String AB_ADDON_CODE = "ab_addon_not_active";

    /** The client state a refusal changes. */
    interface Throttles {
        void billingOverdue();

        void environmentDisabled();

        void serviceLocked();

        void quarantined(NexusQuarantinedException quarantine);
    }

    private final NexusJsonCodec json;
    private final Throttles throttles;

    ApiErrors(NexusJsonCodec json, Throttles throttles) {
        this.json = json;
        this.throttles = throttles;
    }

    /** Reads at most {@link #ERROR_BODY_BYTES} + 1 of an error body, closes it, and maps the status. */
    NexusException fromBody(String operation, int status, InputStream body, boolean abAddon) {
        return fromBody(operation, status, body, abAddon, Optional.empty());
    }

    /** Reads at most {@link #ERROR_BODY_BYTES} + 1 of an error body, closes it, and maps the status. */
    NexusException fromBody(String operation, int status, InputStream body, boolean abAddon,
                            Optional<String> retryAfterHeader) {
        byte[] prefix;
        try (body) {
            prefix = body.readNBytes(ERROR_BODY_BYTES + 1);
        } catch (IOException ex) {
            prefix = new byte[0];
        }
        return map(operation, status, prefix, abAddon, retryAfterHeader);
    }

    /** The exception a refused request raises; also arms the throttle the status implies. */
    NexusException map(String operation, int status, byte[] body, boolean abAddon) {
        return map(operation, status, body, abAddon, Optional.empty());
    }

    NexusException map(String operation, int status, byte[] body, boolean abAddon,
                       Optional<String> retryAfterHeader) {
        String code = errorCode(body);
        switch (status) {
            case 401:
                return new NexusUnauthorizedException();
            case 402:
                throttles.billingOverdue();
                return new NexusBillingException();
            case 403:
                if (NexusEnvironmentDisabledException.CODE.equals(code)) {
                    throttles.environmentDisabled();
                    return new NexusEnvironmentDisabledException(operation);
                }
                if (abAddon && isAbAddonError(code)) {
                    return new NexusAbAddonNotAvailableException();
                }
                break;
            case 404:
                return new NexusNotFoundException();
            case 423:
                if (NexusServiceLockedException.CODE.equals(code)) {
                    throttles.serviceLocked();
                    return new NexusServiceLockedException(operation);
                }
                break;
            case 429:
                return rateLimited(body, retryAfterHeader);
            default:
                break;
        }
        return new NexusApiException(operation, status, code);
    }

    private static boolean isAbAddonError(String code) {
        return AB_ADDON_BACKEND_ERROR.equals(code) || AB_ADDON_CODE.equals(code);
    }

    private NexusException rateLimited(byte[] body, Optional<String> retryAfterHeader) {
        NexusQuarantinedException qex = body.length <= ERROR_BODY_BYTES
                ? quarantine(new String(body, StandardCharsets.UTF_8))
                : null;
        if (qex == null) {
            return new NexusRateLimitedException(parseRetryAfter(retryAfterHeader));
        }
        throttles.quarantined(qex);
        return qex;
    }

    static Duration parseRetryAfter(Optional<String> headerOpt) {
        if (headerOpt.isEmpty()) return null;
        try {
            long seconds = Long.parseLong(headerOpt.get().trim());
            if (seconds <= 0L) return null;
            return Duration.ofSeconds(Math.min(seconds, 300L));
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    /**
     * Parses a quarantine body ({@code {"error":"quarantined","reason":"...","expires_at":"<RFC-3339>"}});
     * {@code null} when the body is not one, exceeds {@link #ERROR_BODY_BYTES}, or has already expired.
     * The deadline is clamped to 24 hours.
     */
    NexusQuarantinedException quarantine(String body) {
        if (body == null || body.isBlank() || body.length() > ERROR_BODY_BYTES) return null;
        try {
            JsonValue root = json.parse(body);
            if (!"quarantined".equals(root.get("error").asString(""))) return null;
            String reason = root.get("reason").asString("");
            String expiresAtStr = root.get("expires_at").asString("");
            if (expiresAtStr.isBlank()) return null;
            Instant now = Instant.now();
            Instant expiresAt = OffsetDateTime.parse(expiresAtStr).toInstant();
            if (!expiresAt.isAfter(now)) return null;
            Instant ceiling = now.plus(QUARANTINE_MAX);
            if (expiresAt.isAfter(ceiling)) expiresAt = ceiling;
            return new NexusQuarantinedException(reason.isBlank() ? "unknown" : reason, expiresAt);
        } catch (RuntimeException ex) {
            // Invalid JSON, a missing field or an unparseable timestamp all mean "not a quarantine body".
            return null;
        }
    }

    /** The body's {@code error} code; {@code null} for a body past the bound, non-JSON, or without one. */
    private String errorCode(byte[] body) {
        if (body.length == 0 || body.length > ERROR_BODY_BYTES) return null;
        try {
            return text(json.parse(new String(body, StandardCharsets.UTF_8)).get("error"));
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** A non-empty JSON string, else {@code null}. */
    static String text(JsonValue v) {
        return v.isString() && !v.asString("").isEmpty() ? v.asString("") : null;
    }
}
