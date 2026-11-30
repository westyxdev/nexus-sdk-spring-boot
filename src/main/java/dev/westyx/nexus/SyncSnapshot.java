package dev.westyx.nexus;

import dev.westyx.nexus.json.JsonValue;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Immutable in-memory snapshot of a decoded {@code GET /v1/sync} response.
 * Replaced atomically as a whole - readers see either the old or the new state,
 * never a partial mix.
 *
 * <p>The {@code kind} field carries the server-reported {@code service_kind}
 * (e.g. {@code "backend"} / {@code "frontend"}); the SDK uses it to gate
 * secret access on frontend services.
 */
record SyncSnapshot(
        String keyType,
        String kind,
        Map<String, ConfigEntry> configs,
        Map<String, SecretEntry> secrets,
        Map<String, FlagEntry> flags,
        Instant syncedAt,
        String etag,
        List<SyncError> errors) {

    /** Counts only: a secret's name is as much a part of it as its value. */
    @Override
    public String toString() {
        return "SyncSnapshot[keyType=" + keyType + ", kind=" + kind
                + ", configs=" + configs.size() + ", secrets=" + secrets.size()
                + ", flags=" + flags.size() + ", errors=" + errors.size()
                + ", syncedAt=" + syncedAt + ", etag=" + etag + "]";
    }

    /** Config map entry - value preserves the raw JSON shape. */
    record ConfigEntry(JsonValue value, String source) { }

    /**
     * Secret map entry.
     *
     * <p>{@code type} is either {@code "text"} (plain string) or {@code "file"}
     * (binary / multi-line content that the SDK writes to a temp file on disk).
     * Older servers omit the field; the SDK normalises absent values to
     * {@code "text"} during decoding.
     */
    record SecretEntry(String value, int version, String type, String source) {
        /** The generated toString would render the plaintext value. */
        @Override
        public String toString() {
            return "SecretEntry[value=***, version=" + version + ", type=" + type + ", source=" + source + "]";
        }
    }

    /** Feature flag map entry. */
    record FlagEntry(boolean isActive, String source) { }
}
