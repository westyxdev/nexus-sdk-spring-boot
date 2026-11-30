package dev.westyx.nexus;

import java.util.Objects;

/**
 * A resource the last {@code /v1/sync} reported it did not deliver - a secret with no value
 * yet ({@code secret_not_set}), a config whose {@code {{secret:KEY}}} reference does not
 * resolve ({@code config_unresolved_secret}). The resource reads as absent.
 *
 * @param code         the server's reason code
 * @param resourceType {@code secret} or {@code config}
 * @param key          the key of the resource left out
 * @param secret       the secret a config referenced, or {@code null}
 * @param detail       a human-readable explanation, possibly empty
 */
public record SyncError(String code, String resourceType, String key, String secret, String detail) {
    public SyncError {
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(resourceType, "resourceType");
        Objects.requireNonNull(key, "key");
        detail = detail == null ? "" : detail;
    }
}
