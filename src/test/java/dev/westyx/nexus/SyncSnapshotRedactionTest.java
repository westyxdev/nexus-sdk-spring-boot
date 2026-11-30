package dev.westyx.nexus;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Printing the cached snapshot must not print a secret. A {@code record}
 * generates a {@code toString()} that renders every component, so the carriers
 * that hold secret material - {@link SyncSnapshot.SecretEntry#value} and the
 * secret names that are the {@code secrets} map keys - need an explicit
 * {@code toString()}, exactly as {@code Session} and {@code IssuedSession} do.
 */
class SyncSnapshotRedactionTest {

    private static final String SECRET_VALUE = "super-secret-plaintext-xyz";
    private static final String SECRET_NAME = "API_TOKEN";

    @Test
    void secretEntryToStringMasksTheValue() {
        var entry = new SyncSnapshot.SecretEntry(SECRET_VALUE, 3, "text", "service");
        String rendered = entry.toString();

        assertFalse(rendered.contains(SECRET_VALUE), "SecretEntry.toString leaks the value: " + rendered);
        // Still useful: the non-secret metadata stays.
        assertTrue(rendered.contains("text"), rendered);
        assertTrue(rendered.contains("3"), rendered);
    }

    @Test
    void syncSnapshotToStringLeaksNeitherSecretValuesNorNames() {
        var snapshot = new SyncSnapshot(
                "sk", "backend",
                Map.of("db_host", new SyncSnapshot.ConfigEntry(null, "service")),
                Map.of(SECRET_NAME, new SyncSnapshot.SecretEntry(SECRET_VALUE, 1, "text", "service")),
                Map.of("dark_mode", new SyncSnapshot.FlagEntry(true, "service")),
                Instant.EPOCH, "etag-1",
                java.util.List.of(new SyncError("secret_not_set", "secret", SECRET_NAME, null, "")));
        String rendered = snapshot.toString();

        assertFalse(rendered.contains(SECRET_VALUE), "snapshot leaks a secret value: " + rendered);
        assertFalse(rendered.contains(SECRET_NAME), "snapshot leaks a secret name: " + rendered);
        // Still useful for diagnostics: counts and non-secret fields.
        assertTrue(rendered.contains("secrets=1"), rendered);
        assertTrue(rendered.contains("backend"), rendered);
    }
}
