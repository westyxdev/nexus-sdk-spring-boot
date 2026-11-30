package dev.westyx.nexus;

import dev.westyx.nexus.json.NexusJson;
import dev.westyx.nexus.json.NexusJsonCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The developer credential: discovery, endpoint matching, expiry, file safety,
 * and the cross-repo file contract.
 *
 * <p>{@code WESTYX_DEV_TOKEN} is never set process-wide - every test supplies its
 * own environment lookup function, so nothing here can interfere with a test
 * running beside it, whatever surefire's parallelism is set to.
 */
class WIFDeveloperTest {

    private static final NexusJsonCodec JSON = NexusJson.autoDetect();
    private static final String ENDPOINT = "https://swift-ocean-a5rx7.westyx.dev";

    /** An environment with nothing in it - the ordinary case for a CI runner. */
    private static final UnaryOperator<String> NO_ENV = name -> null;

    private static UnaryOperator<String> envWith(String name, String value) {
        return key -> key.equals(name) ? value : null;
    }

    private static String credentialsJson(String endpoint, String token, Instant expiresAt) {
        return credentialsJson(endpoint, token, DateTimeFormatter.ISO_OFFSET_DATE_TIME
                .format(OffsetDateTime.ofInstant(expiresAt, ZoneOffset.UTC)));
    }

    private static String credentialsJson(String endpoint, String token, String expiresAt) {
        return """
                {
                  "version": 1,
                  "credentials": [
                    {
                      "service_id": "c3d4e5f6-a7b8-9012-cdef-123456789012",
                      "service_name": "my-backend-api-1",
                      "tenant_id": "",
                      "project_id": "",
                      "endpoint": "%s",
                      "token": "%s",
                      "expires_at": "%s",
                      "environments": ["develop"]
                    }
                  ]
                }
                """.formatted(endpoint, token, expiresAt);
    }

    private static Path writeCredentials(Path dir, String content) throws IOException {
        Path path = dir.resolve(WIFDeveloperSource.CREDENTIALS_FILE);
        Files.writeString(path, content, StandardCharsets.UTF_8);
        if (path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        }
        return path;
    }

    private static WIFDeveloperSource sourceFor(Path path, UnaryOperator<String> env) {
        return WIFDeveloperSource.forTest(ENDPOINT, path, JSON, env);
    }

    // ── the environment variable ─────────────────────────────────────────────

    @Test
    void theEnvironmentTokenWinsAndNoFileIsRead(@TempDir Path dir) {
        // The path does not exist, so a file read would fail rather than succeed.
        Path absent = dir.resolve("nothing-here.json");
        DirectSessionSource.IssuedSession session =
                sourceFor(absent, envWith(WIFDeveloperSource.DEV_TOKEN_ENV, "env-session-token")).fetch();
        assertEquals("env-session-token", session.token());
        assertTrue(session.expiresAt().isAfter(Instant.now()));
    }

    @Test
    void anExpiredJwtInTheEnvironmentIsRefused(@TempDir Path dir) {
        // {"exp": 1000000000} - a JWT-shaped token whose own claim is in the past.
        String payload = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"exp\":1000000000}".getBytes(StandardCharsets.UTF_8));
        String token = "header." + payload + ".signature";
        WIFDeveloperSource source = sourceFor(dir.resolve("absent.json"),
                envWith(WIFDeveloperSource.DEV_TOKEN_ENV, token));
        NexusSessionExpiredException ex = assertThrows(NexusSessionExpiredException.class, source::fetch);
        assertTrue(ex.getMessage().contains("westyx dev setup"), ex.getMessage());
    }

    // ── the credentials file ─────────────────────────────────────────────────

    @Test
    void theMatchingEntryIsUsed(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, credentialsJson(
                ENDPOINT, "the-session-token", Instant.now().plus(Duration.ofHours(1))));
        assertEquals("the-session-token", sourceFor(path, NO_ENV).fetch().token());
    }

    @Test
    void anEntryForAnotherEndpointIsNotUsed(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, credentialsJson(
                "https://other-service.westyx.dev", "wrong", Instant.now().plus(Duration.ofHours(1))));
        WIFDeveloperSource source = sourceFor(path, NO_ENV);
        NexusWIFNotConfiguredException ex = assertThrows(NexusWIFNotConfiguredException.class, source::fetch);
        assertTrue(ex.getMessage().contains("no developer WIF credential"), ex.getMessage());
    }

    @Test
    void anExpiredEntryNamesTheRenewCommandAndTheService(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, credentialsJson(
                ENDPOINT, "stale", Instant.now().minus(Duration.ofMinutes(1))));
        WIFDeveloperSource source = sourceFor(path, NO_ENV);
        NexusSessionExpiredException ex = assertThrows(NexusSessionExpiredException.class, source::fetch);
        assertTrue(ex.getMessage().contains("westyx dev setup"), ex.getMessage());
        assertTrue(ex.getMessage().contains("my-backend-api-1"), ex.getMessage());
    }

    /**
     * The client refreshes 60 s ahead of expiry, so an entry inside that window
     * would be installed and immediately refreshed - a file read and a full
     * refresh on every request until it truly expires.
     */
    @Test
    void anEntryInsideTheRefreshWindowIsRefused(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, credentialsJson(
                ENDPOINT, "expiring", Instant.now().plus(Duration.ofSeconds(30))));
        WIFDeveloperSource source = sourceFor(path, NO_ENV);
        NexusSessionExpiredException ex = assertThrows(NexusSessionExpiredException.class, source::fetch);
        assertTrue(ex.getMessage().contains("westyx dev setup"), ex.getMessage());
    }

    @Test
    void anEntryJustOutsideTheRefreshWindowIsAccepted(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, credentialsJson(
                ENDPOINT, "usable", Instant.now().plus(Duration.ofMinutes(5))));
        assertEquals("usable", sourceFor(path, NO_ENV).fetch().token());
    }

    @Test
    void aWorldReadableFileIsRefused(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, credentialsJson(
                ENDPOINT, "the-session-token", Instant.now().plus(Duration.ofHours(1))));
        if (!path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            return; // no POSIX modes to loosen
        }
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"));
        WIFDeveloperSource source = sourceFor(path, NO_ENV);
        NexusWIFNotConfiguredException ex = assertThrows(NexusWIFNotConfiguredException.class, source::fetch);
        assertTrue(ex.getMessage().contains("chmod 600"), ex.getMessage());
    }

    @Test
    void aMalformedFileIsReportedRatherThanCrashing(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, "{not json at all");
        WIFDeveloperSource source = sourceFor(path, NO_ENV);
        assertThrows(NexusException.class, source::fetch);
    }

    @Test
    void anUnknownVersionYieldsNoCredential(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, """
                {"version": 99, "credentials": [{"endpoint": "%s", "token": "t"}]}
                """.formatted(ENDPOINT));
        WIFDeveloperSource source = sourceFor(path, NO_ENV);
        assertThrows(NexusWIFNotConfiguredException.class, source::fetch);
    }

    /**
     * Go's encoding/json writes RFC 3339 Nano and keeps the writer's offset, so a
     * reader that assumes a trailing Z rejects a perfectly good credential.
     */
    @Test
    void everyTimestampShapeTheCliWritesIsAccepted(@TempDir Path dir) throws IOException {
        for (String expiresAt : List.of(
                "2099-01-01T00:00:00Z",
                "2099-06-01T12:30:45.123456789+02:00",
                "2099-06-01T12:30:45.5Z")) {
            Path path = writeCredentials(dir, credentialsJson(ENDPOINT, "tok", expiresAt));
            assertEquals("tok", sourceFor(path, NO_ENV).fetch().token(), "expires_at: " + expiresAt);
        }
    }

    @Test
    void aNullEnvironmentsArrayAndUnknownKeysAreTolerated(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, """
                {
                  "version": 1,
                  "credentials": [
                    {
                      "endpoint": "%s",
                      "token": "tok",
                      "expires_at": "2099-01-01T00:00:00Z",
                      "environments": null,
                      "future_field": 42
                    }
                  ]
                }
                """.formatted(ENDPOINT));
        assertEquals("tok", sourceFor(path, NO_ENV).fetch().token());
    }

    /** Never store or use a Keycloak credential: only token and expires_at are read. */
    @Test
    void nothingButTheTokenAndExpiryIsRead(@TempDir Path dir) throws IOException {
        Path path = writeCredentials(dir, """
                {
                  "version": 1,
                  "credentials": [
                    {
                      "endpoint": "%s",
                      "token": "the-session-token",
                      "expires_at": "2099-01-01T00:00:00Z",
                      "refresh_token": "keycloak-refresh-do-not-use",
                      "keycloak_token": "keycloak-access-do-not-use"
                    }
                  ]
                }
                """.formatted(ENDPOINT));
        DirectSessionSource.IssuedSession session = sourceFor(path, NO_ENV).fetch();
        assertEquals("the-session-token", session.token());
        assertFalse(session.toString().contains("keycloak"), session.toString());
        assertFalse(session.toString().contains("the-session-token"),
                "the session token must not reach a rendered form: " + session);
    }

    // ── the cross-repo contract ──────────────────────────────────────────────

    /**
     * The entry type is a hand-maintained copy of the CLI's Go struct - this SDK
     * cannot import it. The fixture is the CLI encoder's own output, so a renamed
     * key fails here rather than in a developer's terminal.
     */
    @Test
    void theClisOwnOutputDecodes() throws IOException {
        String golden = Files.readString(
                Path.of("src", "test", "resources", "dev-credentials.golden.json"),
                StandardCharsets.UTF_8);
        List<DevCredentialsFile.Entry> entries = DevCredentialsFile.parse(JSON, golden);
        assertEquals(2, entries.size(), golden);

        DevCredentialsFile.Entry first = entries.get(0);
        assertEquals("https://swift-ocean-a5rx7.westyx.dev", first.endpoint());
        assertEquals("placeholder-header.placeholder-payload-1.placeholder-signature", first.token());
        assertEquals("my-backend-api-1", first.serviceName());
        // 2026-08-07T18:00:00+02:00 - the offset must survive, not be read as UTC.
        assertEquals(Instant.parse("2026-08-07T16:00:00Z"), first.expiresAt());

        // The second entry carries "environments": null, a Go nil slice.
        assertEquals(Instant.parse("2026-08-06T22:00:00Z"), entries.get(1).expiresAt());
    }

    // ── endpoint matching ────────────────────────────────────────────────────

    /**
     * java.net.URI normalises nothing - measured on Temurin 17, an absent port is
     * -1 and a written-out 443 stays 443, and the host keeps its case. Every part
     * of the key is therefore built by hand.
     */
    @Test
    void theEndpointKeyFoldsAwayEverythingButARealDifference() {
        Map<String, String> sameService = Map.of(
                "https://a.dev", "https://a.dev:443",
                "https://a.dev/", "https://a.dev",
                "https://A.Dev", "https://a.dev",
                "http://a.dev:80", "http://a.dev");
        sameService.forEach((left, right) -> assertEquals(
                WIFDeveloperSource.normalizeEndpoint(left),
                WIFDeveloperSource.normalizeEndpoint(right),
                left + " vs " + right));

        assertNotEqualKeys("https://a.dev:8443", "https://a.dev:9443");
        assertNotEqualKeys("https://a.dev", "https://b.dev");
        // The scheme stays in the key: with the default port folded away it is
        // the only remaining way to name two different local services.
        assertNotEqualKeys("http://a.dev", "https://a.dev");
    }

    @Test
    void anUnparseableEndpointHasADefinedKey() {
        assertEquals("not a url", WIFDeveloperSource.normalizeEndpoint("not a url"));
        assertEquals("", WIFDeveloperSource.normalizeEndpoint(null));
    }

    private static void assertNotEqualKeys(String left, String right) {
        assertNotEquals(WIFDeveloperSource.normalizeEndpoint(left),
                WIFDeveloperSource.normalizeEndpoint(right),
                left + " and " + right + " must not be the same service");
    }
}
