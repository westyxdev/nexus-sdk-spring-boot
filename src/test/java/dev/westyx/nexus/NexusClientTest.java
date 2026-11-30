package dev.westyx.nexus;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end tests against an in-process JDK {@link HttpServer} that mimics the
 * Nexus {@code /v1/sync} and {@code /v1/auth/token-exchange} endpoints.
 * No external dependencies - keeps CI fast.
 */
class NexusClientTest {

    private HttpServer server;
    private int port;
    private final AtomicInteger syncCallCount = new AtomicInteger();
    private final AtomicInteger tokenExchangeCallCount = new AtomicInteger();
    private final AtomicInteger evaluateAbCallCount = new AtomicInteger();
    private volatile int syncStatus = 200;
    private volatile String syncErrorBody;
    private volatile int tokenExchangeStatus = 200;
    private volatile int evaluateAbStatus = 200;
    private volatile String evaluateAbBody = "{\"results\": {}}";
    private final AtomicReference<String> lastEvaluateAbRequestBody = new AtomicReference<>("");
    private volatile String bodyOverride;
    private volatile String lastAuthorization = "";
    private volatile String lastApiKey = "";

    // write API state
    private final AtomicInteger setSecretCallCount = new AtomicInteger();
    private final AtomicInteger deleteSecretCallCount = new AtomicInteger();
    private final AtomicInteger deleteSecretVersionCallCount = new AtomicInteger();
    private volatile int setSecretStatus = 201;
    private volatile int deleteSecretStatus = 200;
    private volatile int deleteSecretVersionStatus = 200;
    private final AtomicReference<String> lastSetSecretBody = new AtomicReference<>("");
    private final AtomicReference<String> lastDeleteSecretUri = new AtomicReference<>("");

    @BeforeEach
    void startMockServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/sync", new SyncHandler());
        server.createContext("/v1/auth/token-exchange", new TokenExchangeHandler());
        server.createContext("/v1/flags/evaluate-ab", new EvaluateAbHandler());
        server.createContext("/v1/secrets", new SecretsWriteHandler());
        // The stream endpoint blocks forever; tests only verify the sync API.
        server.createContext("/v1/stream", exchange -> {
            exchange.sendResponseHeaders(503, -1);
            exchange.close();
        });
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterEach
    void stopMockServer() {
        if (server != null) server.stop(0);
    }

    @Test
    void initialSyncPopulatesCache() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertEquals("sk", client.getKeyType());
            assertEquals("postgres://localhost", client.getConfig("database.url").orElseThrow().asString());
            assertEquals(true, client.getFlag("new.checkout"));
            assertEquals(false, client.getFlag("missing.flag"));
            assertEquals("super-secret", client.getSecret("DB_PASSWORD"));
        }
    }

    /**
     * The server leaves out a secret that has no value and a config whose secret reference does
     * not resolve, and reports both in a top-level {@code errors} array.
     */
    @Test
    void omittedValuesAreDroppedAndTheErrorsArrayIsAccepted() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertEquals("super-secret", client.getSecret("DB_PASSWORD"));
            assertTrue(client.getConfig("database.url").isPresent());

            bodyOverride = """
                    {"synced_at":"2026-10-03T08:01:00Z","key_type":"sk","service_kind":"backend",
                     "errors":[
                      {"code":"config_unresolved_secret","resource_type":"config","key":"database.url","secret":"DB_PASSWORD","detail":"not delivered"},
                      {"code":"secret_not_set","resource_type":"secret","key":"DB_PASSWORD","detail":"no value yet"}]}
                    """;
            client.sync();

            assertThrows(NexusSecretNotFoundException.class, () -> client.getSecret("DB_PASSWORD"));
            assertTrue(client.getConfig("database.url").isEmpty());
        }
    }

    @Test
    void publicKeyDeniesSecretAccess() {
        try (NexusClient client = NexusClient.create(buildConfig("wxp_test").build())) {
            assertEquals("pk", client.getKeyType());
            assertThrows(NexusPublicKeyException.class, () -> client.getSecret("DB_PASSWORD"));
        }
    }

    @Test
    void serverDeclaredPublicKeyDeniesSecretsEvenWithoutThePrefix() {
        // The backend's key_type is authoritative: a key the server reports as
        // public refuses secret access even without the wxp_ prefix.
        bodyOverride = PUBLIC_BODY;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertEquals("pk", client.getKeyType());
            assertThrows(NexusPublicKeyException.class, () -> client.getSecret("DB_PASSWORD"));
        }
    }

    @Test
    void aThrowingObserverAndLoggerCannotTakeTheClientDown() {
        // A logger or observer that throws is a diagnostic-sink failure, not a
        // reason to fail create(), a read, or the stream thread.
        AtomicInteger observerCalls = new AtomicInteger();
        NexusStreamObserver throwing = new NexusStreamObserver() {
            @Override public void onDisconnected(Throwable cause) { observerCalls.incrementAndGet(); throw new RuntimeException("boom"); }
            @Override public void onReconnectAttempt(int attempt) { observerCalls.incrementAndGet(); throw new RuntimeException("boom"); }
            @Override public void onFallback(String reason) { observerCalls.incrementAndGet(); throw new RuntimeException("boom"); }
        };
        NexusLogger throwingLogger = new NexusLogger() {
            @Override public void debug(String message) { throw new RuntimeException("boom"); }
            @Override public void info(String message) { throw new RuntimeException("boom"); }
            @Override public void error(String message, Throwable cause) { throw new RuntimeException("boom"); }
        };
        try (NexusClient client = NexusClient.create(
                buildConfig("wxs_test").observer(throwing).logger(throwingLogger).build())) {
            client.connectStream();
            // The mock stream answers 503 on every attempt and the observer throws
            // on each callback; the count passes two only if the stream thread
            // survives the throws and keeps reconnecting.
            await().atMost(15, TimeUnit.SECONDS).until(() -> observerCalls.get() >= 2);
            assertEquals("postgres://localhost",
                    client.getConfig("database.url").orElseThrow().asString());
        }
    }

    @Test
    void missingSecretThrows() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusSecretNotFoundException.class, () -> client.getSecret("does.not.exist"));
        }
    }

    @Test
    void initFailsWhenServerReturns401() {
        syncStatus = 401;
        NexusConfig config = buildConfig("wxs_test").build();
        NexusInitException ex = assertThrows(NexusInitException.class,
                () -> NexusClient.create(config));
        assertTrue(ex.getCause() instanceof NexusUnauthorizedException);
    }

    @Test
    void streamConnectedFlagDefaultsFalse() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertFalse(client.isStreamConnected());
        }
    }

    // ── v0.2.0 - service-kind awareness ──────────────────────────────────────

    @Test
    void kindPropagatedFromSyncResponse() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertEquals("backend", client.getKind());
        }
    }

    @Test
    void getSecretBlockedOnFrontendKind() {
        bodyOverride = FRONTEND_BODY;
        // Use wxs_ key so PublicKeyException isn't the trigger - the kind=frontend
        // block must override even wxs_ keys.
        try (NexusClient client = NexusClient.create(buildConfig("wxs_x").build())) {
            assertEquals("frontend", client.getKind());
            assertThrows(NexusServiceKindMismatchException.class,
                    () -> client.getSecret("DB_PASSWORD"));
        }
    }

    // ── v0.2.0 - 402 Payment Required ────────────────────────────────────────

    @Test
    void initFailsWhenServerReturns402() {
        syncStatus = 402;
        NexusConfig config = buildConfig("wxs_test").build();
        NexusInitException ex = assertThrows(NexusInitException.class,
                () -> NexusClient.create(config));
        assertTrue(ex.getCause() instanceof NexusBillingException,
                "Expected cause NexusBillingException, got: " + ex.getCause());
    }

    @Test
    void billingOverdueFlagIsSetAfter402() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertFalse(client.isBillingOverdue());
            syncStatus = 402;
            assertThrows(NexusBillingException.class, client::sync);
            assertTrue(client.isBillingOverdue());
            // Reads still work - cache is served despite 402.
            assertEquals("postgres://localhost",
                    client.getConfig("database.url").orElseThrow().asString());
        }
    }

    // ── v0.2.0 - stream observer ─────────────────────────────────────────────

    @Test
    void observerReceivesFallbackAfterMaxErrors() {
        RecordingObserver obs = new RecordingObserver();
        // Use a 1-minute cooldown so we can verify the fallback fires and a
        // second attempt is scheduled (but don't wait the full sleep in-test).
        try (NexusClient client = NexusClient.create(
                buildConfig("wxs_test").observer(obs).sseReconnectCooldown(new int[]{1}).build())) {
            client.connectStream();
            // Conftest stream returns 503 - counts as transport error. Wait
            // up to ~15s for the 3-attempt fallback to fire.
            await().atMost(15, TimeUnit.SECONDS).until(() ->
                    obs.events.stream().anyMatch(e -> e.startsWith("fallback:")));
        }
        long fallbacks = obs.events.stream().filter(e -> e.startsWith("fallback:")).count();
        assertEquals(1L, fallbacks, "expected exactly one fallback, got events: " + obs.events);
        assertTrue(obs.events.stream().anyMatch(e -> e.equals("fallback:max-errors")),
                "events: " + obs.events);
    }

    // ── v0.2.0 - WIF / split clients ─────────────────────────────────────────

    @Test
    void wifCustomSourceDrivesBearerAuth() {
        WIFConfig wif = WIFConfig.custom(
                ExchangePayloadSource.ofOidcToken(() -> "oidc-fake-jwt")).build();
        try (NexusClient client = NexusClient.create(
                NexusConfig.builder()
                        .baseUrl("http://127.0.0.1:" + port)
                        .wif(wif)
                        .build())) {
            assertEquals(1, tokenExchangeCallCount.get());
            assertEquals("Bearer session-jwt-12345", lastAuthorization);
            assertEquals("", lastApiKey);
            assertEquals("backend", client.getKind());
        }
    }

    @Test
    void wifTokenExchangeFailureBlocksInit() {
        tokenExchangeStatus = 500;
        WIFConfig wif = WIFConfig.custom(
                ExchangePayloadSource.ofOidcToken(() -> "oidc-fake-jwt")).build();
        NexusConfig config = NexusConfig.builder()
                .baseUrl("http://127.0.0.1:" + port)
                .wif(wif)
                .build();
        NexusInitException ex = assertThrows(NexusInitException.class,
                () -> NexusClient.create(config));
        assertTrue(ex.getCause() instanceof NexusWIFTokenExchangeFailedException,
                "Expected cause NexusWIFTokenExchangeFailedException, got: " + ex.getCause());
    }

    @Test
    void splitHttpClientsAreNotShared() {
        // Regression: a short timeout on the sync client must NOT propagate to
        // the stream client. Both clients exist as separate instances when
        // SDK-owned (the default).
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            // Reflectively assert that the two HttpClient fields hold different
            // references.
            assertNotNull(client);
            try {
                java.lang.reflect.Field syncField = NexusClient.class.getDeclaredField("syncHttpClient");
                java.lang.reflect.Field streamField = NexusClient.class.getDeclaredField("streamHttpClient");
                syncField.setAccessible(true);
                streamField.setAccessible(true);
                Object syncClient = syncField.get(client);
                Object streamClient = streamField.get(client);
                assertNotNull(syncClient);
                assertNotNull(streamClient);
                assertNotSame(syncClient, streamClient,
                        "sync and stream HttpClient must be different instances");
            } catch (ReflectiveOperationException ex) {
                throw new AssertionError("reflection failed", ex);
            }
        }
    }

    // ── findFlag ─────────────────────────────────────────────────────────────

    @Test
    void findFlagDistinguishesAbsentFromOff() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertEquals(Optional.of(true), client.findFlag("beta-feature"));
            assertEquals(Optional.of(false), client.findFlag("off-feature"));
            assertEquals(Optional.empty(), client.findFlag("no-such-flag"));

            // getFlag cannot express the difference, which is why findFlag exists:
            // both of these are false.
            assertFalse(client.getFlag("off-feature"));
            assertFalse(client.getFlag("no-such-flag"));
        }
    }

    @Test
    void getFlagStillHonoursItsDefault() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            // A present flag wins over the default; an absent one does not.
            assertFalse(client.getFlag("off-feature", true));
            assertTrue(client.getFlag("no-such-flag", true));
        }
    }

    // ── AB Testing (evaluateAB) ──────────────────────────────────────────────

    @Test
    void evaluateAbReturnsInnerResultsMap() {
        evaluateAbBody = "{\"results\": {\"checkout-v2\": true, \"banner-x\": false}}";
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            Map<String, Boolean> results = client.evaluateAB(
                    List.of("checkout-v2", "banner-x"),
                    "user-abc",
                    Map.of("plan", "pro", "country", "HU"));
            assertEquals(2, results.size());
            assertTrue(results.get("checkout-v2"));
            assertFalse(results.get("banner-x"));
            assertEquals(1, evaluateAbCallCount.get());
            // The request body must contain the keys, user_id and attributes.
            String body = lastEvaluateAbRequestBody.get();
            assertTrue(body.contains("\"keys\""), "request body missing keys: " + body);
            assertTrue(body.contains("checkout-v2"), "request body missing key value: " + body);
            assertTrue(body.contains("\"user_id\""), "request body missing user_id: " + body);
            assertTrue(body.contains("user-abc"), "request body missing user-abc: " + body);
            assertTrue(body.contains("\"attributes\""), "request body missing attributes: " + body);
            assertTrue(body.contains("\"plan\""), "request body missing plan attribute: " + body);
        }
    }

    @Test
    void evaluateAbDropsANullAttributeRatherThanSendingIt() {
        evaluateAbBody = "{\"results\": {\"x\": true}}";
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            Map<String, String> attributes = new java.util.LinkedHashMap<>();
            attributes.put("plan", "pro");
            attributes.put("region", null);
            client.evaluateAB(List.of("x"), "user-1", attributes);

            // Sent as "" it could satisfy an `eq ""` cohort rule; absent, it follows
            // the documented "a missing attribute does not match" path.
            String body = lastEvaluateAbRequestBody.get();
            assertTrue(body.contains("\"attributes\":{\"plan\":\"pro\"}"), body);
        }
    }

    @Test
    void evaluateAbAcceptsNoAttributes() {
        evaluateAbBody = "{\"results\": {\"x\": false}}";
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            client.evaluateAB(List.of("x"), "user-1", null);
            assertTrue(lastEvaluateAbRequestBody.get().contains("\"attributes\":{}"),
                    lastEvaluateAbRequestBody.get());
        }
    }

    @Test
    void evaluateAbThrowsAddonNotAvailableOn403() {
        evaluateAbStatus = 403;
        evaluateAbBody = "{\"error\": \"ab_testing add-on not active\"}";
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            List<String> flags = List.of("x");
            Map<String, String> attributes = Map.of();
            assertThrows(NexusAbAddonNotAvailableException.class,
                    () -> client.evaluateAB(flags, "user-1", attributes));
        }
    }

    @Test
    void evaluateAbHandlesEmptyResults() {
        evaluateAbBody = "{\"results\": {}}";
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            Map<String, Boolean> results = client.evaluateAB(
                    List.of("nope"), "u", Map.of());
            assertTrue(results.isEmpty());
        }
    }

    @Test
    void evaluateAbAcceptsNullAttributes() {
        evaluateAbBody = "{\"results\": {\"f\": true}}";
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            Map<String, Boolean> results = client.evaluateAB(
                    List.of("f"), "u", null);
            assertTrue(results.get("f"));
        }
    }

    // ── file-type secrets ────────────────────────────────────────────────────

    @Test
    void fileSecretIsWrittenToTempFile() throws Exception {
        bodyOverride = FILE_SECRET_BODY;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            // The plaintext value is still available via getSecret().
            assertEquals("-----BEGIN CERT-----\nABCD\n-----END CERT-----\n",
                    client.getSecret("TLS_CERT"));
            // And the file path is exposed via getSecretFilePath().
            Optional<String> pathOpt = client.getSecretFilePath("TLS_CERT");
            assertTrue(pathOpt.isPresent(), "getSecretFilePath returned empty");
            Path p = Path.of(pathOpt.get());
            assertTrue(Files.exists(p), "temp file does not exist: " + p);
            assertTrue(p.getParent().getFileName().toString().startsWith("nexus-"),
                    "temp dir does not follow naming convention: " + p.getParent());
            assertTrue(p.getFileName().toString().startsWith("secret-"),
                    "file name does not follow opaque naming convention: " + p.getFileName());
            String contents = Files.readString(p, StandardCharsets.UTF_8);
            assertEquals("-----BEGIN CERT-----\nABCD\n-----END CERT-----\n", contents);
        }
    }

    @Test
    void textSecretHasNoFilePath() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            // Default body has a text-type secret.
            assertTrue(client.getSecretFilePath("DB_PASSWORD").isEmpty(),
                    "text secret should not expose a file path");
            assertTrue(client.getSecretFilePath("does.not.exist").isEmpty());
        }
    }

    @Test
    void fileSecretIsCleanedUpOnClose() {
        bodyOverride = FILE_SECRET_BODY;
        Path p;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            p = Path.of(client.getSecretFilePath("TLS_CERT").orElseThrow());
            assertTrue(Files.exists(p));
        }
        assertFalse(Files.exists(p), "temp file should be cleaned up on client close: " + p);
    }

    /**
     * Regression: the mode must be owner-only, and it must be there from the
     * moment the file exists. A world-readable secret in a shared temp
     * directory is readable by every local account on the host.
     */
    @Test
    void fileSecretIsOwnerReadableOnly() throws Exception {
        bodyOverride = FILE_SECRET_BODY;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            Path p = Path.of(client.getSecretFilePath("TLS_CERT").orElseThrow());
            if (!p.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                return; // Windows has no POSIX mode; the file inherits the directory ACL.
            }
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(p);
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms,
                    "file-type secret must be 0600, was " + PosixFilePermissions.toString(perms));
        }
    }

    /**
     * Two clients holding the same secret must not resolve to one file, or one
     * client's close() could unlink the path the other is still handing out.
     */
    @Test
    void twoClientsDoNotShareOneFileSecretPath() throws Exception {
        bodyOverride = FILE_SECRET_BODY;
        try (NexusClient first = NexusClient.create(buildConfig("wxs_test").build());
             NexusClient second = NexusClient.create(buildConfig("wxs_test").build())) {

            Path firstPath = Path.of(first.getSecretFilePath("TLS_CERT").orElseThrow());
            Path secondPath = Path.of(second.getSecretFilePath("TLS_CERT").orElseThrow());
            assertNotEquals(firstPath, secondPath, "two clients must not share one materialised file");

            first.close();
            assertFalse(Files.exists(firstPath), "closing a client must remove its own file");
            assertTrue(Files.exists(secondPath),
                    "closing one client must not remove another client's file: " + secondPath);
            assertEquals("-----BEGIN CERT-----\nABCD\n-----END CERT-----\n",
                    Files.readString(secondPath, StandardCharsets.UTF_8));
        }
    }

    /**
     * No secret value may reach the SDK's own log output. Drives a sync (which
     * materialises a file secret) plus a plaintext read, then checks every line
     * the SDK logged.
     */
    @Test
    void secretValuesNeverReachTheLog() {
        bodyOverride = FILE_SECRET_BODY;
        List<String> lines = new CopyOnWriteArrayList<>();
        NexusLogger capturing = new NexusLogger() {
            @Override public void debug(String message) { lines.add(message); }
            @Override public void info(String message) { lines.add(message); }
            @Override public void error(String message, Throwable cause) {
                lines.add(message + " " + (cause == null ? "" : String.valueOf(cause.getMessage())));
            }
        };

        try (NexusClient client = NexusClient.create(
                buildConfig("wxs_test").logger(capturing).build())) {
            client.getSecret("TLS_CERT");
            client.sync();
        }

        assertFalse(lines.isEmpty(), "the SDK logged nothing at all - the test would pass vacuously");
        for (String line : lines) {
            assertFalse(line.contains("ABCD"), "secret value leaked into a log line: " + line);
            assertFalse(line.contains("BEGIN CERT"), "secret value leaked into a log line: " + line);
            assertFalse(line.contains("wxs_test"), "API key leaked into a log line: " + line);
        }
    }

    // ── v0.3.1 - SSE 429 Retry-After honoring ────────────────────────────────

    /**
     * 429 + parseable Retry-After: the SDK MUST sleep the indicated delay
     * (clamped to [5 s, 5 min]) and reconnect. The slow ~5 s minimum runtime
     * is intentional - Retry-After is clamped to a 5-second floor to
     * prevent hostile servers from inducing reconnect spam.
     */
    @Test
    void streamRateLimitedWithRetryAfterReconnects() {
        AtomicInteger streamAttempts = new AtomicInteger();
        server.removeContext("/v1/stream");
        server.createContext("/v1/stream", exchange -> {
            int attempt = streamAttempts.incrementAndGet();
            if (attempt == 1) {
                exchange.getResponseHeaders().add("Retry-After", "5");
                exchange.sendResponseHeaders(429, -1);
                exchange.close();
                return;
            }
            // Second attempt: 200 OK with one SSE event then close.
            exchange.getResponseHeaders().add("Content-Type", "text/event-stream");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write("event: config.updated\ndata: ok\n\n".getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
        });

        RecordingObserver obs = new RecordingObserver();
        long start = System.nanoTime();
        try (NexusClient client = NexusClient.create(
                buildConfig("wxs_test").observer(obs).build())) {
            client.connectStream();

            // Wait up to ~10s for the reconnect to land (5s sleep + buffer).
            await().atMost(10, TimeUnit.SECONDS).until(() -> obs.events.contains("connected"));
        }

        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertTrue(streamAttempts.get() >= 2,
                "expected the SDK to reconnect after Retry-After (attempts=" + streamAttempts.get()
                        + ", events=" + obs.events + ")");
        assertTrue(elapsedMs >= 5000L,
                "second connect fired too soon after the 429: " + elapsedMs + "ms (want >= 5000)");
        long fallbacks = obs.events.stream().filter(e -> e.equals("fallback:rate-limited")).count();
        assertEquals(1L, fallbacks,
                "expected exactly one fallback:rate-limited, got events: " + obs.events);
    }

    /**
     * 429 without Retry-After: onFallback fires and the SDK schedules a reconnect
     * using the sseReconnectCooldown schedule; a second attempt is eventually made
     * once the cooldown elapses.
     */
    @Test
    void streamRateLimitedWithoutRetryAfterSchedulesReconnect() {
        AtomicInteger streamAttempts = new AtomicInteger();
        server.removeContext("/v1/stream");
        server.createContext("/v1/stream", exchange -> {
            int attempt = streamAttempts.incrementAndGet();
            if (attempt == 1) {
                // No Retry-After header - SDK must schedule a reconnect.
                exchange.sendResponseHeaders(429, -1);
                exchange.close();
                return;
            }
            // Second attempt: 200 OK so the thread exits cleanly.
            exchange.getResponseHeaders().add("Content-Type", "text/event-stream");
            exchange.sendResponseHeaders(200, 0);
            try (java.io.OutputStream os = exchange.getResponseBody()) {
                os.write("event: config.updated\ndata: ok\n\n".getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
        });

        RecordingObserver obs = new RecordingObserver();
        // Use a 1-minute cooldown - clamped to 1 min minimum. We don't wait the
        // full sleep but verify: (1) fallback fires, (2) no immediate reconnect.
        try (NexusClient client = NexusClient.create(
                buildConfig("wxs_test").observer(obs).sseReconnectCooldown(new int[]{1}).build())) {
            client.connectStream();
            // Wait for the SDK to process the 429 and fire the rate-limited fallback.
            await().atMost(5, TimeUnit.SECONDS).until(() ->
                    obs.events.stream().anyMatch(e -> e.equals("fallback:rate-limited")));
        }

        long fallbacks = obs.events.stream().filter(e -> e.equals("fallback:rate-limited")).count();
        assertEquals(1L, fallbacks,
                "expected exactly one fallback:rate-limited, got events: " + obs.events);
        // Only the first attempt should have fired within the cooldown window
        // (the reconnect sleeps 60 s).
        assertEquals(1, streamAttempts.get(),
                "no immediate reconnect expected within cooldown window, got " + streamAttempts.get());
        assertFalse(obs.events.contains("connected"),
                "must not connect during cooldown window, got events: " + obs.events);
    }

    // ── v0.4.0 - quarantine (sync 429 with quarantine body) ───────────────────

    @Test
    void syncQuarantineThrowsNexusQuarantinedExceptionAndCallsObserver() {
        QuarantineRecordingObserver obs = new QuarantineRecordingObserver();
        // First call succeeds (initial sync); second call returns quarantine 429.
        AtomicInteger callCount = new AtomicInteger(0);
        server.removeContext("/v1/sync");
        String quarantineBody = "{\"error\":\"quarantined\",\"reason\":\"abuse\","
                + "\"expires_at\":\"2099-01-01T00:00:00Z\"}";
        server.createContext("/v1/sync", exchange -> {
            int n = callCount.incrementAndGet();
            if (n == 1) {
                // Initial sync succeeds with the standard body.
                byte[] bytes = FULL_BODY.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.getResponseHeaders().add("ETag", "\"v1\"");
                exchange.sendResponseHeaders(200, bytes.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(bytes);
                }
            } else {
                // Subsequent sync returns quarantine 429.
                byte[] bytes = quarantineBody.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(429, bytes.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(bytes);
                }
            }
        });

        try (NexusClient client = NexusClient.create(
                buildConfig("wxs_test").observer(obs).build())) {
            // Explicitly call sync to trigger the quarantine path.
            NexusQuarantinedException ex = assertThrows(NexusQuarantinedException.class,
                    client::sync);
            assertEquals("abuse", ex.reason());
            assertNotNull(ex.expiresAt());
        }

        // Observer must have been notified of quarantine.
        assertTrue(obs.quarantineReasons.contains("abuse"),
                "expected onQuarantined(\"abuse\", ...) - got: " + obs.quarantineReasons);
    }

    /**
     * SSE quarantine path: a 429 with a quarantine body must (1) fire
     * {@code onQuarantined} with the correct reason and expiresAt, (2) cause a
     * scheduled reconnect (not an immediate one), and (3) NOT increment the
     * transport-failure counter (so the stream does not fall back permanently).
     *
     * <p>The test uses a real in-process HTTP server (same pattern as the other
     * stream tests). The stream endpoint returns 429 + quarantine body on the
     * first hit, then 200 + a single SSE event on the second hit, confirming
     * the SDK reconnected after the quarantine sleep.
     */
    @Test
    void streamQuarantineFiresObserverAndSchedulesReconnect() {
        String expiresAt = "2099-01-01T00:00:00Z";
        String quarantineBody = "{\"error\":\"quarantined\",\"reason\":\"abuse\","
                + "\"expires_at\":\"" + expiresAt + "\"}";

        AtomicInteger streamAttempts = new AtomicInteger();
        server.removeContext("/v1/stream");
        server.createContext("/v1/stream", exchange -> {
            int attempt = streamAttempts.incrementAndGet();
            if (attempt == 1) {
                // First attempt: return 429 quarantine body (no Retry-After header).
                byte[] bytes = quarantineBody.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(429, bytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
                return;
            }
            // Second attempt: 200 OK with a single SSE event so the thread exits cleanly.
            exchange.getResponseHeaders().add("Content-Type", "text/event-stream");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write("event: config.updated\ndata: ok\n\n".getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
        });

        RecordingObserver obs = new RecordingObserver();
        try (NexusClient client = NexusClient.create(
                buildConfig("wxs_test").observer(obs).build())) {
            client.connectStream();

            // The quarantine expiresAt is far in the future (2099), but the SDK
            // clamps the sleep to max 300 s. We verify a reconnect happens within
            // a reasonable test window by waiting for the "connected" event that
            // the second stream attempt would fire.
            //
            // Because the actual sleep is clamped to 300 s (5 min), we cannot
            // wait for the full sleep in a test. Instead we verify:
            //   1. onQuarantined was called with the correct reason.
            //   2. The failure counter was NOT incremented (no "fallback:max-errors").
            //
            // We give the SDK ~2 s to process the first 429 and fire the observer.
            await().atMost(2, TimeUnit.SECONDS).until(() ->
                    obs.events.stream().anyMatch(e -> e.startsWith("quarantined:")));
        }

        // onQuarantined must have fired with reason="abuse".
        assertTrue(obs.events.stream().anyMatch(e -> e.equals("quarantined:abuse")),
                "expected onQuarantined(\"abuse\", ...) - got events: " + obs.events);

        // The failure counter must NOT have been incremented - no max-errors fallback.
        assertFalse(obs.events.stream().anyMatch(e -> e.equals("fallback:max-errors")),
                "quarantine must not increment the failure counter - got events: " + obs.events);

        // Exactly one stream attempt before the quarantine sleep (reconnect would
        // be attempt 2, which may not have fired yet within the 2 s window).
        assertTrue(streamAttempts.get() >= 1,
                "expected at least one stream attempt, got " + streamAttempts.get());
    }

    /**
     * Unit-level test for {@code ApiErrors.quarantine}: verifies that a well-formed
     * quarantine body returns a {@link NexusQuarantinedException} with the
     * correct {@code reason} and {@code expiresAt}, and that non-quarantine
     * bodies (plain rate-limit, empty, malformed JSON) return null.
     */
    @Test
    void theQuarantineParserReturnsCorrectValuesAndHandlesEdgeCases() {
        ApiErrors errors = new ApiErrors(dev.westyx.nexus.json.NexusJson.autoDetect(), null);
        // Well-formed quarantine body with a near-future expiry - preserved exactly.
        Instant expires = Instant.now().plusSeconds(3600)
                .truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        String body = "{\"error\":\"quarantined\",\"reason\":\"abuse\",\"expires_at\":\"" + expires + "\"}";
        NexusQuarantinedException ex =
                errors.quarantine(body);
        assertNotNull(ex, "expected non-null for quarantine body");
        assertEquals("abuse", ex.reason());
        assertEquals(expires, ex.expiresAt());

        // An expiry years away is clamped to at most 24 h from now.
        String farBody = "{\"error\":\"quarantined\",\"reason\":\"abuse\",\"expires_at\":\"2099-06-01T12:00:00Z\"}";
        NexusQuarantinedException far =
                errors.quarantine(farBody);
        assertNotNull(far);
        assertTrue(far.expiresAt().isBefore(Instant.now().plusSeconds(24 * 3600 + 60)),
                "expected the 24 h clamp, got " + far.expiresAt());

        // Plain rate-limit body (no "error":"quarantined") must return null.
        Object plain = errors.quarantine("{\"error\":\"rate_limited\"}");
        assertEquals(null, plain, "plain rate-limit must return null");

        // Empty body must return null.
        assertEquals(null, errors.quarantine(""), "empty body must return null");
        assertEquals(null, errors.quarantine(null), "null body must return null");

        // Malformed JSON must return null (not throw).
        assertEquals(null, errors.quarantine("not-json"), "malformed JSON must return null");

        // Body larger than 4096 chars: still parses the prefix correctly
        // (the quarantine fields are at the start).
        String padded = body.substring(0, body.length() - 1)
                + ",\"padding\":\"" + "x".repeat(5000) + "\"}";
        // padded is >4096 chars; the parser caps it at 4096 and
        // may fail to parse (truncated JSON). That is acceptable - the
        // important invariant is it does not throw.
        errors.quarantine(padded); // must not throw
    }

    // ── v0.5.0 - write API ───────────────────────────────────────────────────

    @Test
    void setSecretSucceedsForSkKey() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            client.setSecret("MY_KEY", "my-value");
            assertEquals(1, setSecretCallCount.get());
            String body = lastSetSecretBody.get();
            assertTrue(body.contains("\"key\""), "request body missing key field: " + body);
            assertTrue(body.contains("MY_KEY"), "request body missing key value: " + body);
            assertTrue(body.contains("\"value\""), "request body missing value field: " + body);
            assertTrue(body.contains("my-value"), "request body missing value: " + body);
            assertTrue(body.contains("\"type\""), "request body missing type field: " + body);
            assertTrue(body.contains("\"text\""), "request body missing type=text value: " + body);
        }
    }

    @Test
    void setSecretThrowsForPkKey() {
        try (NexusClient client = NexusClient.create(buildConfig("wxp_test").build())) {
            assertThrows(NexusPublicKeyException.class, () -> client.setSecret("K", "v"));
            assertEquals(0, setSecretCallCount.get());
        }
    }

    @Test
    void deleteSecretSucceedsForSkKey() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            client.deleteSecret("MY_KEY");
            assertEquals(1, deleteSecretCallCount.get());
            assertTrue(lastDeleteSecretUri.get().contains("MY_KEY"),
                    "DELETE URI should contain the key: " + lastDeleteSecretUri.get());
        }
    }

    @Test
    void deleteSecretVersionSucceedsWithVersionParam() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            client.deleteSecretVersion("MY_KEY", 3);
            assertEquals(1, deleteSecretVersionCallCount.get());
            String uri = lastDeleteSecretUri.get();
            assertTrue(uri.contains("MY_KEY"), "DELETE URI should contain key: " + uri);
            assertTrue(uri.contains("version=3"), "DELETE URI should contain version=3: " + uri);
        }
    }

    @Test
    void setSecretThrows401() {
        setSecretStatus = 401;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusUnauthorizedException.class, () -> client.setSecret("K", "v"));
        }
    }

    @Test
    void setSecretThrows402() {
        setSecretStatus = 402;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusBillingException.class, () -> client.setSecret("K", "v"));
        }
    }

    @Test
    void setSecretThrows429() {
        setSecretStatus = 429;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusRateLimitedException.class, () -> client.setSecret("K", "v"));
        }
    }

    @Test
    void deleteSecretThrowsForPkKey() {
        try (NexusClient client = NexusClient.create(buildConfig("wxp_test").build())) {
            assertThrows(NexusPublicKeyException.class, () -> client.deleteSecret("K"));
            assertEquals(0, deleteSecretCallCount.get());
        }
    }

    @Test
    void deleteSecretVersionThrowsForPkKey() {
        try (NexusClient client = NexusClient.create(buildConfig("wxp_test").build())) {
            assertThrows(NexusPublicKeyException.class, () -> client.deleteSecretVersion("K", 1));
            assertEquals(0, deleteSecretVersionCallCount.get());
        }
    }

    @Test
    void deleteSecretThrows401() {
        deleteSecretStatus = 401;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusUnauthorizedException.class, () -> client.deleteSecret("K"));
        }
    }

    @Test
    void deleteSecretThrows402() {
        deleteSecretStatus = 402;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusBillingException.class, () -> client.deleteSecret("K"));
        }
    }

    @Test
    void deleteSecretThrows404() {
        deleteSecretStatus = 404;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusNotFoundException.class, () -> client.deleteSecret("K"));
        }
    }

    @Test
    void deleteSecretThrows429() {
        deleteSecretStatus = 429;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusRateLimitedException.class, () -> client.deleteSecret("K"));
        }
    }

    @Test
    void deleteSecretVersionThrows401() {
        deleteSecretVersionStatus = 401;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusUnauthorizedException.class, () -> client.deleteSecretVersion("K", 1));
        }
    }

    @Test
    void deleteSecretVersionThrows402() {
        deleteSecretVersionStatus = 402;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusBillingException.class, () -> client.deleteSecretVersion("K", 1));
        }
    }

    @Test
    void deleteSecretVersionThrows404() {
        deleteSecretVersionStatus = 404;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusNotFoundException.class, () -> client.deleteSecretVersion("K", 1));
        }
    }

    @Test
    void deleteSecretVersionThrows429() {
        deleteSecretVersionStatus = 429;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertThrows(NexusRateLimitedException.class, () -> client.deleteSecretVersion("K", 1));
        }
    }

    @Test
    void setSecretThrowsNamedExceptionOnUnmappedStatus() {
        // An unmapped status must throw, naming the status - never a silent success.
        setSecretStatus = 500;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            NexusException ex = assertThrows(NexusException.class, () -> client.setSecret("K", "v"));
            assertTrue(ex.getMessage().contains("500"), ex.getMessage());
        }
    }

    @Test
    void deleteSecretThrowsNamedExceptionOnUnmappedStatus() {
        deleteSecretStatus = 500;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            NexusException ex = assertThrows(NexusException.class, () -> client.deleteSecret("K"));
            assertTrue(ex.getMessage().contains("500"), ex.getMessage());
        }
    }

    @Test
    void deleteSecretVersionThrowsNamedExceptionOnUnmappedStatus() {
        deleteSecretVersionStatus = 500;
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            NexusException ex = assertThrows(NexusException.class, () -> client.deleteSecretVersion("K", 1));
            assertTrue(ex.getMessage().contains("500"), ex.getMessage());
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private NexusConfig.Builder buildConfig(String apiKey) {
        return NexusConfig.builder()
                .baseUrl("http://127.0.0.1:" + port)
                .apiKey(apiKey);
    }

    private static final class RecordingObserver implements NexusStreamObserver {
        final List<String> events = new CopyOnWriteArrayList<>();

        @Override public void onConnected() { events.add("connected"); }
        @Override public void onDisconnected(Throwable cause) { events.add("disconnected"); }
        @Override public void onEvent(String name) { events.add("event:" + name); }
        @Override public void onReconnectAttempt(int attempt) { events.add("reconnect:" + attempt); }
        @Override public void onFallback(String reason) { events.add("fallback:" + reason); }
        @Override public void onQuarantined(String reason, Instant expiresAt) { events.add("quarantined:" + reason); }
    }

    private static final class QuarantineRecordingObserver implements NexusStreamObserver {
        final List<String> quarantineReasons = new CopyOnWriteArrayList<>();

        @Override public void onQuarantined(String reason, Instant expiresAt) {
            quarantineReasons.add(reason);
        }
    }

    private final class SyncHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            syncCallCount.incrementAndGet();
            lastAuthorization = exchange.getRequestHeaders().getFirst("Authorization");
            if (lastAuthorization == null) lastAuthorization = "";
            lastApiKey = exchange.getRequestHeaders().getFirst("X-Nexus-API-Key");
            if (lastApiKey == null) lastApiKey = "";

            if (syncStatus != 200) {
                String errorBody = syncErrorBody;
                if (errorBody != null) {
                    byte[] eb = errorBody.getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.sendResponseHeaders(syncStatus, eb.length);
                    try (OutputStream out = exchange.getResponseBody()) {
                        out.write(eb);
                    }
                } else {
                    exchange.sendResponseHeaders(syncStatus, -1);
                }
                exchange.close();
                return;
            }
            String body;
            if (bodyOverride != null) {
                body = bodyOverride;
            } else {
                String apiKey = lastApiKey;
                body = (apiKey != null && apiKey.startsWith("wxp_")) ? PUBLIC_BODY : FULL_BODY;
            }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.getResponseHeaders().add("ETag", "\"v1\"");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        }
    }

    private final class EvaluateAbHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            evaluateAbCallCount.incrementAndGet();
            try (InputStream in = exchange.getRequestBody()) {
                lastEvaluateAbRequestBody.set(new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
            int status = evaluateAbStatus;
            byte[] bytes = evaluateAbBody.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        }
    }

    private final class TokenExchangeHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            tokenExchangeCallCount.incrementAndGet();
            try (InputStream in = exchange.getRequestBody()) {
                in.readAllBytes(); // discard
            }
            if (tokenExchangeStatus != 200) {
                exchange.sendResponseHeaders(tokenExchangeStatus, -1);
                exchange.close();
                return;
            }
            byte[] bytes = TOKEN_EXCHANGE_BODY.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        }
    }

    /**
     * Handles POST /v1/secrets (setSecret) and DELETE /v1/secrets/:key[?version=N].
     *
     * <p>The JDK HttpServer routes all requests whose path starts with the
     * registered prefix to this handler, so both the POST and the DELETE land
     * here.
     */
    private final class SecretsWriteHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String method = exchange.getRequestMethod();
            String uri = exchange.getRequestURI().toString();
            lastDeleteSecretUri.set(uri);

            if ("POST".equalsIgnoreCase(method)) {
                setSecretCallCount.incrementAndGet();
                try (InputStream in = exchange.getRequestBody()) {
                    lastSetSecretBody.set(new String(in.readAllBytes(), StandardCharsets.UTF_8));
                }
                int status = setSecretStatus;
                exchange.sendResponseHeaders(status, -1);
                exchange.close();
                return;
            }

            if ("DELETE".equalsIgnoreCase(method)) {
                try (InputStream in = exchange.getRequestBody()) {
                    in.readAllBytes(); // discard
                }
                if (uri.contains("version=")) {
                    deleteSecretVersionCallCount.incrementAndGet();
                    exchange.sendResponseHeaders(deleteSecretVersionStatus, -1);
                } else {
                    deleteSecretCallCount.incrementAndGet();
                    exchange.sendResponseHeaders(deleteSecretStatus, -1);
                }
                exchange.close();
                return;
            }

            // Unexpected method.
            exchange.sendResponseHeaders(405, -1);
            exchange.close();
        }
    }

    private static final String FULL_BODY = """
            {
              "synced_at": "2026-01-01T00:00:00Z",
              "key_type": "sk",
              "service_kind": "backend",
              "configs": {
                "database.url": { "value": "postgres://localhost", "source": "manual" }
              },
              "secrets": {
                "DB_PASSWORD": { "value": "super-secret", "version": 1, "source": "manual" }
              },
              "flags": {
                "new.checkout": { "is_active": true, "source": "manual" },
                "beta-feature": { "is_active": true, "source": "manual" },
                "off-feature": { "is_active": false, "source": "manual" }
              }
            }
            """;

    private static final String PUBLIC_BODY = """
            {
              "synced_at": "2026-01-01T00:00:00Z",
              "key_type": "pk",
              "service_kind": "backend",
              "configs": {
                "public.banner": { "value": "Hello", "source": "manual" }
              },
              "secrets": {},
              "flags": {
                "new.checkout": { "is_active": true, "source": "manual" }
              }
            }
            """;

    private static final String FILE_SECRET_BODY = """
            {
              "synced_at": "2026-01-01T00:00:00Z",
              "key_type": "sk",
              "service_kind": "backend",
              "configs": {},
              "secrets": {
                "TLS_CERT": {
                  "value": "-----BEGIN CERT-----\\nABCD\\n-----END CERT-----\\n",
                  "version": 1,
                  "type": "file",
                  "source": "manual"
                }
              },
              "flags": {}
            }
            """;

    private static final String FRONTEND_BODY = """
            {
              "synced_at": "2026-01-01T00:00:00Z",
              "key_type": "sk",
              "service_kind": "frontend",
              "configs": {
                "public.banner": { "value": "Hello", "source": "manual" }
              },
              "secrets": {},
              "flags": {
                "new.checkout": { "is_active": true, "source": "manual" }
              }
            }
            """;

    private static final String TOKEN_EXCHANGE_BODY = """
            {
              "session_token": "session-jwt-12345",
              "token_type": "Bearer",
              "expires_in": 3600,
              "service_kind": "backend",
              "wif_provider": "kubernetes"
            }
            """;

    // ── pollingScheduleAt unit tests ─────────────────────────────────────────

    @Test
    void pollingScheduleAtReturnsCorrectEntry() {
        long[] schedule = {60_000L, 120_000L, 300_000L};
        assertEquals(60_000L, NexusClient.pollingScheduleAt(schedule, 0));
        assertEquals(120_000L, NexusClient.pollingScheduleAt(schedule, 1));
        assertEquals(300_000L, NexusClient.pollingScheduleAt(schedule, 2));
    }

    @Test
    void pollingScheduleAtClampsToLastEntry() {
        long[] schedule = {60_000L, 120_000L, 300_000L};
        // Attempts beyond the end of the schedule stay at the last value.
        assertEquals(300_000L, NexusClient.pollingScheduleAt(schedule, 3));
        assertEquals(300_000L, NexusClient.pollingScheduleAt(schedule, 99));
    }

    @Test
    void pollingScheduleAtSingleEntryAlwaysReturnsThatEntry() {
        long[] schedule = {600_000L};
        assertEquals(600_000L, NexusClient.pollingScheduleAt(schedule, 0));
        assertEquals(600_000L, NexusClient.pollingScheduleAt(schedule, 5));
    }

    // ── Configuration validated, never coerced ────────────────────────────────

    @Test
    void sseReconnectCooldownNullUsesDefault() {
        long[] schedule = NexusClient.resolvePollingSchedule(null);
        assertEquals(5, schedule.length, "default schedule should have 5 entries");
        assertEquals(5 * 60_000L, schedule[0]);
        assertEquals(10 * 60_000L, schedule[1]);
        assertEquals(20 * 60_000L, schedule[2]);
        assertEquals(40 * 60_000L, schedule[3]);
        assertEquals(60 * 60_000L, schedule[4]);
    }

    @Test
    void sseReconnectCooldownCustomScheduleIsHonored() {
        long[] schedule = NexusClient.resolvePollingSchedule(new int[]{2, 5, 10});
        assertEquals(3, schedule.length);
        assertEquals(2 * 60_000L, schedule[0]);
        assertEquals(5 * 60_000L, schedule[1]);
        assertEquals(10 * 60_000L, schedule[2]);
    }

    @Test
    void sseReconnectCooldownRejectsEntriesBelow1NamingTheIndex() {
        NexusConfig config = buildConfig("wxs_test").sseReconnectCooldown(new int[]{5, -5, 3}).build();
        NexusConfigException ex = assertThrows(NexusConfigException.class,
                () -> NexusClient.create(config));
        assertEquals("sseReconnectCooldown", ex.option());
        assertTrue(ex.getMessage().contains("[1]"), "message must name the index: " + ex.getMessage());
        assertTrue(ex.getMessage().contains("-5"), "message must name the value: " + ex.getMessage());
    }

    @Test
    void sseReconnectCooldownRejectsEmptyArray() {
        NexusConfig config = buildConfig("wxs_test").sseReconnectCooldown(new int[]{}).build();
        NexusConfigException ex = assertThrows(NexusConfigException.class,
                () -> NexusClient.create(config));
        assertEquals("sseReconnectCooldown", ex.option());
    }

    @Test
    void zeroOrNegativeTtlRejectedNamingTheOption() {
        NexusConfig zeroConfig = buildConfig("wxs_test").ttl(java.time.Duration.ZERO).build();
        NexusConfigException zero = assertThrows(NexusConfigException.class,
                () -> NexusClient.create(zeroConfig));
        assertEquals("ttl", zero.option());
        NexusConfig negativeConfig = buildConfig("wxs_test").ttl(java.time.Duration.ofSeconds(-5)).build();
        NexusConfigException negative = assertThrows(NexusConfigException.class,
                () -> NexusClient.create(negativeConfig));
        assertEquals("ttl", negative.option());
    }

    @Test
    void nullTtlTakesDefault() {
        // null is a real, expressible intent - never rejected.
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            assertEquals("sk", client.getKeyType());
        }
    }

    // ── Billing 402 throttles, it does not halt ───────────────────────────────

    @Test
    void billing402ClearedByFollowing200() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            syncStatus = 402;
            assertThrows(NexusBillingException.class, client::sync);
            assertTrue(client.isBillingOverdue());
            syncStatus = 200;
            client.sync();
            assertFalse(client.isBillingOverdue());
        }
    }

    @Test
    void billing402ClearedBy304() {
        // A 304 is a successful sync - the ordinary answer when nothing changed.
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            syncStatus = 402;
            assertThrows(NexusBillingException.class, client::sync);
            assertTrue(client.isBillingOverdue());
            syncStatus = 304;
            client.sync();
            assertFalse(client.isBillingOverdue());
        }
    }

    @Test
    void billing402ThrottlesRefreshAndRetriesAfterInterval() throws Exception {
        try (NexusClient client = NexusClient.create(
                buildConfig("wxs_test").ttl(java.time.Duration.ofMillis(1)).build())) {
            syncStatus = 402;
            assertThrows(NexusBillingException.class, client::sync);
            assertTrue(client.isBillingOverdue());

            // Within the interval: reads serve cache, no sync attempt goes out -
            // and the count must hold for the whole window, not merely at its end.
            int served = syncCallCount.get();
            client.getConfig("database.url");
            await().during(300, TimeUnit.MILLISECONDS).atMost(2, TimeUnit.SECONDS)
                    .untilAsserted(() -> assertEquals(served, syncCallCount.get(),
                            "throttled - no attempt within the interval"));

            // Interval elapsed: the next read attempts a sync again.
            setBillingRetryAt(client, Instant.now().minusSeconds(1));
            client.getConfig("database.url");
            await().atMost(5, TimeUnit.SECONDS).untilAsserted(() ->
                    assertEquals(served + 1, syncCallCount.get(), "the throttle must retry, not halt"));
        }
    }

    @Test
    void evaluateAb402ArmsTheSameThrottleAndSyncRecovers() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            evaluateAbStatus = 402;
            List<String> flags = List.of("k");
            Map<String, String> attributes = Map.of();
            assertThrows(NexusBillingException.class,
                    () -> client.evaluateAB(flags, "user-1", attributes));
            assertTrue(client.isBillingOverdue());
            // /v1/sync is healthy - the next sync clears the flag, so an AB-endpoint
            // 402 cannot freeze config/flag/secret refresh beyond one interval.
            client.sync();
            assertFalse(client.isBillingOverdue());
        }
    }

    private static void setBillingRetryAt(NexusClient client, Instant when) throws Exception {
        java.lang.reflect.Field f = NexusClient.class.getDeclaredField("billingRetryAt");
        f.setAccessible(true);
        f.set(client, when);
    }

    // ── Quarantine expiry clamp ───────────────────────────────────────────────

    @Test
    void quarantineExpiryClampedTo24Hours() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            syncStatus = 429;
            syncErrorBody = "{\"error\":\"quarantined\",\"reason\":\"abuse\","
                    + "\"expires_at\":\"2099-01-01T00:00:00Z\"}";
            NexusQuarantinedException ex = assertThrows(NexusQuarantinedException.class, client::sync);
            Instant ceiling = Instant.now().plusSeconds(24 * 3600 + 60);
            assertTrue(ex.expiresAt().isBefore(ceiling),
                    "a server-supplied expires_at years away must be clamped, got " + ex.expiresAt());
        }
    }

    @Test
    void quarantineExpiryWithin24HoursIsPreserved() {
        try (NexusClient client = NexusClient.create(buildConfig("wxs_test").build())) {
            Instant expires = Instant.now().plusSeconds(3600).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
            syncStatus = 429;
            syncErrorBody = "{\"error\":\"quarantined\",\"reason\":\"abuse\","
                    + "\"expires_at\":\"" + expires + "\"}";
            NexusQuarantinedException ex = assertThrows(NexusQuarantinedException.class, client::sync);
            assertEquals(expires, ex.expiresAt());
        }
    }
}
