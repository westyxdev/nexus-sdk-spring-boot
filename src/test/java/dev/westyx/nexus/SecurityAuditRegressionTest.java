package dev.westyx.nexus;

import com.sun.net.httpserver.HttpServer;
import dev.westyx.nexus.ScriptedServer.Reply;
import dev.westyx.nexus.json.NexusJson;
import dev.westyx.nexus.json.jackson2.Jackson2Codec;
import dev.westyx.nexus.json.jackson3.Jackson3Codec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.StringReader;
import java.net.CookieManager;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Targeted regression tests for the 2026-11 Spring Boot SDK security audit (#216-#224, #270). */
class SecurityAuditRegressionTest {

    // ── #217 FileSecrets ─────────────────────────────────────────────────────

    @Test
    void fileSecretsUsePrivate0700DirOpaqueNamesSwapBeforeDeleteAndCleanupOnClose() throws IOException {
        FileSecrets fs = new FileSecrets(NexusLogger.NOOP);
        fs.materialise(Map.of("tls_key", new SyncSnapshot.SecretEntry("secret-v1", 1, "file", "service")));

        Path p1 = fs.path("tls_key").orElseThrow();
        assertTrue(Files.exists(p1));
        assertEquals("secret-v1", Files.readString(p1));
        assertFalse(p1.getFileName().toString().contains("tls_key"), "filename must not leak secret key");
        Path dir = p1.getParent();
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Set<PosixFilePermission> dirPerms = Files.getPosixFilePermissions(dir);
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE), dirPerms);
            Set<PosixFilePermission> filePerms = Files.getPosixFilePermissions(p1);
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), filePerms);
        }

        // Rotate: new path published, old path removed
        fs.materialise(Map.of("tls_key", new SyncSnapshot.SecretEntry("secret-v2", 2, "file", "service")));
        Path p2 = fs.path("tls_key").orElseThrow();
        assertNotEquals(p1, p2);
        assertFalse(Files.exists(p1));
        assertEquals("secret-v2", Files.readString(p2));

        // Cleanup marks closed and removes file + private dir; post-close materialise is a no-op
        fs.cleanup();
        assertFalse(Files.exists(p2));
        assertFalse(Files.exists(dir));

        fs.materialise(Map.of("tls_key", new SyncSnapshot.SecretEntry("secret-v3", 3, "file", "service")));
        assertTrue(fs.path("tls_key").isEmpty());
    }

    // ── #218 Bounded reads & ApiErrors ───────────────────────────────────────

    @Test
    void apiErrorsHandlesRfc3339OffsetPastQuarantineExactAbAddonAndRetryAfter() {
        ApiErrors errors = new ApiErrors(NexusJson.autoDetect(), new ApiErrors.Throttles() {
            @Override public void billingOverdue() { /* not observed in this test */ }
            @Override public void environmentDisabled() { /* not observed in this test */ }
            @Override public void serviceLocked() { /* not observed in this test */ }
            @Override public void quarantined(NexusQuarantinedException quarantine) { /* not observed in this test */ }
        });

        // RFC-3339 with +02:00 offset
        byte[] offsetBody = "{\"error\":\"quarantined\",\"reason\":\"abuse\",\"expires_at\":\"2099-01-01T12:00:00+02:00\"}"
                .getBytes(StandardCharsets.UTF_8);
        assertInstanceOf(NexusQuarantinedException.class, errors.map("sync", 429, offsetBody, false));

        // Past quarantine is not armed
        byte[] pastBody = "{\"error\":\"quarantined\",\"reason\":\"old\",\"expires_at\":\"2020-01-01T00:00:00Z\"}"
                .getBytes(StandardCharsets.UTF_8);
        assertInstanceOf(NexusRateLimitedException.class, errors.map("sync", 429, pastBody, false));

        // Retry-After exposed on NexusRateLimitedException
        NexusException rl = errors.map("sync", 429, "{\"error\":\"rate_limited\"}".getBytes(StandardCharsets.UTF_8),
                false, Optional.of("42"));
        NexusRateLimitedException rateLimited = assertInstanceOf(NexusRateLimitedException.class, rl);
        assertEquals(Optional.of(Duration.ofSeconds(42)), rateLimited.retryAfter());

        // Exact AB-addon 403 matching (not blanket 403)
        assertInstanceOf(NexusAbAddonNotAvailableException.class,
                errors.map("evaluateAB", 403, "{\"error\":\"ab_testing add-on not active\"}".getBytes(StandardCharsets.UTF_8), true));
        assertInstanceOf(NexusApiException.class,
                errors.map("evaluateAB", 403, "{\"error\":\"developer_wif_env_not_allowed\"}".getBytes(StandardCharsets.UTF_8), true));
        assertInstanceOf(NexusApiException.class,
                errors.map("evaluateAB", 403, "<html>WAF blocked</html>".getBytes(StandardCharsets.UTF_8), true));
    }

    @Test
    void boundedSseLineAndStreamIdleTimeoutUpperBound() throws IOException {
        assertEquals("event: resync", NexusClient.readBoundedLine(new StringReader("event: resync\r\n"), 64));
        assertThrows(IOException.class, () -> NexusClient.readBoundedLine(new StringReader("a".repeat(65) + "\n"), 64));

        try (ScriptedServer srv = new ScriptedServer()) {
            NexusConfig cfg = NexusConfig.builder()
                    .baseUrl(srv.url())
                    .apiKey("wxs_test")
                    .streamIdleTimeout(Duration.ofDays(365_000))
                    .build();
            NexusConfigException ex = assertThrows(NexusConfigException.class, () -> NexusClient.create(cfg));
            assertEquals("streamIdleTimeout", ex.option());
        }
    }

    @Test
    void gcpAndAzureImdsRejectOversizedBodies() throws IOException {
        byte[] huge = "x".repeat(WIFTokenSources.MAX_METADATA_BYTES + 100).getBytes(StandardCharsets.UTF_8);
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/", ex -> {
            ex.sendResponseHeaders(200, huge.length);
            ex.getResponseBody().write(huge);
            ex.close();
        });
        srv.start();
        try {
            String url = "http://127.0.0.1:" + srv.getAddress().getPort() + "/meta";
            HttpClient http = HttpClient.newHttpClient();
            var gcp = WIFTokenSources.gcpSourceAt(url, http, "westyx-nexus");
            assertThrows(NexusWIFNotConfiguredException.class, gcp::get);
            var azure = WIFTokenSources.azureImdsTokenSourceAt(url, http, NexusJson.autoDetect(), "api://1234");
            assertThrows(NexusWIFNotConfiguredException.class, azure::get);
        } finally {
            srv.stop(0);
        }
    }

    // ── #219 Sync coalescing & background halt on 401/410 ────────────────────

    @Test
    void concurrentSyncsCoalesceToAtMostTwoRequests() throws Exception {
        AtomicInteger syncCalls = new AtomicInteger();
        CountDownLatch inFirstSync = new CountDownLatch(1);
        CountDownLatch releaseFirstSync = new CountDownLatch(1);

        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/v1/sync", ex -> {
            int n = syncCalls.incrementAndGet();
            if (n == 2) {
                inFirstSync.countDown();
                try {
                    releaseFirstSync.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
            byte[] b = ScriptedServer.SYNC_BODY.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        srv.start();
        try (NexusClient client = NexusClient.create(NexusConfig.builder()
                .baseUrl("http://127.0.0.1:" + srv.getAddress().getPort())
                .apiKey("wxs_test")
                .build())) {
            ExecutorService pool = Executors.newFixedThreadPool(6);
            try {
                Future<?> first = pool.submit(client::sync);
                assertTrue(inFirstSync.await(5, TimeUnit.SECONDS));
                CountDownLatch waitersQueued = new CountDownLatch(5);
                List<Future<?>> waiters = new java.util.ArrayList<>();
                for (int i = 0; i < 5; i++) {
                    waiters.add(pool.submit(() -> {
                        waitersQueued.countDown();
                        client.sync();
                    }));
                }
                assertTrue(waitersQueued.await(5, TimeUnit.SECONDS));
                releaseFirstSync.countDown();
                first.get(5, TimeUnit.SECONDS);
                for (Future<?> f : waiters) f.get(5, TimeUnit.SECONDS);
                // 1 initial sync + 1 active + at most 1 trailing = <= 3 total (not 7)
                assertTrue(syncCalls.get() <= 3, "expected coalesced <= 3 syncs, got " + syncCalls.get());
            } finally {
                pool.shutdownNow();
            }
        } finally {
            srv.stop(0);
        }
    }

    @Test
    void backgroundSyncHaltsOn410TenantDeleted() throws IOException {
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient c = NexusClient.create(NexusConfig.builder()
                     .baseUrl(srv.url()).apiKey("wxs_test").ttl(Duration.ofMillis(30)).build())) {
            srv.reply("/v1/sync", Reply.of(410, "{\"error\":\"tenant_deleted\"}"));
            await().atMost(Duration.ofSeconds(3)).until(() -> {
                c.getConfig("greeting");
                return srv.count("/v1/sync") >= 2;
            });
            int afterHalt = srv.count("/v1/sync");
            await().during(Duration.ofMillis(300)).atMost(Duration.ofSeconds(2)).until(() -> {
                c.getConfig("greeting");
                return srv.count("/v1/sync") == afterHalt;
            });
        }
    }

    // ── #221 /v1/sync wire contract, service_kind, key_type=wif, secret guards ─

    @Test
    void syncContractTypedConfigsServiceKindAndSecretGuards() throws IOException {
        String body = """
                {
                  "synced_at": "2026-11-27T12:00:00Z",
                  "key_type": "wif",
                  "service_kind": "frontend",
                  "configs": {
                    "port": {"value": 8080, "source": "service"},
                    "enabled": {"value": true, "source": "service"},
                    "nested": {"value": {"host": "db.internal", "replicas": 3}, "source": "service"}
                  },
                  "flags": {"beta": {"is_active": true, "source": "service"}}
                }
                """;
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/sync", Reply.of(200, body));
            try (NexusClient c = NexusClient.create(NexusConfig.builder()
                    .baseUrl(srv.url()).apiKey("wxs_test").build())) {
                assertEquals("wif", c.getKeyType());
                assertEquals("frontend", c.getKind());
                assertEquals(8080, c.getConfig("port").orElseThrow().asInt(0));
                assertTrue(c.getConfig("enabled").orElseThrow().asBoolean(false));
                Map<?, ?> nested = c.getConfigAs("nested", Map.class).orElseThrow();
                assertEquals("db.internal", nested.get("host"));

                // All 5 secret methods enforce KIND_FRONTEND
                assertThrows(NexusServiceKindMismatchException.class, () -> c.getSecret("k"));
                assertThrows(NexusServiceKindMismatchException.class, () -> c.getSecretFilePath("k"));
                assertThrows(NexusServiceKindMismatchException.class, () -> c.setSecret("k", "v"));
                assertThrows(NexusServiceKindMismatchException.class, () -> c.deleteSecret("k"));
                assertThrows(NexusServiceKindMismatchException.class, () -> c.deleteSecretVersion("k", 1));
            }
        }
    }

    @Test
    void deleteSecretPathEncodingAndVersionValidation() throws IOException {
        assertEquals("a%20b%2Fc", NexusClient.encodePathSegment("a b/c"));
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient c = NexusClient.create(NexusConfig.builder()
                     .baseUrl(srv.url()).apiKey("wxs_test").build())) {
            assertThrows(IllegalArgumentException.class, () -> c.deleteSecret(".."));
            assertThrows(IllegalArgumentException.class, () -> c.deleteSecret("."));
            assertThrows(IllegalArgumentException.class, () -> c.deleteSecret(" "));
            assertThrows(IllegalArgumentException.class, () -> c.deleteSecretVersion("k", 0));
            assertThrows(IllegalArgumentException.class, () -> c.deleteSecretVersion("k", -1));
        }
    }

    // ── #222 WIF hardening & strict Azure IMDS audience ──────────────────────

    @ParameterizedTest
    @ValueSource(strings = {
            "https://management.azure.com",
            " api://x",
            "api://x ",
            "api://x y",
            "api://",
            "westyx-nexus"
    })
    void azureImdsRejectsInvalidAudience(String badAudience) {
        assertThrows(NexusWIFNotConfiguredException.class,
                () -> WIFTokenSources.validateAzureImdsAudience(badAudience));
    }

    @Test
    void azureImdsAcceptsValidApplicationIdUri() {
        WIFTokenSources.validateAzureImdsAudience("api://12345678-1234-1234-1234-123456789abc");
    }

    @Test
    void awsRegionRejectsInjectionAnd60sSessionUsesProportionalRefreshWindow() {
        WIFConfig badRegion = WIFConfig.awsIam("us-east-1.evil.com#").build();
        assertThrows(NexusConfigException.class, () -> WIFAwsIamSource.create(badRegion, "svc.westyx.dev"));

        Duration win60 = NexusClient.computeRefreshWindow(60L);
        assertTrue(win60.toSeconds() < 60L && win60.toSeconds() >= 10L, "60s session must not re-exchange immediately");
        assertEquals(NexusClient.SESSION_REFRESH_WINDOW, NexusClient.computeRefreshWindow(3600L));
    }

    @Test
    void wifRetriesOnceOnHttp401() throws IOException {
        AtomicInteger exchanges = new AtomicInteger();
        AtomicInteger syncs = new AtomicInteger();
        AtomicReference<String> lastAuth = new AtomicReference<>();

        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/v1/auth/token-exchange", ex -> {
            int n = exchanges.incrementAndGet();
            byte[] b = ("{\"session_token\":\"tok-" + n + "\",\"expires_in\":3600,\"service_kind\":\"backend\"}")
                    .getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        srv.createContext("/v1/sync", ex -> {
            lastAuth.set(ex.getRequestHeaders().getFirst("Authorization"));
            int n = syncs.incrementAndGet();
            if (n == 2) {
                ex.sendResponseHeaders(401, -1);
                ex.close();
                return;
            }
            byte[] b = ScriptedServer.SYNC_BODY.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        srv.start();
        try (NexusClient c = NexusClient.create(NexusConfig.builder()
                .baseUrl("http://127.0.0.1:" + srv.getAddress().getPort())
                .wif(WIFConfig.custom(ExchangePayloadSource.ofOidcToken(() -> "oidc")).build())
                .build())) {
            assertEquals("backend", c.getKind());
            c.sync();
            assertEquals(2, exchanges.get(), "401 must trigger one forced WIF refresh");
            assertEquals("Bearer tok-2", lastAuth.get());
        } finally {
            srv.stop(0);
        }
    }

    // ── #223 URL / apiKey / HttpClient / unmodifiable maps / Codec ───────────

    @ParameterizedTest
    @ValueSource(strings = {
            "file://localhost/etc/passwd",
            "ftp://127.0.0.1/file",
            "gopher://localhost/",
            "https://user:secretpass@api.westyx.dev",
            "https://api.westyx.dev?foo=bar",
            "https://api.westyx.dev#frag",
            "http://api.westyx.dev"
    })
    void parseBaseUriRejectsInvalidUrlsAndRedactsUserinfo(String badUrl) {
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> NexusClient.parseBaseUri(badUrl, "baseUrl"));
        assertFalse(ex.getMessage().contains("secretpass"), "userinfo password must be redacted: " + ex.getMessage());
    }

    @Test
    void apiKeyValidationCustomHttpClientGuardsAndUnmodifiableMaps() throws IOException {
        NexusConfig.Builder blankKey = NexusConfig.builder().apiKey("");
        assertThrows(IllegalArgumentException.class, blankKey::build);
        NexusConfig.Builder crlfKey = NexusConfig.builder().apiKey("wxs_a\r\nb");
        assertThrows(IllegalArgumentException.class, crlfKey::build);
        NexusConfig.Builder spaceKey = NexusConfig.builder().apiKey(" wxs_a");
        assertThrows(IllegalArgumentException.class, spaceKey::build);

        HttpClient redirectClient = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();
        HttpClient cookieClient = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();

        try (ScriptedServer srv = new ScriptedServer()) {
            NexusConfig redirectCfg = NexusConfig.builder().baseUrl(srv.url()).apiKey("wxs_test").httpClient(redirectClient).build();
            assertThrows(NexusConfigException.class, () -> NexusClient.create(redirectCfg));
            NexusConfig cookieCfg = NexusConfig.builder().baseUrl(srv.url()).apiKey("wxs_test").streamHttpClient(cookieClient).build();
            assertThrows(NexusConfigException.class, () -> NexusClient.create(cookieCfg));

            try (NexusClient c = NexusClient.create(NexusConfig.builder().baseUrl(srv.url()).apiKey("wxs_test").build())) {
                Map<String, dev.westyx.nexus.json.JsonValue> configs = c.getAllConfigs();
                Map<String, Boolean> flags = c.getAllFlags();
                assertThrows(UnsupportedOperationException.class, () -> configs.put("x", null));
                assertThrows(UnsupportedOperationException.class, () -> flags.put("x", true));
            }
        }
    }

    @Test
    void codecsWrapNonFiniteJsonNumbersAsNexusException() {
        com.fasterxml.jackson.databind.ObjectMapper j2 = new com.fasterxml.jackson.databind.ObjectMapper();
        j2.configure(com.fasterxml.jackson.core.json.JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS.mappedFeature(), true);
        Jackson2Codec codec2 = Jackson2Codec.using(j2);
        assertThrows(NexusException.class, () -> codec2.parse("{\"n\": NaN}"));

        tools.jackson.databind.json.JsonMapper j3 = tools.jackson.databind.json.JsonMapper.builder()
                .enable(tools.jackson.core.json.JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS)
                .build();
        Jackson3Codec codec3 = Jackson3Codec.using(j3);
        assertThrows(NexusException.class, () -> codec3.parse("{\"n\": Infinity}"));
    }

    // ── #270 X-Nexus-SDK header on all HTTP & SSE requests ───────────────────

    @Test
    void sdkHeaderSentOnAllHttpAndSseRequests() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        CountDownLatch sseSeen = new CountDownLatch(1);
        CountDownLatch releaseSse = new CountDownLatch(1);

        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String hdr = ex.getRequestHeaders().getFirst(NexusClient.HEADER_SDK);
            seen.add(path + "=" + hdr);
            if ("/v1/auth/token-exchange".equals(path)) {
                byte[] b = "{\"session_token\":\"tok\",\"expires_in\":3600}".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, b.length);
                ex.getResponseBody().write(b);
            } else if ("/v1/sync".equals(path)) {
                byte[] b = ScriptedServer.SYNC_BODY.getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, b.length);
                ex.getResponseBody().write(b);
            } else if ("/v1/flags/evaluate-ab".equals(path)) {
                byte[] b = "{\"results\":{\"f\":true}}".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, b.length);
                ex.getResponseBody().write(b);
            } else if (path.startsWith("/v1/secrets")) {
                ex.sendResponseHeaders("POST".equals(ex.getRequestMethod()) ? 201 : 204, -1);
            } else if ("/v1/stream".equals(path)) {
                sseSeen.countDown();
                ex.getResponseHeaders().add("Content-Type", "text/event-stream");
                ex.sendResponseHeaders(200, 0);
                ex.getResponseBody().write(": hi\n\n".getBytes(StandardCharsets.UTF_8));
                ex.getResponseBody().flush();
                try {
                    releaseSse.await(2, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
            ex.close();
        });
        srv.start();
        try (NexusClient c = NexusClient.create(NexusConfig.builder()
                .baseUrl("http://127.0.0.1:" + srv.getAddress().getPort())
                .wif(WIFConfig.custom(ExchangePayloadSource.ofOidcToken(() -> "oidc")).build())
                .build())) {
            c.evaluateAB(List.of("f"), "u1", Map.of());
            c.setSecret("k", "v");
            c.deleteSecret("k");
            c.connectStream();
            assertTrue(sseSeen.await(5, TimeUnit.SECONDS));
            releaseSse.countDown();
        } finally {
            releaseSse.countDown();
            srv.stop(0);
        }

        String expected = NexusClient.SDK_HEADER_VALUE;
        assertTrue(expected.startsWith("spring-boot/"), expected);
        assertTrue(seen.contains("/v1/auth/token-exchange=" + expected), seen.toString());
        assertTrue(seen.contains("/v1/sync=" + expected), seen.toString());
        assertTrue(seen.contains("/v1/flags/evaluate-ab=" + expected), seen.toString());
        assertTrue(seen.contains("/v1/secrets=" + expected), seen.toString());
        assertTrue(seen.contains("/v1/secrets/k=" + expected), seen.toString());
        assertTrue(seen.contains("/v1/stream=" + expected), seen.toString());
    }
}
