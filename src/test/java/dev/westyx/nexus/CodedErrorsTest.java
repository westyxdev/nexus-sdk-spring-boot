package dev.westyx.nexus;

import dev.westyx.nexus.ScriptedServer.Reply;
import dev.westyx.nexus.json.NexusJson;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.stream.Stream;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Coded API errors and a switched-off environment. */
class CodedErrorsTest {

    private static final ApiErrors ERRORS = new ApiErrors(NexusJson.autoDetect(), new ApiErrors.Throttles() {
        @Override public void billingOverdue() { /* not observed here */ }
        @Override public void environmentDisabled() { /* not observed here */ }
        @Override public void serviceLocked() { /* not observed here */ }
        @Override public void quarantined(NexusQuarantinedException quarantine) { /* not observed here */ }
    });

    private static NexusClient client(ScriptedServer srv, RecordingLogger logger, Duration ttl) {
        return NexusClient.create(NexusConfig.builder()
                .baseUrl(srv.url()).apiKey("wxs_test").logger(logger).ttl(ttl).build());
    }

    private static byte[] bytes(String body) {
        return body.getBytes(StandardCharsets.UTF_8);
    }

    @ParameterizedTest
    @ValueSource(strings = {"sync", "setSecret", "evaluateAB", "token-exchange"})
    void aSwitchedOffEnvironmentIsItsOwnErrorOnEveryOperation(String op) {
        NexusException err = ERRORS.map(op, 403, bytes(ScriptedServer.DISABLED), false);
        NexusEnvironmentDisabledException disabled = assertInstanceOf(NexusEnvironmentDisabledException.class, err);
        assertEquals(403, disabled.statusCode());
        assertEquals("environment_disabled", disabled.errorCode());
        assertEquals(op, disabled.operation());
    }

    @ParameterizedTest
    @ValueSource(strings = {"sync", "setSecret", "evaluateAB", "token-exchange"})
    void aLockedServiceIsItsOwnErrorOnEveryOperation(String op) {
        NexusException err = ERRORS.map(op, 423, bytes(ScriptedServer.LOCKED), false);
        NexusServiceLockedException locked = assertInstanceOf(NexusServiceLockedException.class, err);
        assertEquals(423, locked.statusCode());
        assertEquals("service_locked", locked.errorCode());
        assertEquals(op, locked.operation());
    }

    @Test
    void aSwitchedOffEnvironmentIsNotAMissingAddOn() {
        assertInstanceOf(NexusEnvironmentDisabledException.class,
                ERRORS.map("evaluateAB", 403, bytes(ScriptedServer.DISABLED), true));
        assertInstanceOf(NexusAbAddonNotAvailableException.class,
                ERRORS.map("evaluateAB", 403, bytes("{\"error\":\"ab_addon_not_active\"}"), true));
    }

    static Stream<Arguments> otherStatuses() {
        String padded = "{\"error\":\"x\",\"pad\":\"" + "a".repeat(5000) + "\"}";
        return Stream.of(
                Arguments.of(410, "{\"error\":\"tenant_deleted\"}", "tenant_deleted"),
                Arguments.of(403, "{\"error\":\"developer_wif_env_not_allowed\"}", "developer_wif_env_not_allowed"),
                Arguments.of(502, "<html>bad gateway</html>", null),
                Arguments.of(502, "", null),
                Arguments.of(502, "{\"error\":42}", null),
                Arguments.of(502, "{\"error\":\"\"}", null),
                Arguments.of(502, "[\"error\"]", null),
                Arguments.of(502, "null", null),
                Arguments.of(502, padded, null));
    }

    @ParameterizedTest
    @MethodSource("otherStatuses")
    void keepsTheStatusAndTheCode(int status, String body, String code) {
        NexusException err = ERRORS.map("sync", status, bytes(body), false);
        assertSame(NexusApiException.class, err.getClass());
        NexusApiException api = (NexusApiException) err;
        assertEquals(status, api.statusCode());
        assertEquals(code, api.errorCode());
        assertTrue(api.getMessage().contains("HTTP " + status), api.getMessage());
        assertFalse(api.getMessage().contains("<html>"), api.getMessage());
    }

    @Test
    void a429IsRateLimitingUnlessItCarriesAQuarantine() {
        assertInstanceOf(NexusRateLimitedException.class,
                ERRORS.map("sync", 429, bytes("{\"error\":\"rate_limited\"}"), false));
        assertInstanceOf(NexusQuarantinedException.class, ERRORS.map("sync", 429,
                bytes("{\"error\":\"quarantined\",\"reason\":\"abuse\",\"expires_at\":\"2099-01-01T00:00:00Z\"}"),
                false));
    }

    @Test
    void anErrorBodyIsReadOnlyUpToTheBound() {
        InputStream endless = new InputStream() {
            private int served;

            @Override
            public int read() {
                if (++served > ApiErrors.ERROR_BODY_BYTES + 1) throw new AssertionError("read past the bound");
                return 'a';
            }
        };
        assertInstanceOf(NexusApiException.class, ERRORS.fromBody("sync", 500, endless, false));
    }

    @Test
    void theRefreshRaisesItAndTheCacheKeepsServing() throws IOException {
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient c = client(srv, new RecordingLogger(), null)) {
            srv.reply("/v1/sync", Reply.of(403, ScriptedServer.DISABLED));
            srv.reply("/v1/secrets", Reply.of(403, ScriptedServer.DISABLED));
            assertThrows(NexusEnvironmentDisabledException.class, c::sync);
            assertThrows(NexusEnvironmentDisabledException.class, () -> c.setSecret("k", "v"));
            assertEquals("hi", c.getConfig("greeting").orElseThrow().asString());
        }
    }

    @Test
    void holdsTheBackgroundRefreshUntilASyncSucceeds() throws IOException {
        RecordingLogger logger = new RecordingLogger();
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient c = client(srv, logger, Duration.ofMillis(50))) {
            srv.reply("/v1/sync", Reply.of(403, ScriptedServer.DISABLED));
            assertThrows(NexusEnvironmentDisabledException.class, c::sync);
            int held = srv.count("/v1/sync");
            await().during(Duration.ofMillis(500)).atMost(Duration.ofSeconds(2)).until(() -> {
                c.getConfig("greeting");
                return srv.count("/v1/sync") == held;
            });
            assertEquals(1, logger.warnings().stream().filter(m -> m.contains("switched off")).count());

            srv.reply("/v1/sync", Reply.of(200, ScriptedServer.SYNC_BODY));
            c.sync();
            int resumed = srv.count("/v1/sync");
            await().atMost(Duration.ofSeconds(3)).until(() -> {
                c.getConfig("greeting");
                return srv.count("/v1/sync") > resumed;
            });
        }
    }

    @Test
    void aRefusedTokenExchangeKeepsBothErrors() throws IOException {
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/auth/token-exchange", Reply.of(403, ScriptedServer.DISABLED));
            NexusConfig config = NexusConfig.builder().baseUrl(srv.url())
                    .wif(WIFConfig.custom(ExchangePayloadSource.ofOidcToken(() -> "oidc")).build())
                    .build();
            NexusInitException init = assertThrows(NexusInitException.class, () -> NexusClient.create(config));
            NexusWIFTokenExchangeFailedException exchange =
                    assertInstanceOf(NexusWIFTokenExchangeFailedException.class, init.getCause());
            assertInstanceOf(NexusEnvironmentDisabledException.class, exchange.getCause());
        }
    }

    @Test
    void anUnknownStatusOnAWriteKeepsItsCode() throws IOException {
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient c = client(srv, new RecordingLogger(), null)) {
            srv.reply("/v1/secrets", Reply.of(409, "{\"error\":\"secret_locked\"}"));
            NexusApiException ex = assertThrows(NexusApiException.class, () -> c.deleteSecret("k"));
            assertEquals(409, ex.statusCode());
            assertEquals("secret_locked", ex.errorCode());
            assertEquals("deleteSecret", ex.operation());
        }
    }

    @Test
    void aPlain429OnSyncIsRateLimiting() throws IOException {
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient c = client(srv, new RecordingLogger(), null)) {
            srv.reply("/v1/sync", Reply.of(429, "{\"error\":\"rate_limited\"}"));
            assertThrows(NexusRateLimitedException.class, c::sync);
        }
    }

    @Test
    void theMessageNamesTheOperationTheStatusAndTheCode() {
        assertEquals("nexus: stream failed: HTTP 500", new NexusApiException("stream", 500, null).getMessage());
        NexusApiException coded = new NexusApiException("sync", 410, "tenant_deleted");
        assertEquals("nexus: sync failed: HTTP 410 (tenant_deleted)", coded.getMessage());
        assertNull(new NexusApiException("sync", 500, null).errorCode());
    }
}
