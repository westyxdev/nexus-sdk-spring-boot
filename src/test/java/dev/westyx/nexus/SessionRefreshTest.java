package dev.westyx.nexus;

import dev.westyx.nexus.ScriptedServer.Reply;
import dev.westyx.nexus.json.NexusJson;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What a request does when the WIF session cannot be refreshed. */
class SessionRefreshTest {

    // expires_in is clamped to at least 60 s, which is the refresh window: every request refreshes.
    private static final String SESSION = "{\"session_token\":\"jwt-1\",\"expires_in\":60}";

    private static NexusClient client(ScriptedServer srv, RecordingLogger logger, String apiKey,
                                      ExchangePayloadSource source) {
        NexusConfig.Builder b = NexusConfig.builder().baseUrl(srv.url()).logger(logger)
                .wif(WIFConfig.custom(source).build());
        if (apiKey != null) b.apiKey(apiKey);
        return NexusClient.create(b.build());
    }

    private static ExchangePayloadSource oidc() {
        return ExchangePayloadSource.ofOidcToken(() -> "oidc");
    }

    /** Replaces the client's session with one that expires at {@code expiresAt}. */
    private static void setSession(NexusClient client, Instant expiresAt) throws ReflectiveOperationException {
        Class<?> type = Class.forName("dev.westyx.nexus.NexusClient$Session");
        Constructor<?> ctor = type.getDeclaredConstructor(
                String.class, Instant.class, Duration.class, String.class, String.class);
        ctor.setAccessible(true);
        Field field = NexusClient.class.getDeclaredField("session");
        field.setAccessible(true);
        field.set(client, ctor.newInstance("jwt-1", expiresAt, NexusClient.SESSION_REFRESH_WINDOW, "backend", "custom"));
    }

    @Test
    void aFailedRefreshWhileTheSessionIsValidCarriesOn() throws Exception {
        RecordingLogger logger = new RecordingLogger();
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/auth/token-exchange", n -> n == 1 ? Reply.of(200, SESSION) : Reply.of(503, ""));
            try (NexusClient c = client(srv, logger, null, oidc())) {
                setSession(c, Instant.now().plusSeconds(30));
                c.sync();
                assertEquals("bearer:jwt-1", srv.lastHeaders.get("/v1/sync"));
                assertTrue(logger.warnings().stream().anyMatch(m -> m.contains("using the current session")),
                        logger.warnings().toString());
            }
        }
    }

    @Test
    void anExpiredSessionWithNoKeyIsSessionExpiredWithTheRefreshErrorAsItsCause() throws Exception {
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/auth/token-exchange", n -> n == 1 ? Reply.of(200, SESSION) : Reply.of(503, ""));
            try (NexusClient c = client(srv, new RecordingLogger(), null, oidc())) {
                setSession(c, Instant.now().minusSeconds(1));
                NexusSessionExpiredException ex = assertThrows(NexusSessionExpiredException.class, c::sync);
                assertInstanceOf(NexusWIFTokenExchangeFailedException.class, ex.getCause());
                assertEquals("hi", c.getConfig("greeting").orElseThrow().asString());
            }
        }
    }

    @Test
    void anExpiredSessionFallsBackToTheApiKey() throws Exception {
        RecordingLogger logger = new RecordingLogger();
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/auth/token-exchange", n -> n == 1 ? Reply.of(200, SESSION) : Reply.of(503, ""));
            try (NexusClient c = client(srv, logger, "wxs_fallback", oidc())) {
                setSession(c, Instant.now().minusSeconds(1));
                c.sync();
                assertEquals("key:wxs_fallback", srv.lastHeaders.get("/v1/sync"));
                assertTrue(logger.warnings().stream().anyMatch(m -> m.contains("falling back to the api key")),
                        logger.warnings().toString());
            }
        }
    }

    @Test
    void aCredentialThatIsGoneFailsClosedAtOnce() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        ExchangePayloadSource gone = context -> {
            if (calls.incrementAndGet() > 1) throw new NexusWIFNotConfiguredException("credential removed");
            return ExchangeCredential.oidc("oidc");
        };
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/auth/token-exchange", Reply.of(200, SESSION));
            try (NexusClient c = client(srv, new RecordingLogger(), "wxs_fallback", gone)) {
                setSession(c, Instant.now().plusSeconds(30));
                assertThrows(NexusWIFNotConfiguredException.class, c::sync);
            }
        }
    }

    @Test
    void theExchangeBodyIsWrittenFromTheTypedCredential() {
        String oidc = NexusClient.exchangeRequestBody(ExchangeCredential.oidc("tok"), NexusJson.autoDetect());
        assertEquals("{\"oidc_token\":\"tok\"}", oidc);
        assertThrows(NexusWIFNotConfiguredException.class, () -> ExchangeCredential.oidc(" "));
        String aws = ExchangeCredential.awsIam(Map.of("Authorization", "AWS4-HMAC-SHA256 sig"), "b").toString();
        assertFalse(aws.contains("sig"), aws);
        assertFalse(ExchangeCredential.oidc("zz-secret-zz").toString().contains("zz-secret-zz"));
    }
}
