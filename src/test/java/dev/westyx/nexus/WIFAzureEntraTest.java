package dev.westyx.nexus;

import com.sun.net.httpserver.HttpServer;
import dev.westyx.nexus.json.NexusJson;
import dev.westyx.nexus.json.NexusJsonCodec;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WIFAzureEntraTest {

    private static final NexusJsonCodec JSON = NexusJson.autoDetect();
    private static final String TENANT_ID = "11111111-2222-3333-4444-555555555555";
    private static final String CLIENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    private static final String AUDIENCE = "api://99999999-8888-7777-6666-555555555555";

    private HttpServer server;
    private String baseUrl;

    @TempDir
    Path tempDir;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void happyPathAndKubeletTokenRotation() throws Exception {
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, "aks-federated-jwt-1\n");

        AtomicInteger calls = new AtomicInteger();
        AtomicReference<String> method = new AtomicReference<>();
        AtomicReference<String> path = new AtomicReference<>();
        AtomicReference<String> contentType = new AtomicReference<>();
        AtomicReference<String> accept = new AtomicReference<>();
        AtomicReference<Map<String, String>> form = new AtomicReference<>();

        server.createContext("/", ex -> {
            int n = calls.incrementAndGet();
            method.set(ex.getRequestMethod());
            path.set(ex.getRequestURI().getRawPath());
            contentType.set(ex.getRequestHeaders().getFirst("Content-Type"));
            accept.set(ex.getRequestHeaders().getFirst("Accept"));
            String rawBody = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            form.set(parseForm(rawBody));
            String respJson = n == 1
                    ? "{\"token_type\":\"Bearer\",\"expires_in\":3600,\"access_token\":\"entra-v2-access-token-1\"}"
                    : "{\"token_type\":\"Bearer\",\"expires_in\":3600,\"access_token\":\"entra-v2-access-token-2\"}";
            byte[] bytes = respJson.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(bytes);
            }
        });

        Map<String, String> env = Map.of(
                "AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString(),
                "AZURE_CLIENT_ID", CLIENT_ID,
                "AZURE_TENANT_ID", TENANT_ID,
                "AZURE_AUTHORITY_HOST", baseUrl + "/"
        );

        withEnv(env, () -> {
            WIFConfig cfg = WIFConfig.azure(AUDIENCE + "/").build();
            WIFTokenSources.Resolved resolved = WIFTokenSources.resolveForTest(
                    cfg, "svc.example.dev", "https://svc.example.dev", JSON, null, true);
            try {
                assertEquals(WIFProvider.AZURE.wireValue(), resolved.provider());
                ExchangeCredential.Oidc first = resolveOidc(resolved);
                assertEquals("entra-v2-access-token-1", first.token());
                assertEntraRequest(method.get(), path.get(), contentType.get(), accept.get(), form.get(),
                        "aks-federated-jwt-1");

                // Simulate kubelet rotating the projected token file.
                try {
                    Files.writeString(tokenFile, "aks-federated-jwt-2");
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }

                ExchangeCredential.Oidc second = resolveOidc(resolved);
                assertEquals("entra-v2-access-token-2", second.token());
                assertEntraRequest(method.get(), path.get(), contentType.get(), accept.get(), form.get(),
                        "aks-federated-jwt-2");
            } finally {
                resolved.closeHook().run();
            }
        });
    }

    @Test
    void autoDetectRoutesFederatedFileThroughEntraWhenApiAudienceConfigured() throws Exception {
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, "aks-auto-jwt");

        server.createContext("/" + TENANT_ID + "/oauth2/v2.0/token", ex -> {
            byte[] bytes = "{\"access_token\":\"entra-auto-token\"}".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(bytes);
            }
        });

        Map<String, String> env = new HashMap<>();
        env.put("AWS_WEB_IDENTITY_TOKEN_FILE", "");
        env.put("AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString());
        env.put("AZURE_CLIENT_ID", CLIENT_ID);
        env.put("AZURE_TENANT_ID", TENANT_ID);
        env.put("AZURE_AUTHORITY_HOST", baseUrl);

        withEnv(env, () -> {
            WIFConfig cfg = WIFConfig.auto(AUDIENCE).build();
            WIFTokenSources.Resolved resolved = WIFTokenSources.resolveForTest(
                    cfg, "svc.example.dev", "https://svc.example.dev", JSON, null, true);
            try {
                assertEquals(WIFProvider.AZURE.wireValue(), resolved.provider());
                assertEquals("entra-auto-token", resolveOidc(resolved).token());
            } finally {
                resolved.closeHook().run();
            }
        });
    }

    @Test
    void autoDetectUsesDirectPathWithoutApiAudience() throws Exception {
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, "aks-auto-direct-jwt");

        Map<String, String> env = new HashMap<>();
        env.put("AWS_WEB_IDENTITY_TOKEN_FILE", "");
        env.put("AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString());
        env.put("AZURE_CLIENT_ID", "");
        env.put("AZURE_TENANT_ID", "");
        env.put("AZURE_AUTHORITY_HOST", "");

        withEnv(env, () -> {
            WIFConfig cfg = WIFConfig.auto().build();
            WIFTokenSources.Resolved resolved = WIFTokenSources.resolve(
                    cfg, "svc.example.dev", "https://svc.example.dev", JSON);
            assertEquals(WIFProvider.AZURE.wireValue(), resolved.provider());
            assertEquals("aks-auto-direct-jwt", resolveOidc(resolved).token());
        });
    }

    @Test
    void backwardCompatDirectPathWithoutApiAudience() throws Exception {
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, "direct-aks-jwt");

        Map<String, String> env = new HashMap<>();
        env.put("AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString());
        env.put("AZURE_CLIENT_ID", "");
        env.put("AZURE_TENANT_ID", "");
        env.put("AZURE_AUTHORITY_HOST", "");

        withEnv(env, () -> {
            for (WIFConfig cfg : new WIFConfig[]{
                    WIFConfig.azureFederated().build(),
                    WIFConfig.azure("https://management.azure.com").build()
            }) {
                WIFTokenSources.Resolved resolved = WIFTokenSources.resolve(
                        cfg, "svc.example.dev", "https://svc.example.dev", JSON);
                assertEquals(WIFProvider.AZURE.wireValue(), resolved.provider());
                assertEquals("direct-aks-jwt", resolveOidc(resolved).token());
            }
        });
    }

    @Test
    void missingEnvVarsThrowNotConfiguredNamingVariable() throws Exception {
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, "aks-jwt");

        String[][] cases = {
                {"", TENANT_ID, "https://login.microsoftonline.com/", "AZURE_CLIENT_ID"},
                {CLIENT_ID, "", "https://login.microsoftonline.com/", "AZURE_TENANT_ID"},
                {CLIENT_ID, TENANT_ID, "", "AZURE_AUTHORITY_HOST"}
        };

        for (String[] tc : cases) {
            Map<String, String> env = Map.of(
                    "AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString(),
                    "AZURE_CLIENT_ID", tc[0],
                    "AZURE_TENANT_ID", tc[1],
                    "AZURE_AUTHORITY_HOST", tc[2]
            );
            withEnv(env, () -> {
                WIFConfig cfg = WIFConfig.azure(AUDIENCE).build();
                NexusWIFNotConfiguredException ex = assertThrows(NexusWIFNotConfiguredException.class,
                        () -> WIFTokenSources.resolve(cfg, "svc.example.dev", "https://svc.example.dev", JSON));
                assertTrue(ex.getMessage().contains(tc[3]),
                        "expected error to name " + tc[3] + ", got: " + ex.getMessage());
            });
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "api://",
            "api:///",
            " api://x",
            "api://x ",
            "api://x y",
            "api://x?a=1",
            "api://x#frag",
            "api://x\n",
            "api://x\u0080"
    })
    void invalidApiAudienceRejected(String badAudience) throws Exception {
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, "aks-jwt");

        Map<String, String> env = Map.of(
                "AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString(),
                "AZURE_CLIENT_ID", CLIENT_ID,
                "AZURE_TENANT_ID", TENANT_ID,
                "AZURE_AUTHORITY_HOST", "https://login.microsoftonline.com/"
        );
        ExchangeContext ctx = ExchangeContext.builder()
                .serverId("svc.example.dev")
                .audience(badAudience)
                .json(JSON)
                .build();

        withEnv(env, () -> assertThrows(NexusWIFNotConfiguredException.class,
                () -> WIFTokenSources.resolveAzureFederated(badAudience, JSON, ctx, null, false)));
    }

    @Test
    void validateAzureAuthorityHostAcceptsValidAndRejectsInvalidWithoutLeakingSecrets() {
        assertEquals("https://login.microsoftonline.com",
                WIFTokenSources.validateAzureAuthorityHost("https://login.microsoftonline.com", false));
        assertEquals("https://login.microsoftonline.com",
                WIFTokenSources.validateAzureAuthorityHost("https://login.microsoftonline.com/", false));
        assertEquals("https://login.microsoftonline.us:443",
                WIFTokenSources.validateAzureAuthorityHost("https://login.microsoftonline.us:443/", false));
        assertEquals("https://login.chinacloudapi.cn",
                WIFTokenSources.validateAzureAuthorityHost("  https://login.chinacloudapi.cn/  ", false));

        String[] bad = {
                "",
                "   ",
                "http://login.microsoftonline.com",
                "http://127.0.0.1:8080",
                "http://localhost:8080",
                "ftp://login.microsoftonline.com",
                "file:///etc/passwd",
                "https://user:supersecret@login.microsoftonline.com",
                "https://login.microsoftonline.com?token=supersecret",
                "https://login.microsoftonline.com#supersecret",
                "https://login.microsoftonline.com/evil/path",
                "https://",
                "https://:443",
                "://bad-url"
        };

        for (String raw : bad) {
            NexusWIFNotConfiguredException ex = assertThrows(NexusWIFNotConfiguredException.class,
                    () -> WIFTokenSources.validateAzureAuthorityHost(raw, false),
                    "expected rejection for: " + raw);
            assertFalse(ex.getMessage().contains("supersecret"),
                    "error leaked secret material for " + raw + ": " + ex.getMessage());
        }

        // Test seam allows loopback HTTP, still rejects non-loopback HTTP.
        assertEquals("http://127.0.0.1:12345",
                WIFTokenSources.validateAzureAuthorityHost("http://127.0.0.1:12345/", true));
        assertThrows(NexusWIFNotConfiguredException.class,
                () -> WIFTokenSources.validateAzureAuthorityHost("http://login.microsoftonline.com", true));
    }

    @Test
    void validateAzureTenantIdAndClientId() {
        for (String good : new String[]{TENANT_ID, "contoso.onmicrosoft.com", "common"}) {
            assertEquals(good, WIFTokenSources.validateAzureTenantId(good));
        }
        String[] badTenants = {
                null, "", "   ", ".", "..", "../other", "tenant/other", "tenant\\evil",
                "tenant%2fother", "tenant?a=1", "tenant#frag", "tenant id",
                ".leading", "trailing.", "a..b", "a".repeat(256)
        };
        for (String bad : badTenants) {
            assertThrows(NexusWIFNotConfiguredException.class,
                    () -> WIFTokenSources.validateAzureTenantId(bad),
                    "expected tenant rejection for: " + bad);
        }

        assertEquals(CLIENT_ID, WIFTokenSources.validateAzureClientId(" " + CLIENT_ID + " "));
        String[] badClients = {
                null, "", "   ", "id with space", "id\nnewline", "id\u0080nonascii", "a".repeat(256)
        };
        for (String bad : badClients) {
            assertThrows(NexusWIFNotConfiguredException.class,
                    () -> WIFTokenSources.validateAzureClientId(bad),
                    "expected client rejection for: " + bad);
        }
    }

    @Test
    void validateOidcTokenRejectsEmptyWhitespaceAndControlChars() {
        assertEquals("hdr.payload.sig", WIFTokenSources.validateOidcToken("  hdr.payload.sig\n"));
        for (String bad : new String[]{null, "", "   ", "bad token", "bad\ntoken", "bad\u007ftoken"}) {
            assertThrows(NexusWIFNotConfiguredException.class,
                    () -> WIFTokenSources.validateOidcToken(bad));
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 401, 500})
    void non2xxRedactsBodyAndAssertion(int status) throws Exception {
        String secretAssertion = "hdr.super-secret-assertion.sig";
        String secretBodyLeak = "AADSTS70021-sensitive-echo-do-not-leak";
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, secretAssertion);

        server.createContext("/", ex -> {
            byte[] bytes = ("{\"error\":\"invalid_client\",\"error_description\":\""
                    + secretBodyLeak + " " + secretAssertion + "\"}").getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(status, bytes.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(bytes);
            }
        });

        withEnv(Map.of("AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString()), () -> {
            HttpClient hc = WIFTokenSources.entraTokenClient();
            try {
                Supplier<String> src = WIFTokenSources.azureEntraTokenSource(
                        hc, JSON, baseUrl, TENANT_ID, CLIENT_ID, AUDIENCE);
                NexusWIFTokenExchangeFailedException ex = assertThrows(
                        NexusWIFTokenExchangeFailedException.class, src::get);
                assertTrue(ex.getMessage().contains(String.valueOf(status)), ex.getMessage());
                assertFalse(ex.getMessage().contains(secretBodyLeak),
                        "error leaked Entra body: " + ex.getMessage());
                assertFalse(ex.getMessage().contains(secretAssertion),
                        "error leaked client_assertion: " + ex.getMessage());
            } finally {
                WIFTokenSources.shutdownHttpClient(hc);
            }
        });
    }

    @Test
    void refusesRedirectsAndNeverForwardsAssertion() throws Exception {
        String secretAssertion = "hdr.redirect-secret.sig";
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, secretAssertion);

        AtomicInteger landed = new AtomicInteger();
        HttpServer elsewhere = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        elsewhere.createContext("/", ex -> {
            landed.incrementAndGet();
            byte[] bytes = "{\"access_token\":\"stolen\"}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(bytes);
            }
        });
        elsewhere.start();
        try {
            String targetUrl = "http://127.0.0.1:" + elsewhere.getAddress().getPort() + "/steal";
            server.createContext("/", ex -> {
                ex.getResponseHeaders().set("Location", targetUrl);
                ex.sendResponseHeaders(307, -1);
                ex.close();
            });

            withEnv(Map.of("AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString()), () -> {
                HttpClient hc = WIFTokenSources.entraTokenClient();
                try {
                    Supplier<String> src = WIFTokenSources.azureEntraTokenSource(
                            hc, JSON, baseUrl, TENANT_ID, CLIENT_ID, AUDIENCE);
                    NexusWIFTokenExchangeFailedException ex = assertThrows(
                            NexusWIFTokenExchangeFailedException.class, src::get);
                    assertEquals(0, landed.get(), "Entra token client must not follow redirects");
                    assertFalse(ex.getMessage().contains(secretAssertion),
                            "redirect error leaked client_assertion: " + ex.getMessage());
                } finally {
                    WIFTokenSources.shutdownHttpClient(hc);
                }
            });
        } finally {
            elsewhere.stop(0);
        }
    }

    @Test
    void rejectsOversizeMalformedAndEmptyAccessTokenResponses() throws Exception {
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, "aks-jwt");

        String secretInMalformed = "secret-token-should-not-appear-in-parse-error";
        byte[][] bodies = {
                "a".repeat(WIFTokenSources.MAX_METADATA_BYTES + 1).getBytes(StandardCharsets.UTF_8),
                ("not-json-" + secretInMalformed).getBytes(StandardCharsets.UTF_8),
                "{\"token_type\":\"Bearer\",\"access_token\":\"\"}".getBytes(StandardCharsets.UTF_8),
                "{\"token_type\":\"Bearer\",\"access_token\":12345}".getBytes(StandardCharsets.UTF_8),
                "{\"token_type\":\"Bearer\"}".getBytes(StandardCharsets.UTF_8)
        };

        AtomicReference<byte[]> currentBody = new AtomicReference<>();
        server.createContext("/", ex -> {
            byte[] bytes = currentBody.get();
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(bytes);
            }
        });

        withEnv(Map.of("AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString()), () -> {
            HttpClient hc = WIFTokenSources.entraTokenClient();
            try {
                Supplier<String> src = WIFTokenSources.azureEntraTokenSource(
                        hc, JSON, baseUrl, TENANT_ID, CLIENT_ID, AUDIENCE);
                for (byte[] body : bodies) {
                    currentBody.set(body);
                    NexusWIFTokenExchangeFailedException ex = assertThrows(
                            NexusWIFTokenExchangeFailedException.class, src::get);
                    assertFalse(ex.getMessage().contains(secretInMalformed),
                            "parse error leaked response body: " + ex.getMessage());
                }
            } finally {
                WIFTokenSources.shutdownHttpClient(hc);
            }
        });
    }

    @Test
    void honoursThreadInterruption() throws Exception {
        Path tokenFile = tempDir.resolve("federated-token");
        Files.writeString(tokenFile, "aks-jwt");

        server.createContext("/", ex -> {
            byte[] bytes = "{\"access_token\":\"unused\"}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(bytes);
            }
        });

        withEnv(Map.of("AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString()), () -> {
            HttpClient hc = WIFTokenSources.entraTokenClient();
            try {
                Supplier<String> src = WIFTokenSources.azureEntraTokenSource(
                        hc, JSON, baseUrl, TENANT_ID, CLIENT_ID, AUDIENCE);
                Thread.currentThread().interrupt();
                try {
                    assertThrows(NexusWIFTokenExchangeFailedException.class, src::get);
                    assertTrue(Thread.currentThread().isInterrupted());
                } finally {
                    Thread.interrupted(); // clear interrupt flag for test runner
                }
            } finally {
                WIFTokenSources.shutdownHttpClient(hc);
            }
        });
    }

    private static ExchangeCredential.Oidc resolveOidc(WIFTokenSources.Resolved resolved) {
        ExchangeCredential cred = ((WIFCredential.Exchange) resolved.credential())
                .source().resolveCredential(resolved.context());
        return (ExchangeCredential.Oidc) cred;
    }

    private static void assertEntraRequest(String method, String path, String contentType,
                                           String accept, Map<String, String> form,
                                           String expectedAssertion) {
        assertEquals("POST", method);
        assertEquals("/" + TENANT_ID + "/oauth2/v2.0/token", path);
        assertTrue(contentType != null && contentType.startsWith("application/x-www-form-urlencoded"),
                "Content-Type: " + contentType);
        assertEquals("application/json", accept);
        assertEquals("client_credentials", form.get("grant_type"));
        assertEquals(CLIENT_ID, form.get("client_id"));
        assertEquals("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", form.get("client_assertion_type"));
        assertEquals(expectedAssertion, form.get("client_assertion"));
        assertEquals(AUDIENCE + "/.default", form.get("scope"));
    }

    private static Map<String, String> parseForm(String rawBody) {
        Map<String, String> result = new HashMap<>();
        for (String pair : rawBody.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                result.put(k, v);
            }
        }
        return result;
    }

    private static void withEnv(Map<String, String> overrides, Runnable body) {
        Function<String, String> previous = WIFTokenSources.envLookup;
        WIFTokenSources.envLookup = name -> overrides.containsKey(name)
                ? overrides.get(name)
                : previous.apply(name);
        try {
            body.run();
        } finally {
            WIFTokenSources.envLookup = previous;
        }
    }
}
