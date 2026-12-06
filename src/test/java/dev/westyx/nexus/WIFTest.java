package dev.westyx.nexus;

import dev.westyx.nexus.json.JsonValue;
import dev.westyx.nexus.json.NexusJson;
import dev.westyx.nexus.json.NexusJsonCodec;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * WIF provider-source and hardening tests: per-provider token sources against a
 * local mock metadata server, auto-detect precedence, the Azure IMDS audience
 * guard + federated-file preference, the aws_iam signed-payload shape and SigV4
 * known-answer vectors, the {@code expires_in} guard, and https-enforcement on
 * the base URL.
 */
class WIFTest {

    private static final NexusJsonCodec JSON = NexusJson.autoDetect();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private HttpServer server;
    private String base;

    @BeforeEach
    void startServer() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        if (server != null) server.stop(0);
    }

    private void respond(String path, int status, String body, java.util.function.Consumer<com.sun.net.httpserver.HttpExchange> capture) {
        server.createContext(path, exchange -> {
            if (capture != null) capture.accept(exchange);
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
    }

    // ── GCP: metadata header, audience, &format=full ─────────────────────────

    @Test
    void gcpSourceSendsMetadataHeaderAudienceAndFormatFull() {
        AtomicReference<String> flavor = new AtomicReference<>("");
        AtomicReference<String> query = new AtomicReference<>("");
        respond("/gcp", 200, "gcp-identity-jwt", ex -> {
            flavor.set(ex.getRequestHeaders().getFirst("Metadata-Flavor"));
            query.set(ex.getRequestURI().getRawQuery());
        });

        Supplier<String> src = WIFTokenSources.gcpSourceAt(base + "/gcp", HTTP, "westyx-nexus");
        assertEquals("gcp-identity-jwt", src.get());
        assertEquals("Google", flavor.get());
        assertTrue(query.get().contains("audience=westyx-nexus"), "query: " + query.get());
        assertTrue(query.get().contains("format=full"), "GCP request must include &format=full: " + query.get());
    }

    // ── Azure IMDS: metadata header + resource ───────────────────────────────

    @Test
    void azureImdsSourceSendsMetadataHeaderAndResource() {
        AtomicReference<String> metadata = new AtomicReference<>("");
        AtomicReference<String> query = new AtomicReference<>("");
        respond("/azure", 200, "{\"access_token\":\"azure-imds-jwt\"}", ex -> {
            metadata.set(ex.getRequestHeaders().getFirst("Metadata"));
            query.set(ex.getRequestURI().getRawQuery());
        });

        Supplier<String> src = WIFTokenSources.azureImdsTokenSourceAt(
                base + "/azure", HTTP, JSON, "api://11111111-2222-3333-4444-555555555555");
        assertEquals("azure-imds-jwt", src.get());
        assertEquals("true", metadata.get());
        assertTrue(query.get().contains("resource=api%3A%2F%2F11111111-2222-3333-4444-555555555555"),
                "query: " + query.get());
    }

    // ── F-1A: Azure IMDS path refuses the generic default audience ───────────

    @Test
    void azureImdsRejectsDefaultAudience() {
        for (String audience : new String[]{null, "", WIFConfig.DEFAULT_AUDIENCE}) {
            NexusWIFNotConfiguredException ex = assertThrows(NexusWIFNotConfiguredException.class,
                    () -> WIFTokenSources.azureImdsSource(HTTP, JSON, audience));
            assertTrue(ex.getMessage().contains("api://"),
                    "error should guide towards api://<client-id>, got: " + ex.getMessage());
        }
    }

    @Test
    void azureProviderPrefersFederatedFile() throws Exception {
        Path tokenFile = Files.createTempFile("federated-token", "");
        Files.writeString(tokenFile, "azure-federated-jwt");
        try {
            withEnv(() -> {
                // No audience configured - must still resolve, because the
                // federated-file path involves no SDK-side resource string.
                WIFConfig cfg = WIFConfig.azureFederated().build();
                WIFTokenSources.Resolved r = WIFTokenSources.resolve(cfg, "svc.example.dev", "https://svc.example.dev", JSON);
                assertEquals(WIFProvider.AZURE.wireValue(), r.provider());
                String payload = payloadOf(r);
                assertTrue(payload.contains("\"oidc_token\":\"azure-federated-jwt\""), "payload: " + payload);
            }, "AZURE_FEDERATED_TOKEN_FILE", tokenFile.toString());
        } finally {
            Files.deleteIfExists(tokenFile);
        }
    }

    /** A context for a source under test; aws_iam captured its server-id at construction. */
    private static final ExchangeContext TEST_CONTEXT = ExchangeContext.builder()
            .serverId("svc.example.dev")
            .audience(WIFConfig.DEFAULT_AUDIENCE)
            .json(JSON)
            .build();

    /** The payload a resolved exchange credential produces, through its own context. */
    private static String payloadOf(WIFTokenSources.Resolved resolved) {
        return NexusClient.exchangeRequestBody(
                ((WIFCredential.Exchange) resolved.credential()).source().resolveCredential(resolved.context()), JSON);
    }

    // ── resolve dispatch ─────────────────────────────────────────────────────

    @Test
    void resolveDisabledReturnsEmpty() {
        assertEquals("", WIFTokenSources.resolve(null, "svc.example.dev", "https://svc.example.dev", JSON).provider());
        assertEquals("", WIFTokenSources.resolve(
                WIFConfig.kubernetes().enabled(false).build(), "svc.example.dev", "https://svc.example.dev", JSON).provider());
    }

    @Test
    void resolveCustomSourceIsUsed() {
        WIFConfig cfg = WIFConfig.custom(
                ExchangePayloadSource.ofOidcToken(() -> "custom-token")).build();
        WIFTokenSources.Resolved r = WIFTokenSources.resolve(
                cfg, "svc.example.dev", "https://svc.example.dev", JSON);
        assertEquals("custom", r.provider());
        assertTrue(payloadOf(r).contains("\"oidc_token\":\"custom-token\""));
    }

    @Test
    void resolveAwsIamRequiresBaseHost() {
        WIFConfig cfg = WIFConfig.awsIam("eu-central-1").build();
        assertThrows(NexusWIFNotConfiguredException.class,
                () -> WIFTokenSources.resolve(cfg, "", "https://svc.example.dev", JSON));
    }

    // ── Auto-detect precedence (file-based branches) ─────────────────────────

    @Test
    void autoDetectPrefersAwsIrsaFileOverMetadataProbe() throws Exception {
        Path irsa = Files.createTempFile("irsa-token", "");
        Files.writeString(irsa, "aws-oidc-token");
        try {
            withEnv(() -> {
                WIFConfig cfg = WIFConfig.auto().build();
                // No k8s file on the test host; the AWS IRSA file exists and is
                // probed before any metadata call.
                WIFTokenSources.Resolved r = WIFTokenSources.resolve(cfg, "svc.example.dev", "https://svc.example.dev", JSON);
                assertEquals(WIFProvider.AWS.wireValue(), r.provider());
                assertTrue(payloadOf(r).contains("\"oidc_token\":\"aws-oidc-token\""));
            }, "AWS_WEB_IDENTITY_TOKEN_FILE", irsa.toString());
        } finally {
            Files.deleteIfExists(irsa);
        }
    }

    @Test
    void autoDetectStaleAwsEnvWithoutFileIsNotSelected() {
        // A stale env var pointing at a non-existent file must not select AWS;
        // auto-detect ends with a not-configured error rather than a false match.
        withEnv(() -> {
            WIFConfig cfg = WIFConfig.auto().build();
            assertThrows(NexusWIFNotConfiguredException.class,
                    () -> WIFTokenSources.resolve(cfg, "svc.example.dev", "https://svc.example.dev", JSON));
        }, "AWS_WEB_IDENTITY_TOKEN_FILE", "/nonexistent/irsa/token/path");
    }

    @Test
    void autoDetectPrefersAwsAndAzureFederatedFilesOverKubernetes() throws Exception {
        Path dir = Files.createTempDirectory("wif-precedence");
        Path k8s = Files.writeString(dir.resolve("k8s-token"), "k8s-sa-jwt");
        Path aws = Files.writeString(dir.resolve("aws-token"), "aws-irsa-jwt");
        Path azure = Files.writeString(dir.resolve("azure-token"), "azure-aks-jwt");
        try {
            // (a) k8s, AWS, and Azure all exist -> AWS beats both k8s and Azure
            withEnvMap(Map.of(
                    "AWS_WEB_IDENTITY_TOKEN_FILE", aws.toString(),
                    "AZURE_FEDERATED_TOKEN_FILE", azure.toString()), () -> {
                WIFTokenSources.Resolved r = WIFTokenSources.resolveForTest(
                        WIFConfig.auto().build(), "svc.example.dev", "https://svc.example.dev", JSON,
                        null, false, k8s);
                assertEquals(WIFProvider.AWS.wireValue(), r.provider());
                assertTrue(payloadOf(r).contains("\"oidc_token\":\"aws-irsa-jwt\""));
            });

            // (b) Both k8s and Azure exist -> selects azure (direct and api:// Entra routing)
            withEnvMap(Map.of(
                    "AWS_WEB_IDENTITY_TOKEN_FILE", "",
                    "AZURE_FEDERATED_TOKEN_FILE", azure.toString()), () -> {
                WIFTokenSources.Resolved r = WIFTokenSources.resolveForTest(
                        WIFConfig.auto().build(), "svc.example.dev", "https://svc.example.dev", JSON,
                        null, false, k8s);
                assertEquals(WIFProvider.AZURE.wireValue(), r.provider());
                assertTrue(payloadOf(r).contains("\"oidc_token\":\"azure-aks-jwt\""));
            });

            WIFConfig missingEntraCfg = WIFConfig.auto("api://app-1").build();
            withEnvMap(Map.of(
                    "AWS_WEB_IDENTITY_TOKEN_FILE", "",
                    "AZURE_FEDERATED_TOKEN_FILE", azure.toString(),
                    "AZURE_CLIENT_ID", "",
                    "AZURE_TENANT_ID", "tenant-1",
                    "AZURE_AUTHORITY_HOST", "https://login.microsoftonline.com"), () -> {
                NexusWIFNotConfiguredException ex = assertThrows(NexusWIFNotConfiguredException.class,
                        () -> WIFTokenSources.resolveForTest(
                                missingEntraCfg,
                                "svc.example.dev", "https://svc.example.dev", JSON, null, false, k8s));
                assertTrue(ex.getMessage().contains("AZURE_CLIENT_ID"), ex.getMessage());
            });

            // Positive Entra exchange with k8s file present
            respond("/tenant-1/oauth2/v2.0/token", 200, "{\"access_token\":\"entra-over-k8s-token\"}", null);
            HttpClient entraHc = WIFTokenSources.entraTokenClient();
            try {
                withEnvMap(Map.of(
                        "AWS_WEB_IDENTITY_TOKEN_FILE", "",
                        "AZURE_FEDERATED_TOKEN_FILE", azure.toString(),
                        "AZURE_CLIENT_ID", "client-1",
                        "AZURE_TENANT_ID", "tenant-1",
                        "AZURE_AUTHORITY_HOST", base), () -> {
                    WIFTokenSources.Resolved r = WIFTokenSources.resolveForTest(
                            WIFConfig.auto("api://app-1").build(),
                            "svc.example.dev", "https://svc.example.dev", JSON, entraHc, true, k8s);
                    assertEquals(WIFProvider.AZURE.wireValue(), r.provider());
                    assertTrue(payloadOf(r).contains("\"oidc_token\":\"entra-over-k8s-token\""));
                });
            } finally {
                WIFTokenSources.shutdownHttpClient(entraHc);
            }

            // (c) Blank/stale/missing AWS & Azure + existing k8s -> falls back to kubernetes
            withEnvMap(Map.of(
                    "AWS_WEB_IDENTITY_TOKEN_FILE", "",
                    "AZURE_FEDERATED_TOKEN_FILE", dir.resolve("missing-azure").toString()), () -> {
                WIFTokenSources.Resolved r = WIFTokenSources.resolveForTest(
                        WIFConfig.auto().build(), "svc.example.dev", "https://svc.example.dev", JSON,
                        null, false, k8s);
                assertEquals(WIFProvider.KUBERNETES.wireValue(), r.provider());
                assertTrue(payloadOf(r).contains("\"oidc_token\":\"k8s-sa-jwt\""));
            });
        } finally {
            Files.deleteIfExists(k8s);
            Files.deleteIfExists(aws);
            Files.deleteIfExists(azure);
            Files.deleteIfExists(dir);
        }
    }

    // ── aws_iam: signed GetCallerIdentity payload ────────────────────────────

    @Test
    void awsIamSignedPayloadShape() {
        Clock clock = Clock.fixed(Instant.parse("2026-07-03T12:00:00Z"), ZoneOffset.UTC);
        AwsSessionCredentials creds = AwsSessionCredentials.create(
                "ASIAEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "IQoJb3JpZ2luX2VjEXAMPLETOKEN");
        WIFAwsIamSource src = WIFAwsIamSource.forTest(
                StaticCredentialsProvider.create(creds), Region.EU_CENTRAL_1,
                "ultra-mountain-sisrp.westyx.dev", clock);

        JsonValue root = JSON.parse(NexusClient.exchangeRequestBody(src.resolveCredential(TEST_CONTEXT), JSON));
        assertEquals("aws_iam", root.get("provider").asString());
        JsonValue sts = root.get("aws_sts_request");
        assertEquals("Action=GetCallerIdentity&Version=2011-06-15", sts.get("body").asString());

        JsonValue headers = sts.get("headers");
        assertEquals("sts.eu-central-1.amazonaws.com", headerCI(headers, "Host"));
        assertEquals("ultra-mountain-sisrp.westyx.dev", headerCI(headers, "X-Nexus-Server-ID"));
        assertEquals("20260703T120000Z", headerCI(headers, "X-Amz-Date"));
        assertEquals("IQoJb3JpZ2luX2VjEXAMPLETOKEN", headerCI(headers, "X-Amz-Security-Token"));

        String auth = headerCI(headers, "Authorization");
        assertTrue(auth.startsWith("AWS4-HMAC-SHA256 "), "Authorization: " + auth);
        String signedHeaders = extractSignedHeaders(auth);
        // Required signed headers the backend replay guard checks.
        assertTrue(signedHeaders.contains("host"), signedHeaders);
        assertTrue(signedHeaders.contains("x-amz-date"), signedHeaders);
        assertTrue(signedHeaders.contains("x-nexus-server-id"), signedHeaders);
        assertTrue(signedHeaders.contains("x-amz-security-token"), signedHeaders);
    }

    /**
     * SigV4 known-answer test. The AWS SDK for Java v2 {@code Aws4Signer} signs
     * the header set {@code content-type;host;x-amz-date;x-nexus-server-id}
     * (it does NOT sign {@code content-length}), which differs from the spec §2
     * reference vectors' header set. Per spec §2 that means asserting the
     * required-subset (done above) PLUS pinning this signer's own deterministic
     * output here - fixed clock + static credentials make the signature exact.
     */
    @Test
    void awsIamSigV4KnownAnswerStaticCredentials() {
        Clock clock = Clock.fixed(Instant.parse("2026-07-03T12:00:00Z"), ZoneOffset.UTC);
        AwsBasicCredentials creds = AwsBasicCredentials.create(
                "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
        WIFAwsIamSource src = WIFAwsIamSource.forTest(
                StaticCredentialsProvider.create(creds), Region.EU_CENTRAL_1,
                "ultra-mountain-sisrp.westyx.dev", clock);

        JsonValue headers = JSON.parse(NexusClient.exchangeRequestBody(src.resolveCredential(TEST_CONTEXT), JSON)).get("aws_sts_request").get("headers");
        String auth = headerCI(headers, "Authorization");
        assertEquals(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260703/eu-central-1/sts/aws4_request, "
                        + "SignedHeaders=content-type;host;x-amz-date;x-nexus-server-id, "
                        + "Signature=493c9032e8c09d7f64cd6d0193c13807611a48cf5da362ecbf4f059a4473f2e5",
                auth);
        assertEquals("20260703T120000Z", headerCI(headers, "X-Amz-Date"));
    }

    @Test
    void awsIamSigV4KnownAnswerTemporaryCredentials() {
        Clock clock = Clock.fixed(Instant.parse("2026-07-03T12:00:00Z"), ZoneOffset.UTC);
        AwsSessionCredentials creds = AwsSessionCredentials.create(
                "ASIAEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "IQoJb3JpZ2luX2VjEXAMPLETOKEN");
        WIFAwsIamSource src = WIFAwsIamSource.forTest(
                StaticCredentialsProvider.create(creds), Region.EU_CENTRAL_1,
                "ultra-mountain-sisrp.westyx.dev", clock);

        JsonValue headers = JSON.parse(NexusClient.exchangeRequestBody(src.resolveCredential(TEST_CONTEXT), JSON)).get("aws_sts_request").get("headers");
        String auth = headerCI(headers, "Authorization");
        assertEquals(
                "AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20260703/eu-central-1/sts/aws4_request, "
                        + "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-nexus-server-id, "
                        + "Signature=b28f681907947beae1c81a833cf4214e523c105bb358392de0abd1a447a26392",
                auth);
    }

    @Test
    void awsIamRegionOverrideDrivesStsHost() {
        Clock clock = Clock.fixed(Instant.parse("2026-07-03T12:00:00Z"), ZoneOffset.UTC);
        AwsBasicCredentials creds = AwsBasicCredentials.create("AKIDEXAMPLE", "test-secret-key");
        WIFAwsIamSource src = WIFAwsIamSource.forTest(
                StaticCredentialsProvider.create(creds), Region.of("eu-west-1"),
                "ultra-mountain-sisrp.westyx.dev", clock);

        JsonValue headers = JSON.parse(NexusClient.exchangeRequestBody(src.resolveCredential(TEST_CONTEXT), JSON)).get("aws_sts_request").get("headers");
        assertEquals("sts.eu-west-1.amazonaws.com", headerCI(headers, "Host"));
    }

    @Test
    void awsIamRequiresAwsSdkPresentPassesWhenClasspathHasIt() {
        // The optional AWS SDK is on this module's test classpath, so the guard
        // passes. The absent-classpath branch produces the actionable error but
        // cannot be exercised in-module.
        assertDoesNotThrow(WIFTokenSources::requireAwsSdkPresent);
    }

    // ── https enforcement ────────────────────────────────────────────────────

    @Test
    void newClientRejectsPlainHttpNonLoopback() {
        NexusConfig config = NexusConfig.builder()
                .baseUrl("http://svc.example.com")
                .apiKey("wxs_x")
                .build();
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> NexusClient.create(config));
        assertTrue(ex.getMessage().contains("must use https"), ex.getMessage());
    }

    @Test
    void isLoopbackHostRecognisesLocalAddresses() {
        assertTrue(NexusClient.isLoopbackHost("localhost"));
        assertTrue(NexusClient.isLoopbackHost("127.0.0.1"));
        assertTrue(NexusClient.isLoopbackHost("127.5.6.7"));
        assertTrue(NexusClient.isLoopbackHost("::1"));
        assertFalse(NexusClient.isLoopbackHost("svc.example.com"));
        assertFalse(NexusClient.isLoopbackHost("10.0.0.5"));
        assertFalse(NexusClient.isLoopbackHost("169.254.169.254"));
        assertFalse(NexusClient.isLoopbackHost("128.0.0.1"));
    }

    // ── expires_in guard - exercised end-to-end via a mock exchange ──────────

    @Test
    void expiresInNonPositiveFailsExchange() {
        // A token-exchange returning expires_in <= 0 must fail the exchange
        // rather than set expires_at = now (refresh storm).
        respond("/v1/auth/token-exchange", 200,
                "{\"session_token\":\"s\",\"token_type\":\"Bearer\",\"expires_in\":0,"
                        + "\"service_kind\":\"backend\",\"wif_provider\":\"kubernetes\"}", null);
        respond("/v1/sync", 200,
                "{\"key_type\":\"sk\",\"service_kind\":\"backend\",\"configs\":{},\"secrets\":{},\"flags\":{}}", null);
        respond("/v1/stream", 503, "", null);

        WIFConfig wif = WIFConfig.custom(ExchangePayloadSource.ofOidcToken(() -> "oidc-jwt")).build();
        NexusConfig config = NexusConfig.builder().baseUrl(base).wif(wif).build();
        NexusInitException ex = assertThrows(NexusInitException.class,
                () -> NexusClient.create(config));
        assertTrue(ex.getCause() instanceof NexusWIFTokenExchangeFailedException,
                "expected WIF exchange failure, got: " + ex.getCause());
    }

    @Test
    void expiresInAbsurdlyLargeIsClamped() {
        respond("/v1/auth/token-exchange", 200,
                "{\"session_token\":\"s\",\"token_type\":\"Bearer\",\"expires_in\":99999999999,"
                        + "\"service_kind\":\"backend\",\"wif_provider\":\"kubernetes\"}", null);
        respond("/v1/sync", 200,
                "{\"key_type\":\"sk\",\"service_kind\":\"backend\",\"configs\":{},\"secrets\":{},\"flags\":{}}", null);
        respond("/v1/stream", 503, "", null);

        WIFConfig wif = WIFConfig.custom(ExchangePayloadSource.ofOidcToken(() -> "oidc-jwt")).build();
        // Must NOT throw - a huge expires_in is clamped, not rejected.
        try (NexusClient client = NexusClient.create(
                NexusConfig.builder().baseUrl(base).wif(wif).build())) {
            assertNotNull(client);
            assertEquals("backend", client.getKind());
        }
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private static String headerCI(JsonValue headers, String name) {
        for (var e : headers.properties().entrySet()) {
            if (e.getKey().equalsIgnoreCase(name)) return e.getValue().asString();
        }
        return "";
    }

    private static String extractSignedHeaders(String authorization) {
        int i = authorization.indexOf("SignedHeaders=");
        if (i < 0) return "";
        String rest = authorization.substring(i + "SignedHeaders=".length());
        int comma = rest.indexOf(',');
        return comma < 0 ? rest : rest.substring(0, comma);
    }

    /**
     * Runs {@code body} with the {@code WIFTokenSources} env-lookup seam
     * overridden so {@code key} returns {@code value} (and every other name
     * resolves as normal), then restores the default seam.
     */
    private static void withEnv(Runnable body, String key, String value) {
        withEnvMap(Map.of(key, value), body);
    }

    private static void withEnvMap(Map<String, String> overrides, Runnable body) {
        java.util.function.Function<String, String> previous = WIFTokenSources.envLookup;
        WIFTokenSources.envLookup = name -> overrides.containsKey(name) ? overrides.get(name) : previous.apply(name);
        try {
            body.run();
        } finally {
            WIFTokenSources.envLookup = previous;
        }
    }
}
