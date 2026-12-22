package dev.westyx.nexus;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import dev.westyx.nexus.spring.NexusAutoConfiguration;
import dev.westyx.nexus.spring.NexusProperties;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.ssl.DefaultSslBundleRegistry;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.ssl.SslStoreBundle;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClosedNetworkTest {

    private static final String STORE_PASS = "changeit";

    @TempDir
    Path tempDir;

    @Test
    void syncStreamAndTokenExchangeThroughConnectProxyAndCustomCa() throws Exception {
        CertFixture certs = generateCerts(tempDir);
        try (ConnectProxy proxy = ConnectProxy.start();
             TlsNexusServer server = TlsNexusServer.start(certs.validServerKeyStore(), true)) {

            String baseUrl = "https://127.0.0.1:" + server.port();
            AtomicBoolean exchanged = new AtomicBoolean(false);
            WIFConfig wif = WIFConfig.custom(ctx -> {
                exchanged.set(true);
                return ExchangeCredential.oidc("test-oidc-token");
            }).enabled(true).build();

            NexusConfig config = NexusConfig.builder()
                    .baseUrl(baseUrl)
                    .wif(wif)
                    .proxyUrl("http://127.0.0.1:" + proxy.port())
                    .caCertFile(certs.caPemPath().toString())
                    .build();

            try (NexusClient client = NexusClient.create(config)) {
                assertTrue(exchanged.get(), "token-exchange source must be invoked");
                assertEquals(1, server.tokenExchangeHits.get(), "token-exchange must hit TLS server");
                assertTrue(server.syncHits.get() >= 1, "sync must hit TLS server");
                assertEquals("from-tunnel", client.getConfig("tunnel.key").orElseThrow().asString());
                assertFalse(client.getFlag("live.flag"));

                client.connectStream();
                Awaitility.await().atMost(Duration.ofSeconds(5)).until(client::isStreamConnected);
                assertTrue(server.streamHits.get() >= 1, "SSE stream must hit TLS server");
                server.publishFlagToggle("live.flag", true);
                Awaitility.await().atMost(Duration.ofSeconds(5))
                        .until(() -> client.getFlag("live.flag"));
            }

            String expectedTarget = "127.0.0.1:" + server.port();
            assertFalse(proxy.connectTargets.isEmpty(), "CONNECT proxy must have received tunnel requests");
            assertTrue(proxy.connectTargets.stream().allMatch(expectedTarget::equals),
                    "unexpected CONNECT targets: " + proxy.connectTargets);
        }
    }

    @Test
    void wrongHostnameCertSignedByCustomCaIsRejected() throws Exception {
        CertFixture certs = generateCerts(tempDir);
        try (ConnectProxy proxy = ConnectProxy.start();
             TlsNexusServer server = TlsNexusServer.start(certs.wrongHostServerKeyStore(), false)) {

            NexusConfig pemConfig = NexusConfig.builder()
                    .baseUrl("https://127.0.0.1:" + server.port())
                    .apiKey("wxs_test")
                    .proxyUrl("http://127.0.0.1:" + proxy.port())
                    .caCertFile(certs.caPemPath().toString())
                    .build();
            NexusInitException pemEx = assertThrows(NexusInitException.class, () -> NexusClient.create(pemConfig));
            assertTrue(hasHostnameMismatch(pemEx), "expected TLS hostname mismatch failure, got: " + failureChain(pemEx));

            NexusConfig bundleConfig = NexusConfig.builder()
                    .baseUrl("https://127.0.0.1:" + server.port())
                    .apiKey("wxs_test")
                    .proxyUrl("http://127.0.0.1:" + proxy.port())
                    .additionalTrustManager(loadExtendedTm(certs.caKeyStore()))
                    .build();
            NexusInitException bundleEx = assertThrows(NexusInitException.class, () -> NexusClient.create(bundleConfig));
            assertTrue(hasHostnameMismatch(bundleEx),
                    "expected TLS hostname mismatch failure for bundle, got: " + failureChain(bundleEx));
        }
    }

    @Test
    void caCertOnlyWithoutProxyConnectsDirectly() throws Exception {
        CertFixture certs = generateCerts(tempDir);
        try (TlsNexusServer server = TlsNexusServer.start(certs.validServerKeyStore(), false);
             TestEnvironment ignored = TestEnvironment.with(Map.of(
                     NexusConfig.CA_CERT_ENV, certs.caPemPath().toString()))) {

            NexusConfig config = NexusConfig.builder()
                    .baseUrl("https://127.0.0.1:" + server.port())
                    .apiKey("wxs_test")
                    .build();
            try (NexusClient client = NexusClient.create(config)) {
                assertEquals("from-tunnel", client.getConfig("tunnel.key").orElseThrow().asString());
            }
        }
    }

    @Test
    void httpEndpointWithActiveProxyFailsClosed() {
        NexusConfig config = NexusConfig.builder()
                .baseUrl("http://127.0.0.1:8080")
                .apiKey("wxs_test")
                .closedNetwork(true)
                .build();
        NexusConfigException ex = assertThrows(NexusConfigException.class, () -> NexusClient.create(config));
        assertEquals("baseUrl", ex.option());
    }

    @Test
    void proxyUrlValidationAndUserinfoRedaction() {
        List<String> rejectedUrls = List.of(
                "https://127.0.0.1:24790",
                "socks5://127.0.0.1:1080",
                "127.0.0.1:24790",
                "http://127.0.0.1:24790/extra",
                "http://127.0.0.1:24790?foo=bar",
                "http://127.0.0.1:24790?",
                "http://127.0.0.1:24790#frag",
                "http://127.0.0.1:24790#",
                "http://127.0.0.1:0",
                "http://127.0.0.1:65536",
                "http://127.0.0.1:",
                "http:///nohost"
        );
        for (String url : rejectedUrls) {
            NexusConfig config = NexusConfig.builder()
                    .baseUrl("https://example.invalid")
                    .apiKey("wxs_test")
                    .proxyUrl(url)
                    .build();
            NexusConfigException ex = assertThrows(NexusConfigException.class, () -> NexusClient.create(config),
                    "expected rejection for " + url);
            assertEquals("proxyUrl", ex.option(), "wrong option for " + url);
        }

        // Userinfo rejection and redaction (including malformed URI, missing scheme, '/', '?', '#', and '@' in password)
        List<String> userinfoUrls = List.of(
                "http://alice:super-secret@127.0.0.1:24790",
                "http://super-secret@127.0.0.1:24790",
                "http://alice:p@super-secret@bad host:24790",
                "http://alice:super-secret/x@127.0.0.1:24790",
                "http://alice:super-secret?x@127.0.0.1:24790",
                "http://alice:super-secret#x@127.0.0.1:24790",
                "alice:super-secret@127.0.0.1:24790",
                "//alice:super-secret@127.0.0.1:24790",
                "http:/alice:super-secret@127.0.0.1:24790",
                "http:alice:super-secret@127.0.0.1:24790",
                "alice:super-secret://RET@127.0.0.1:24790"
        );
        for (String raw : userinfoUrls) {
            NexusConfig config = NexusConfig.builder()
                    .baseUrl("https://example.invalid")
                    .apiKey("wxs_super_secret_key")
                    .proxyUrl(raw)
                    .build();
            NexusConfigException ex = assertThrows(NexusConfigException.class, () -> NexusClient.create(config),
                    "expected rejection for " + raw);
            assertFalse(ex.getMessage().contains("super-secret"),
                    "error message leaked userinfo for " + raw + ": " + ex.getMessage());
            assertTrue(ex.getMessage().contains("***@"), "expected redaction marker in: " + ex.getMessage());
            String rendered = config.toString();
            assertFalse(rendered.contains("super-secret"),
                    "toString leaked proxy userinfo for " + raw + ": " + rendered);
            assertFalse(rendered.contains("wxs_super_secret_key"), "toString leaked apiKey: " + rendered);
        }

        // Underscore in hostname gets a clear diagnostic
        NexusConfigException underscoreEx = assertThrows(NexusConfigException.class,
                () -> ClosedNetworkSupport.parseProxyUrl("http://wxnet_sidecar:24790", NexusConfig.PROXY_URL_ENV));
        assertTrue(underscoreEx.getMessage().contains(NexusConfig.PROXY_URL_ENV));
        assertTrue(underscoreEx.getMessage().contains("_"));

        // Trailing slash and IPv6 literal normalization
        ClosedNetworkSupport.ProxyTarget trailingSlash =
                ClosedNetworkSupport.parseProxyUrl("  http://wxnet-sidecar:24790/  ", "proxyUrl");
        assertEquals("wxnet-sidecar", trailingSlash.host());
        assertEquals(24790, trailingSlash.port());
        assertEquals("http://wxnet-sidecar:24790", trailingSlash.normalizedUrl());

        ClosedNetworkSupport.ProxyTarget ipv6 =
                ClosedNetworkSupport.parseProxyUrl("http://[::1]:24791", "proxyUrl");
        assertEquals("::1", ipv6.host());
        assertEquals(24791, ipv6.port());
        assertEquals("http://[::1]:24791", ipv6.normalizedUrl());
    }

    @Test
    void adr0010PerFieldPrecedence() throws Exception {
        URI httpsBase = URI.create("https://example.invalid");

        // Conflict: explicit proxyUrl + explicit closedNetwork=false
        NexusConfig conflict = NexusConfig.builder()
                .baseUrl(httpsBase.toString())
                .apiKey("wxs_test")
                .proxyUrl("http://127.0.0.1:24790")
                .closedNetwork(false)
                .build();
        assertEquals("closedNetwork",
                assertThrows(NexusConfigException.class,
                        () -> ClosedNetworkSupport.resolve(conflict, httpsBase, k -> null)).option());

        // Explicit closedNetwork=false disables proxy even if env vars are set
        NexusConfig explicitOff = NexusConfig.builder()
                .baseUrl(httpsBase.toString())
                .apiKey("wxs_test")
                .closedNetwork(false)
                .build();
        Map<String, String> envWithProxy = Map.of(
                NexusConfig.CLOSED_NETWORK_ENV, "true",
                NexusConfig.PROXY_URL_ENV, "http://wxnet-sidecar:24799"
        );
        assertNull(ClosedNetworkSupport.resolve(explicitOff, httpsBase, envWithProxy::get).proxy());

        // Explicit closedNetwork=true honors env WESTYX_PROXY_URL before falling back to loopback
        NexusConfig explicitOn = NexusConfig.builder()
                .baseUrl(httpsBase.toString())
                .apiKey("wxs_test")
                .closedNetwork(true)
                .build();
        ClosedNetworkSupport.Resolved honoredEnv =
                ClosedNetworkSupport.resolve(explicitOn, httpsBase, envWithProxy::get);
        assertEquals("wxnet-sidecar", honoredEnv.proxy().host());
        assertEquals(24799, honoredEnv.proxy().port());

        // Whitespace-only env proxyUrl treated as unset; falls back to loopback + env port
        Map<String, String> envPortOnly = Map.of(
                NexusConfig.CLOSED_NETWORK_ENV, "  1 ",
                NexusConfig.PROXY_URL_ENV, "   ",
                NexusConfig.PROXY_PORT_ENV, " 24800 "
        );
        NexusConfig defaults = NexusConfig.builder()
                .baseUrl(httpsBase.toString())
                .apiKey("wxs_test")
                .build();
        ClosedNetworkSupport.Resolved resolvedPort =
                ClosedNetworkSupport.resolve(defaults, httpsBase, envPortOnly::get);
        assertEquals("127.0.0.1", resolvedPort.proxy().host());
        assertEquals(24800, resolvedPort.proxy().port());

        // Explicit proxyPort wins over env port; default is 24790
        NexusConfig explicitPort = NexusConfig.builder()
                .baseUrl(httpsBase.toString())
                .apiKey("wxs_test")
                .closedNetwork(true)
                .proxyPort(25000)
                .build();
        assertEquals(25000, ClosedNetworkSupport.resolve(explicitPort, httpsBase, envPortOnly::get).proxy().port());
        assertEquals(NexusConfig.DEFAULT_PROXY_PORT,
                ClosedNetworkSupport.resolve(explicitOn, httpsBase, k -> null).proxy().port());
    }

    @Test
    void invalidProxyPortRejectedEvenWhenProxyDisabled() {
        URI httpsBase = URI.create("https://example.invalid");
        for (int badPort : new int[] { 0, -1, 65536 }) {
            NexusConfig config = NexusConfig.builder()
                    .baseUrl(httpsBase.toString())
                    .apiKey("wxs_test")
                    .closedNetwork(false)
                    .proxyPort(badPort)
                    .build();
            NexusConfigException ex = assertThrows(NexusConfigException.class,
                    () -> ClosedNetworkSupport.resolve(config, httpsBase, k -> null));
            assertEquals("proxyPort", ex.option());
        }

        NexusConfig envDisabled = NexusConfig.builder()
                .baseUrl(httpsBase.toString())
                .apiKey("wxs_test")
                .closedNetwork(false)
                .build();
        for (String badEnv : new String[] { "0", "-5", "70000", "not-a-port" }) {
            NexusConfigException ex = assertThrows(NexusConfigException.class,
                    () -> ClosedNetworkSupport.resolve(envDisabled, httpsBase,
                            k -> NexusConfig.PROXY_PORT_ENV.equals(k) ? badEnv : null));
            assertEquals("proxyPort", ex.option());
        }
    }

    @Test
    void invalidClosedNetworkAndCaCertFilesRejected() throws Exception {
        URI httpsBase = URI.create("https://example.invalid");
        NexusConfig defaults = NexusConfig.builder()
                .baseUrl(httpsBase.toString())
                .apiKey("wxs_test")
                .build();
        assertEquals("closedNetwork", assertThrows(NexusConfigException.class,
                () -> ClosedNetworkSupport.resolve(defaults, httpsBase,
                        k -> NexusConfig.CLOSED_NETWORK_ENV.equals(k) ? "maybe" : null)).option());

        Path missing = tempDir.resolve("missing.pem");
        Path empty = Files.writeString(tempDir.resolve("empty.pem"), "");
        Path commentOnly = Files.writeString(tempDir.resolve("comments.pem"), "# just a comment\n");
        Path orphanEnd = Files.writeString(tempDir.resolve("orphan.pem"), "-----END CERTIFICATE-----\n");
        Path unclosed = Files.writeString(tempDir.resolve("unclosed.pem"), "-----BEGIN CERTIFICATE-----\nAAAA\n");
        Path badBase64 = Files.writeString(tempDir.resolve("bad-b64.pem"),
                "-----BEGIN CERTIFICATE-----\n!@#$%\n-----END CERTIFICATE-----\n");
        Path badDer = Files.writeString(tempDir.resolve("bad-der.pem"),
                "-----BEGIN CERTIFICATE-----\n" + Base64.getEncoder().encodeToString(new byte[] { 1, 2, 3 })
                        + "\n-----END CERTIFICATE-----\n");

        CertFixture certs = generateCerts(tempDir);
        String caPem = Files.readString(certs.caPemPath());
        int firstEnd = caPem.indexOf("-----END CERTIFICATE-----");
        Path mergedWithoutEnd = Files.writeString(tempDir.resolve("missing-first-end.pem"),
                caPem.substring(0, firstEnd) + "\n" + caPem);

        for (Path bad : List.of(missing, empty, commentOnly, orphanEnd, unclosed, badBase64, badDer, mergedWithoutEnd)) {
            NexusConfig cfg = NexusConfig.builder()
                    .baseUrl(httpsBase.toString())
                    .apiKey("wxs_test")
                    .caCertFile(bad.toString())
                    .build();
            NexusConfigException ex = assertThrows(NexusConfigException.class,
                    () -> ClosedNetworkSupport.resolve(cfg, httpsBase, k -> null),
                    "expected failure for " + bad.getFileName());
            assertEquals("caCertFile", ex.option());
        }

        // Source attribution: errors from env vars name WESTYX_CA_CERT and WESTYX_PROXY_URL
        NexusConfigException envCaEx = assertThrows(NexusConfigException.class,
                () -> ClosedNetworkSupport.resolve(defaults, httpsBase,
                        k -> NexusConfig.CA_CERT_ENV.equals(k) ? missing.toString() : null));
        assertTrue(envCaEx.getMessage().contains(NexusConfig.CA_CERT_ENV),
                "expected WESTYX_CA_CERT in message: " + envCaEx.getMessage());
        NexusConfigException envProxyEx = assertThrows(NexusConfigException.class,
                () -> ClosedNetworkSupport.resolve(defaults, httpsBase,
                        k -> NexusConfig.PROXY_URL_ENV.equals(k) ? "https://127.0.0.1:24790" : null));
        assertTrue(envProxyEx.getMessage().contains(NexusConfig.PROXY_URL_ENV),
                "expected WESTYX_PROXY_URL in message: " + envProxyEx.getMessage());

        // Empty default trust store: custom CA must still succeed (no RuntimeException from empty trustAnchors)
        try (TlsNexusServer server = TlsNexusServer.start(certs.validServerKeyStore(), false)) {
            KeyStore emptyKs = KeyStore.getInstance("PKCS12");
            emptyKs.load(null, null);
            X509ExtendedTrustManager emptyTm = loadExtendedTm(emptyKs);
            assertTrue(ClosedNetworkSupport.isEmptyTrustManager(emptyTm));
            assertEquals("sslBundle", assertThrows(NexusConfigException.class,
                    () -> ClosedNetworkSupport.buildSslContext(null, "sslBundle", emptyTm)).option());
            SSLContext ctx = ClosedNetworkSupport.buildSslContext(
                    emptyTm, loadExtendedTm(certs.caKeyStore()), "caCertFile");
            HttpClient http = HttpClient.newBuilder().sslContext(ctx).build();
            var resp = http.send(
                    java.net.http.HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + server.port() + "/v1/sync"))
                            .GET().build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            assertEquals(200, resp.statusCode());
        }
    }

    @Test
    void injectedHttpClientFailsClosedWhenProxyCaOrSslBundleActive() throws Exception {
        CertFixture certs = generateCerts(tempDir);
        URI httpsBase = URI.create("https://example.invalid");
        HttpClient custom = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        X509ExtendedTrustManager bundleTm = loadExtendedTm(certs.caKeyStore());

        // Allowed when proxy is explicitly false (even with proxyPort set)
        NexusConfig allowed = NexusConfig.builder()
                .baseUrl(httpsBase.toString())
                .apiKey("wxs_test")
                .closedNetwork(false)
                .proxyPort(25555)
                .httpClient(custom)
                .streamHttpClient(custom)
                .build();
        assertNull(ClosedNetworkSupport.resolve(allowed, httpsBase, k -> null).proxy());

        // Conflict when both sslBundle/additionalTrustManager and caCertFile are set
        NexusConfig caConflict = NexusConfig.builder()
                .baseUrl(httpsBase.toString())
                .apiKey("wxs_test")
                .caCertFile(certs.caPemPath().toString())
                .additionalTrustManager(bundleTm)
                .build();
        assertEquals("caCertFile", assertThrows(NexusConfigException.class,
                () -> ClosedNetworkSupport.resolve(caConflict, httpsBase, k -> null)).option());

        List<NexusConfig> activeConfigs = List.of(
                NexusConfig.builder().baseUrl(httpsBase.toString()).apiKey("wxs_test")
                        .closedNetwork(true).httpClient(custom).build(),
                NexusConfig.builder().baseUrl(httpsBase.toString()).apiKey("wxs_test")
                        .closedNetwork(true).streamHttpClient(custom).build(),
                NexusConfig.builder().baseUrl(httpsBase.toString()).apiKey("wxs_test")
                        .caCertFile(certs.caPemPath().toString()).httpClient(custom).build(),
                NexusConfig.builder().baseUrl(httpsBase.toString()).apiKey("wxs_test")
                        .caCertFile(certs.caPemPath().toString()).streamHttpClient(custom).build(),
                NexusConfig.builder().baseUrl(httpsBase.toString()).apiKey("wxs_test")
                        .additionalTrustManager(bundleTm).httpClient(custom).build(),
                NexusConfig.builder().baseUrl(httpsBase.toString()).apiKey("wxs_test")
                        .additionalTrustManager(bundleTm).streamHttpClient(custom).build()
        );
        for (NexusConfig cfg : activeConfigs) {
            NexusConfigException ex = assertThrows(NexusConfigException.class,
                    () -> ClosedNetworkSupport.resolve(cfg, httpsBase, k -> null));
            assertTrue("httpClient".equals(ex.option()) || "streamHttpClient".equals(ex.option()),
                    "unexpected option: " + ex.option());
        }
    }

    @Test
    void springAutoConfigSslBundleAndEnvPrecedence() throws Exception {
        CertFixture certs = generateCerts(tempDir);
        try (ConnectProxy proxy = ConnectProxy.start();
             TlsNexusServer server = TlsNexusServer.start(certs.validServerKeyStore(), false)) {

            SslBundle bundle = SslBundle.of(SslStoreBundle.of(null, null, certs.caKeyStore()));
            SslBundles registry = new DefaultSslBundleRegistry();
            ((DefaultSslBundleRegistry) registry).registerBundle("nexus-ca", bundle);

            // Works with nexus.ssl-bundle + WESTYX_* env properties via Spring Environment
            new ApplicationContextRunner()
                    .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                    .withBean(SslBundles.class, () -> registry)
                    .withPropertyValues(
                            "nexus.base-url=https://127.0.0.1:" + server.port(),
                            "nexus.api-key=wxs_test",
                            "nexus.stream=false",
                            "nexus.ssl-bundle=nexus-ca",
                            NexusConfig.CLOSED_NETWORK_ENV + "=true",
                            NexusConfig.PROXY_PORT_ENV + "=" + proxy.port()
                    )
                    .run(context -> {
                        assertNull(context.getStartupFailure(), "context failed: " + context.getStartupFailure());
                        NexusClient client = context.getBean(NexusClient.class);
                        assertEquals("from-tunnel", client.getConfig("tunnel.key").orElseThrow().asString());
                        NexusProperties props = context.getBean(NexusProperties.class);
                        assertEquals("nexus-ca", props.getSslBundle());
                    });
            assertFalse(proxy.connectTargets.isEmpty());

            // Conflict: nexus.ssl-bundle + nexus.ca-cert-file
            new ApplicationContextRunner()
                    .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                    .withBean(SslBundles.class, () -> registry)
                    .withPropertyValues(
                            "nexus.base-url=https://127.0.0.1:" + server.port(),
                            "nexus.api-key=wxs_test",
                            "nexus.stream=false",
                            "nexus.ssl-bundle=nexus-ca",
                            "nexus.ca-cert-file=" + certs.caPemPath()
                    )
                    .run(context -> {
                        assertNotNull(context.getStartupFailure());
                        assertTrue(failureChain(context.getStartupFailure()).contains("ssl-bundle"));
                    });

            // Conflict: nexus.ssl-bundle + WESTYX_CA_CERT in Spring Environment
            new ApplicationContextRunner()
                    .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                    .withBean(SslBundles.class, () -> registry)
                    .withPropertyValues(
                            "nexus.base-url=https://127.0.0.1:" + server.port(),
                            "nexus.api-key=wxs_test",
                            "nexus.stream=false",
                            "nexus.ssl-bundle=nexus-ca",
                            NexusConfig.CA_CERT_ENV + "=" + certs.caPemPath()
                    )
                    .run(context -> assertNotNull(context.getStartupFailure()));

            // Missing bundle fails closed
            new ApplicationContextRunner()
                    .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                    .withBean(SslBundles.class, () -> registry)
                    .withPropertyValues(
                            "nexus.base-url=https://127.0.0.1:" + server.port(),
                            "nexus.api-key=wxs_test",
                            "nexus.stream=false",
                            "nexus.ssl-bundle=does-not-exist"
                    )
                    .run(context -> {
                        assertNotNull(context.getStartupFailure());
                        assertTrue(failureChain(context.getStartupFailure()).contains("does-not-exist"));
                    });

            // Explicit nexus.closed-network=false overrides WESTYX_PROXY_URL in Spring Environment
            new ApplicationContextRunner()
                    .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                    .withBean(SslBundles.class, () -> registry)
                    .withPropertyValues(
                            "nexus.base-url=https://127.0.0.1:" + server.port(),
                            "nexus.api-key=wxs_test",
                            "nexus.stream=false",
                            "nexus.ssl-bundle=nexus-ca",
                            "nexus.closed-network=false",
                            NexusConfig.PROXY_URL_ENV + "=http://127.0.0.1:1"
                    )
                    .run(context -> assertNull(context.getStartupFailure(),
                            "explicit closed-network=false must bypass WESTYX_PROXY_URL"));

            // Blank Spring override masks OS/fallback WESTYX_CA_CERT and WESTYX_PROXY_URL
            try (TestEnvironment ignored = TestEnvironment.with(Map.of(
                    NexusConfig.CA_CERT_ENV, certs.caPemPath().toString(),
                    NexusConfig.PROXY_URL_ENV, "http://127.0.0.1:1"))) {
                new ApplicationContextRunner()
                        .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                        .withBean(SslBundles.class, () -> registry)
                        .withPropertyValues(
                                "nexus.base-url=https://127.0.0.1:" + server.port(),
                                "nexus.api-key=wxs_test",
                                "nexus.stream=false",
                                "nexus.ssl-bundle=nexus-ca",
                                NexusConfig.CA_CERT_ENV + "=   ",
                                NexusConfig.PROXY_URL_ENV + "="
                        )
                        .run(context -> assertNull(context.getStartupFailure(),
                                "blank Spring override must mask fallback WESTYX_CA_CERT / WESTYX_PROXY_URL: "
                                        + context.getStartupFailure()));
            }
        }
    }

    @Test
    void wifEntraAndMetadataClientsStayIsolatedFromNexusProxyAndCa() throws Exception {
        CertFixture certs = generateCerts(tempDir);
        try (TestEnvironment ignored = TestEnvironment.with(Map.of(
                NexusConfig.CLOSED_NETWORK_ENV, "true",
                NexusConfig.PROXY_URL_ENV, "http://127.0.0.1:24799",
                NexusConfig.CA_CERT_ENV, certs.caPemPath().toString()))) {
            HttpClient entra = WIFTokenSources.entraTokenClient();
            assertTrue(entra.proxy().isEmpty(), "Entra client must not inherit Nexus proxy selector");
            assertSame(SSLContext.getDefault(), entra.sslContext(),
                    "Entra client must keep default SSLContext");
            WIFTokenSources.shutdownHttpClient(entra);

            java.lang.reflect.Method metaFactory = WIFTokenSources.class.getDeclaredMethod("metadataClient");
            metaFactory.setAccessible(true);
            HttpClient metadata = (HttpClient) metaFactory.invoke(null);
            assertTrue(metadata.proxy().isPresent(), "metadataClient must explicitly set ProxySelector.of(null)");
            assertEquals(List.of(java.net.Proxy.NO_PROXY),
                    metadata.proxy().get().select(URI.create("http://169.254.169.254/latest/meta-data/")));
            assertSame(SSLContext.getDefault(), metadata.sslContext(),
                    "metadataClient must keep default SSLContext");
            WIFTokenSources.shutdownHttpClient(metadata);
        }
    }

    private static boolean hasHostnameMismatch(Throwable ex) {
        String chain = failureChain(ex);
        return chain.contains("No name matching")
                || chain.contains("No subject alternative")
                || chain.contains("DNS name")
                || chain.contains("IP address");
    }

    private static String failureChain(Throwable t) {
        StringBuilder sb = new StringBuilder();
        for (Throwable c = t; c != null; c = c.getCause()) {
            sb.append(c.getMessage()).append(" | ");
        }
        return sb.toString();
    }

    private static X509ExtendedTrustManager loadExtendedTm(KeyStore trustStore) throws Exception {
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);
        for (TrustManager tm : tmf.getTrustManagers()) {
            if (tm instanceof X509ExtendedTrustManager extended) {
                return extended;
            }
        }
        throw new IllegalStateException("no X509ExtendedTrustManager");
    }

    // ── Ephemeral PKI helper via keytool ─────────────────────────────────────

    private record CertFixture(
            KeyStore caKeyStore,
            Path caPemPath,
            KeyStore validServerKeyStore,
            KeyStore wrongHostServerKeyStore) { }

    private static CertFixture generateCerts(Path dir) throws Exception {
        Path caJks = dir.resolve("ca.p12");
        Path caPem = dir.resolve("ca.pem");
        runKeytool("-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048",
                "-dname", "CN=Westyx Test CA", "-validity", "2",
                "-ext", "BasicConstraints:critical=ca:true",
                "-ext", "KeyUsage:critical=keyCertSign,cRLSign",
                "-keystore", caJks.toString(), "-storetype", "PKCS12",
                "-storepass", STORE_PASS, "-keypass", STORE_PASS);
        runKeytool("-exportcert", "-rfc", "-alias", "ca",
                "-keystore", caJks.toString(), "-storepass", STORE_PASS,
                "-file", caPem.toString());

        KeyStore validServer = createSignedServerKeyStore(dir, caJks, "valid-server",
                "CN=127.0.0.1", "SAN=DNS:localhost,IP:127.0.0.1");
        KeyStore wrongServer = createSignedServerKeyStore(dir, caJks, "wrong-server",
                "CN=wrong.example.test", "SAN=DNS:wrong.example.test");

        KeyStore caTrustStore = KeyStore.getInstance("PKCS12");
        caTrustStore.load(null, null);
        try (InputStream in = Files.newInputStream(caPem)) {
            java.security.cert.Certificate caCert =
                    java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
            caTrustStore.setCertificateEntry("ca", caCert);
        }
        return new CertFixture(caTrustStore, caPem, validServer, wrongServer);
    }

    private static KeyStore createSignedServerKeyStore(
            Path dir, Path caJks, String name, String dname, String sanExt) throws Exception {
        Path ksPath = dir.resolve(name + ".p12");
        Path csrPath = dir.resolve(name + ".csr");
        Path certPath = dir.resolve(name + ".pem");
        Path caPem = dir.resolve("ca.pem");
        runKeytool("-genkeypair", "-alias", name, "-keyalg", "RSA", "-keysize", "2048",
                "-dname", dname, "-validity", "2",
                "-keystore", ksPath.toString(), "-storetype", "PKCS12",
                "-storepass", STORE_PASS, "-keypass", STORE_PASS);
        runKeytool("-certreq", "-alias", name,
                "-keystore", ksPath.toString(), "-storepass", STORE_PASS,
                "-file", csrPath.toString());
        runKeytool("-gencert", "-rfc", "-alias", "ca",
                "-keystore", caJks.toString(), "-storepass", STORE_PASS,
                "-infile", csrPath.toString(), "-outfile", certPath.toString(),
                "-validity", "2", "-ext", sanExt,
                "-ext", "ExtendedKeyUsage=serverAuth");
        runKeytool("-importcert", "-noprompt", "-alias", "ca",
                "-keystore", ksPath.toString(), "-storepass", STORE_PASS,
                "-file", caPem.toString());
        runKeytool("-importcert", "-noprompt", "-alias", name,
                "-keystore", ksPath.toString(), "-storepass", STORE_PASS,
                "-file", certPath.toString());
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(ksPath)) {
            ks.load(in, STORE_PASS.toCharArray());
        }
        return ks;
    }

    private static void runKeytool(String... args) throws Exception {
        Path javaHomeBin = Path.of(System.getProperty("java.home"), "bin", "keytool");
        String cmd = Files.isExecutable(javaHomeBin) ? javaHomeBin.toString() : "keytool";
        List<String> command = new ArrayList<>();
        command.add(cmd);
        command.addAll(List.of(args));
        Process proc = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exit = proc.waitFor();
        if (exit != 0) {
            throw new IllegalStateException("keytool failed (exit " + exit + "): " + output);
        }
    }

    // ── Local TLS Nexus server ───────────────────────────────────────────────

    private static final class TlsNexusServer implements AutoCloseable {
        private final HttpsServer server;
        private final ExecutorService executor = Executors.newCachedThreadPool();
        private final AtomicReference<OutputStream> sseOut = new AtomicReference<>();
        private final AtomicBoolean liveFlagState = new AtomicBoolean(false);
        final AtomicInteger syncHits = new AtomicInteger();
        final AtomicInteger streamHits = new AtomicInteger();
        final AtomicInteger tokenExchangeHits = new AtomicInteger();

        private TlsNexusServer(HttpsServer server) {
            this.server = server;
        }

        static TlsNexusServer start(KeyStore keyStore, boolean requireBearer) throws Exception {
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, STORE_PASS.toCharArray());
            SSLContext sslContext = SSLContext.getInstance("TLSv1.3");
            sslContext.init(kmf.getKeyManagers(), null, null);

            HttpsServer https = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            https.setHttpsConfigurator(new HttpsConfigurator(sslContext));
            TlsNexusServer instance = new TlsNexusServer(https);
            https.setExecutor(instance.executor);

            https.createContext("/v1/auth/token-exchange", ex -> {
                instance.tokenExchangeHits.incrementAndGet();
                ex.getRequestBody().readAllBytes();
                writeJson(ex, 200, "{\"session_token\":\"sess-tunnel\",\"expires_in\":3600,\"service_kind\":\"backend\"}");
            });

            https.createContext("/v1/sync", ex -> {
                if (requireBearer && !"Bearer sess-tunnel".equals(ex.getRequestHeaders().getFirst("Authorization"))) {
                    writeJson(ex, 401, "{\"error\":\"unauthorized\"}");
                    return;
                }
                instance.syncHits.incrementAndGet();
                String body = "{\"key_type\":\"" + (requireBearer ? "wif" : "sk") + "\","
                        + "\"service_kind\":\"backend\","
                        + "\"configs\":{\"tunnel.key\":{\"value\":\"from-tunnel\",\"source\":\"service\"}},"
                        + "\"secrets\":{},"
                        + "\"flags\":{\"live.flag\":{\"is_active\":" + instance.liveFlagState.get()
                        + ",\"source\":\"service\"}}}";
                ex.getResponseHeaders().set("ETag", "\"etag-" + instance.syncHits.get() + "\"");
                writeJson(ex, 200, body);
            });

            https.createContext("/v1/stream", ex -> {
                instance.streamHits.incrementAndGet();
                ex.getResponseHeaders().set("Content-Type", "text/event-stream");
                ex.getResponseHeaders().set("Cache-Control", "no-cache");
                ex.sendResponseHeaders(200, 0);
                OutputStream out = ex.getResponseBody();
                out.write(": keepalive\n\n".getBytes(StandardCharsets.UTF_8));
                out.flush();
                instance.sseOut.set(out);
            });

            https.start();
            return instance;
        }

        void publishFlagToggle(String key, boolean active) throws IOException {
            Awaitility.await().atMost(Duration.ofSeconds(5)).until(() -> sseOut.get() != null);
            liveFlagState.set(active);
            OutputStream out = sseOut.get();
            String event = "event: flag.toggled\ndata: {\"key\":\"" + key + "\",\"is_active\":" + active + "}\n\n";
            out.write(event.getBytes(StandardCharsets.UTF_8));
            out.flush();
        }

        int port() {
            return server.getAddress().getPort();
        }

        private static void writeJson(HttpExchange ex, int status, String json) throws IOException {
            byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(status, bytes.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(bytes);
            }
        }

        @Override
        public void close() {
            OutputStream out = sseOut.getAndSet(null);
            if (out != null) {
                try {
                    out.close();
                } catch (IOException ignored) {
                    // Best-effort shutdown.
                }
            }
            server.stop(0);
            executor.shutdownNow();
        }
    }

    // ── Local HTTP/1.1 CONNECT proxy ─────────────────────────────────────────

    private static final class ConnectProxy implements AutoCloseable {
        private final ServerSocket listener;
        private final ExecutorService executor = Executors.newCachedThreadPool();
        final List<String> connectTargets = new CopyOnWriteArrayList<>();

        private ConnectProxy(ServerSocket listener) {
            this.listener = listener;
        }

        static ConnectProxy start() throws IOException {
            ServerSocket ss = new ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1"));
            ConnectProxy proxy = new ConnectProxy(ss);
            proxy.executor.submit(proxy::acceptLoop);
            return proxy;
        }

        int port() {
            return listener.getLocalPort();
        }

        private void acceptLoop() {
            while (!listener.isClosed()) {
                try {
                    Socket client = listener.accept();
                    executor.submit(() -> handleClient(client));
                } catch (IOException ex) {
                    if (!listener.isClosed()) {
                        return;
                    }
                }
            }
        }

        private void handleClient(Socket client) {
            try (client) {
                InputStream in = client.getInputStream();
                OutputStream out = client.getOutputStream();
                String header = readHeader(in);
                if (header.isEmpty()) {
                    return;
                }
                String[] parts = header.split("\r\n")[0].split(" ");
                if (parts.length < 2 || !"CONNECT".equalsIgnoreCase(parts[0])) {
                    out.write("HTTP/1.1 405 Method Not Allowed\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    return;
                }
                String target = parts[1];
                connectTargets.add(target);
                int colon = target.lastIndexOf(':');
                String host = target.substring(0, colon);
                int targetPort = Integer.parseInt(target.substring(colon + 1));

                try (Socket upstream = new Socket(host, targetPort)) {
                    out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    Thread t1 = new Thread(() -> pipe(in, upstream));
                    t1.setDaemon(true);
                    t1.start();
                    pipe(upstream.getInputStream(), client);
                    t1.join(2000);
                }
            } catch (IOException | InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }

        private static String readHeader(InputStream in) throws IOException {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            int prev3 = 0, prev2 = 0, prev1 = 0, b;
            while ((b = in.read()) != -1) {
                buf.write(b);
                if (prev3 == '\r' && prev2 == '\n' && prev1 == '\r' && b == '\n') {
                    break;
                }
                prev3 = prev2;
                prev2 = prev1;
                prev1 = b;
            }
            return buf.toString(StandardCharsets.US_ASCII);
        }

        private static void pipe(InputStream in, Socket dst) {
            byte[] buf = new byte[8192];
            try {
                OutputStream out = dst.getOutputStream();
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    out.flush();
                }
                dst.shutdownOutput();
            } catch (IOException ignored) {
                // Tunnel closed.
            }
        }

        @Override
        public void close() throws IOException {
            listener.close();
            executor.shutdownNow();
        }
    }
}
