package dev.westyx.nexus;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The developer credential driven through the public client factory.
 *
 * <p>No new seam was needed: the credentials path is derived from
 * {@code $XDG_CONFIG_HOME}, and {@code WIFTokenSources.envLookup} - the
 * environment seam the SDK already had - reaches it. That also exercises the
 * path resolution rather than bypassing it.
 */
class WIFDeveloperEndToEndTest {

    private HttpServer server;
    private String baseUrl;
    private final AtomicInteger tokenExchangeCalls = new AtomicInteger();
    private final AtomicReference<String> lastAuthorization = new AtomicReference<>("");

    private static final String SYNC_BODY = """
            {"key_type":"sk","service_kind":"backend",
             "configs":{"database.url":{"value":"postgres://localhost","source":"service"}},
             "secrets":{},"flags":{}}
            """;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/sync", exchange -> {
            lastAuthorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] body = SYNC_BODY.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.createContext("/v1/auth/token-exchange", exchange -> {
            tokenExchangeCalls.incrementAndGet();
            exchange.sendResponseHeaders(500, -1);
            exchange.close();
        });
        server.createContext("/v1/stream", exchange -> {
            exchange.sendResponseHeaders(503, -1);
            exchange.close();
        });
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    private Path writeCredentials(Path configHome, String token, String expiresAt) throws IOException {
        Path dir = configHome.resolve("westyx");
        Files.createDirectories(dir);
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        }
        Path path = dir.resolve(WIFDeveloperSource.CREDENTIALS_FILE);
        Files.writeString(path, """
                {
                  "version": 1,
                  "credentials": [
                    {
                      "service_id": "c3d4e5f6-a7b8-9012-cdef-123456789012",
                      "service_name": "my-backend-api-1",
                      "endpoint": "%s",
                      "token": "%s",
                      "expires_at": "%s",
                      "environments": ["develop"]
                    }
                  ]
                }
                """.formatted(baseUrl, token, expiresAt), StandardCharsets.UTF_8);
        if (path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        }
        return path;
    }

    private void withConfigHome(Path configHome, Runnable body) {
        Function<String, String> previous = WIFTokenSources.envLookup;
        // A closed environment: the developer variable is explicitly absent, so a
        // real one on the machine running the suite cannot change the outcome.
        WIFTokenSources.envLookup = name -> switch (name) {
            case "XDG_CONFIG_HOME" -> configHome.toString();
            case "WESTYX_DEV_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE",
                 "AZURE_FEDERATED_TOKEN_FILE" -> null;
            default -> previous.apply(name);
        };
        try {
            body.run();
        } finally {
            WIFTokenSources.envLookup = previous;
        }
    }

    /** The assertion the round exists for: a session, not an exchange. */
    @Test
    void theDeveloperCredentialBecomesTheBearerAndNothingIsExchanged(@TempDir Path configHome)
            throws IOException {
        writeCredentials(configHome, "the-dev-session-token", "2099-01-01T00:00:00Z");
        withConfigHome(configHome, () -> {
            try (NexusClient client = NexusClient.create(NexusConfig.builder()
                    .baseUrl(baseUrl)
                    .wif(WIFConfig.developer().build())
                    .build())) {
                assertTrue(client.getConfig("database.url").isPresent(), "the sync must have succeeded under the developer bearer");
            }
            assertEquals("Bearer the-dev-session-token", lastAuthorization.get());
            assertEquals(0, tokenExchangeCalls.get(),
                    "the developer credential is already a session - nothing is exchanged");
        });
    }

    /** An endpoint from WESTYX_SERVICE_ENDPOINT selects the same credential as the builder's baseUrl. */
    @Test
    void anEndpointFromTheEnvironmentFindsTheSameCredential(@TempDir Path configHome) throws IOException {
        writeCredentials(configHome, "env-endpoint-token", "2099-01-01T00:00:00Z");
        Function<String, String> previous = WIFTokenSources.envLookup;
        WIFTokenSources.envLookup = name -> switch (name) {
            case "XDG_CONFIG_HOME" -> configHome.toString();
            case NexusConfig.SERVICE_ENDPOINT_ENV -> " " + baseUrl + "/ ";
            case "WESTYX_DEV_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AZURE_FEDERATED_TOKEN_FILE" -> null;
            default -> previous.apply(name);
        };
        try (NexusClient client = NexusClient.create(NexusConfig.builder()
                .wif(WIFConfig.developer().build())
                .build())) {
            assertTrue(client.getConfig("database.url").isPresent());
        } finally {
            WIFTokenSources.envLookup = previous;
        }
        assertEquals("Bearer env-endpoint-token", lastAuthorization.get());
    }

    /** A renewed file is picked up on the next refresh, without a restart. */
    @Test
    void aRenewedCredentialIsPickedUpOnTheNextRefresh(@TempDir Path configHome) throws IOException {
        writeCredentials(configHome, "first-token", "2099-01-01T00:00:00Z");
        withConfigHome(configHome, () -> {
            try (NexusClient client = NexusClient.create(NexusConfig.builder()
                    .baseUrl(baseUrl)
                    .wif(WIFConfig.developer().build())
                    .build())) {
                assertEquals("Bearer first-token", lastAuthorization.get());
                try {
                    writeCredentials(configHome, "second-token", "2099-01-01T00:00:00Z");
                } catch (IOException ex) {
                    throw new IllegalStateException(ex);
                }
                client.refreshSession();
                client.sync();
                assertEquals("Bearer second-token", lastAuthorization.get());
            }
            assertEquals(0, tokenExchangeCalls.get());
        });
    }

    /** auto must never let a laptop credential outrank the workload's own identity. */
    @Test
    void autoDetectFindsTheDeveloperCredentialLast(@TempDir Path configHome) throws IOException {
        writeCredentials(configHome, "auto-token", "2099-01-01T00:00:00Z");
        withConfigHome(configHome, () -> {
            try (NexusClient client = NexusClient.create(NexusConfig.builder()
                    .baseUrl(baseUrl)
                    .wif(WIFConfig.auto().build())
                    .build())) {
                assertEquals("Bearer auto-token", lastAuthorization.get());
            }
            assertEquals(0, tokenExchangeCalls.get());
        });
    }

    @Test
    void anIrsaTokenFileOutranksTheDeveloperCredential(@TempDir Path configHome) throws IOException {
        writeCredentials(configHome, "auto-token", "2099-01-01T00:00:00Z");
        Path irsa = configHome.resolve("irsa-token");
        Files.writeString(irsa, "aws-oidc-token");
        Function<String, String> previous = WIFTokenSources.envLookup;
        WIFTokenSources.envLookup = name -> switch (name) {
            case "XDG_CONFIG_HOME" -> configHome.toString();
            case "AWS_WEB_IDENTITY_TOKEN_FILE" -> irsa.toString();
            case "WESTYX_DEV_TOKEN", "AZURE_FEDERATED_TOKEN_FILE" -> null;
            default -> previous.apply(name);
        };
        try {
            // The exchange endpoint answers 500, so reaching it at all is the
            // signal: AWS won, and the developer credential was not selected.
            NexusConfig config = NexusConfig.builder()
                    .baseUrl(baseUrl)
                    .wif(WIFConfig.auto().build())
                    .build();
            NexusInitException ex = org.junit.jupiter.api.Assertions.assertThrows(
                    NexusInitException.class,
                    () -> NexusClient.create(config));
            assertTrue(ex.getCause() instanceof NexusWIFTokenExchangeFailedException,
                    "expected an exchange attempt, got: " + ex.getCause());
            assertEquals(1, tokenExchangeCalls.get());
        } finally {
            WIFTokenSources.envLookup = previous;
        }
    }
}
