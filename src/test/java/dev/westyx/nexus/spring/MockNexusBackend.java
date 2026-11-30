package dev.westyx.nexus.spring;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/**
 * A minimal in-process stand-in for the Nexus backend.
 *
 * <p>The client performs a blocking initial sync while the application context
 * starts, so any test that boots the auto-configuration needs something
 * answering {@code /v1/sync}. Shared rather than copied per test class.
 */
final class MockNexusBackend implements AutoCloseable {

    static final String SYNC_BODY = """
            {
              "key_type": "sk",
              "service_kind": "backend",
              "configs": {"database.url": {"value": "postgres://localhost", "source": "service"}},
              "secrets": {},
              "flags": {"new.checkout": {"is_active": true, "source": "service"}}
            }
            """;

    private final HttpServer server;

    private MockNexusBackend(HttpServer server) {
        this.server = server;
    }

    static MockNexusBackend start() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/sync", exchange -> {
            byte[] body = SYNC_BODY.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        // Tests never exercise the stream; refuse it so no thread lingers.
        server.createContext("/v1/stream", exchange -> {
            exchange.sendResponseHeaders(503, -1);
            exchange.close();
        });
        server.start();
        return new MockNexusBackend(server);
    }

    String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    /** Property values that point the auto-configuration at this backend. */
    String[] properties() {
        return new String[] {
                "nexus.base-url=" + baseUrl(),
                "nexus.api-key=wxs_test",
                "nexus.stream=false"
        };
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
