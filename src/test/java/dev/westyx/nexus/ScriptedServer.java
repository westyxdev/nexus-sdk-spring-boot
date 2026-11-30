package dev.westyx.nexus;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntFunction;

/** An in-process Nexus whose reply per path the test scripts, counting the requests it gets. */
final class ScriptedServer implements AutoCloseable {

    static final String DISABLED = "{\"error\":\"environment_disabled\"}";
    static final String LOCKED = "{\"error\":\"service_locked\"}";
    static final String SYNC_BODY = """
            {"synced_at":"2026-11-12T08:00:00Z","key_type":"sk","service_kind":"backend",
             "configs":{"greeting":{"value":"hi","source":"service"}},
             "secrets":{"DB_PASSWORD":{"value":"s3cret","version":1,"type":"text","source":"service"}},
             "flags":{"new.checkout":{"is_active":true,"source":"service"}}}
            """;

    /**
     * One reply. {@code lines} are written as an SSE body; {@code holdOpen} keeps the
     * connection open that long after them, with a {@code : ka} line every {@code keepalive}
     * when that is set.
     */
    record Reply(int status, String body, List<String> lines, Duration holdOpen, Duration keepalive) {
        static Reply of(int status, String body) {
            return new Reply(status, body, null, Duration.ZERO, null);
        }

        static Reply stream(List<String> lines, Duration holdOpen, Duration keepalive) {
            return new Reply(200, null, lines, holdOpen, keepalive);
        }
    }

    private final HttpServer server;
    // Counted down on close, so a held connection ends with the server.
    private final CountDownLatch closed = new CountDownLatch(1);
    private final Map<String, IntFunction<Reply>> replies = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> counts = new ConcurrentHashMap<>();
    final Map<String, String> lastHeaders = new ConcurrentHashMap<>();

    ScriptedServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "scripted-server");
            t.setDaemon(true);
            return t;
        }));
        reply("/v1/sync", Reply.of(200, SYNC_BODY));
        reply("/v1/stream", Reply.of(503, ""));
        server.createContext("/", this::handle);
        server.start();
    }

    String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    void reply(String path, Reply reply) {
        replies.put(path, n -> reply);
    }

    /** A reply chosen by the 1-based number of the request to the path. */
    void reply(String path, IntFunction<Reply> byRequestNumber) {
        replies.put(path, byRequestNumber);
    }

    int count(String path) {
        AtomicInteger c = counts.get(path);
        return c == null ? 0 : c.get();
    }

    private void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        if (path.startsWith("/v1/secrets")) path = "/v1/secrets";
        int n = counts.computeIfAbsent(path, k -> new AtomicInteger()).incrementAndGet();
        String auth = exchange.getRequestHeaders().getFirst("Authorization");
        String key = exchange.getRequestHeaders().getFirst("X-Nexus-API-Key");
        lastHeaders.put(path, auth != null ? "bearer:" + auth.substring("Bearer ".length()) : "key:" + key);
        exchange.getRequestBody().readAllBytes();
        IntFunction<Reply> script = replies.getOrDefault(path, i -> Reply.of(404, ""));
        Reply reply = script.apply(n);
        try (exchange) {
            if (reply.lines() == null) {
                byte[] body = reply.body().getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(reply.status(), body.length == 0 ? -1 : body.length);
                if (body.length > 0) exchange.getResponseBody().write(body);
                return;
            }
            exchange.getResponseHeaders().add("Content-Type", "text/event-stream");
            exchange.sendResponseHeaders(200, 0);
            OutputStream out = exchange.getResponseBody();
            for (String line : reply.lines()) {
                out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            }
            out.flush();
            hold(out, reply);
        }
    }

    private void hold(OutputStream out, Reply reply) throws IOException {
        long until = System.nanoTime() + reply.holdOpen().toNanos();
        while (System.nanoTime() < until) {
            long step = reply.keepalive() == null ? 50 : reply.keepalive().toMillis();
            try {
                if (closed.await(step, TimeUnit.MILLISECONDS)) return;
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                return;
            }
            if (reply.keepalive() != null) {
                out.write(": ka\n".getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        }
    }

    @Override
    public void close() {
        closed.countDown();
        server.stop(0);
    }
}
