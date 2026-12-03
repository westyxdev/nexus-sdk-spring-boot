package dev.westyx.nexus;

import dev.westyx.nexus.ScriptedServer.Reply;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** How the stream recovers: refusals, the failure count, the backoff and the idle deadline. */
class StreamRecoveryTest {

    static class Recorder implements NexusStreamObserver {
        final List<String> fallbacks = new CopyOnWriteArrayList<>();
        final List<Integer> attempts = new CopyOnWriteArrayList<>();
        final List<Throwable> disconnects = new CopyOnWriteArrayList<>();
        final List<Boolean> connectedAtDisconnect = new CopyOnWriteArrayList<>();
        final AtomicInteger connections = new AtomicInteger();
        volatile NexusClient client;

        @Override public void onConnected() { connections.incrementAndGet(); }
        @Override public void onFallback(String reason) { fallbacks.add(reason); }
        @Override public void onReconnectAttempt(int attempt) { attempts.add(attempt); }

        @Override
        public void onDisconnected(Throwable cause) {
            disconnects.add(cause);
            NexusClient c = client;
            if (c != null) connectedAtDisconnect.add(c.isStreamConnected());
        }
    }

    private static void await(BooleanSupplier condition, Duration timeout) {
        Awaitility.await().atMost(timeout).until(condition::getAsBoolean);
    }

    private static NexusClient client(ScriptedServer srv, Recorder rec, Duration idle) {
        NexusClient c = NexusClient.create(NexusConfig.builder()
                .baseUrl(srv.url()).apiKey("wxs_test").observer(rec).streamIdleTimeout(idle).build());
        rec.client = c;
        return c;
    }

    @Test
    void aSwitchedOffEnvironmentMovesToTheCooldownWithoutAStrike() throws Exception {
        Recorder rec = new Recorder();
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/stream", Reply.of(403, ScriptedServer.DISABLED));
            try (NexusClient c = client(srv, rec, null)) {
                c.connectStream();
                await(() -> !rec.fallbacks.isEmpty(), Duration.ofSeconds(5));
                assertEquals(List.of(NexusStreamObserver.FALLBACK_REASON_ENVIRONMENT_DISABLED), rec.fallbacks);
                assertTrue(rec.attempts.isEmpty(), rec.attempts.toString());
            }
        }
    }

    @Test
    void anyOther403IsATransportFailure() throws Exception {
        Recorder rec = new Recorder();
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/stream", Reply.of(403, "{\"error\":\"forbidden\"}"));
            try (NexusClient c = client(srv, rec, null)) {
                c.connectStream();
                await(() -> !rec.attempts.isEmpty(), Duration.ofSeconds(5));
                assertEquals(1, rec.attempts.get(0));
                assertTrue(rec.fallbacks.isEmpty());
            }
        }
    }

    @Test
    void flappingConnectionsEscalateIntoBackoffAndCooldownFallback() throws Exception {
        Recorder rec = new Recorder();
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/stream", Reply.stream(List.of(": hi", ""), Duration.ZERO, null));
            try (NexusClient c = client(srv, rec, null)) {
                c.connectStream();
                await(() -> !rec.fallbacks.isEmpty(), Duration.ofSeconds(15));
                assertEquals(List.of(NexusStreamObserver.FALLBACK_REASON_MAX_ERRORS), rec.fallbacks);
                assertEquals(List.of(1, 2), rec.attempts);
                assertFalse(rec.connectedAtDisconnect.contains(true), "connected was still reported after the stream ended");
            }
        }
    }

    @Test
    void terminal401404410StopStreamReconnects() throws Exception {
        for (int status : new int[] {401, 404, 410}) {
            Recorder rec = new Recorder();
            try (ScriptedServer srv = new ScriptedServer()) {
                srv.reply("/v1/stream", Reply.of(status, "{\"error\":\"tenant_deleted\"}"));
                try (NexusClient c = client(srv, rec, null)) {
                    c.connectStream();
                    await(() -> !rec.disconnects.isEmpty(), Duration.ofSeconds(5));
                    Awaitility.await().during(Duration.ofMillis(300)).atMost(Duration.ofSeconds(2))
                            .until(() -> srv.count("/v1/stream") == 1);
                    assertTrue(rec.attempts.isEmpty(), "status " + status + " must not retry");
                }
            }
        }
    }

    @Test
    void theAttemptAfterTheCooldownStartsTheBackoffAtOneSecond() throws IOException {
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient c = client(srv, new Recorder(), null)) {
            Exception drop = new IOException("dropped");
            long first = c.transportErrorDelay(drop);
            assertTrue(first >= 800L && first <= 1_200L, "expected jittered ~1s, got " + first);
            long second = c.transportErrorDelay(drop);
            assertTrue(second >= 1_600L && second <= 2_400L, "expected jittered ~2s, got " + second);
            assertEquals(5 * 60_000L, c.transportErrorDelay(drop));
            long afterCooldown = c.transportErrorDelay(drop);
            assertTrue(afterCooldown >= 800L && afterCooldown <= 1_200L, "expected jittered ~1s, got " + afterCooldown);
        }
    }

    @Test
    void aSilentConnectionIsDroppedAtTheIdleDeadline() throws Exception {
        Recorder rec = new Recorder();
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/stream", Reply.stream(List.of(": hi", ""), Duration.ofSeconds(30), null));
            try (NexusClient c = client(srv, rec, Duration.ofMillis(300))) {
                c.connectStream();
                await(() -> !rec.disconnects.isEmpty(), Duration.ofSeconds(5));
                assertTrue(String.valueOf(rec.disconnects.get(0).getMessage()).contains("idle"),
                        String.valueOf(rec.disconnects.get(0)));
                await(() -> rec.connections.get() >= 2, Duration.ofSeconds(5));
            }
        }
    }

    @Test
    void keepalivesKeepTheConnectionOpen() throws Exception {
        Recorder rec = new Recorder();
        try (ScriptedServer srv = new ScriptedServer()) {
            // Keepalives every 100 ms against a 600 ms deadline, observed for 1.5 s.
            srv.reply("/v1/stream", Reply.stream(List.of(": hi", ""), Duration.ofSeconds(30), Duration.ofMillis(100)));
            try (NexusClient c = client(srv, rec, Duration.ofMillis(600))) {
                c.connectStream();
                await(() -> rec.connections.get() == 1, Duration.ofSeconds(5));
                Awaitility.await().during(Duration.ofMillis(1_500)).atMost(Duration.ofSeconds(3))
                        .until(rec.disconnects::isEmpty);
                assertTrue(c.isStreamConnected());
            }
        }
    }

    @Test
    void disconnectEndsAReadBlockedOnASilentConnection() throws Exception {
        Recorder rec = new Recorder();
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/stream", Reply.stream(List.of(": hi", ""), Duration.ofSeconds(30), null));
            try (NexusClient c = client(srv, rec, null)) {
                c.connectStream();
                await(() -> rec.connections.get() == 1, Duration.ofSeconds(5));
                c.disconnectStream();
                await(() -> Thread.getAllStackTraces().keySet().stream()
                        .noneMatch(t -> t.getName().equals("nexus-sse") && t.isAlive()), Duration.ofSeconds(3));
            }
        }
    }

    @Test
    void externalInterruptClearsStreamConnected() throws Exception {
        java.util.concurrent.CountDownLatch connected = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch interrupted = new java.util.concurrent.CountDownLatch(1);
        Recorder rec = new Recorder() {
            @Override
            public void onConnected() {
                super.onConnected();
                if (connections.get() == 1) {
                    connected.countDown();
                    try {
                        interrupted.await(5, java.util.concurrent.TimeUnit.SECONDS);
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        };
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/stream", Reply.stream(List.of(": hi", ""), Duration.ofSeconds(30), null));
            try (NexusClient c = client(srv, rec, null)) {
                c.connectStream();
                assertTrue(connected.await(5, java.util.concurrent.TimeUnit.SECONDS));
                assertTrue(c.isStreamConnected());
                Thread sseThread = c.streamThreadForTest();
                org.junit.jupiter.api.Assertions.assertNotNull(sseThread);
                sseThread.interrupt();
                interrupted.countDown();
                await(() -> !sseThread.isAlive(), Duration.ofSeconds(3));
                assertFalse(c.isStreamConnected());
                assertEquals(1, rec.disconnects.size());

                c.connectStream();
                await(() -> rec.connections.get() >= 2 && c.isStreamConnected(), Duration.ofSeconds(5));
            }
        }
    }

    @Test
    void aZeroIdleTimeoutIsRefused() throws IOException {
        try (ScriptedServer srv = new ScriptedServer()) {
            NexusConfig config = NexusConfig.builder().baseUrl(srv.url()).apiKey("wxs_test")
                    .streamIdleTimeout(Duration.ZERO).build();
            NexusConfigException ex = org.junit.jupiter.api.Assertions.assertThrows(
                    NexusConfigException.class, () -> NexusClient.create(config));
            assertEquals("streamIdleTimeout", ex.option());
        }
    }
}
