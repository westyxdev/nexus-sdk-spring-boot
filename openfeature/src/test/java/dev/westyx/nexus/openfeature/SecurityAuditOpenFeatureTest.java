package dev.westyx.nexus.openfeature;

import com.sun.net.httpserver.HttpServer;
import dev.openfeature.sdk.MutableContext;
import dev.openfeature.sdk.ProviderEvaluation;
import dev.openfeature.sdk.Reason;
import dev.openfeature.sdk.Value;
import dev.westyx.nexus.NexusClient;
import dev.westyx.nexus.NexusConfig;
import dev.westyx.nexus.NexusLogger;
import dev.westyx.nexus.json.JsonValue;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Regression tests for OpenFeature provider audit findings (#220). */
class SecurityAuditOpenFeatureTest {

    @Test
    void targetingMemoIsAttributeAwareAndBoundedO1Lru() {
        TargetingMemo memo = new TargetingMemo(Duration.ofSeconds(30), 2);
        AtomicInteger calls = new AtomicInteger();

        Map<String, Boolean> pro = memo.fetchOnce("u1", Map.of("plan", "pro"), () -> {
            calls.incrementAndGet();
            return Map.of("f", true);
        });
        Map<String, Boolean> free = memo.fetchOnce("u1", Map.of("plan", "free"), () -> {
            calls.incrementAndGet();
            return Map.of("f", false);
        });
        assertEquals(2, calls.get(), "different attributes must not collide or coalesce");
        assertTrue(pro.get("f"));
        assertFalse(free.get("f"));
        assertEquals(true, memo.get("u1", Map.of("plan", "pro"), "f").orElseThrow());
        assertEquals(false, memo.get("u1", Map.of("plan", "free"), "f").orElseThrow());

        // Inserting a 3rd entry evicts eldest in O(1) without exceeding maxKeys=2
        memo.fetchOnce("u2", Map.of(), () -> Map.of("f", true));
        assertEquals(2, memo.size());
    }

    @Test
    void toValuePreservesLargeWholeDecimalsAndGuardsScientificExponentDoS() {
        // 9007199254740993.0 has scale=1; stripTrailingZeros preserves exact decimal text instead of double rounding
        Value largeWhole = NexusProvider.toValue(JsonValue.of(new BigDecimal("9007199254740993.0")));
        assertTrue(largeWhole.isString());
        assertEquals("9007199254740993", largeWhole.asString());

        // Huge scientific exponent must not hang CPU/heap in toBigInteger()
        Value hugeSci = NexusProvider.toValue(JsonValue.of(new BigDecimal("1e10000000")));
        assertTrue(hugeSci.isString());
        assertEquals("1E+10000000", hugeSci.asString());
    }

    @Test
    void optionsRejectOverflowingDurations() {
        NexusProviderOptions.Builder badTtl = NexusProviderOptions.builder().targetingTtl(Duration.ofDays(100_000));
        assertThrows(IllegalArgumentException.class, badTtl::build);
        NexusProviderOptions.Builder badSup = NexusProviderOptions.builder().addonSuppression(Duration.ofDays(100_000));
        assertThrows(IllegalArgumentException.class, badSup::build);
    }

    @Test
    void snapshotChangeInvalidatesMemoAndThrowingLoggerIsContained() throws IOException {
        AtomicInteger abCalls = new AtomicInteger();
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/v1/sync", ex -> {
            byte[] b = "{\"synced_at\":\"2026-11-27T00:00:00Z\",\"key_type\":\"sk\",\"flags\":{\"f\":{\"is_active\":false,\"source\":\"s\"}}}"
                    .getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        srv.createContext("/v1/flags/evaluate-ab", ex -> {
            int n = abCalls.incrementAndGet();
            byte[] b = ("{\"results\":{\"f\":" + (n == 1) + "}}").getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        srv.start();
        try (NexusClient client = NexusClient.create(NexusConfig.builder()
                .baseUrl("http://127.0.0.1:" + srv.getAddress().getPort())
                .apiKey("wxs_test").build())) {
            NexusLogger throwingLogger = new NexusLogger() {
                @Override public void debug(String message) { throw new RuntimeException("boom"); }
                @Override public void info(String message) { throw new RuntimeException("boom"); }
                @Override public void warn(String message) { throw new RuntimeException("boom"); }
                @Override public void error(String message, Throwable cause) { throw new RuntimeException("boom"); }
            };
            NexusProvider provider = new NexusProvider(client, NexusProviderOptions.builder()
                    .logger(throwingLogger).build());
            try {
                MutableContext ctx = new MutableContext("user-1");
                ctx.add("nonString", 123); // triggers throwingLogger.debug()

                ProviderEvaluation<Boolean> first = provider.getBooleanEvaluation("f", false, ctx);
                assertTrue(first.getValue());
                assertEquals(Reason.TARGETING_MATCH.toString(), first.getReason());

                // Second call hits memo
                ProviderEvaluation<Boolean> cached = provider.getBooleanEvaluation("f", false, ctx);
                assertEquals(Reason.CACHED.toString(), cached.getReason());
                assertEquals(1, abCalls.get());

                // Sync invalidates memo
                client.sync();
                ProviderEvaluation<Boolean> afterSync = provider.getBooleanEvaluation("f", true, ctx);
                assertFalse(afterSync.getValue());
                assertEquals(2, abCalls.get());
            } finally {
                provider.shutdown();
            }
        } finally {
            srv.stop(0);
        }
    }
}
