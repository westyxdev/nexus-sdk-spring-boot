package dev.westyx.nexus.openfeature;

import com.sun.net.httpserver.HttpServer;
import dev.openfeature.sdk.ErrorCode;
import dev.openfeature.sdk.MutableContext;
import dev.openfeature.sdk.ProviderEvaluation;
import dev.openfeature.sdk.Reason;
import dev.openfeature.sdk.Value;
import dev.westyx.nexus.NexusClient;
import dev.westyx.nexus.NexusConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Per-user targeting in {@link NexusProvider}.
 *
 * <p>Every reason in the contract is pinned here, because the reason is what a
 * consumer switches on: TARGETING_MATCH after a call, CACHED from the memo,
 * STATIC without an identity or when the add-on is absent, STALE on a transport
 * failure, and DEFAULT + FLAG_NOT_FOUND for a key the snapshot does not have.
 */
class TargetingTest {

    private HttpServer server;
    private NexusClient client;

    /** Bodies the fake evaluate-ab endpoint returns, and what it recorded. */
    private final AtomicInteger abStatus = new AtomicInteger(200);
    private final AtomicReference<String> abBody = new AtomicReference<>("{\"results\":{}}");
    private final List<String> abRequests = new CopyOnWriteArrayList<>();
    private final AtomicReference<CountDownLatch> abGate = new AtomicReference<>();

    private static final String FLAGS = """
            "beta": {"is_active": false, "source": "service"},
            "gamma": {"is_active": true, "source": "service"}
            """;

    private String syncBody(String flags) {
        return """
                {
                  "synced_at": "2024-01-01T00:00:00Z",
                  "key_type": "sk",
                  "service_kind": "backend",
                  "configs": {},
                  "secrets": {},
                  "flags": { %s }
                }
                """.formatted(flags);
    }

    private void start(String flags) throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        byte[] sync = syncBody(flags).getBytes(StandardCharsets.UTF_8);
        server.createContext("/v1/sync", exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, sync.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(sync);
            }
        });
        server.createContext("/v1/flags/evaluate-ab", exchange -> {
            abRequests.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            CountDownLatch gate = abGate.get();
            if (gate != null) {
                try {
                    gate.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
            byte[] out = abBody.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(abStatus.get(), out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        // More than one thread, so the coalescing test can actually overlap.
        server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(8));
        server.start();

        client = NexusClient.create(NexusConfig.builder()
                .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                .apiKey("wxs_test")
                .build());
    }

    @BeforeEach
    void setUp() throws Exception {
        start(FLAGS);
    }

    @AfterEach
    void tearDown() {
        if (client != null) client.close();
        if (server != null) server.stop(0);
    }

    private static MutableContext ctx(String targetingKey) {
        return new MutableContext(targetingKey);
    }

    // ── The call, and what it reports ─────────────────────────────────────────

    @Test
    void targetedEvaluation_callsTheEndpointAndReportsTargetingMatch() {
        abBody.set("{\"results\":{\"beta\":true,\"gamma\":true},\"missing\":[]}");
        NexusProvider provider = new NexusProvider(client);

        ProviderEvaluation<Boolean> result = provider.getBooleanEvaluation(
                "beta", false, ctx("user-1").add("plan", "pro"));

        assertEquals(true, result.getValue());
        assertEquals(Reason.TARGETING_MATCH.toString(), result.getReason());
        assertEquals("true", result.getVariant());
        assertNull(result.getErrorCode());

        assertEquals(1, abRequests.size());
        String body = abRequests.get(0);
        assertTrue(body.contains("\"user_id\":\"user-1\""), body);
        assertTrue(body.contains("\"plan\":\"pro\""), body);
    }

    @Test
    void noTargetingKey_meansTheSnapshotAndNoCall() {
        NexusProvider provider = new NexusProvider(client);

        ProviderEvaluation<Boolean> result = provider.getBooleanEvaluation("gamma", false, new MutableContext());

        assertEquals(true, result.getValue());
        assertEquals(Reason.STATIC.toString(), result.getReason());
        assertEquals(0, abRequests.size());
    }

    @Test
    void aNullContext_meansTheSnapshot() {
        NexusProvider provider = new NexusProvider(client);

        ProviderEvaluation<Boolean> result = provider.getBooleanEvaluation("gamma", false, null);

        assertEquals(true, result.getValue());
        assertEquals(Reason.STATIC.toString(), result.getReason());
        assertEquals(0, abRequests.size());
    }

    @Test
    void aKeyAbsentFromTheSnapshot_isNeverSent() {
        NexusProvider provider = new NexusProvider(client);

        ProviderEvaluation<Boolean> result = provider.getBooleanEvaluation("no-such-flag", true, ctx("user-1"));

        // Sending it would come back false - the endpoint answers false for a key it
        // does not know - and that would override the caller's true default while
        // claiming a successful targeted evaluation.
        assertEquals(true, result.getValue());
        assertEquals(Reason.DEFAULT.toString(), result.getReason());
        assertEquals(ErrorCode.FLAG_NOT_FOUND, result.getErrorCode());
        assertEquals(0, abRequests.size());
    }

    @Test
    void oneRequestServesEveryKnownFlag_andTheRestAreMemoised() {
        abBody.set("{\"results\":{\"beta\":true,\"gamma\":false},\"missing\":[]}");
        NexusProvider provider = new NexusProvider(client);

        ProviderEvaluation<Boolean> first = provider.getBooleanEvaluation("beta", false, ctx("user-1"));
        ProviderEvaluation<Boolean> second = provider.getBooleanEvaluation("gamma", true, ctx("user-1"));

        assertEquals(Reason.TARGETING_MATCH.toString(), first.getReason());
        // A memoised false is still a memoised answer, not a miss.
        assertEquals(false, second.getValue());
        assertEquals(Reason.CACHED.toString(), second.getReason());
        assertEquals(1, abRequests.size());
        assertTrue(abRequests.get(0).contains("beta"), abRequests.get(0));
        assertTrue(abRequests.get(0).contains("gamma"), abRequests.get(0));
    }

    @Test
    void twoIdentities_doNotShareAMemoEntry() {
        abBody.set("{\"results\":{\"beta\":true,\"gamma\":true},\"missing\":[]}");
        NexusProvider provider = new NexusProvider(client);

        provider.getBooleanEvaluation("beta", false, ctx("user-1"));
        provider.getBooleanEvaluation("beta", false, ctx("user-2"));

        assertEquals(2, abRequests.size());
        assertTrue(abRequests.get(1).contains("user-2"), abRequests.get(1));
    }

    @Test
    void theMemoExpires() {
        abBody.set("{\"results\":{\"beta\":true,\"gamma\":true},\"missing\":[]}");
        NexusProvider provider = new NexusProvider(client, NexusProviderOptions.builder()
                .targetingTtl(Duration.ofMillis(50))
                .build());

        provider.getBooleanEvaluation("beta", false, ctx("user-1"));
        // Once the 50 ms TTL lapses, the next evaluation re-fetches instead of
        // serving the memo, so the request count reaches two.
        await().atMost(2, TimeUnit.SECONDS).untilAsserted(() -> {
            provider.getBooleanEvaluation("beta", false, ctx("user-1"));
            assertEquals(2, abRequests.size());
        });
    }

    @Test
    void aFlagSetOverTheCap_isChunked() throws Exception {
        tearDown();
        abRequests.clear();
        List<String> entries = new ArrayList<>();
        for (int i = 0; i < 450; i++) {
            entries.add("\"flag_%03d\": {\"is_active\": false, \"source\": \"service\"}".formatted(i));
        }
        start(String.join(",\n", entries));
        abBody.set("{\"results\":{},\"missing\":[]}");
        NexusProvider provider = new NexusProvider(client);

        provider.getBooleanEvaluation("flag_000", false, ctx("user-1"));

        // 450 keys against the endpoint's 200-key limit: 200 + 200 + 50.
        assertEquals(3, abRequests.size());
        assertEquals(List.of(200, 200, 50), abRequests.stream().map(TargetingTest::countKeys).toList());
    }

    private static int countKeys(String body) {
        String keys = body.substring(body.indexOf('['), body.indexOf(']'));
        return keys.split("\",\"").length;
    }

    // ── Failure modes ─────────────────────────────────────────────────────────

    @Test
    void aTransportFailure_servesTheSnapshotAsStaleWithoutAnError() {
        abStatus.set(500);
        NexusProvider provider = new NexusProvider(client);

        ProviderEvaluation<Boolean> result = provider.getBooleanEvaluation("gamma", false, ctx("user-1"));

        // The specification makes an error resolution return the caller's default,
        // which would report false for a flag that is genuinely on.
        assertEquals(true, result.getValue());
        assertEquals("STALE", result.getReason());
        assertNull(result.getErrorCode());
        assertNull(result.getErrorMessage());
    }

    @Test
    void theAddonRejection_reportsStaticAndStopsCallingForTheWindow() {
        abStatus.set(403);
        abBody.set("{\"error\":\"ab_testing add-on not active\"}");
        NexusProvider provider = new NexusProvider(client);

        ProviderEvaluation<Boolean> first = provider.getBooleanEvaluation("gamma", false, ctx("user-1"));
        ProviderEvaluation<Boolean> second = provider.getBooleanEvaluation("gamma", false, ctx("user-1"));

        // For a project without the add-on the snapshot is authoritative, so this is
        // a normal static resolution rather than a degraded one.
        assertEquals(true, first.getValue());
        assertEquals(Reason.STATIC.toString(), first.getReason());
        assertEquals(Reason.STATIC.toString(), second.getReason());
        assertEquals(1, abRequests.size(), "the second evaluation must be suppressed");
    }

    @Test
    void aSwitchedOffEnvironment_servesTheSnapshotAsStaleAndStopsCallingForTheWindow() {
        abStatus.set(403);
        abBody.set("{\"error\":\"environment_disabled\"}");
        NexusProvider provider = new NexusProvider(client);

        ProviderEvaluation<Boolean> first = provider.getBooleanEvaluation("gamma", false, ctx("user-1"));
        ProviderEvaluation<Boolean> second = provider.getBooleanEvaluation("gamma", false, ctx("user-2"));

        // Not a missing add-on: the targeted answer is unavailable, so the snapshot is stale.
        assertEquals(true, first.getValue());
        assertEquals("STALE", first.getReason());
        assertEquals("STALE", second.getReason());
        assertNull(first.getErrorCode());
        assertEquals(1, abRequests.size(), "a second identity must not call a switched-off environment");
    }

    @Test
    void theAddonSuppression_expiresRatherThanLatching() {
        abStatus.set(403);
        abBody.set("{\"error\":\"ab_testing add-on not active\"}");
        NexusProvider provider = new NexusProvider(client, NexusProviderOptions.builder()
                .addonSuppression(Duration.ofMillis(50))
                .build());

        provider.getBooleanEvaluation("gamma", false, ctx("user-1"));
        // Activating the add-on has to take effect without restarting the
        // process: once the 50 ms suppression lapses the endpoint is retried,
        // so a second request goes out.
        await().atMost(2, TimeUnit.SECONDS).untilAsserted(() -> {
            provider.getBooleanEvaluation("gamma", false, ctx("user-1"));
            assertEquals(2, abRequests.size());
        });
    }

    // ── Attributes ────────────────────────────────────────────────────────────

    @Test
    void aNonStringContextAttribute_isDroppedNotStringified() {
        abBody.set("{\"results\":{\"beta\":true,\"gamma\":true},\"missing\":[]}");
        NexusProvider provider = new NexusProvider(client);

        MutableContext context = ctx("user-1")
                .add("plan", "pro")
                .add("age", 30)
                .add("beta", true);
        provider.getBooleanEvaluation("beta", false, context);

        String body = abRequests.get(0);
        // No conversion is lossless, and a coerced value that matches no cohort rule
        // is harder to diagnose than an absent one.
        assertTrue(body.contains("\"attributes\":{\"plan\":\"pro\"}"), body);
    }

    @Test
    void theTargetingKey_isNotAlsoSentAsAnAttribute() {
        abBody.set("{\"results\":{\"beta\":true,\"gamma\":true},\"missing\":[]}");
        NexusProvider provider = new NexusProvider(client);

        provider.getBooleanEvaluation("beta", false, ctx("user-1").add("targetingKey", "user-1"));

        String body = abRequests.get(0);
        assertTrue(body.contains("\"user_id\":\"user-1\""), body);
        assertTrue(body.contains("\"attributes\":{}"), body);
    }

    // ── Coalescing ────────────────────────────────────────────────────────────

    @Test
    void concurrentMissesForOneIdentity_makeOneRequest() throws Exception {
        abBody.set("{\"results\":{\"beta\":true,\"gamma\":true},\"missing\":[]}");
        CountDownLatch gate = new CountDownLatch(1);
        abGate.set(gate);
        NexusProvider provider = new NexusProvider(client);

        int threads = 8;
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch go = new CountDownLatch(1);
        List<Boolean> results = Collections.synchronizedList(new ArrayList<>());
        List<Thread> workers = new ArrayList<>();

        for (int i = 0; i < threads; i++) {
            Thread t = new Thread(() -> {
                ready.countDown();
                try {
                    go.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                results.add(provider.getBooleanEvaluation("beta", false, ctx("user-1")).getValue());
            });
            t.start();
            workers.add(t);
        }

        ready.await(5, TimeUnit.SECONDS);
        go.countDown();
        // The winning thread's request reaches the endpoint (and blocks on the
        // gate); by then the other seven have coalesced onto its in-flight
        // future, each doing strictly less work than a network round-trip.
        await().atMost(5, TimeUnit.SECONDS).until(() -> abRequests.size() == 1);
        gate.countDown();
        for (Thread t : workers) {
            t.join(5000);
        }

        assertEquals(1, abRequests.size(), "eight concurrent evaluations must coalesce into one request");
        assertEquals(threads, results.size());
        assertTrue(results.stream().allMatch(Boolean::booleanValue), results.toString());
    }

    // ── Options ───────────────────────────────────────────────────────────────

    @Test
    void anOptionThatCannotWork_isRejectedByName() {
        var zeroTtl = NexusProviderOptions.builder().targetingTtl(Duration.ZERO);
        assertTrue(assertThrows(IllegalArgumentException.class, zeroTtl::build)
                .getMessage().contains("targetingTtl"));

        var negativeTtl = NexusProviderOptions.builder().targetingTtl(Duration.ofSeconds(-1));
        assertTrue(assertThrows(IllegalArgumentException.class, negativeTtl::build)
                .getMessage().contains("targetingTtl"));

        var zeroKeys = NexusProviderOptions.builder().maxTargetingKeys(0);
        assertTrue(assertThrows(IllegalArgumentException.class, zeroKeys::build)
                .getMessage().contains("maxTargetingKeys"));

        var negativeSuppression = NexusProviderOptions.builder().addonSuppression(Duration.ofSeconds(-1));
        assertTrue(assertThrows(IllegalArgumentException.class, negativeSuppression::build)
                .getMessage().contains("addonSuppression"));
    }

    @Test
    void theTargetingKeyCap_evictsRatherThanGrowing() {
        abBody.set("{\"results\":{\"beta\":true,\"gamma\":true},\"missing\":[]}");
        NexusProvider provider = new NexusProvider(client, NexusProviderOptions.builder()
                .maxTargetingKeys(2)
                .build());

        for (String user : List.of("u1", "u2", "u3")) {
            provider.getBooleanEvaluation("beta", false, ctx(user));
        }

        // u1 was evicted when u3 arrived, so asking for it again costs a request.
        int before = abRequests.size();
        provider.getBooleanEvaluation("beta", false, ctx("u1"));
        assertEquals(before + 1, abRequests.size());
    }

    // ── The object path is unaffected by targeting ─────────────────────────────

    @Test
    void aConfigEvaluationWithATargetingKey_makesNoCall() {
        NexusProvider provider = new NexusProvider(client);

        ProviderEvaluation<Value> result = provider.getObjectEvaluation("anything", new Value(), ctx("user-1"));

        // evaluate-ab is a flag concept; a config has no per-user dimension in Nexus.
        assertEquals(ErrorCode.FLAG_NOT_FOUND, result.getErrorCode());
        assertEquals(0, abRequests.size());
    }
}
