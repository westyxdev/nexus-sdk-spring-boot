package dev.westyx.nexus.openfeature;

import dev.openfeature.sdk.ErrorCode;
import dev.openfeature.sdk.MutableContext;
import dev.openfeature.sdk.ProviderEvaluation;
import dev.openfeature.sdk.Reason;
import dev.openfeature.sdk.Structure;
import dev.openfeature.sdk.Value;
import dev.westyx.nexus.NexusClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link NexusProvider}.
 *
 * <p>Uses an in-process JDK {@link HttpServer} to serve a fixed {@code /v1/sync} response
 * so that a real {@link NexusClient} can be created without any external network dependency.
 * This matches the pattern used in {@code NexusClientTest} in the parent module.
 */
class NexusProviderTest {

    private HttpServer server;
    private NexusClient client;
    private NexusProvider provider;

    /** Sync body with one flag, configs of each primitive type, and a JSON object config. */
    private static String syncBody() {
        return """
                {
                  "synced_at": "2024-01-01T00:00:00Z",
                  "key_type": "sk",
                  "service_kind": "backend",
                  "configs": {
                    "greeting":   {"value": "hello", "source": "service"},
                    "max-items":  {"value": 42, "source": "service"},
                    "threshold":  {"value": 3.14, "source": "service"},
                    "whole":      {"value": 8.0, "source": "service"},
                    "too-big":    {"value": 3000000000, "source": "service"},
                    "big-int-scalar": {"value": 9007199254740993, "source": "service"},
                    "big-int-object": {"value": {"id": 9007199254740993, "small": 3, "frac": 3.5, "exp": 1e30}, "source": "service"},
                    "big-int-nested": {"value": {"inner": {"id": 9007199254740993}, "items": [9007199254740993, 2]}, "source": "service"},
                    "payload":    {"value": {"mode": "dark"}, "source": "service"},
                    "nested":     {"value": {"inner": {"depth": 2}, "items": ["a", null, 9]}, "source": "service"}
                  },
                  "secrets": {},
                  "flags": {
                    "dark-mode": {"is_active": true,  "source": "service"},
                    "new-ui":    {"is_active": false, "source": "service"}
                  }
                }
                """;
    }

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        byte[] body = syncBody().getBytes(StandardCharsets.UTF_8);
        server.createContext("/v1/sync", exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();

        int port = server.getAddress().getPort();
        client = NexusClient.create(
                dev.westyx.nexus.NexusConfig.builder()
                        .baseUrl("http://127.0.0.1:" + port)
                        .apiKey("wxs_test")
                        .build()
        );
        provider = new NexusProvider(client);
    }

    // -------------------------------------------------------------------------
    // Boolean / flag
    // -------------------------------------------------------------------------

    @Test
    void booleanEvaluation_flagActive_returnsTrue() {
        ProviderEvaluation<Boolean> result = provider.getBooleanEvaluation("dark-mode", false, ctx());
        assertEquals(true, result.getValue());
        assertEquals(Reason.STATIC.toString(), result.getReason());
        assertEquals("true", result.getVariant());
        assertNull(result.getErrorCode());
    }

    @Test
    void booleanEvaluation_flagInactive_returnsFalse() {
        ProviderEvaluation<Boolean> result = provider.getBooleanEvaluation("new-ui", true, ctx());
        assertEquals(false, result.getValue());
        assertEquals(Reason.STATIC.toString(), result.getReason());
    }

    @Test
    void booleanEvaluation_flagMissing_reportsFlagNotFound() {
        ProviderEvaluation<Boolean> result = provider.getBooleanEvaluation("no-such-flag", true, ctx());
        assertEquals(true, result.getValue());
        // A mistyped flag key must be distinguishable from a flag deliberately
        // switched off; both used to resolve as a confident STATIC value.
        assertEquals(Reason.DEFAULT.toString(), result.getReason());
        assertEquals(ErrorCode.FLAG_NOT_FOUND, result.getErrorCode());
        assertNull(result.getVariant());
    }

    // -------------------------------------------------------------------------
    // String
    // -------------------------------------------------------------------------

    @Test
    void stringEvaluation_found_returnsValue() {
        ProviderEvaluation<String> result = provider.getStringEvaluation("greeting", "default", ctx());
        assertEquals("hello", result.getValue());
        assertEquals(Reason.STATIC.toString(), result.getReason());
        assertEquals("hello", result.getVariant());
        assertNull(result.getErrorCode());
    }

    @Test
    void stringEvaluation_missing_flagNotFound() {
        ProviderEvaluation<String> result = provider.getStringEvaluation("no-such-key", "default", ctx());
        assertEquals("default", result.getValue());
        assertEquals(Reason.DEFAULT.toString(), result.getReason());
        assertEquals(ErrorCode.FLAG_NOT_FOUND, result.getErrorCode());
    }

    @Test
    void stringEvaluation_wrongType_typeMismatch() {
        // "max-items" is a number, not a string
        ProviderEvaluation<String> result = provider.getStringEvaluation("max-items", "default", ctx());
        assertEquals("default", result.getValue());
        assertEquals(Reason.ERROR.toString(), result.getReason());
        assertEquals(ErrorCode.TYPE_MISMATCH, result.getErrorCode());
    }

    // -------------------------------------------------------------------------
    // Double
    // -------------------------------------------------------------------------

    @Test
    void doubleEvaluation_found_returnsValue() {
        ProviderEvaluation<Double> result = provider.getDoubleEvaluation("threshold", 0.0, ctx());
        assertEquals(3.14, result.getValue(), 0.001);
        assertEquals(Reason.STATIC.toString(), result.getReason());
        assertNull(result.getErrorCode());
    }

    @Test
    void doubleEvaluation_integer_coerced() {
        ProviderEvaluation<Double> result = provider.getDoubleEvaluation("max-items", 0.0, ctx());
        assertEquals(42.0, result.getValue(), 0.001);
        assertEquals(Reason.STATIC.toString(), result.getReason());
    }

    @Test
    void doubleEvaluation_missing_flagNotFound() {
        ProviderEvaluation<Double> result = provider.getDoubleEvaluation("no-such-key", -1.0, ctx());
        assertEquals(-1.0, result.getValue(), 0.001);
        assertEquals(ErrorCode.FLAG_NOT_FOUND, result.getErrorCode());
    }

    @Test
    void doubleEvaluation_wrongType_typeMismatch() {
        ProviderEvaluation<Double> result = provider.getDoubleEvaluation("greeting", 0.0, ctx());
        assertEquals(0.0, result.getValue(), 0.001);
        assertEquals(ErrorCode.TYPE_MISMATCH, result.getErrorCode());
    }

    // -------------------------------------------------------------------------
    // Integer
    // -------------------------------------------------------------------------

    @Test
    void integerEvaluation_found_returnsValue() {
        ProviderEvaluation<Integer> result = provider.getIntegerEvaluation("max-items", 0, ctx());
        assertEquals(42, result.getValue());
        assertEquals(Reason.STATIC.toString(), result.getReason());
        assertNull(result.getErrorCode());
    }

    @Test
    void integerEvaluation_missing_flagNotFound() {
        ProviderEvaluation<Integer> result = provider.getIntegerEvaluation("no-such-key", -1, ctx());
        assertEquals(-1, result.getValue());
        assertEquals(ErrorCode.FLAG_NOT_FOUND, result.getErrorCode());
    }

    @Test
    void integerEvaluation_wrongType_typeMismatch() {
        ProviderEvaluation<Integer> result = provider.getIntegerEvaluation("greeting", 0, ctx());
        assertEquals(0, result.getValue());
        assertEquals(ErrorCode.TYPE_MISMATCH, result.getErrorCode());
        // The message names what arrived, so a mistyped config is findable.
        assertTrue(result.getErrorMessage().contains("string"));
    }

    @Test
    void integerEvaluation_wholeNumberedDouble_isAnInteger() {
        // JSON has one number type, so 8.0 is the integer 8.
        ProviderEvaluation<Integer> result = provider.getIntegerEvaluation("whole", 0, ctx());
        assertEquals(8, result.getValue());
        assertEquals(Reason.STATIC.toString(), result.getReason());
    }

    @Test
    void integerEvaluation_refusesToTruncateAFraction() {
        // 3.14 is not 3. Narrowing it while reporting a successful static
        // resolution would hand the caller a wrong number with nothing to
        // indicate it.
        ProviderEvaluation<Integer> result = provider.getIntegerEvaluation("threshold", 0, ctx());
        assertEquals(0, result.getValue());
        assertEquals(ErrorCode.TYPE_MISMATCH, result.getErrorCode());
    }

    @Test
    void integerEvaluation_refusesAValueThatDoesNotFit() {
        // BigDecimal.intValue() would wrap 3000000000 into a negative number and
        // report it as a success.
        ProviderEvaluation<Integer> result = provider.getIntegerEvaluation("too-big", 7, ctx());
        assertEquals(7, result.getValue());
        assertEquals(ErrorCode.TYPE_MISMATCH, result.getErrorCode());
    }

    // -------------------------------------------------------------------------
    // Object
    // -------------------------------------------------------------------------

    @Test
    void objectEvaluation_stringConfig_returned() {
        ProviderEvaluation<Value> result = provider.getObjectEvaluation("greeting", new Value(""), ctx());
        assertEquals(Reason.STATIC.toString(), result.getReason());
        assertNull(result.getErrorCode());
        // String configs are mapped to Value(string)
        assertEquals("hello", result.getValue().asString());
    }

    @Test
    void objectEvaluation_missing_flagNotFound() {
        ProviderEvaluation<Value> result = provider.getObjectEvaluation("no-such-key", new Value("fallback"), ctx());
        assertEquals(ErrorCode.FLAG_NOT_FOUND, result.getErrorCode());
        assertEquals("fallback", result.getValue().asString());
    }

    @Test
    void objectEvaluation_objectConfig_isAStructure() {
        ProviderEvaluation<Value> result = provider.getObjectEvaluation("payload", new Value(), ctx());
        assertEquals(Reason.STATIC.toString(), result.getReason());
        // asStructure() is the whole point of an object evaluation; the JSON text
        // it used to return left the application parsing the string itself.
        assertNotNull(result.getValue().asStructure());
        assertEquals("dark", result.getValue().asStructure().getValue("mode").asString());
    }

    @Test
    void objectEvaluation_nestedObjectAndArray_areTraversable() {
        ProviderEvaluation<Value> result = provider.getObjectEvaluation("nested", new Value(), ctx());
        Structure root = result.getValue().asStructure();
        assertEquals(2, root.getValue("inner").asStructure().getValue("depth").asInteger());
        List<Value> list = root.getValue("items").asList();
        assertEquals(3, list.size());
        assertEquals("a", list.get(0).asString());
        // A JSON null keeps its position rather than collapsing the array.
        assertTrue(list.get(1).isNull());
        assertEquals(9, list.get(2).asInteger());
    }

    @Test
    void objectEvaluation_largeIntegerCarriedAsExactDecimalText() {
        // Value's integer slot is 32-bit; a double would answer 9007199254740992
        // for 9007199254740993 and report it as a success.
        ProviderEvaluation<Value> result = provider.getObjectEvaluation("big-int-object", new Value(), ctx());
        Structure root = result.getValue().asStructure();
        assertEquals("9007199254740993", root.getValue("id").asString());
        // An integer that fits stays an integer - not "3", not 3.0.
        assertEquals(3, root.getValue("small").asInteger());
        // A genuinely fractional number stays a double.
        assertEquals(3.5, root.getValue("frac").asDouble());
        // 1e30 renders without an exponent.
        assertEquals("1000000000000000000000000000000", root.getValue("exp").asString());
        assertEquals(Reason.STATIC.toString(), result.getReason());
        assertNull(result.getErrorCode());
    }

    @Test
    void objectEvaluation_largeIntegerInNestedObjectAndArray() {
        // toValue recurses - the treatment must hold at every depth.
        ProviderEvaluation<Value> result = provider.getObjectEvaluation("big-int-nested", new Value(), ctx());
        Structure root = result.getValue().asStructure();
        assertEquals("9007199254740993",
                root.getValue("inner").asStructure().getValue("id").asString());
        List<Value> items = root.getValue("items").asList();
        assertEquals("9007199254740993", items.get(0).asString());
        assertEquals(2, items.get(1).asInteger());
    }

    @Test
    void scalarAndCompositeAnswerTheLargeIntegerDifferentlyOnPurpose() {
        // Scalar: the caller asked for an integer and cannot have it - TYPE_MISMATCH.
        ProviderEvaluation<Integer> scalar = provider.getIntegerEvaluation("big-int-scalar", 7, ctx());
        assertEquals(7, scalar.getValue());
        assertEquals(ErrorCode.TYPE_MISMATCH, scalar.getErrorCode());
        // Composite: the structure exists and one oversized field must not cost
        // the whole object - the exact value travels as text.
        ProviderEvaluation<Value> composite = provider.getObjectEvaluation("big-int-object", new Value(), ctx());
        assertEquals("9007199254740993",
                composite.getValue().asStructure().getValue("id").asString());
        assertNull(composite.getErrorCode());
    }

    @Test
    void objectEvaluation_carriesNoVariant() {
        // A composite has no short semantic identifier, and serialising it produces
        // an unbounded string nobody can group by.
        ProviderEvaluation<Value> result = provider.getObjectEvaluation("payload", new Value(), ctx());
        assertNull(result.getVariant());
    }

    // -------------------------------------------------------------------------
    // Constructor guard
    // -------------------------------------------------------------------------

    @Test
    void constructor_nullClient_throws() {
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class, () -> new NexusProvider(null));
    }

    // -------------------------------------------------------------------------
    // Metadata
    // -------------------------------------------------------------------------

    @Test
    void metadata_returnsNexusName() {
        assertEquals("Nexus", provider.getMetadata().getName());
    }

    // -------------------------------------------------------------------------
    // Cleanup
    // -------------------------------------------------------------------------

    @org.junit.jupiter.api.AfterEach
    void tearDown() {
        if (client != null) client.close();
        if (server != null) server.stop(0);
    }

    private static MutableContext ctx() {
        return new MutableContext();
    }
}
