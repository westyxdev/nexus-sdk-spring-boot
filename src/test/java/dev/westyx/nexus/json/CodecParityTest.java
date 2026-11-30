package dev.westyx.nexus.json;

import dev.westyx.nexus.NexusException;
import dev.westyx.nexus.json.jackson2.Jackson2Codec;
import dev.westyx.nexus.json.jackson3.Jackson3Codec;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The SDK ships an adapter per Jackson major so that one artifact serves Spring
 * Boot 3 and 4. That only holds if the two adapters are indistinguishable from
 * the outside, so these tests run the same inputs through both and require
 * identical results.
 *
 * <p>Both Jackson majors are on the test classpath at once - which is itself the
 * proof that the two can co-exist, since they occupy different namespaces.
 */
class CodecParityTest {

    private static final String SAMPLE = """
            {
              "string": "hello",
              "int": 42,
              "double": 3.14,
              "bool": true,
              "null": null,
              "object": {"nested": {"deep": "value"}},
              "array": [1, "two", false, null, {"k": "v"}],
              "unicode": "árvíztűrő \\u0007 tükörfúrógép",
              "big": 123456789012345678901234567890
            }
            """;

    private final NexusJsonCodec jackson2 = new Jackson2Codec();
    private final NexusJsonCodec jackson3 = new Jackson3Codec();

    @Test
    void bothAdaptersParseToTheSameTree() {
        assertEquals(jackson2.parse(SAMPLE), jackson3.parse(SAMPLE));
    }

    @Test
    void bothAdaptersProduceTheSameJsonText() {
        assertEquals(jackson2.parse(SAMPLE).toJson(), jackson3.parse(SAMPLE).toJson());
    }

    @Test
    void aParsedTreeSurvivesARoundTripThroughBothAdapters() {
        JsonValue viaTwo = jackson2.parse(jackson3.parse(SAMPLE).toJson());
        JsonValue viaThree = jackson3.parse(jackson2.parse(SAMPLE).toJson());
        assertEquals(viaTwo, viaThree);
        assertEquals(jackson3.parse(SAMPLE), viaTwo);
    }

    @Test
    void bothAdaptersReadTheSameValuesOut() {
        for (NexusJsonCodec codec : List.of(jackson2, jackson3)) {
            JsonValue root = codec.parse(SAMPLE);
            String who = codec.describe();

            assertEquals("hello", root.get("string").asString(), who);
            assertEquals(42, root.get("int").asInt(0), who);
            assertEquals(3.14, root.get("double").asDouble(0), 1e-9, who);
            assertTrue(root.get("bool").asBoolean(false), who);
            assertTrue(root.get("null").isNull(), who);
            assertTrue(root.get("nope").isMissing(), who);
            assertEquals("value", root.get("object").get("nested").get("deep").asString(), who);
            assertEquals(5, root.get("array").size(), who);
            assertEquals("two", root.get("array").get(1).asString(), who);
            assertEquals("v", root.get("array").get(4).get("k").asString(), who);
            assertEquals("árvíztűrő  tükörfúrógép", root.get("unicode").asString(), who);
            assertEquals("123456789012345678901234567890",
                    root.get("big").numberValue().toPlainString(), who);
        }
    }

    @Test
    void bothAdaptersParseFromAStream() {
        for (NexusJsonCodec codec : List.of(jackson2, jackson3)) {
            JsonValue root = codec.parse(
                    new ByteArrayInputStream(SAMPLE.getBytes(StandardCharsets.UTF_8)));
            assertEquals("hello", root.get("string").asString(), codec.describe());
        }
    }

    @Test
    void bothAdaptersWriteTheSameRequestBody() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keys", List.of("a", "b"));
        body.put("user_id", "u-1");
        body.put("attributes", Map.of("plan", "pro"));

        assertEquals(jackson2.write(body), jackson3.write(body));
        // And what they write must read back as the same tree.
        assertEquals(jackson2.parse(jackson2.write(body)), jackson3.parse(jackson3.write(body)));
    }

    @Test
    void bothAdaptersBindToAConsumerType() {
        for (NexusJsonCodec codec : List.of(jackson2, jackson3)) {
            JsonValue value = codec.parse("{\"host\": \"db.internal\", \"port\": 5432}");
            Endpoint bound = codec.bind(value, Endpoint.class);
            assertEquals("db.internal", bound.host, codec.describe());
            assertEquals(5432, bound.port, codec.describe());
        }
    }

    @Test
    void bothAdaptersReportInvalidJsonAsANexusException() {
        for (NexusJsonCodec codec : List.of(jackson2, jackson3)) {
            NexusException ex = assertThrows(NexusException.class,
                    () -> codec.parse("{ this is not json"), codec.describe());
            assertTrue(ex.getMessage().startsWith("invalid JSON"), ex.getMessage());
        }
    }

    @Test
    void emptyInputIsMissingRatherThanAFailure() {
        for (NexusJsonCodec codec : List.of(jackson2, jackson3)) {
            assertTrue(codec.parse("").isMissing(), codec.describe());
            assertTrue(codec.parse((String) null).isMissing(), codec.describe());
        }
    }

    /**
     * With both majors present, Jackson 3 wins: an application that has both is
     * a Spring Boot 4 application using the Jackson 2 compatibility module, and
     * its own beans are built on Jackson 3.
     */
    @Test
    void autoDetectPrefersJackson3WhenBothArePresent() {
        assertTrue(NexusJson.hasJackson2());
        assertTrue(NexusJson.hasJackson3());
        NexusJsonCodec detected = NexusJson.autoDetect();
        assertInstanceOf(Jackson3Codec.class, detected);
        assertEquals("jackson3", detected.describe());
    }

    /** Bound by both adapters - deliberately plain, no Jackson annotations. */
    public static final class Endpoint {
        public String host;
        public int port;
    }
}
