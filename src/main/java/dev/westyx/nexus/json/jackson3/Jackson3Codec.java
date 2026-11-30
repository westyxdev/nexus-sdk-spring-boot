package dev.westyx.nexus.json.jackson3;

import dev.westyx.nexus.NexusException;
import dev.westyx.nexus.json.JsonValue;
import dev.westyx.nexus.json.NexusJsonCodec;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * {@link NexusJsonCodec} backed by Jackson 3 ({@code tools.jackson}) - the
 * Jackson major that Spring Boot 4 manages.
 *
 * <p>This class references Jackson 3 types directly, so it must only be loaded
 * once Jackson 3 is known to be present. {@code NexusJson.autoDetect()} does
 * that check; do not instantiate it from an unguarded path.
 */
public final class Jackson3Codec implements NexusJsonCodec {

    private final ObjectMapper mapper;

    /** A codec on a default Jackson 3 mapper. */
    public Jackson3Codec() {
        this(JsonMapper.builder().build());
    }

    /**
     * A codec on a caller-supplied mapper - use this to make the SDK bind
     * config values with the same configuration as the rest of your
     * application.
     */
    public Jackson3Codec(ObjectMapper mapper) {
        this.mapper = Objects.requireNonNull(mapper, "mapper must not be null");
    }

    /** Fluent alias for {@link #Jackson3Codec(ObjectMapper)}. */
    public static Jackson3Codec using(ObjectMapper mapper) {
        return new Jackson3Codec(mapper);
    }

    @Override
    public JsonValue parse(String json) {
        if (json == null || json.isEmpty()) return JsonValue.missing();
        try {
            return toValue(mapper.readTree(json));
        } catch (JacksonException ex) {
            throw new NexusException("invalid JSON: " + ex.getOriginalMessage(), ex);
        }
    }

    @Override
    public JsonValue parse(InputStream in) {
        if (in == null) return JsonValue.missing();
        try {
            return toValue(mapper.readTree(in));
        } catch (JacksonException ex) {
            throw new NexusException("invalid JSON: " + ex.getOriginalMessage(), ex);
        }
    }

    @Override
    public String write(Object value) {
        Object target = value instanceof JsonValue jsonValue ? jsonValue.toJavaObject() : value;
        try {
            return mapper.writeValueAsString(target);
        } catch (JacksonException ex) {
            throw new NexusException("cannot serialise to JSON: " + ex.getOriginalMessage(), ex);
        }
    }

    @Override
    public <T> T bind(JsonValue value, Class<T> type) {
        Objects.requireNonNull(type, "type must not be null");
        if (value == null || value.isMissing()) return null;
        try {
            return mapper.readValue(value.toJson(), type);
        } catch (JacksonException ex) {
            throw new NexusException(
                    "cannot bind JSON to " + type.getSimpleName() + ": " + ex.getOriginalMessage(), ex);
        }
    }

    @Override
    public String describe() {
        return "jackson3";
    }

    private static JsonValue toValue(JsonNode node) {
        if (node == null || node.isMissingNode()) return JsonValue.missing();
        if (node.isNull()) return JsonValue.ofNull();
        if (node.isString()) return JsonValue.of(node.asString());
        if (node.isBoolean()) return JsonValue.of(node.asBoolean());
        if (node.isNumber()) {
            try {
                return JsonValue.of(node.decimalValue());
            } catch (NumberFormatException | ArithmeticException ex) {
                throw new NexusException("non-finite JSON number is not supported", ex);
            }
        }
        if (node.isObject()) {
            Map<String, JsonValue> fields = new LinkedHashMap<>(node.size());
            for (Map.Entry<String, JsonNode> e : node.properties()) {
                fields.put(e.getKey(), toValue(e.getValue()));
            }
            return JsonValue.object(fields);
        }
        if (node.isArray()) {
            List<JsonValue> elements = new ArrayList<>(node.size());
            for (JsonNode child : node) {
                elements.add(toValue(child));
            }
            return JsonValue.array(elements);
        }
        // Binary and POJO nodes cannot appear in parsed JSON; render defensively
        // rather than dropping data silently.
        return JsonValue.of(node.asString(""));
    }
}
