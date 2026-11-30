package dev.westyx.nexus.json.jackson2;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.westyx.nexus.NexusException;
import dev.westyx.nexus.json.JsonValue;
import dev.westyx.nexus.json.NexusJsonCodec;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * {@link NexusJsonCodec} backed by Jackson 2 ({@code com.fasterxml.jackson}) -
 * the Jackson major that Spring Boot 3 manages, and the one Spring Boot 4 keeps
 * available through its compatibility module.
 *
 * <p>This class references Jackson 2 types directly, so it must only be loaded
 * once Jackson 2 is known to be present. {@code NexusJson.autoDetect()} does
 * that check; do not instantiate it from an unguarded path.
 */
public final class Jackson2Codec implements NexusJsonCodec {

    private final ObjectMapper mapper;

    /** A codec on a default Jackson 2 mapper. */
    public Jackson2Codec() {
        this(new ObjectMapper());
    }

    /**
     * A codec on a caller-supplied mapper - use this to make the SDK bind
     * config values with the same configuration as the rest of your
     * application.
     */
    public Jackson2Codec(ObjectMapper mapper) {
        this.mapper = Objects.requireNonNull(mapper, "mapper must not be null");
    }

    /** Fluent alias for {@link #Jackson2Codec(ObjectMapper)}. */
    public static Jackson2Codec using(ObjectMapper mapper) {
        return new Jackson2Codec(mapper);
    }

    @Override
    public JsonValue parse(String json) {
        if (json == null || json.isEmpty()) return JsonValue.missing();
        try {
            return toValue(mapper.readTree(json));
        } catch (JsonProcessingException ex) {
            throw new NexusException("invalid JSON: " + ex.getOriginalMessage(), ex);
        }
    }

    @Override
    public JsonValue parse(InputStream in) {
        if (in == null) return JsonValue.missing();
        try {
            return toValue(mapper.readTree(in));
        } catch (IOException ex) {
            throw new NexusException("invalid JSON: " + ex.getMessage(), ex);
        }
    }

    @Override
    public String write(Object value) {
        Object target = value instanceof JsonValue jsonValue ? jsonValue.toJavaObject() : value;
        try {
            return mapper.writeValueAsString(target);
        } catch (JsonProcessingException ex) {
            throw new NexusException("cannot serialise to JSON: " + ex.getOriginalMessage(), ex);
        }
    }

    @Override
    public <T> T bind(JsonValue value, Class<T> type) {
        Objects.requireNonNull(type, "type must not be null");
        if (value == null || value.isMissing()) return null;
        try {
            return mapper.readValue(value.toJson(), type);
        } catch (JsonProcessingException ex) {
            throw new NexusException(
                    "cannot bind JSON to " + type.getSimpleName() + ": " + ex.getOriginalMessage(), ex);
        }
    }

    @Override
    public String describe() {
        return "jackson2";
    }

    private static JsonValue toValue(JsonNode node) {
        if (node == null || node.isMissingNode()) return JsonValue.missing();
        if (node.isNull()) return JsonValue.ofNull();
        if (node.isTextual()) return JsonValue.of(node.asText());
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
        return JsonValue.of(node.asText(""));
    }
}
