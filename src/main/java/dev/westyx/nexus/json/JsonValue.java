package dev.westyx.nexus.json;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * An immutable JSON value returned by the SDK.
 *
 * <p>This is the SDK's own JSON tree type rather than a Jackson {@code JsonNode}.
 * The reason is compatibility: Jackson 2 ({@code com.fasterxml.jackson}) and
 * Jackson 3 ({@code tools.jackson}) are different namespaces, and Spring Boot 3
 * ships the former while Spring Boot 4 ships the latter. Exposing either one
 * here would pin every consumer of this SDK to a single Jackson major - and to a
 * single Spring Boot major with it. Exposing neither lets one artifact serve
 * both.
 *
 * <p>The tree carries only what JSON itself has: strings, numbers, booleans,
 * null, objects and arrays. Numbers are held as {@link BigDecimal} so no
 * precision is lost between the wire and the accessor you happen to call.
 *
 * <p>Absent lookups return {@link #missing()} rather than {@code null}, so
 * chains like {@code value.get("a").get("b").asString("")} are safe to write
 * without null checks.
 *
 * <p>To bind a value to your own type, use
 * {@code NexusClient.getConfigAs(key, MyType.class)} - it goes through the
 * application's own object mapper, so your modules and naming strategy apply.
 * {@link #toJson()} is the escape hatch when you want to do that yourself.
 */
public final class JsonValue {

    /** The JSON type of a {@link JsonValue}. */
    public enum Kind {
        /** No such key or index. */
        MISSING,
        /** JSON {@code null}. */
        NULL,
        /** JSON string. */
        STRING,
        /** JSON number. */
        NUMBER,
        /** JSON {@code true} / {@code false}. */
        BOOLEAN,
        /** JSON object. */
        OBJECT,
        /** JSON array. */
        ARRAY
    }

    private static final JsonValue MISSING = new JsonValue(Kind.MISSING, null);
    private static final JsonValue NULL = new JsonValue(Kind.NULL, null);
    private static final JsonValue TRUE = new JsonValue(Kind.BOOLEAN, Boolean.TRUE);
    private static final JsonValue FALSE = new JsonValue(Kind.BOOLEAN, Boolean.FALSE);

    private final Kind kind;

    /**
     * {@code null} for MISSING/NULL, {@link String}, {@link BigDecimal},
     * {@link Boolean}, an unmodifiable {@code Map<String, JsonValue>}, or an
     * unmodifiable {@code List<JsonValue>}. Never exposed directly.
     */
    private final Object payload;

    private JsonValue(Kind kind, Object payload) {
        this.kind = kind;
        this.payload = payload;
    }

    // ── Factories ────────────────────────────────────────────────────────────

    /** The value returned for an absent key or index. */
    public static JsonValue missing() {
        return MISSING;
    }

    /** JSON {@code null} - distinct from {@link #missing()}. */
    public static JsonValue ofNull() {
        return NULL;
    }

    /** A JSON string. A {@code null} argument yields {@link #ofNull()}. */
    public static JsonValue of(String value) {
        return value == null ? NULL : new JsonValue(Kind.STRING, value);
    }

    /** A JSON boolean. */
    public static JsonValue of(boolean value) {
        return value ? TRUE : FALSE;
    }

    /** A JSON number. */
    public static JsonValue of(long value) {
        return new JsonValue(Kind.NUMBER, BigDecimal.valueOf(value));
    }

    /**
     * A JSON number.
     *
     * @throws IllegalArgumentException for NaN or infinity, which JSON cannot represent
     */
    public static JsonValue of(double value) {
        if (Double.isNaN(value) || Double.isInfinite(value)) {
            throw new IllegalArgumentException("JSON cannot represent " + value);
        }
        return new JsonValue(Kind.NUMBER, BigDecimal.valueOf(value));
    }

    /** A JSON number. A {@code null} argument yields {@link #ofNull()}. */
    public static JsonValue of(BigDecimal value) {
        return value == null ? NULL : new JsonValue(Kind.NUMBER, value);
    }

    /**
     * A JSON object. The map is defensively copied; iteration order is
     * preserved. A {@code null} entry value is stored as {@link #ofNull()}.
     */
    public static JsonValue object(Map<String, JsonValue> fields) {
        if (fields == null || fields.isEmpty()) {
            return new JsonValue(Kind.OBJECT, Collections.<String, JsonValue>emptyMap());
        }
        Map<String, JsonValue> copy = new LinkedHashMap<>(fields.size());
        for (Map.Entry<String, JsonValue> e : fields.entrySet()) {
            copy.put(e.getKey(), e.getValue() == null ? NULL : e.getValue());
        }
        return new JsonValue(Kind.OBJECT, Collections.unmodifiableMap(copy));
    }

    /**
     * A JSON array. The list is defensively copied. A {@code null} element is
     * stored as {@link #ofNull()}.
     */
    public static JsonValue array(List<JsonValue> elements) {
        if (elements == null || elements.isEmpty()) {
            return new JsonValue(Kind.ARRAY, Collections.<JsonValue>emptyList());
        }
        List<JsonValue> copy = new ArrayList<>(elements.size());
        for (JsonValue v : elements) {
            copy.add(v == null ? NULL : v);
        }
        return new JsonValue(Kind.ARRAY, Collections.unmodifiableList(copy));
    }

    // ── Kind ─────────────────────────────────────────────────────────────────

    /** The JSON type of this value. */
    public Kind kind() {
        return kind;
    }

    /** True when this value came from an absent key or index. */
    public boolean isMissing() {
        return kind == Kind.MISSING;
    }

    /** True for JSON {@code null}. False for {@link #missing()}. */
    public boolean isNull() {
        return kind == Kind.NULL;
    }

    /** True when a value is present and not JSON {@code null}. */
    public boolean isPresent() {
        return kind != Kind.MISSING && kind != Kind.NULL;
    }

    /** True for a JSON string. */
    public boolean isString() {
        return kind == Kind.STRING;
    }

    /** True for a JSON number. */
    public boolean isNumber() {
        return kind == Kind.NUMBER;
    }

    /** True for a JSON boolean. */
    public boolean isBoolean() {
        return kind == Kind.BOOLEAN;
    }

    /** True for a JSON object. */
    public boolean isObject() {
        return kind == Kind.OBJECT;
    }

    /** True for a JSON array. */
    public boolean isArray() {
        return kind == Kind.ARRAY;
    }

    // ── Scalar accessors ─────────────────────────────────────────────────────

    /**
     * The string form of a scalar, or {@code ""} for null, missing, object and
     * array values. Numbers and booleans are rendered in their JSON form.
     */
    public String asString() {
        return asString("");
    }

    /**
     * The string form of a scalar, or {@code defaultValue} for null, missing,
     * object and array values. Numbers and booleans are rendered in their JSON
     * form, so {@code true} reads as {@code "true"}.
     */
    public String asString(String defaultValue) {
        switch (kind) {
            case STRING:
                return (String) payload;
            case NUMBER, BOOLEAN:
                return payload.toString();
            default:
                return defaultValue;
        }
    }

    /**
     * The boolean form, or {@code defaultValue} when this value is not a
     * boolean, not the string {@code "true"}/{@code "false"} (case-insensitive),
     * and not a number (where zero is false).
     */
    public boolean asBoolean(boolean defaultValue) {
        switch (kind) {
            case BOOLEAN:
                return (Boolean) payload;
            case STRING:
                if ("true".equalsIgnoreCase((String) payload)) return true;
                if ("false".equalsIgnoreCase((String) payload)) return false;
                return defaultValue;
            case NUMBER:
                return ((BigDecimal) payload).signum() != 0;
            default:
                return defaultValue;
        }
    }

    /** The int form, or {@code defaultValue} when this value is not numeric. */
    public int asInt(int defaultValue) {
        BigDecimal n = numberValue();
        return n == null ? defaultValue : n.intValue();
    }

    /** The long form, or {@code defaultValue} when this value is not numeric. */
    public long asLong(long defaultValue) {
        BigDecimal n = numberValue();
        return n == null ? defaultValue : n.longValue();
    }

    /** The double form, or {@code defaultValue} when this value is not numeric. */
    public double asDouble(double defaultValue) {
        BigDecimal n = numberValue();
        return n == null ? defaultValue : n.doubleValue();
    }

    /**
     * The exact numeric value, or {@code null} when this value is not a number.
     * A numeric string is parsed; anything else yields {@code null}.
     */
    public BigDecimal numberValue() {
        if (kind == Kind.NUMBER) return (BigDecimal) payload;
        if (kind == Kind.STRING) {
            try {
                return new BigDecimal(((String) payload).trim());
            } catch (NumberFormatException ex) {
                return null;
            }
        }
        return null;
    }

    // ── Structure accessors ──────────────────────────────────────────────────

    /**
     * The named field of an object, or {@link #missing()} when this value is
     * not an object or has no such field. Never returns {@code null}.
     */
    public JsonValue get(String field) {
        if (kind != Kind.OBJECT || field == null) return MISSING;
        JsonValue v = fieldMap().get(field);
        return v == null ? MISSING : v;
    }

    /**
     * The element at {@code index} of an array, or {@link #missing()} when this
     * value is not an array or the index is out of range. Never returns
     * {@code null}.
     */
    public JsonValue get(int index) {
        if (kind != Kind.ARRAY) return MISSING;
        List<JsonValue> list = elementList();
        return index < 0 || index >= list.size() ? MISSING : list.get(index);
    }

    /** The number of fields of an object or elements of an array; 0 otherwise. */
    public int size() {
        if (kind == Kind.OBJECT) return fieldMap().size();
        if (kind == Kind.ARRAY) return elementList().size();
        return 0;
    }

    /** The field names of an object, in encounter order; empty otherwise. */
    public Set<String> propertyNames() {
        return kind == Kind.OBJECT ? fieldMap().keySet() : Collections.emptySet();
    }

    /** The fields of an object as an unmodifiable map; empty otherwise. */
    public Map<String, JsonValue> properties() {
        return kind == Kind.OBJECT ? fieldMap() : Collections.emptyMap();
    }

    /** The elements of an array as an unmodifiable list; empty otherwise. */
    public List<JsonValue> elements() {
        return kind == Kind.ARRAY ? elementList() : Collections.emptyList();
    }

    @SuppressWarnings("unchecked")
    private Map<String, JsonValue> fieldMap() {
        return (Map<String, JsonValue>) payload;
    }

    @SuppressWarnings("unchecked")
    private List<JsonValue> elementList() {
        return (List<JsonValue>) payload;
    }

    // ── Conversion ───────────────────────────────────────────────────────────

    /**
     * This value as plain Java objects: {@link String}, {@link BigDecimal},
     * {@link Boolean}, {@code null}, {@code Map<String, Object>} or
     * {@code List<Object>}. {@link #missing()} converts to {@code null}.
     */
    public Object toJavaObject() {
        switch (kind) {
            case OBJECT: {
                Map<String, Object> out = new LinkedHashMap<>(fieldMap().size());
                for (Map.Entry<String, JsonValue> e : fieldMap().entrySet()) {
                    out.put(e.getKey(), e.getValue().toJavaObject());
                }
                return out;
            }
            case ARRAY: {
                List<Object> out = new ArrayList<>(elementList().size());
                for (JsonValue v : elementList()) {
                    out.add(v.toJavaObject());
                }
                return out;
            }
            case MISSING, NULL:
                return null;
            default:
                return payload;
        }
    }

    /**
     * This value as JSON text. {@link #missing()} renders as {@code null}, the
     * only representable form for something that is not there.
     */
    public String toJson() {
        StringBuilder sb = new StringBuilder();
        writeTo(sb);
        return sb.toString();
    }

    private void writeTo(StringBuilder sb) {
        switch (kind) {
            case MISSING, NULL:
                sb.append("null");
                break;
            case STRING:
                writeQuoted((String) payload, sb);
                break;
            case NUMBER, BOOLEAN:
                sb.append(payload.toString());
                break;
            case OBJECT: {
                sb.append('{');
                boolean first = true;
                for (Map.Entry<String, JsonValue> e : fieldMap().entrySet()) {
                    if (!first) sb.append(',');
                    first = false;
                    writeQuoted(e.getKey(), sb);
                    sb.append(':');
                    e.getValue().writeTo(sb);
                }
                sb.append('}');
                break;
            }
            case ARRAY: {
                sb.append('[');
                boolean first = true;
                for (JsonValue v : elementList()) {
                    if (!first) sb.append(',');
                    first = false;
                    v.writeTo(sb);
                }
                sb.append(']');
                break;
            }
            default:
                throw new IllegalStateException("unhandled kind " + kind);
        }
    }

    private static void writeQuoted(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                case '\b': sb.append("\\b");  break;
                case '\f': sb.append("\\f");  break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
    }

    // ── Object ───────────────────────────────────────────────────────────────

    /** The JSON text of this value - see {@link #toJson()}. */
    @Override
    public String toString() {
        return toJson();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof JsonValue)) return false;
        JsonValue other = (JsonValue) o;
        if (kind != other.kind) return false;
        // BigDecimal.equals is scale-sensitive (1.0 != 1), which is the wrong
        // answer for two JSON numbers of equal value.
        if (kind == Kind.NUMBER) {
            return ((BigDecimal) payload).compareTo((BigDecimal) other.payload) == 0;
        }
        return Objects.equals(payload, other.payload);
    }

    @Override
    public int hashCode() {
        if (kind == Kind.NUMBER) {
            return Objects.hash(kind, ((BigDecimal) payload).stripTrailingZeros());
        }
        return Objects.hash(kind, payload);
    }
}
