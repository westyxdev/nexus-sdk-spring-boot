package dev.westyx.nexus;

import dev.westyx.nexus.json.JsonValue;
import dev.westyx.nexus.json.NexusJsonCodec;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;

/**
 * Parses the {@code dev-credentials.json} written by {@code westyx dev setup}.
 *
 * <p>Reads through {@link NexusJsonCodec} rather than naming a Jackson type, so
 * the developer provider works on both Jackson majors.
 */
final class DevCredentialsFile {

    /** The only file version this reader understands. */
    private static final int SUPPORTED_VERSION = 1;

    private DevCredentialsFile() { }

    /**
     * One credential entry - only the fields the SDK is allowed to care about.
     *
     * <p>{@code toString} is overridden: the generated one would render the
     * session token.
     */
    record Entry(String endpoint, String token, Instant expiresAt, String serviceName) {
        @Override
        public String toString() {
            return "Entry[endpoint=" + endpoint + ", token=***, expiresAt=" + expiresAt
                    + ", serviceName=" + serviceName + "]";
        }
    }

    /**
     * Returns the entries, or an empty list when the document is not a
     * credentials file of a version this SDK reads. Unknown keys are ignored so
     * a newer CLI can add fields.
     *
     * @throws dev.westyx.nexus.NexusException if the text is not valid JSON
     */
    static List<Entry> parse(NexusJsonCodec codec, String jsonText) {
        JsonValue root = codec.parse(jsonText);
        if (root.get("version").asInt(0) != SUPPORTED_VERSION) {
            return List.of();
        }
        JsonValue credentials = root.get("credentials");
        if (!credentials.isArray()) {
            return List.of();
        }
        List<Entry> out = new ArrayList<>();
        for (JsonValue element : credentials.elements()) {
            String endpoint = element.get("endpoint").asString("").strip();
            String token = element.get("token").asString("").strip();
            if (endpoint.isEmpty() || token.isEmpty()) {
                continue;
            }
            out.add(new Entry(
                    endpoint,
                    token,
                    instant(element.get("expires_at").asString("")),
                    element.get("service_name").asString("").strip()));
        }
        return List.copyOf(out);
    }

    /**
     * expires_at keeps the writer's UTC offset and may carry fractional seconds,
     * so it is parsed as an offset date-time rather than an instant-with-Z. An
     * unreadable value is treated as "already expired" - the fail-closed
     * direction.
     */
    private static Instant instant(String text) {
        if (text.isBlank()) {
            return Instant.EPOCH;
        }
        try {
            return OffsetDateTime.parse(text.strip()).toInstant();
        } catch (DateTimeParseException ex) {
            return Instant.EPOCH;
        }
    }
}
