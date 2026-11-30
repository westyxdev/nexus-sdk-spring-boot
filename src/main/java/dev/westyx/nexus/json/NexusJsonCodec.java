package dev.westyx.nexus.json;

import java.io.InputStream;

/**
 * The SDK's JSON seam: everything the SDK needs to read and write JSON, with no
 * JSON library in the signature.
 *
 * <p>Two implementations ship with the SDK - one for Jackson 2
 * ({@code com.fasterxml.jackson}, what Spring Boot 3 uses) and one for Jackson 3
 * ({@code tools.jackson}, what Spring Boot 4 uses). Both Jackson majors are
 * optional dependencies of this SDK; whichever one your application already has
 * is the one that gets used. {@link NexusJson#autoDetect()} does the choosing.
 *
 * <p>You only need this type if you want to override that choice - to reuse a
 * pre-configured mapper, say - via {@code NexusConfig.Builder.jsonCodec(...)}.
 * In a Spring Boot application the auto-configuration already supplies a codec
 * backed by the application's own {@code ObjectMapper} bean.
 *
 * <p>Implementations must be thread-safe: one codec is shared by every thread
 * that touches a client.
 */
public interface NexusJsonCodec {

    /**
     * Parses JSON text.
     *
     * @throws dev.westyx.nexus.NexusException if the text is not valid JSON
     */
    JsonValue parse(String json);

    /**
     * Parses JSON from a stream. The stream is read to the end but not closed -
     * the caller owns it.
     *
     * @throws dev.westyx.nexus.NexusException if the content is not valid JSON
     */
    JsonValue parse(InputStream in);

    /**
     * Serialises a value to JSON text. Accepts {@link JsonValue}, maps, lists,
     * strings, numbers, booleans, {@code null}, and any object the underlying
     * mapper can serialise (which is what makes user-supplied targeting
     * attributes work).
     *
     * @throws dev.westyx.nexus.NexusException if the value cannot be serialised
     */
    String write(Object value);

    /**
     * Binds a parsed value to a consumer type, honouring the underlying
     * mapper's configuration - so an application mapper's modules, naming
     * strategy and date handling all apply.
     *
     * @throws dev.westyx.nexus.NexusException if the value cannot be bound to {@code type}
     */
    <T> T bind(JsonValue value, Class<T> type);

    /**
     * A short human-readable identifier for this codec, used in SDK log lines -
     * for example {@code "jackson3"}. Never contains payload data.
     */
    String describe();
}
