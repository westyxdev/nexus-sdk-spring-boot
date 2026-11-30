package dev.westyx.nexus.json;

import dev.westyx.nexus.NexusException;
import dev.westyx.nexus.json.jackson2.Jackson2Codec;
import dev.westyx.nexus.json.jackson3.Jackson3Codec;

/**
 * Picks the JSON codec for the JSON library that is actually on the classpath.
 *
 * <p>Jackson 3 is preferred when both are present, because an application that
 * has both is a Spring Boot 4 application using the Jackson 2 compatibility
 * module - Jackson 3 is the one its own beans are built on.
 *
 * <p>The detection is a class-presence probe rather than a try/catch around
 * construction, so a missing library never surfaces as a
 * {@code NoClassDefFoundError} from deep inside the SDK. Neither adapter class
 * is loaded until its probe has passed.
 */
public final class NexusJson {

    private static final String JACKSON3_PROBE = "tools.jackson.databind.json.JsonMapper";
    private static final String JACKSON2_PROBE = "com.fasterxml.jackson.databind.ObjectMapper";

    private NexusJson() { }

    /**
     * Builds a codec on whichever Jackson major is present, with that library's
     * default configuration.
     *
     * @throws NexusException when neither Jackson 2 nor Jackson 3 is on the
     *         classpath, naming both sets of coordinates
     */
    public static NexusJsonCodec autoDetect() {
        if (classPresent(JACKSON3_PROBE)) {
            return new Jackson3Codec();
        }
        if (classPresent(JACKSON2_PROBE)) {
            return new Jackson2Codec();
        }
        throw new NexusException("""
                no JSON library on the classpath - the Nexus SDK needs Jackson, \
                declared <optional> so it does not fight your application's version. \
                Add ONE of:
                  tools.jackson.core:jackson-databind        (Jackson 3, Spring Boot 4)
                  com.fasterxml.jackson.core:jackson-databind (Jackson 2, Spring Boot 3)
                A Spring Boot application already has one via spring-boot-starter-json; \
                supply your own codec with NexusConfig.Builder.jsonCodec(...) to override.""");
    }

    /** Whether Jackson 3 ({@code tools.jackson}) is on the classpath. */
    public static boolean hasJackson3() {
        return classPresent(JACKSON3_PROBE);
    }

    /** Whether Jackson 2 ({@code com.fasterxml.jackson}) is on the classpath. */
    public static boolean hasJackson2() {
        return classPresent(JACKSON2_PROBE);
    }

    private static boolean classPresent(String name) {
        try {
            // Optional-dependency presence check: `name` is only ever one of the
            // two hard-coded probe constants above, never external input, and
            // initialize=false means no static initializer runs.
            Class.forName(name, false, NexusJson.class.getClassLoader()); // nosemgrep: java.lang.security.audit.unsafe-reflection.unsafe-reflection
            return true;
        } catch (ClassNotFoundException | LinkageError ex) {
            return false;
        }
    }
}
