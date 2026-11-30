package dev.westyx.nexus.json;

import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * With neither Jackson major on the classpath, {@code autoDetect()} must throw a
 * named {@link NexusException} listing both coordinate sets - never a
 * {@code NoClassDefFoundError} from deep inside the SDK.
 *
 * <p>The single-Jackson profiles cover one-absent; no Maven profile constructs
 * both-absent, so it is isolated here with a classloader whose parent is the
 * platform loader (JDK only, no application classpath, hence no Jackson) plus
 * the SDK's own compiled classes. {@code NexusJson} probes with its own
 * classloader, so loading it through this loader makes both probes fail without
 * removing Jackson from the surefire JVM.
 */
class NexusJsonNoLibraryTest {

    @Test
    void autoDetectWithoutAnyJacksonThrowsANamedError() throws Exception {
        URL classes = Path.of("target", "classes").toUri().toURL();
        try (URLClassLoader noJackson =
                     new URLClassLoader(new URL[]{classes}, ClassLoader.getPlatformClassLoader())) {

            Class<?> nexusJson = noJackson.loadClass("dev.westyx.nexus.json.NexusJson");
            // The probe uses NexusJson's own loader, so this must be the isolated one.
            assertEquals(noJackson, nexusJson.getClassLoader());

            InvocationTargetException wrapped = assertThrows(
                    InvocationTargetException.class,
                    () -> nexusJson.getMethod("autoDetect").invoke(null));

            Throwable cause = wrapped.getCause();
            assertNotNull(cause, "autoDetect() threw nothing wrapping a cause");
            // Loaded through the isolated loader, so compare by name, not identity.
            assertEquals("dev.westyx.nexus.NexusException", cause.getClass().getName());

            String message = cause.getMessage();
            assertTrue(message.contains("no JSON library"), message);
            assertTrue(message.contains("tools.jackson.core:jackson-databind"), message);
            assertTrue(message.contains("com.fasterxml.jackson.core:jackson-databind"), message);
        }
    }
}
