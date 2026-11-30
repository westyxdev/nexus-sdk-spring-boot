package dev.westyx.nexus.spring;

import dev.westyx.nexus.NexusClient;
import dev.westyx.nexus.json.NexusJson;
import dev.westyx.nexus.json.NexusJsonCodec;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The compatibility claim under real conditions: exactly ONE Jackson major on
 * the classpath, which is what a consumer application actually has.
 *
 * <p>The ordinary test run has both majors present - convenient for comparing
 * the adapters, but it cannot prove that the other one is genuinely optional.
 * These tests run under the {@code jackson2-only} and {@code jackson3-only}
 * Maven profiles, each of which strips the other major off the test classpath.
 * They skip themselves in the default run, so the whole thing stays one suite.
 *
 * <p>What has to hold with one major present: the resolver picks it, the
 * auto-configuration bridges it, the missing major never gets loaded, and a
 * client works end to end.
 */
class SingleJacksonClasspathTest {

    private boolean jackson2;
    private boolean jackson3;

    @BeforeEach
    void requireExactlyOneMajor() {
        jackson2 = NexusJson.hasJackson2();
        jackson3 = NexusJson.hasJackson3();
        Assumptions.assumeTrue(jackson2 ^ jackson3,
                "runs only under the jackson2-only / jackson3-only profiles");
    }

    @Test
    void theResolverPicksTheMajorThatIsPresent() {
        NexusJsonCodec codec = NexusJson.autoDetect();
        assertEquals(jackson3 ? "jackson3" : "jackson2", codec.describe());
    }

    @Test
    void theAdapterForTheAbsentMajorIsNeverLoaded() {
        String absent = jackson3
                ? "dev.westyx.nexus.json.jackson2.Jackson2Codec"
                : "dev.westyx.nexus.json.jackson3.Jackson3Codec";
        // The adapter class file ships in the jar either way; what must not
        // happen is the SDK touching it, because linking it would fail on the
        // missing Jackson types. Loading it deliberately here proves the class
        // is unusable - and therefore that the resolver's guard is load-bearing.
        assertTrue(linkFails(absent),
                absent + " linked successfully without its Jackson major - "
                        + "the classpath is not what this test assumes");
    }

    @Test
    void theAutoConfigurationWorksWithOnlyOneMajor() throws IOException {
        try (MockNexusBackend backend = MockNexusBackend.start()) {
            new ApplicationContextRunner()
                    .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                    .withPropertyValues(backend.properties())
                    .run(context -> {
                        assertNull(context.getStartupFailure(), "context failed to start");
                        NexusJsonCodec codec = context.getBean(NexusJsonCodec.class);
                        assertEquals(jackson3 ? "jackson3" : "jackson2", codec.describe());

                        NexusClient client = context.getBean(NexusClient.class);
                        assertEquals("postgres://localhost",
                                client.getConfig("database.url").orElseThrow().asString());
                        assertTrue(client.getFlag("new.checkout"));
                    });
        }
    }

    private static boolean linkFails(String className) {
        try {
            Class.forName(className, true, SingleJacksonClasspathTest.class.getClassLoader())
                    .getDeclaredConstructor().newInstance();
            return false;
        } catch (ReflectiveOperationException | LinkageError expected) {
            return true;
        }
    }
}
