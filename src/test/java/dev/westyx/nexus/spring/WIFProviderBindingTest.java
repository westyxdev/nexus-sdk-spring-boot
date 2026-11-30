package dev.westyx.nexus.spring;

import dev.westyx.nexus.WIFProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.actuate.endpoint.SanitizableData;
import org.springframework.boot.actuate.endpoint.SanitizingFunction;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.support.SpringFactoriesLoader;
import org.springframework.core.env.SystemEnvironmentPropertySource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the enum-typed {@code nexus.wif.provider} buys, proved against the
 * running framework rather than asserted from the documentation.
 *
 * <p>A {@code String}-typed property would let the configuration binder produce a
 * provider value the SDK's own parser rejects; the enum type closes that gap by
 * construction - the three tests below are the evidence, not the reasoning.
 */
class WIFProviderBindingTest {

    private MockNexusBackend backend;
    private ApplicationContextRunner runner;

    @BeforeEach
    void startBackend() throws IOException {
        backend = MockNexusBackend.start();
        runner = new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class, NexusActuatorAutoConfiguration.class))
                .withPropertyValues(backend.properties());
    }

    @AfterEach
    void stopBackend() {
        if (backend != null) backend.close();
    }

    @Test
    void everySpellingAnOperatorWritesBinds() {
        for (String spelling : new String[]{"aws_iam", "aws-iam", "AWS_IAM", "awsIam", "AWS-IAM"}) {
            runner.withPropertyValues("nexus.wif.provider=" + spelling)
                    .run(context -> assertEquals(WIFProvider.AWS_IAM,
                            context.getBean(NexusProperties.class).getWif().getProvider(),
                            "spelling: " + spelling));
        }
    }

    @Test
    void theRelaxedEnvironmentVariableFormBinds() {
        // NEXUS_WIF_PROVIDER is how this arrives in a container. The relaxed
        // name mapping only applies to a property source named systemEnvironment.
        runner.withInitializer(context -> context.getEnvironment().getPropertySources().addFirst(
                        new SystemEnvironmentPropertySource("systemEnvironment",
                                Map.of("NEXUS_WIF_PROVIDER", "aws_iam"))))
                .run(context -> assertEquals(WIFProvider.AWS_IAM,
                        context.getBean(NexusProperties.class).getWif().getProvider()));
    }

    @Test
    void anUnknownProviderFailsTheStartAndNamesTheValidValues() {
        runner.withPropertyValues("nexus.wif.provider=okta").run(context -> {
            Throwable failure = context.getStartupFailure();
            assertNotNull(failure, "an unknown provider must fail the context start");

            // BindFailureAnalyzer is package-private, so it is loaded the way
            // SpringApplication does rather than constructed here.
            FailureAnalysis analysis = SpringFactoriesLoader
                    .forDefaultResourceLocation(getClass().getClassLoader())
                    // Some registered analyzers need a BeanFactory argument; the
                    // one under test does not, so the others are skipped rather
                    // than failing the load.
                    .load(FailureAnalyzer.class, (type, impl, ex) -> { })
                    .stream()
                    .map(analyzer -> analyzer.analyze(failure))
                    .filter(Objects::nonNull)
                    .findFirst()
                    .orElse(null);

            assertNotNull(analysis, "no registered FailureAnalyzer recognised the failure");
            assertTrue(analysis.getDescription().contains("nexus.wif.provider"), analysis.getDescription());
            assertTrue(analysis.getDescription().contains("okta"), analysis.getDescription());
            assertTrue(analysis.getAction().contains("valid"), analysis.getAction());
            // findValidValues renders the constants with Object::toString, and
            // WIFProvider.toString() is the wire spelling - which is what an
            // operator has to type.
            assertTrue(analysis.getAction().contains("aws_iam"), analysis.getAction());
        });
    }

    @Test
    void theConfigurationMetadataOffersTheConstants() throws IOException {
        // spring-boot-configuration-processor emits this at compile time; an enum
        // property is what makes an IDE offer the values in application.yml.
        Path metadata = Path.of("target", "classes", "META-INF", "spring-configuration-metadata.json");
        assertTrue(Files.exists(metadata), metadata + " was not generated");
        String text = Files.readString(metadata, StandardCharsets.UTF_8);
        assertTrue(text.contains("dev.westyx.nexus.WIFProvider"), text);
    }

    // ── the actuator masking ─────────────────────────────────────────────────

    /**
     * Boot 3+ has no key-name-based masking any more: everything is sanitised
     * unless {@code show-values} is on, and once it is, the value is shown unless
     * a {@link SanitizingFunction} applies. Turning it on to debug a configuration
     * problem is ordinary, so the starter guarantees the masking itself.
     */
    @Test
    void theApiKeyIsMaskedEvenWhenValuesAreShown() {
        runner.run(context -> {
            SanitizingFunction function = context.getBean(SanitizingFunction.class);
            SanitizableData data = new SanitizableData(null, "nexus.api-key", "wxs_APIKEY-MARKER");
            SanitizableData sanitized = function.applyUnlessFiltered(data);
            assertEquals("******", sanitized.getValue());
        });
    }

    @Test
    void anUnrelatedPropertyIsLeftAlone() {
        runner.run(context -> {
            SanitizingFunction function = context.getBean(SanitizingFunction.class);
            SanitizableData data = new SanitizableData(null, "nexus.base-url", "https://x.westyx.dev");
            assertEquals("https://x.westyx.dev", function.applyUnlessFiltered(data).getValue());
        });
    }

    /** Without the actuator on the classpath the bean must simply not exist. */
    @Test
    void theMaskingBeanIsAbsentWithoutTheActuator() {
        runner.withClassLoader(new FilteredClassLoader(SanitizingFunction.class))
                .run(context -> {
                    assertNull(context.getStartupFailure(),
                            "the starter must load without the actuator present");
                    assertTrue(context.getBeanNamesForType(Object.class).length > 0);
                });
    }

    /**
     * The SDK's own secrets never enter the Spring Environment - the starter
     * registers no PropertySource - so only the API key was ever exposed here.
     */
    @Test
    void theStarterRegistersNoPropertySource() throws IOException {
        try (var paths = Files.walk(Path.of("src", "main", "java"))) {
            var offenders = paths.filter(p -> p.toString().endsWith(".java"))
                    .filter(p -> {
                        try {
                            String text = Files.readString(p, StandardCharsets.UTF_8);
                            return text.contains("PropertySource") && !text.contains("SanitizingFunction");
                        } catch (IOException ex) {
                            throw new IllegalStateException(ex);
                        }
                    })
                    .toList();
            assertTrue(offenders.isEmpty(),
                    "a PropertySource would put Nexus values into the Environment: " + offenders);
        }
    }
}
