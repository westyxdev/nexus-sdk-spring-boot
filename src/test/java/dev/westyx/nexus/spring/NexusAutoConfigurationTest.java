package dev.westyx.nexus.spring;

import dev.westyx.nexus.NexusClient;
import dev.westyx.nexus.NexusConfig;
import dev.westyx.nexus.TestEnvironment;
import dev.westyx.nexus.WIFProvider;
import dev.westyx.nexus.NexusLogger;
import dev.westyx.nexus.json.NexusJsonCodec;
import dev.westyx.nexus.json.jackson3.Jackson3Codec;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.condition.ConditionEvaluationReport;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves the auto-configuration actually activates in a real application
 * context.
 *
 * <p>This is the test that catches a silently unregistered auto-configuration:
 * if the registration file name or the {@code @AutoConfiguration} contract ever
 * moves, the build stays green but no Nexus bean is ever created - the worst
 * possible failure mode, because nothing announces it. Compilation cannot tell
 * you; only starting a context can.
 *
 * <p>A {@link MockNexusBackend} stands in for the Nexus backend, because the
 * client performs a blocking initial sync during context startup.
 */
class NexusAutoConfigurationTest {

    private MockNexusBackend backend;
    private ApplicationContextRunner runner;

    @BeforeEach
    void startBackend() throws IOException {
        backend = MockNexusBackend.start();
        runner = new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                .withPropertyValues(backend.properties());
    }

    @AfterEach
    void stopBackend() {
        if (backend != null) backend.close();
    }

    @Test
    void autoConfigurationRegistersTheClient() {
        runner.run(context -> {
            assertNull(context.getStartupFailure(), "context failed to start");
            assertNotNull(context.getBean(NexusClient.class));
            assertEquals("postgres://localhost",
                    context.getBean(NexusClient.class).getConfig("database.url").orElseThrow().asString());
            assertTrue(context.getBean(NexusClient.class).getFlag("new.checkout"));
        });
    }

    @Test
    void propertiesBindFromTheEnvironment() {
        runner.withPropertyValues("nexus.ttl=90s", "nexus.wif.provider=kubernetes",
                        "nexus.stream-idle-timeout=45s", "nexus.log-sync-errors=false",
                        "nexus.sse-reconnect-cooldown=5,30")
                .run(context -> {
                    NexusProperties props = context.getBean(NexusProperties.class);
                    assertEquals("wxs_test", props.getApiKey());
                    assertEquals(Duration.ofSeconds(90), props.getTtl());
                    assertEquals(Duration.ofSeconds(45), props.getStreamIdleTimeout());
                    assertEquals(false, props.isLogSyncErrors());
                    org.junit.jupiter.api.Assertions.assertArrayEquals(new int[] {5, 30}, props.getSseReconnectCooldown());
                    assertEquals(WIFProvider.KUBERNETES, props.getWif().getProvider());
                    assertEquals(false, props.isStream());
                });
    }

    @Test
    void theSlf4jLoggerIsInstalledWithoutAnyConsumerConfiguration() {
        runner.run(context ->
                assertInstanceOf(Slf4jNexusLogger.class, context.getBean(NexusLogger.class)));
    }

    /**
     * The JSON codec bean is bridged from the application's own mapper, so
     * {@code getConfigAs} honours whatever modules and naming strategy the
     * application configured.
     */
    @Test
    void theJsonCodecIsBridgedFromTheApplicationMapper() {
        runner.withBean(tools.jackson.databind.ObjectMapper.class,
                        () -> tools.jackson.databind.json.JsonMapper.builder().build())
                .run(context -> {
                    NexusJsonCodec codec = context.getBean(NexusJsonCodec.class);
                    assertInstanceOf(Jackson3Codec.class, codec);
                    assertEquals("jackson3", codec.describe());
                });
    }

    @Test
    void aConsumerBeanWins() {
        runner.withUserConfiguration(CustomLoggerConfiguration.class)
                .run(context -> {
                    assertSame(CustomLoggerConfiguration.INSTANCE, context.getBean(NexusLogger.class));
                    // and the client is still created, using that logger
                    assertNotNull(context.getBean(NexusClient.class));
                });
    }

    @Test
    void aRejectedTtlFailsTheContextStartNamingTheOption() {
        // A bad value bound through @ConfigurationProperties must surface as a
        // comprehensible startup failure, not an opaque bean-creation error -
        // the option name has to reach the operator's log.
        runner.withPropertyValues("nexus.ttl=0s")
                .run(context -> {
                    assertNotNull(context.getStartupFailure(),
                            "a zero ttl must fail the context start");
                    String chain = failureChain(context.getStartupFailure());
                    assertTrue(chain.contains("ttl"),
                            "the failure must name the option, got: " + chain);
                });
    }

    @Test
    void aRejectedReconnectCooldownFailsTheContextStartNamingTheOption() {
        runner.withPropertyValues("nexus.sse-reconnect-cooldown=0")
                .run(context -> {
                    assertNotNull(context.getStartupFailure(), "a cooldown below one minute must fail the context start");
                    assertTrue(failureChain(context.getStartupFailure()).contains("sseReconnectCooldown"));
                });
    }

    @Test
    void aRejectedStreamIdleTimeoutFailsTheContextStartNamingTheOption() {
        runner.withPropertyValues("nexus.stream-idle-timeout=0s")
                .run(context -> {
                    assertNotNull(context.getStartupFailure(), "a zero idle timeout must fail the context start");
                    String chain = failureChain(context.getStartupFailure());
                    assertTrue(chain.contains("streamIdleTimeout"), "the failure must name the option, got: " + chain);
                });
    }

        private static String failureChain(Throwable t) {
        StringBuilder sb = new StringBuilder();
        for (Throwable c = t; c != null; c = c.getCause()) {
            sb.append(c.getMessage()).append(" | ");
        }
        return sb.toString();
    }

    @Test
    void nothingIsRegisteredWithoutABaseUrl() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                .run(context -> {
                    assertTrue(context.getBeansOfType(NexusClient.class).isEmpty(),
                            "the client must not be created without an endpoint");
                    StringBuilder report = new StringBuilder();
                    ConditionEvaluationReport.get(context.getBeanFactory()).getConditionAndOutcomesBySource()
                            .values().forEach(outcomes -> outcomes.forEach(
                                    o -> report.append(o.getOutcome().getMessage()).append('\n')));
                    assertTrue(report.toString().contains("did not find property or environment variable nexus.base-url, "
                            + "WESTYX_SERVICE_ENDPOINT"), report.toString());
                });
    }

    private ApplicationContextRunner bare() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                .withPropertyValues("nexus.stream=false");
    }

    @Test
    void theEndpointCanComeFromWestyxServiceEndpoint() {
        try (TestEnvironment ignored = TestEnvironment.with(Map.of(NexusConfig.SERVICE_ENDPOINT_ENV, backend.baseUrl()))) {
            bare().withPropertyValues("nexus.api-key=wxs_test", NexusConfig.SERVICE_ENDPOINT_ENV + "=" + backend.baseUrl())
                    .run(context -> {
                        assertNull(context.getStartupFailure(), "context failed to start");
                        assertTrue(context.getBean(NexusClient.class).getFlag("new.checkout"));
                    });
        }
    }

    @Test
    void thePropertyWinsOverTheVariable() {
        try (TestEnvironment ignored = TestEnvironment.with(Map.of(NexusConfig.SERVICE_ENDPOINT_ENV, "https://elsewhere.invalid"))) {
            runner.withPropertyValues(NexusConfig.SERVICE_ENDPOINT_ENV + "=https://elsewhere.invalid")
                    .run(context -> assertNull(context.getStartupFailure(), "the property must win"));
        }
    }

    /** No key and no nexus.wif.enabled: WIF with the configured provider, so westyx dev run needs no properties. */
    @Test
    void withoutAKeyWifIsTheDefault() {
        try (TestEnvironment ignored = TestEnvironment.with(Map.of("WESTYX_DEV_TOKEN", "dev-session"))) {
            bare().withPropertyValues("nexus.base-url=" + backend.baseUrl(), "nexus.wif.provider=developer")
                    .run(context -> {
                        assertNull(context.getStartupFailure(), "context failed to start");
                        assertNotNull(context.getBean(NexusClient.class));
                    });
        }
    }

    @Test
    void wifSwitchedOffExplicitlyIsNotOverridden() {
        bare().withPropertyValues("nexus.base-url=" + backend.baseUrl(), "nexus.wif.enabled=false")
                .run(context -> assertNotNull(context.getStartupFailure(), "no key and WIF off cannot start"));
    }

    @Test
    void explicitBaseUrlWithoutKeyOrWifFailsClosed() {
        bare().withPropertyValues("nexus.base-url=" + backend.baseUrl())
                .run(context -> assertNotNull(context.getStartupFailure(),
                        "explicit nexus.base-url without api-key or explicit WIF must fail closed"));
    }

    @Test
    void relaxedBindingActivatesOnCamelCaseAndEnvVarBaseUrl() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                .withPropertyValues("nexus.baseUrl=" + backend.baseUrl(), "nexus.api-key=wxs_test", "nexus.stream=false")
                .run(context -> {
                    assertNull(context.getStartupFailure(), "camelCase nexus.baseUrl must activate auto-config");
                    assertNotNull(context.getBean(NexusClient.class));
                });
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(NexusAutoConfiguration.class))
                .withInitializer(ctx -> ctx.getEnvironment().getPropertySources().addFirst(
                        new org.springframework.core.env.SystemEnvironmentPropertySource("systemEnvironment",
                                Map.of("NEXUS_BASE_URL", backend.baseUrl(), "NEXUS_API_KEY", "wxs_test"))))
                .withPropertyValues("nexus.stream=false")
                .run(context -> {
                    assertNull(context.getStartupFailure(), "NEXUS_BASE_URL env-style binding must activate auto-config");
                    assertNotNull(context.getBean(NexusClient.class));
                });
    }

    @Test
    void multipleObjectMappersDoNotBreakAutoConfiguration() {
        runner.withBean("primaryMapper", tools.jackson.databind.ObjectMapper.class,
                        () -> tools.jackson.databind.json.JsonMapper.builder().build())
                .withBean("secondaryMapper", tools.jackson.databind.ObjectMapper.class,
                        () -> tools.jackson.databind.json.JsonMapper.builder().build())
                .run(context -> {
                    assertNull(context.getStartupFailure(), "multiple ObjectMapper beans must not throw NoUniqueBeanDefinitionException");
                    assertNotNull(context.getBean(NexusJsonCodec.class));
                    assertNotNull(context.getBean(NexusClient.class));
                });
    }

    @Test
    void actuatorSanitizerMasksAllCredentialFormsEvenWithoutEndpoint() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(NexusActuatorAutoConfiguration.class, NexusAutoConfiguration.class))
                .withPropertyValues(
                        "nexus.api-key=wxs_secret_1",
                        "nexus.api_key=wxs_secret_2",
                        "NEXUS_API_KEY=wxs_secret_3",
                        "WESTYX_DEV_TOKEN=dev_jwt_secret")
                .run(context -> {
                    assertNull(context.getStartupFailure());
                    assertTrue(context.getBeansOfType(NexusClient.class).isEmpty(), "no endpoint -> no client");
                    org.springframework.boot.actuate.endpoint.SanitizingFunction fn =
                            context.getBean("nexusApiKeySanitizingFunction",
                                    org.springframework.boot.actuate.endpoint.SanitizingFunction.class);
                    org.springframework.boot.actuate.env.EnvironmentEndpoint envEndpoint =
                            new org.springframework.boot.actuate.env.EnvironmentEndpoint(
                                    context.getEnvironment(),
                                    java.util.List.of(fn),
                                    org.springframework.boot.actuate.endpoint.Show.ALWAYS);
                    for (String key : java.util.List.of("nexus.api-key", "nexus.api_key", "NEXUS_API_KEY", "WESTYX_DEV_TOKEN")) {
                        var entry = envEndpoint.environmentEntry(key);
                        assertEquals(org.springframework.boot.actuate.endpoint.SanitizableData.SANITIZED_VALUE,
                                entry.getProperty().getValue(), "key " + key + " must be sanitized");
                    }
                });
    }

    @Test
    void actuatorConfigPropsEndpointMasksApiKey() {
        runner.withConfiguration(AutoConfigurations.of(NexusActuatorAutoConfiguration.class))
                .run(context -> {
                    assertNull(context.getStartupFailure());
                    org.springframework.boot.actuate.endpoint.SanitizingFunction fn =
                            context.getBean("nexusApiKeySanitizingFunction",
                                    org.springframework.boot.actuate.endpoint.SanitizingFunction.class);
                    org.springframework.boot.actuate.context.properties.ConfigurationPropertiesReportEndpoint endpoint =
                            new org.springframework.boot.actuate.context.properties.ConfigurationPropertiesReportEndpoint(
                                    java.util.List.of(fn),
                                    org.springframework.boot.actuate.endpoint.Show.ALWAYS);
                    endpoint.setApplicationContext(context);
                    var descriptor = endpoint.configurationProperties();
                    var ctxDesc = descriptor.getContexts().values().iterator().next();
                    var nexusBean = ctxDesc.getBeans().values().stream()
                            .filter(b -> "nexus".equals(b.getPrefix()))
                            .findFirst()
                            .orElseThrow();
                    assertEquals(org.springframework.boot.actuate.endpoint.SanitizableData.SANITIZED_VALUE,
                            nexusBean.getProperties().get("apiKey"));
                });
    }

    @Test
    void lazyInitializationStillConnectsStreamWhenClientIsCreated() {
        runner.withPropertyValues("nexus.stream=true")
                .withInitializer(ctx -> ctx.addBeanFactoryPostProcessor(bf -> {
                    if (bf.containsBeanDefinition("nexusClient")) {
                        bf.getBeanDefinition("nexusClient").setLazyInit(true);
                    }
                }))
                .run(context -> {
                    assertNull(context.getStartupFailure());
                    NexusAutoConfiguration.NexusStreamLifecycle lifecycle =
                            context.getBean(NexusAutoConfiguration.NexusStreamLifecycle.class);
                    assertTrue(lifecycle.isRunning());
                    NexusClient client = context.getBean(NexusClient.class);
                    assertNotNull(client);
                    // Cleanup
                    client.disconnectStream();
                });
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomLoggerConfiguration {

        // A no-op double: the test asserts this exact INSTANCE becomes the bean,
        // not that it emits anything, so every method discards.
        static final NexusLogger INSTANCE = new NexusLogger() {
            @Override public void debug(String message) { /* discard */ }
            @Override public void info(String message) { /* discard */ }
            @Override public void error(String message, Throwable cause) { /* discard */ }
        };

        @Bean
        NexusLogger nexusLogger() {
            return INSTANCE;
        }
    }
}
