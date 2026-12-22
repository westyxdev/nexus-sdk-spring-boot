package dev.westyx.nexus.spring;

import dev.westyx.nexus.ClosedNetworkSupport;
import dev.westyx.nexus.NexusClient;
import dev.westyx.nexus.NexusConfig;
import dev.westyx.nexus.NexusConfigException;
import dev.westyx.nexus.NexusLogger;
import dev.westyx.nexus.NexusStreamObserver;
import dev.westyx.nexus.WIFConfig;
import dev.westyx.nexus.WIFProvider;
import dev.westyx.nexus.json.NexusJsonCodec;
import dev.westyx.nexus.json.jackson2.Jackson2Codec;
import dev.westyx.nexus.json.jackson3.Jackson3Codec;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.NoSuchSslBundleException;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.SmartLifecycle;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * Spring Boot auto-configuration for the Westyx Nexus SDK.
 *
 * <p>Registers a singleton {@link NexusClient} bean when an endpoint is available:
 * {@code nexus.base-url}, or {@code WESTYX_SERVICE_ENDPOINT} in the environment
 * ({@code westyx dev run} sets it).
 *
 * <p>The bean performs a blocking initial sync during context startup, and a
 * {@link SmartLifecycle} component starts the SSE live-update stream after the
 * context finishes refreshing unless {@code nexus.stream=false}.
 *
 * <p>The auto-configuration backs off automatically if the user defines
 * their own {@code NexusClient} bean.
 *
 * <p>Works on Spring Boot 3 and 4 alike. Everything it uses - the annotations
 * below, {@code ObjectProvider}, the registration file - is identical on both;
 * the only difference between the two framework majors is which Jackson they
 * bring, and the nested bridge configurations below absorb that.
 */
@AutoConfiguration(afterName = {
        "org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration",
        "org.springframework.boot.autoconfigure.jackson.JacksonAutoConfiguration",
        "org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration"
})
@ConditionalOnClass(NexusClient.class)
@Conditional(OnNexusEndpointCondition.class)
@EnableConfigurationProperties(NexusProperties.class)
public class NexusAutoConfiguration {

    private final AtomicReference<NexusClient> autoConfiguredClient = new AtomicReference<>();
    private final AtomicBoolean streamLifecycleStarted = new AtomicBoolean(false);
    private final AtomicBoolean streamConnected = new AtomicBoolean(false);

    /**
     * Default SLF4J-backed adapter - replaced if the user provides their own
     * {@link NexusLogger} bean.
     */
    @Bean
    @ConditionalOnMissingBean
    public NexusLogger nexusLogger() {
        return new Slf4jNexusLogger();
    }

    /**
     * The {@link NexusClient} bean. Singleton-scoped: created once at startup,
     * shared across the whole application context.
     */
    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean
    public NexusClient nexusClient(
            NexusProperties props,
            Environment environment,
            NexusLogger logger,
            ObjectProvider<NexusJsonCodec> jsonCodecProvider,
            ObjectProvider<NexusStreamObserver> observerProvider,
            ObjectProvider<WIFConfig> wifConfigProvider,
            ObjectProvider<SslBundles> sslBundlesProvider) {

        String baseUrl = props.getBaseUrl();
        if (baseUrl == null || baseUrl.isBlank()) {
            String fromEnv = environment.getProperty(NexusConfig.SERVICE_ENDPOINT_ENV);
            if (fromEnv != null && !fromEnv.isBlank()) {
                baseUrl = fromEnv.strip();
            }
        }

        NexusConfig.Builder builder = NexusConfig.builder()
                .baseUrl(baseUrl)
                .logger(logger)
                .streamIdleTimeout(props.getStreamIdleTimeout())
                .sseReconnectCooldown(props.getSseReconnectCooldown())
                .logSyncErrors(props.isLogSyncErrors());

        if (props.getApiKey() != null && !props.getApiKey().isBlank()) {
            builder.apiKey(props.getApiKey());
        }
        if (props.getTtl() != null) {
            builder.ttl(props.getTtl());
        }
        Function<String, String> envLookup = environmentBackedLookup(environment);
        applyClosedNetworkConfig(builder, props, envLookup, logger, sslBundlesProvider);
        // Reuse the application's own JSON configuration where one is exposed,
        // so getConfigAs binds with the same modules and naming strategy as the
        // rest of the application. Falls back to classpath detection.
        NexusJsonCodec jsonCodec = jsonCodecProvider.getIfUnique();
        if (jsonCodec != null) {
            builder.jsonCodec(jsonCodec);
        }
        NexusStreamObserver observer = observerProvider.getIfUnique();
        if (observer != null) {
            builder.observer(observer);
        }

        // WIF resolution: prefer an explicit user-provided WIFConfig bean
        // (e.g. supplying a custom token-source). Otherwise build one from
        // the nexus.wif.* properties.
        WIFConfig wifBean = wifConfigProvider.getIfUnique();
        if (wifBean != null) {
            builder.wif(wifBean);
        } else if (wifEnabled(props, environment)) {
            builder.wif(wifFromProperties(props.getWif()));
        }

        NexusClient client = ClosedNetworkSupport.withEnvLookup(envLookup, () -> NexusClient.create(builder.build()));
        autoConfiguredClient.set(client);
        // Under lazy initialization, SmartLifecycle.start() may have already run before this bean was created.
        if (props.isStream() && streamLifecycleStarted.get() && streamConnected.compareAndSet(false, true)) {
            client.connectStream();
        }
        return client;
    }

    /**
     * Starts the SSE stream after context refresh completes and stops it on shutdown,
     * only for the auto-configured {@link NexusClient} (backing off when the user
     * defines their own {@code NexusClient} bean).
     */
    @Bean
    @ConditionalOnProperty(prefix = "nexus", name = "stream", havingValue = "true", matchIfMissing = true)
    @ConditionalOnMissingBean(NexusStreamLifecycle.class)
    NexusStreamLifecycle nexusStreamLifecycle() {
        return new NexusStreamLifecycle(autoConfiguredClient, streamLifecycleStarted, streamConnected);
    }

    /**
     * Enables WIF when {@code nexus.wif.enabled} is true; when unset and no API key
     * is configured, enables WIF only if {@code nexus.wif.provider} is explicitly set
     * or {@code WESTYX_SERVICE_ENDPOINT} local-dev mode is active (failing closed when
     * {@code nexus.base-url} is set without credentials).
     */
    static boolean wifEnabled(NexusProperties props, Environment environment) {
        Binder binder = Binder.get(environment);
        boolean switchSet = binder.bind("nexus.wif.enabled", Boolean.class).isBound();
        if (switchSet) return props.getWif().isEnabled();
        if (props.getApiKey() != null && !props.getApiKey().isBlank()) return false;
        boolean providerExplicit = binder.bind("nexus.wif.provider", String.class).isBound();
        if (providerExplicit) return true;
        boolean explicitBaseUrl = props.getBaseUrl() != null && !props.getBaseUrl().isBlank();
        if (explicitBaseUrl) return false;
        String devEndpoint = environment.getProperty(NexusConfig.SERVICE_ENDPOINT_ENV);
        return devEndpoint != null && !devEndpoint.isBlank();
    }

    private static Function<String, String> environmentBackedLookup(Environment environment) {
        Function<String, String> fallback = ClosedNetworkSupport.defaultEnvLookup();
        return key -> environment.containsProperty(key) ? environment.getProperty(key) : fallback.apply(key);
    }

    private static void applyClosedNetworkConfig(
            NexusConfig.Builder builder,
            NexusProperties props,
            Function<String, String> envLookup,
            NexusLogger logger,
            ObjectProvider<SslBundles> sslBundlesProvider) {
        if (props.getProxyPort() != null) {
            builder.proxyPort(props.getProxyPort());
        }
        if (props.getClosedNetwork() != null) {
            builder.closedNetwork(props.getClosedNetwork());
        }
        String explicitProxyUrl = trimToNull(props.getProxyUrl());
        if (explicitProxyUrl != null) {
            builder.proxyUrl(explicitProxyUrl);
        }
        String explicitCaCertFile = trimToNull(props.getCaCertFile());
        if (explicitCaCertFile != null) {
            builder.caCertFile(explicitCaCertFile);
        }
        String explicitSslBundle = trimToNull(props.getSslBundle());
        if (explicitSslBundle != null) {
            String effectiveCaCertFile = explicitCaCertFile != null
                    ? explicitCaCertFile
                    : trimToNull(envLookup.apply(NexusConfig.CA_CERT_ENV));
            if (effectiveCaCertFile != null) {
                throw new NexusConfigException("sslBundle",
                        "nexus.ssl-bundle cannot be combined with caCertFile / " + NexusConfig.CA_CERT_ENV);
            }
            builder.additionalTrustManager(resolveSslBundleTrustManager(explicitSslBundle, logger, sslBundlesProvider));
        }
    }

    private static X509ExtendedTrustManager resolveSslBundleTrustManager(
            String bundleName, NexusLogger logger, ObjectProvider<SslBundles> sslBundlesProvider) {
        SslBundles bundles = sslBundlesProvider.getIfAvailable();
        if (bundles == null) {
            throw new NexusConfigException("sslBundle",
                    "nexus.ssl-bundle '" + bundleName + "' was configured, but no SslBundles bean is available");
        }
        SslBundle bundle;
        try {
            bundle = bundles.getBundle(bundleName);
        } catch (NoSuchSslBundleException ex) {
            throw new NexusConfigException("sslBundle",
                    "unknown SSL bundle '" + bundleName + "' configured in nexus.ssl-bundle");
        }
        if (bundle.getStores() != null && bundle.getStores().getKeyStore() != null) {
            logger.warn("nexus: nexus.ssl-bundle '" + bundleName
                    + "' defines a key store, which is ignored because nexus.ssl-bundle is trust-only");
        }
        TrustManager[] managers = bundle.getManagers().getTrustManagers();
        if (managers != null) {
            for (TrustManager manager : managers) {
                if (manager instanceof X509ExtendedTrustManager extended) {
                    if (ClosedNetworkSupport.isEmptyTrustManager(extended)) {
                        throw new NexusConfigException("sslBundle",
                                "SSL bundle '" + bundleName + "' exposes no trusted CA issuers");
                    }
                    return extended;
                }
            }
        }
        throw new NexusConfigException("sslBundle",
                "SSL bundle '" + bundleName + "' does not expose an X509ExtendedTrustManager");
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.strip();
        return trimmed.isEmpty() ? null : trimmed;
    }

    static final class NexusStreamLifecycle implements SmartLifecycle {
        private final AtomicReference<NexusClient> clientRef;
        private final AtomicBoolean started;
        private final AtomicBoolean connected;

        NexusStreamLifecycle(AtomicReference<NexusClient> clientRef, AtomicBoolean started, AtomicBoolean connected) {
            this.clientRef = clientRef;
            this.started = started;
            this.connected = connected;
        }

        @Override
        public void start() {
            started.set(true);
            NexusClient client = clientRef.get();
            if (client != null && connected.compareAndSet(false, true)) {
                client.connectStream();
            }
        }

        @Override
        public void stop() {
            started.set(false);
            NexusClient client = clientRef.get();
            if (client != null && connected.compareAndSet(true, false)) {
                client.disconnectStream();
            }
        }

        @Override
        public boolean isRunning() {
            return started.get();
        }
    }

    /**
     * Maps {@code nexus.wif.*} onto the typed factories. Exhaustive over
     * {@link WIFProvider}, so a new provider cannot be added without deciding
     * what it means here.
     */
    private static WIFConfig wifFromProperties(NexusProperties.Wif wif) {
        String audience = wif.getAudience();
        boolean hasAudience = audience != null && !audience.isBlank();
        WIFConfig.Builder builder = switch (wif.getProvider()) {
            case AUTO -> hasAudience ? WIFConfig.auto(audience) : WIFConfig.auto();
            case KUBERNETES -> WIFConfig.kubernetes();
            case AWS -> WIFConfig.aws();
            case AWS_IAM -> WIFConfig.awsIam(wif.getAwsRegion());
            case GCP -> WIFConfig.gcp(hasAudience ? audience : WIFConfig.DEFAULT_AUDIENCE);
            // No audience means the AKS projected-token path, where none is involved.
            case AZURE -> hasAudience ? WIFConfig.azure(audience) : WIFConfig.azureFederated();
            case DEVELOPER -> WIFConfig.developer();
        };
        return builder.enabled(true).build();
    }

    /**
     * Bridges the application's Jackson 3 {@code JsonMapper} / {@code ObjectMapper}
     * into the SDK - the Spring Boot 4 path.
     *
     * <p>The Jackson 3 types are only referenced from inside this nested class,
     * and {@link ConditionalOnClass} is evaluated from bytecode metadata without
     * loading it, so on a classpath without Jackson 3 this configuration is
     * skipped rather than failing to load.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(tools.jackson.databind.ObjectMapper.class)
    static class Jackson3CodecConfiguration {

        @Bean
        @ConditionalOnMissingBean(NexusJsonCodec.class)
        NexusJsonCodec nexusJsonCodec(
                ObjectProvider<tools.jackson.databind.json.JsonMapper> jsonMappers,
                ObjectProvider<tools.jackson.databind.ObjectMapper> objectMappers) {
            tools.jackson.databind.json.JsonMapper jsonMapper = jsonMappers.getIfUnique();
            if (jsonMapper != null) {
                return Jackson3Codec.using(jsonMapper);
            }
            tools.jackson.databind.ObjectMapper mapper = objectMappers.getIfUnique();
            return mapper != null ? Jackson3Codec.using(mapper) : new Jackson3Codec();
        }
    }

    /**
     * Bridges the application's Jackson 2 {@code ObjectMapper} into the SDK -
     * the Spring Boot 3 path.
     *
     * <p>Deliberately inert when Jackson 3 is also present: an application with
     * both is a Spring Boot 4 application using the Jackson 2 compatibility
     * module, and its own beans are built on Jackson 3.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(com.fasterxml.jackson.databind.ObjectMapper.class)
    @ConditionalOnMissingClass("tools.jackson.databind.ObjectMapper")
    static class Jackson2CodecConfiguration {

        @Bean
        @ConditionalOnMissingBean(NexusJsonCodec.class)
        NexusJsonCodec nexusJsonCodec(ObjectProvider<com.fasterxml.jackson.databind.ObjectMapper> mappers) {
            com.fasterxml.jackson.databind.ObjectMapper mapper = mappers.getIfUnique();
            return mapper != null ? Jackson2Codec.using(mapper) : new Jackson2Codec();
        }
    }
}
