package dev.westyx.nexus;

import java.util.Objects;

/**
 * Workload Identity Federation configuration.
 *
 * <p>Build one with the factory for the provider you want - the factory owns
 * that provider's options, so a combination that has no meaning cannot be
 * written down:
 *
 * <pre>
 * WIFConfig.kubernetes().build();
 * WIFConfig.gcp("westyx-nexus").build();
 * WIFConfig.awsIam("eu-central-1").build();
 * WIFConfig.azure("api://11111111-2222-3333-4444-555555555555").build();
 * WIFConfig.custom(ExchangePayloadSource.ofOidcToken(() -&gt; myProvider.token())).build();
 * </pre>
 *
 * <p>A factory-built configuration is enabled; {@code enabled(false)} builds a
 * disabled one for a consumer whose switch lives elsewhere. When the config is
 * {@code null} or disabled the SDK uses the static API-key flow.
 */
public final class WIFConfig {

    /** Service kind constants - values seen on the {@code service_kind} field of the sync response. */
    public static final String KIND_BACKEND = "backend";
    public static final String KIND_FRONTEND = "frontend";

    /** Default audience claim requested from cloud IMDS when none is configured. */
    public static final String DEFAULT_AUDIENCE = "westyx-nexus";

    private final boolean enabled;
    private final WIFProvider provider;
    private final String audience;
    private final String awsRegion;
    private final ExchangePayloadSource exchangeSource;

    private WIFConfig(Builder builder) {
        this.enabled = builder.enabled;
        this.provider = builder.provider;
        this.audience = builder.audience;
        this.awsRegion = builder.awsRegion;
        this.exchangeSource = builder.exchangeSource;
    }

    /** Master switch. {@code true} activates WIF. */
    public boolean enabled() { return enabled; }

    /**
     * The selected provider, or {@code null} for a consumer-supplied
     * {@link #custom(ExchangePayloadSource)} source - which is not one of the
     * providers the SDK knows how to discover, and is deliberately not a
     * bindable configuration value.
     */
    public WIFProvider provider() { return provider; }

    /**
     * Audience claim requested from the GCP / Azure IMDS. {@code null} means
     * {@link #DEFAULT_AUDIENCE}, and for the Azure AKS projected-token path it
     * means "no audience is involved".
     */
    public String audience() { return audience; }

    /**
     * AWS region for the {@link WIFProvider#AWS_IAM} STS endpoint. {@code null}
     * resolves it from the standard AWS region chain (env, shared config, EC2
     * IMDS fallback).
     */
    public String awsRegion() { return awsRegion; }

    /** The consumer-supplied source. Non-null exactly when {@link #provider()} is {@code null}. */
    public ExchangePayloadSource exchangeSource() { return exchangeSource; }

    // ── factories ────────────────────────────────────────────────────────────

    /** Detect the provider from the running environment. */
    public static Builder auto() {
        return new Builder(WIFProvider.AUTO);
    }

    /**
     * Detect the provider from the running environment, requesting
     * {@code audience} on the GCP / Azure IMDS branches.
     */
    public static Builder auto(String audience) {
        return new Builder(WIFProvider.AUTO).withAudience(requireAudience(audience, "auto"));
    }

    /** The Kubernetes projected service-account token. */
    public static Builder kubernetes() {
        return new Builder(WIFProvider.KUBERNETES);
    }

    /** The AWS IRSA web-identity token file ({@code $AWS_WEB_IDENTITY_TOKEN_FILE}). */
    public static Builder aws() {
        return new Builder(WIFProvider.AWS);
    }

    /**
     * SigV4-signed STS {@code GetCallerIdentity} - ECS/Fargate, Lambda, plain
     * EC2. Requires the AWS SDK for Java v2, which this starter declares
     * {@code <optional>}.
     *
     * @param region the STS region; {@code null} or blank uses the standard AWS
     *               region chain
     */
    public static Builder awsIam(String region) {
        Builder builder = new Builder(WIFProvider.AWS_IAM);
        builder.awsRegion = (region == null || region.isBlank()) ? null : region.strip();
        return builder;
    }

    /** The GCE metadata identity token. */
    public static Builder gcp(String audience) {
        return new Builder(WIFProvider.GCP).withAudience(requireAudience(audience, "gcp"));
    }

    /**
     * Azure Workload Identity - either AKS Workload Identity (exchanging
     * {@code $AZURE_FEDERATED_TOKEN_FILE} at Entra ID's v2.0 token endpoint when
     * the file env var is set) or Azure IMDS managed identity.
     *
     * @param audience your app registration's Application ID URI
     *                 ({@code api://<client-id>}). Azure AD rejects a generic
     *                 resource, so a blank value and the SDK's generic default
     *                 are refused here rather than at the first refresh.
     */
    public static Builder azure(String audience) {
        String value = requireAudience(audience, "azure");
        if (DEFAULT_AUDIENCE.equals(value)) {
            throw new NexusConfigException("audience",
                    "the Azure IMDS path needs your app registration's Application ID URI "
                            + "(api://<client-id>); the generic default \"" + DEFAULT_AUDIENCE
                            + "\" is not a valid Azure resource");
        }
        return new Builder(WIFProvider.AZURE).withAudience(value);
    }

    /**
     * The AKS Workload Identity projected token file
     * ({@code $AZURE_FEDERATED_TOKEN_FILE}) without an {@code api://} audience:
     * sends the projected JWT directly (backward-compatible path for a Nexus
     * {@code kubernetes} trust policy). For an Entra ID {@code azure} trust
     * policy on AKS, use {@link #azure(String)} with your {@code api://<client-id>}
     * Application ID URI instead.
     */
    public static Builder azureFederated() {
        return new Builder(WIFProvider.AZURE);
    }

    /**
     * The developer credential minted by {@code westyx dev setup} - an
     * already-issued Nexus session, used directly. Discovered ambiently; there
     * is nothing to configure.
     */
    public static Builder developer() {
        return new Builder(WIFProvider.DEVELOPER);
    }

    /**
     * A credential this SDK does not implement. The resulting configuration has
     * no {@link #provider()}: it is not one of the discoverable providers, and
     * it cannot be selected from {@code nexus.wif.provider}.
     */
    public static Builder custom(ExchangePayloadSource source) {
        Builder builder = new Builder(null);
        builder.exchangeSource = Objects.requireNonNull(source, "source must not be null");
        return builder;
    }

    private static String requireAudience(String audience, String factory) {
        if (audience == null || audience.isBlank()) {
            throw new NexusConfigException("audience",
                    "WIFConfig." + factory + "(audience) needs a non-blank audience");
        }
        return audience.strip();
    }

    /**
     * Carries the fields common to every provider. Provider-shaped options are
     * NOT here - they are reachable only through the factory that owns them,
     * which is what makes a meaningless combination unrepresentable.
     */
    public static final class Builder {
        private boolean enabled = true;
        private final WIFProvider provider;
        private String audience;
        private String awsRegion;
        private ExchangePayloadSource exchangeSource;

        private Builder(WIFProvider provider) {
            this.provider = provider;
        }

        private Builder withAudience(String audience) {
            this.audience = audience;
            return this;
        }

        /** Defaults to {@code true} on a factory-built config. */
        public Builder enabled(boolean enabled) {
            this.enabled = enabled;
            return this;
        }

        public WIFConfig build() {
            return new WIFConfig(this);
        }
    }
}
