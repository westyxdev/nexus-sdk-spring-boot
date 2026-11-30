package dev.westyx.nexus.spring;

import dev.westyx.nexus.WIFProvider;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * Bound from {@code application.properties} / {@code application.yml} under the
 * {@code nexus} prefix.
 *
 * <pre>
 * nexus.base-url=https://blue-ocean-a5rx7.westyx.dev   # optional: WESTYX_SERVICE_ENDPOINT when unset
 * nexus.api-key=wxs_...
 * nexus.ttl=60s         # optional, default 60s
 * nexus.stream=true     # optional, default true
 * nexus.stream-idle-timeout=90s   # optional: reconnect after this long without a line
 * nexus.sse-reconnect-cooldown=5,10,20,40,60   # optional, minutes after a stream fallback
 * nexus.log-sync-errors=true      # optional: warn about resources the server did not deliver
 *
 * # Workload Identity Federation (optional; replaces api-key when enabled):
 * nexus.wif.enabled=true
 * nexus.wif.provider=auto      # kubernetes | aws | aws_iam | gcp | azure | developer | auto
 * nexus.wif.audience=westyx-nexus
 * nexus.wif.aws-region=eu-central-1   # optional, aws_iam provider only
 * </pre>
 */
@ConfigurationProperties(prefix = "nexus")
public class NexusProperties {

    /** Full service endpoint URL, e.g. {@code https://<slug>.westyx.dev}. Unset, {@code WESTYX_SERVICE_ENDPOINT} is read. */
    private String baseUrl;

    /** Service-specific API key ({@code wxs_…} or {@code wxp_…}). Optional when WIF is enabled. */
    private String apiKey;

    /** Local cache TTL. Defaults to 60 seconds when null. */
    private Duration ttl;

    /** Whether to start the SSE live-update stream automatically. Defaults to true. */
    private boolean stream = true;

    /** How long the stream may deliver nothing, not even a keepalive, before it reconnects. Defaults to 90 seconds. */
    private Duration streamIdleTimeout;

    /** Minutes to wait before reconnecting the stream after a fallback; the last entry repeats. Defaults to 5, 10, 20, 40, 60. */
    private int[] sseReconnectCooldown;

    /** Log each resource the server reports it did not deliver as a warning, once. Defaults to true. */
    private boolean logSyncErrors = true;

    /** Workload Identity Federation settings. */
    private final Wif wif = new Wif();

    public String getBaseUrl() { return baseUrl; }
    public void setBaseUrl(String baseUrl) { this.baseUrl = baseUrl; }

    public String getApiKey() { return apiKey; }
    public void setApiKey(String apiKey) { this.apiKey = apiKey; }

    public Duration getTtl() { return ttl; }
    public void setTtl(Duration ttl) { this.ttl = ttl; }

    public boolean isStream() { return stream; }
    public void setStream(boolean stream) { this.stream = stream; }

    public Duration getStreamIdleTimeout() { return streamIdleTimeout; }
    public void setStreamIdleTimeout(Duration streamIdleTimeout) { this.streamIdleTimeout = streamIdleTimeout; }

    public int[] getSseReconnectCooldown() { return sseReconnectCooldown == null ? null : sseReconnectCooldown.clone(); }
    public void setSseReconnectCooldown(int[] sseReconnectCooldown) {
        this.sseReconnectCooldown = sseReconnectCooldown == null ? null : sseReconnectCooldown.clone();
    }

    public boolean isLogSyncErrors() { return logSyncErrors; }
    public void setLogSyncErrors(boolean logSyncErrors) { this.logSyncErrors = logSyncErrors; }

    public Wif getWif() { return wif; }

    /**
     * Workload Identity Federation sub-properties bound from
     * {@code nexus.wif.*}.
     */
    public static class Wif {
        /** Master switch. Unset, WIF is on exactly when {@code nexus.api-key} is not set. */
        private boolean enabled = false;
        /**
         * Provider selection. Bound leniently: {@code aws_iam}, {@code aws-iam},
         * {@code AWS_IAM} and {@code NEXUS_WIF_PROVIDER=aws_iam} all resolve to
         * the same constant, and an unknown value fails the context start with
         * the property, the value, its origin and the list of valid names.
         *
         * <p>A consumer-supplied {@code ExchangePayloadSource} is not selectable
         * here - it needs an object, so register a {@code WIFConfig} bean built
         * with {@code WIFConfig.custom(...)} instead.
         */
        private WIFProvider provider = WIFProvider.AUTO;
        /** Audience claim requested from cloud IMDS. Defaults to {@code westyx-nexus}. */
        private String audience;
        /**
         * AWS region for the {@code aws_iam} provider's STS endpoint
         * ({@code sts.<region>.amazonaws.com}). Optional - when unset the region
         * is taken from the standard AWS region chain (env, shared config, EC2
         * IMDS fallback). Ignored by every other provider.
         */
        private String awsRegion;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }

        public WIFProvider getProvider() { return provider; }
        public void setProvider(WIFProvider provider) {
            this.provider = provider == null ? WIFProvider.AUTO : provider;
        }

        public String getAudience() { return audience; }
        public void setAudience(String audience) { this.audience = audience; }

        public String getAwsRegion() { return awsRegion; }
        public void setAwsRegion(String awsRegion) { this.awsRegion = awsRegion; }
    }
}
