package dev.westyx.nexus;

import dev.westyx.nexus.json.NexusJsonCodec;

import java.net.http.HttpClient;
import java.time.Duration;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * Configuration for a {@link NexusClient}. Built with the {@link Builder}
 * pattern so that all fields can be set fluently and most are optional.
 *
 * <pre>
 * NexusConfig config = NexusConfig.builder()
 *     .baseUrl("https://blue-ocean-a5rx7.westyx.dev")
 *     .apiKey("wxs_...")
 *     .ttl(Duration.ofSeconds(60))
 *     .build();
 * </pre>
 *
 * <h2>Authentication</h2>
 *
 * <p>Either {@link Builder#apiKey(String)} <em>or</em>
 * {@link Builder#wif(WIFConfig)} (with {@code enabled = true}) must be set.
 * When both are set, WIF takes precedence and the SDK uses
 * {@code Authorization: Bearer} on requests instead of
 * {@code X-Nexus-API-Key}.
 */
public final class NexusConfig {

    /** The environment variable an unset {@link #baseUrl()} falls back to; {@code westyx dev run} sets it. */
    public static final String SERVICE_ENDPOINT_ENV = "WESTYX_SERVICE_ENDPOINT";
    /** Environment variable enabling closed-network loopback HTTP CONNECT proxy mode. */
    public static final String CLOSED_NETWORK_ENV = "WESTYX_CLOSED_NETWORK";
    /** Environment variable overriding the default loopback proxy port ({@value #DEFAULT_PROXY_PORT}). */
    public static final String PROXY_PORT_ENV = "WESTYX_PROXY_PORT";
    /** Environment variable specifying an explicit {@code http://} CONNECT proxy URL. */
    public static final String PROXY_URL_ENV = "WESTYX_PROXY_URL";
    /** Environment variable pointing to a PEM custom Root CA bundle augmenting JVM defaults. */
    public static final String CA_CERT_ENV = "WESTYX_CA_CERT";
    /** Default loopback port used by {@code wxnet-sidecar} in closed-network mode. */
    public static final int DEFAULT_PROXY_PORT = 24790;

    private final String baseUrl;
    private final String apiKey;
    private final Duration ttl;
    private final NexusLogger logger;
    private final HttpClient httpClient;
    private final HttpClient streamHttpClient;
    private final NexusJsonCodec jsonCodec;
    private final WIFConfig wif;
    private final NexusStreamObserver observer;
    private final int[] sseReconnectCooldown;
    private final Duration streamIdleTimeout;
    private final boolean logSyncErrors;
    private final Boolean closedNetwork;
    private final Integer proxyPort;
    private final String proxyUrl;
    private final String caCertFile;
    private final X509ExtendedTrustManager additionalTrustManager;

    private NexusConfig(Builder b) {
        this.baseUrl = b.baseUrl;
        // apiKey is optional when WIF is enabled.
        boolean wifEnabled = b.wif != null && b.wif.enabled();
        if ((b.apiKey == null || b.apiKey.isBlank()) && !wifEnabled) {
            throw new IllegalArgumentException("apiKey is required (or supply WIFConfig with enabled = true)");
        }
        if (b.apiKey != null && !b.apiKey.isEmpty()) {
            validateApiKey(b.apiKey);
        }
        this.apiKey = b.apiKey != null ? b.apiKey : "";
        this.ttl = b.ttl;
        this.logger = b.logger;
        this.httpClient = b.httpClient;
        this.streamHttpClient = b.streamHttpClient;
        this.jsonCodec = b.jsonCodec;
        this.wif = b.wif;
        this.observer = b.observer;
        this.sseReconnectCooldown = b.sseReconnectCooldown;
        this.streamIdleTimeout = b.streamIdleTimeout;
        this.logSyncErrors = b.logSyncErrors;
        this.closedNetwork = b.closedNetwork;
        this.proxyPort = b.proxyPort;
        this.proxyUrl = b.proxyUrl;
        this.caCertFile = b.caCertFile;
        this.additionalTrustManager = b.additionalTrustManager;
    }

    /**
     * The full service endpoint URL, e.g. {@code https://<slug>.westyx.dev}, or {@code null}
     * when unset - {@link NexusClient#create} then reads {@link #SERVICE_ENDPOINT_ENV}.
     */
    public String baseUrl() { return baseUrl; }

    /**
     * The service-specific API key ({@code wxs_…} or {@code wxp_…}).
     * May be the empty string when {@link #wif()} is configured.
     */
    public String apiKey() { return apiKey; }

    /**
     * Local cache TTL. {@code null} means use the default of 60 seconds. A zero
     * or negative duration is rejected at {@link NexusClient#create} with a
     * {@link NexusConfigException} naming the option.
     */
    public Duration ttl() { return ttl; }

    /**
     * Optional logger; {@code null} discards SDK logs, except that
     * {@code WESTYX_NEXUS_LOG_STARTUP=1} still writes the startup summary to stderr.
     */
    public NexusLogger logger() { return logger; }

    /**
     * Optional pre-built {@link HttpClient} used for short requests
     * ({@code /sync}, {@code /token-exchange}). The SDK builds its own when
     * {@code null}. Note: the SDK does <strong>not</strong> use this client
     * for the long-lived SSE stream - see {@link #streamHttpClient()}.
     */
    public HttpClient httpClient() { return httpClient; }

    /**
     * Optional pre-built {@link HttpClient} used for the long-lived SSE
     * stream. When {@code null} the SDK builds an internal stream-only
     * client with no request timeout.
     *
     * <p>Always supplied as a separate client so that a short
     * {@code httpClient} timeout cannot truncate the SSE stream.
     */
    public HttpClient streamHttpClient() { return streamHttpClient; }

    /**
     * Optional JSON codec. When {@code null} the SDK detects whichever Jackson
     * major is on the classpath - see
     * {@link dev.westyx.nexus.json.NexusJson#autoDetect()}.
     *
     * <p>Supply one to reuse a pre-configured mapper, so that
     * {@link NexusClient#getConfigAs(String, Class)} binds with your modules and
     * naming strategy. In a Spring Boot application the auto-configuration does
     * this for you from the application's own {@code ObjectMapper} bean.
     */
    public NexusJsonCodec jsonCodec() { return jsonCodec; }

    /**
     * Optional Workload Identity Federation configuration. When non-null
     * with {@code enabled = true}, the SDK exchanges an OIDC token for a
     * Nexus session JWT and uses bearer auth on subsequent calls.
     */
    public WIFConfig wif() { return wif; }

    /**
     * Optional structured-callback observer for SSE lifecycle events.
     * {@code null} resolves to {@link NexusStreamObserver#NOOP} at zero
     * overhead.
     */
    public NexusStreamObserver observer() { return observer; }

    /**
     * Schedule for reconnecting the SSE stream after falling back to TTL polling.
     * Unit: minutes. {@code null} = default [5, 10, 20, 40, 60]. Single value = fixed.
     * Array = custom schedule (stays at last value). An empty array or an entry
     * below 1 is rejected at {@link NexusClient#create} with a
     * {@link NexusConfigException} naming the option and the offending index.
     */
    public int[] sseReconnectCooldown() {
        // Copied on the way out: the array is the SDK's live reconnect schedule,
        // and handing out the original lets a caller rewrite it after the fact.
        return sseReconnectCooldown == null ? null : sseReconnectCooldown.clone();
    }

    /**
     * How long the stream may deliver nothing - not even a keepalive - before the client
     * treats the connection as dead and reconnects. {@code null} means 90 seconds; zero or
     * negative is rejected at {@link NexusClient#create} with a {@link NexusConfigException}.
     */
    public Duration streamIdleTimeout() { return streamIdleTimeout; }

    /**
     * Whether each resource the server reports it did not deliver is logged as a warning
     * (once, when it first appears). Default {@code true}; {@link NexusClient#getSyncErrors()}
     * lists them either way.
     */
    public boolean logSyncErrors() { return logSyncErrors; }

    /**
     * Nullable flag controlling closed-network loopback HTTP CONNECT proxy mode.
     * {@code null} falls back to {@link #CLOSED_NETWORK_ENV} (default {@code false}).
     * Explicit {@code false} disables the Nexus proxy even when environment variables are set.
     */
    public Boolean closedNetwork() { return closedNetwork; }

    /**
     * Nullable loopback proxy port in {@code 1..65535}. {@code null} falls back to
     * {@link #PROXY_PORT_ENV}, then {@value #DEFAULT_PROXY_PORT}. Validated even when proxy mode is disabled.
     */
    public Integer proxyPort() { return proxyPort; }

    /**
     * Optional explicit {@code http://} CONNECT proxy URL (no userinfo, query, fragment, or path).
     * {@code null} falls back to {@link #PROXY_URL_ENV}. Setting it implicitly enables proxy mode.
     */
    public String proxyUrl() { return proxyUrl; }

    /**
     * Optional PEM file path containing custom Root CA certificate(s) augmenting JVM default roots.
     * {@code null} falls back to {@link #CA_CERT_ENV}. Cannot be combined with {@link #additionalTrustManager()}.
     */
    public String caCertFile() { return caCertFile; }

    /**
     * Optional additional {@link X509ExtendedTrustManager} augmenting JVM default roots
     * (used by Spring Boot auto-configuration to bridge {@code nexus.ssl-bundle}).
     * Cannot be combined with {@link #caCertFile()} / {@link #CA_CERT_ENV}.
     */
    public X509ExtendedTrustManager additionalTrustManager() { return additionalTrustManager; }

    @Override
    public String toString() {
        return "NexusConfig{"
                + "baseUrl='" + ClosedNetworkSupport.redactUserInfo(baseUrl) + '\''
                + ", apiKey='" + (apiKey.isEmpty() ? "" : "***") + '\''
                + ", ttl=" + ttl
                + ", wif=" + (wif != null && wif.enabled())
                + ", streamIdleTimeout=" + streamIdleTimeout
                + ", logSyncErrors=" + logSyncErrors
                + ", closedNetwork=" + closedNetwork
                + ", proxyPort=" + proxyPort
                + ", proxyUrl='" + (proxyUrl == null ? "null" : ClosedNetworkSupport.redactUserInfo(proxyUrl)) + '\''
                + ", caCertFile='" + caCertFile + '\''
                + ", additionalTrustManager=" + (additionalTrustManager != null)
                + '}';
    }

    public static Builder builder() {
        return new Builder();
    }

    private static void validateApiKey(String apiKey) {
        if (!apiKey.equals(apiKey.strip())) {
            throw new IllegalArgumentException("apiKey must not contain leading or trailing whitespace");
        }
        for (int i = 0; i < apiKey.length(); i++) {
            char c = apiKey.charAt(i);
            if (c <= 0x1F || c == 0x7F) {
                throw new IllegalArgumentException("apiKey must not contain control characters");
            }
        }
    }

    /**
     * Mutable builder for {@link NexusConfig}.
     */
    public static final class Builder {
        private String baseUrl;
        private String apiKey;
        private Duration ttl;
        private NexusLogger logger;
        private HttpClient httpClient;
        private HttpClient streamHttpClient;
        private NexusJsonCodec jsonCodec;
        private WIFConfig wif;
        private NexusStreamObserver observer;
        private int[] sseReconnectCooldown;
        private Duration streamIdleTimeout;
        private boolean logSyncErrors = true;
        private Boolean closedNetwork;
        private Integer proxyPort;
        private String proxyUrl;
        private String caCertFile;
        private X509ExtendedTrustManager additionalTrustManager;

        public Builder baseUrl(String baseUrl) { this.baseUrl = baseUrl; return this; }
        public Builder apiKey(String apiKey) { this.apiKey = apiKey; return this; }
        public Builder ttl(Duration ttl) { this.ttl = ttl; return this; }
        public Builder logger(NexusLogger logger) { this.logger = logger; return this; }
        public Builder httpClient(HttpClient httpClient) { this.httpClient = httpClient; return this; }
        public Builder streamHttpClient(HttpClient streamHttpClient) { this.streamHttpClient = streamHttpClient; return this; }
        public Builder jsonCodec(NexusJsonCodec jsonCodec) { this.jsonCodec = jsonCodec; return this; }
        public Builder wif(WIFConfig wif) { this.wif = wif; return this; }
        public Builder observer(NexusStreamObserver observer) { this.observer = observer; return this; }
        public Builder sseReconnectCooldown(int[] sseReconnectCooldown) {
            this.sseReconnectCooldown = sseReconnectCooldown == null ? null : sseReconnectCooldown.clone();
            return this;
        }

        public Builder streamIdleTimeout(Duration streamIdleTimeout) { this.streamIdleTimeout = streamIdleTimeout; return this; }
        public Builder logSyncErrors(boolean logSyncErrors) { this.logSyncErrors = logSyncErrors; return this; }
        public Builder closedNetwork(Boolean closedNetwork) { this.closedNetwork = closedNetwork; return this; }
        public Builder proxyPort(Integer proxyPort) { this.proxyPort = proxyPort; return this; }
        public Builder proxyUrl(String proxyUrl) { this.proxyUrl = proxyUrl; return this; }
        public Builder caCertFile(String caCertFile) { this.caCertFile = caCertFile; return this; }
        public Builder additionalTrustManager(X509ExtendedTrustManager additionalTrustManager) {
            this.additionalTrustManager = additionalTrustManager;
            return this;
        }

        public NexusConfig build() {
            return new NexusConfig(this);
        }
    }
}
