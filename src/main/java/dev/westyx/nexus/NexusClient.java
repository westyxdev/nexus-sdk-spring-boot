package dev.westyx.nexus;

import dev.westyx.nexus.json.JsonValue;
import dev.westyx.nexus.json.NexusJson;
import dev.westyx.nexus.json.NexusJsonCodec;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * The Westyx Nexus Spring Boot SDK client.
 *
 * <p>Maintains a thread-safe, TTL-based local cache of the service's configs,
 * secrets, and feature flags. All data is populated via a single bulk call to
 * {@code GET /v1/sync} - individual per-key endpoints are not used.
 *
 * <p>Create a client with {@link #create(NexusConfig)}. The instance is safe
 * to share across threads; reads never block, and concurrent syncs coalesce so
 * an older response never replaces a newer one.
 */
public final class NexusClient implements AutoCloseable {

    // ── Constants ────────────────────────────────────────────────────────────

    private static final String SYNC_PATH = "/v1/sync";
    private static final String STREAM_PATH = "/v1/stream";
    private static final String TOKEN_EXCHANGE_PATH = "/v1/auth/token-exchange";
    private static final String EVALUATE_AB_PATH = "/v1/flags/evaluate-ab";
    private static final String SECRET_TYPE_TEXT = "text";
    private static final String HEADER_API_KEY = "X-Nexus-API-Key";
    private static final String HEADER_AUTHORIZATION = "Authorization";
    private static final String HEADER_IF_NONE_MATCH = "If-None-Match";
    private static final String HEADER_CONTENT_TYPE = "Content-Type";
    private static final String HEADER_ACCEPT = "Accept";
    private static final String HEADER_RETRY_AFTER = "Retry-After";
    static final String HEADER_SDK = "X-Nexus-SDK";
    private static final String CONTENT_TYPE_JSON = "application/json";
    private static final String JSON_FIELD_VALUE = "value";
    private static final String JSON_FIELD_SOURCE = "source";
    private static final String MSG_KEY_REQUIRED = "key must not be null";
    private static final String KEY_TYPE_SK = "sk";
    private static final String KEY_TYPE_PK = "pk";
    private static final String KEY_TYPE_WIF = "wif";
    private static final String KIND_FRONTEND = "frontend";
    private static final Duration DEFAULT_TTL = Duration.ofSeconds(60);
    private static final Duration SSE_ACTIVE_TTL = Duration.ofSeconds(60);
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(10);
    static final Duration SESSION_REFRESH_WINDOW = Duration.ofSeconds(60);
    private static final Duration BILLING_RETRY_INTERVAL = Duration.ofMinutes(5);
    private static final Duration ENVIRONMENT_RETRY_INTERVAL = Duration.ofMinutes(5);
    private static final Duration DEFAULT_STREAM_IDLE_TIMEOUT = Duration.ofSeconds(90);
    static final Duration MAX_STREAM_IDLE_TIMEOUT = Duration.ofHours(24);
    static final Duration STREAM_STABILITY_WINDOW = Duration.ofSeconds(30);
    static final int STARTUP_NAMES_LIMIT = 50;
    private static final int MAX_SYNC_ERRORS = 200;

    private static final long MIN_EXPIRES_IN_SECONDS = 60L;
    private static final long MAX_EXPIRES_IN_SECONDS = 24L * 60L * 60L; // 24h

    static final int MAX_SYNC_RESPONSE_BYTES = 16 * 1024 * 1024; // 16 MiB
    static final int MAX_EVALUATE_AB_RESPONSE_BYTES = 1024 * 1024; // 1 MiB
    static final int MAX_EXCHANGE_RESPONSE_BYTES = 1024 * 1024; // 1 MiB
    static final int MAX_SSE_LINE_LENGTH = 64 * 1024; // 64 KiB chars

    private static final String OP_SYNC = "sync";
    private static final String OP_STREAM = "stream";
    private static final String OP_TOKEN_EXCHANGE = "token-exchange";
    private static final String OP_EVALUATE_AB = "evaluateAB";

    private static final int MAX_STREAM_ERRORS = 3;
    private static final int[] BACKOFF_SECONDS = {1, 2, 4, 8, 16, 30};
    private static final int[] BG_BACKOFF_SECONDS = {1, 2, 4, 8, 16, 30, 60, 120, 300};
    private static final long[] DEFAULT_POLLING_SCHEDULE_MS =
            { 5 * 60_000L, 10 * 60_000L, 20 * 60_000L, 40 * 60_000L, 60 * 60_000L };
    private static final String SSE_AUTH_EXPIRING = "auth_expiring";

    static final String SDK_HEADER_VALUE = "spring-boot/" + loadSdkVersion();

    private static final Set<String> SSE_EVENT_TYPES = Set.of(
            "resync",
            "config.created", "config.updated", "config.deleted",
            "flag.created", "flag.updated", "flag.toggled", "flag.deleted",
            "secret.created", "secret.updated", "secret.deleted"
    );

    // ── Internal state ───────────────────────────────────────────────────────

    private final URI syncUrl;
    private final URI streamUrl;
    private final URI tokenExchangeUrl;
    private final URI evaluateAbUrl;
    private final String baseUrl;
    private final String apiKey;
    private final String keyType;
    private final Duration ttl;
    private final HttpClient syncHttpClient;
    private final HttpClient streamHttpClient;
    private final boolean ownsSyncHttpClient;
    private final boolean ownsStreamHttpClient;
    private final NexusJsonCodec json;
    private final NexusLogger logger;
    private final NexusStreamObserver observer;
    private final long[] pollingScheduleMs;
    private final Duration streamIdleTimeout;
    private final boolean logSyncErrors;

    private final WIFCredential wifCredential;
    private final ExchangeContext wifContext;
    private final String wifProvider;
    private final Runnable wifCloseHook;
    // A ReentrantLock rather than synchronized: held across token-exchange I/O so virtual threads do not pin.
    private final ReentrantLock sessionLock = new ReentrantLock();
    private volatile Session session;

    private final AtomicReference<SyncSnapshot> snapshot = new AtomicReference<>();
    private final AtomicBoolean isSyncing = new AtomicBoolean(false);
    // A ReentrantLock rather than synchronized: it is held across the request, and a virtual thread must not pin.
    private final ReentrantLock syncLock = new ReentrantLock();
    private final AtomicLong syncRequestGen = new AtomicLong(0);
    private volatile long syncCompletedGen = 0;

    private volatile Instant environmentRetryAt = Instant.EPOCH;
    private final AtomicBoolean environmentWarned = new AtomicBoolean(false);
    private final AtomicBoolean serviceLocked = new AtomicBoolean(false);
    private volatile boolean billingOverdue;
    private volatile Instant billingRetryAt = Instant.EPOCH;
    private volatile Instant quarantineUntil = null;
    private volatile Instant bgSyncRetryAt = Instant.EPOCH;
    private final AtomicInteger bgSyncFailures = new AtomicInteger(0);
    private final AtomicBoolean terminalHalted = new AtomicBoolean(false);

    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final Object streamLock = new Object();
    private volatile Thread streamThread;
    private volatile boolean streamShutdown;
    private volatile boolean streamActive;
    private final AtomicReference<InputStream> streamBody = new AtomicReference<>();
    private int pollingAttempts = 0;
    private final AtomicInteger streamFailures = new AtomicInteger();
    private final AtomicInteger streamBackoffIndex = new AtomicInteger();
    private final AtomicBoolean authRefreshInFlight = new AtomicBoolean(false);
    private final AtomicReference<Thread> authRefreshThread = new AtomicReference<>();

    private final CopyOnWriteArrayList<Runnable> snapshotListeners = new CopyOnWriteArrayList<>();

    private final FileSecrets fileSecrets;
    private final ApiErrors apiErrors;

    // ── Construction (private - use create) ──────────────────────────────────

    private NexusClient(
            URI syncUrl,
            URI streamUrl,
            URI tokenExchangeUrl,
            URI evaluateAbUrl,
            String baseUrl,
            String apiKey,
            String keyType,
            Duration ttl,
            HttpClients clients,
            NexusJsonCodec json,
            NexusLogger logger,
            NexusStreamObserver observer,
            WIFTokenSources.Resolved resolvedWif,
            StreamOptions streamOptions,
            SyncSnapshot initialSnapshot) {
        this.syncUrl = syncUrl;
        this.streamUrl = streamUrl;
        this.tokenExchangeUrl = tokenExchangeUrl;
        this.evaluateAbUrl = evaluateAbUrl;
        this.baseUrl = baseUrl;
        this.apiKey = apiKey;
        this.keyType = keyType;
        this.ttl = ttl;
        this.syncHttpClient = clients.sync();
        this.streamHttpClient = clients.stream();
        this.ownsSyncHttpClient = clients.ownsSync();
        this.ownsStreamHttpClient = clients.ownsStream();
        this.json = json;
        this.logger = logger;
        this.fileSecrets = new FileSecrets(logger);
        this.apiErrors = new ApiErrors(json, new ClientThrottles());
        this.observer = observer;
        this.wifCredential = resolvedWif.credential();
        this.wifContext = resolvedWif.context();
        this.wifProvider = resolvedWif.provider();
        this.wifCloseHook = resolvedWif.closeHook();
        this.pollingScheduleMs = streamOptions.pollingScheduleMs();
        this.streamIdleTimeout = streamOptions.idleTimeout();
        this.logSyncErrors = streamOptions.logSyncErrors();
        this.snapshot.set(initialSnapshot);
    }

    /**
     * Creates and initialises a new {@code NexusClient}.
     *
     * <p>Performs a <strong>blocking</strong> initial sync to populate the
     * local cache. Throws {@link NexusInitException} if the initial sync
     * fails - do not catch and ignore; the returned client would have no data.
     *
     * @throws NexusInitException if the initial sync fails for any reason
     * @throws IllegalArgumentException if required config values are missing or invalid
     */
    public static NexusClient create(NexusConfig config) {
        Endpoint endpoint = resolveEndpoint(config.baseUrl());
        URI baseUri = parseBaseUri(endpoint.value(), endpoint.source());

        boolean wifEnabled = config.wif() != null && config.wif().enabled();
        if (!wifEnabled && (config.apiKey() == null || config.apiKey().isBlank())) {
            throw new IllegalArgumentException("apiKey is required (or supply WIFConfig with enabled = true)");
        }

        String trimmed = endpoint.value().endsWith("/")
                ? endpoint.value().substring(0, endpoint.value().length() - 1)
                : endpoint.value();
        URI syncUrl = URI.create(trimmed + SYNC_PATH);
        URI streamUrl = URI.create(trimmed + STREAM_PATH);
        URI tokenExchangeUrl = URI.create(trimmed + TOKEN_EXCHANGE_PATH);
        URI evaluateAbUrl = URI.create(trimmed + EVALUATE_AB_PATH);

        Duration ttl = resolveTtl(config);
        StreamOptions streamOptions = new StreamOptions(
                java.util.Arrays.stream(resolvePollingSchedule(config.sseReconnectCooldown())).boxed().toList(),
                resolveStreamIdleTimeout(config.streamIdleTimeout()),
                config.logSyncErrors());
        NexusLogger logger = containedLogger(config.logger() != null ? config.logger() : NexusLogger.NOOP);
        NexusStreamObserver observer = config.observer() != null ? config.observer() : NexusStreamObserver.NOOP;
        NexusJsonCodec json = config.jsonCodec() != null ? config.jsonCodec() : NexusJson.autoDetect();
        HttpClients clients = resolveHttpClients(config, baseUri);

        String serverId = hostHeaderAuthority(baseUri);
        WIFTokenSources.Resolved resolvedWif = resolveWifOrCloseClients(config, serverId, trimmed, json, clients);

        String keyType = detectKeyType(config.apiKey(), resolvedWif.credential() != null);

        NexusClient client = new NexusClient(
                syncUrl, streamUrl, tokenExchangeUrl, evaluateAbUrl, trimmed,
                config.apiKey(), keyType, ttl,
                clients, json, logger, observer,
                resolvedWif, streamOptions, emptySnapshot());

        try {
            if (resolvedWif.credential() != null) {
                client.refreshSession();
            }
            client.sync();
            if (client.snapshot.get().syncedAt().equals(Instant.EPOCH)) {
                throw new IllegalStateException(
                        "initial sync returned 304 without a prior ETag - this is unexpected.");
            }
        } catch (NexusException ex) {
            client.cleanupOnInitFailure();
            throw new NexusInitException("initial sync failed: " + describeCause(ex), ex);
        } catch (Exception ex) {
            client.cleanupOnInitFailure();
            throw new NexusInitException("initial sync failed", ex);
        }

        logger.info("nexus: client ready (key_type=" + client.getKeyType()
                + ", kind=" + client.getKind()
                + ", wif=" + (resolvedWif.credential() != null ? "on" : "off")
                + ", json=" + json.describe()
                + ", ttl=" + ttl + ")");
        client.reportStartup(config.logger() != null);
        return client;
    }

    private static WIFTokenSources.Resolved resolveWifOrCloseClients(
            NexusConfig config, String serverId, String trimmed, NexusJsonCodec json, HttpClients clients) {
        WIFTokenSources.Resolved resolvedWif = null;
        try {
            resolvedWif = WIFTokenSources.resolve(config.wif(), serverId, trimmed, json);
            return resolvedWif;
        } finally {
            if (resolvedWif == null) {
                if (clients.ownsSync()) WIFTokenSources.shutdownHttpClient(clients.sync());
                if (clients.ownsStream()) WIFTokenSources.shutdownHttpClient(clients.stream());
            }
        }
    }

    private void cleanupOnInitFailure() {
        fileSecrets.cleanup();
        closeHttpClients();
        closeWifResources();
    }

    private static String loadSdkVersion() {
        try (InputStream in = NexusClient.class.getResourceAsStream("/dev/westyx/nexus/sdk.properties")) {
            if (in != null) {
                Properties props = new Properties();
                props.load(in);
                String v = props.getProperty("version", "").trim();
                if (!v.isEmpty() && !v.startsWith("${")) {
                    return v;
                }
            }
        } catch (IOException ignored) {
            // Fall through to package manifest version.
        }
        Package pkg = NexusClient.class.getPackage();
        if (pkg != null && pkg.getImplementationVersion() != null && !pkg.getImplementationVersion().isBlank()) {
            return pkg.getImplementationVersion().trim();
        }
        return "0.0.0-LOCAL";
    }

    /** Settings the stream and the sync path read, grouped to keep the constructor readable. */
    private record StreamOptions(List<Long> pollingSchedule, Duration idleTimeout, boolean logSyncErrors) {
        long[] pollingScheduleMs() {
            return pollingSchedule.stream().mapToLong(Long::longValue).toArray();
        }
    }

    private static SyncSnapshot emptySnapshot() {
        return new SyncSnapshot("", "", Map.of(), Map.of(), Map.of(), Instant.EPOCH, null, List.of());
    }

    /** The startup record: the names the first sync delivered, never a value. */
    private void reportStartup(boolean loggerSupplied) {
        SyncSnapshot snap = snapshot.get();
        String summary = startupSummary(snap.configs().keySet(), snap.secrets().keySet(), snap.flags().keySet());
        logger.info(summary);
        if (!loggerSupplied && "1".equals(WIFTokenSources.envLookup.apply(NexusLogger.LOG_STARTUP_ENV))) {
            System.err.println("westyx-nexus:" + summary.substring("nexus:".length()));
        }
    }

    static String startupSummary(Set<String> configs, Set<String> secrets, Set<String> flags) {
        return "nexus: client loaded configs=[" + startupNames(configs) + "] secrets=["
                + startupNames(secrets) + "] flags=[" + startupNames(flags) + "]";
    }

    /** Sorted, capped at {@link #STARTUP_NAMES_LIMIT} with a {@code +N more} entry, on one line. */
    static String startupNames(Set<String> keys) {
        List<String> names = keys.stream().sorted().toList();
        String listed = String.join(", ", names.subList(0, Math.min(names.size(), STARTUP_NAMES_LIMIT)));
        if (names.size() > STARTUP_NAMES_LIMIT) {
            listed += ", +" + (names.size() - STARTUP_NAMES_LIMIT) + " more";
        }
        return oneLine(listed);
    }

    /** Server-supplied text reaches any logger as one record, whatever the logger does with line breaks. */
    static String oneLine(String text) {
        return text.replace('\n', ' ').replace('\r', ' ');
    }

    /** A consumer logger that throws must not propagate into the SDK. */
    private static NexusLogger containedLogger(NexusLogger delegate) {
        return new NexusLogger() {
            @Override public void debug(String message) { swallow(() -> delegate.debug(message)); }
            @Override public void info(String message) { swallow(() -> delegate.info(message)); }
            @Override public void warn(String message) { swallow(() -> delegate.warn(message)); }
            @Override public void error(String message, Throwable cause) { swallow(() -> delegate.error(message, cause)); }
        };
    }

    private static void swallow(Runnable loggingCall) {
        try {
            loggingCall.run();
        } catch (RuntimeException ignored) {
            // A broken logger cannot be re-logged; drop it rather than fail the caller.
        }
    }

    /**
     * Parses and validates the base URL. Only {@code https} (or {@code http} on
     * loopback) is permitted; userinfo, query, and fragment components are rejected,
     * and any userinfo is redacted from error messages.
     */
    static URI parseBaseUri(String baseUrl, String source) {
        String safeUrl = redactUserInfo(baseUrl);
        URI baseUri;
        try {
            baseUri = new URI(baseUrl);
        } catch (URISyntaxException ex) {
            throw new IllegalArgumentException("invalid " + source + ": " + safeUrl);
        }
        if (baseUri.getHost() == null || baseUri.getHost().isBlank()) {
            throw new IllegalArgumentException("invalid " + source + ": host is empty (" + safeUrl + ")");
        }
        String scheme = baseUri.getScheme();
        if (scheme == null || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme))) {
            throw new IllegalArgumentException(
                    source + " must use https (got " + safeUrl + ") - plain http is allowed only for localhost/loopback");
        }
        if (baseUri.getRawUserInfo() != null) {
            throw new IllegalArgumentException(
                    "invalid " + source + ": userinfo credentials are not permitted (" + safeUrl + ")");
        }
        if (baseUri.getRawQuery() != null || baseUri.getRawFragment() != null) {
            throw new IllegalArgumentException(
                    "invalid " + source + ": query and fragment components are not permitted (" + safeUrl + ")");
        }
        if ("http".equalsIgnoreCase(scheme) && !isLoopbackHost(baseUri.getHost())) {
            throw new IllegalArgumentException(
                    source + " must use https (got " + safeUrl
                            + ") - plain http is allowed only for localhost/loopback");
        }
        return baseUri;
    }

    private static String redactUserInfo(String rawUrl) {
        if (rawUrl == null) return "null";
        int schemeEnd = rawUrl.indexOf("://");
        if (schemeEnd < 0) return rawUrl;
        int authStart = schemeEnd + 3;
        int pathStart = rawUrl.indexOf('/', authStart);
        int queryStart = rawUrl.indexOf('?', authStart);
        int fragStart = rawUrl.indexOf('#', authStart);
        int authEnd = rawUrl.length();
        if (pathStart >= 0 && pathStart < authEnd) authEnd = pathStart;
        if (queryStart >= 0 && queryStart < authEnd) authEnd = queryStart;
        if (fragStart >= 0 && fragStart < authEnd) authEnd = fragStart;
        int at = rawUrl.lastIndexOf('@', authEnd - 1);
        if (at >= authStart) {
            return rawUrl.substring(0, authStart) + "***@" + rawUrl.substring(at + 1);
        }
        return rawUrl;
    }

    /** An endpoint and the name of where it came from, for error messages. */
    record Endpoint(String value, String source) { }

    /** The configured value when set, else the stripped {@link NexusConfig#SERVICE_ENDPOINT_ENV}. */
    static Endpoint resolveEndpoint(String configured) {
        if (configured != null && !configured.isBlank())
            return new Endpoint(configured, "baseUrl");
        String fromEnv = WIFTokenSources.envLookup.apply(NexusConfig.SERVICE_ENDPOINT_ENV);
        if (fromEnv == null || fromEnv.isBlank())
            throw new IllegalArgumentException("baseUrl is required - set it in NexusConfig or set "
                    + NexusConfig.SERVICE_ENDPOINT_ENV);
        return new Endpoint(fromEnv.strip(), NexusConfig.SERVICE_ENDPOINT_ENV);
    }

    /** Validated, never coerced: a value that cannot be meant is rejected here; null means the default. */
    private static Duration resolveTtl(NexusConfig config) {
        Duration ttl = config.ttl() == null ? DEFAULT_TTL : config.ttl();
        if (ttl.isZero() || ttl.isNegative()) {
            throw new NexusConfigException("ttl",
                    "ttl must be a positive duration, got " + config.ttl()
                            + " - leave it unset (null) for the default of " + DEFAULT_TTL);
        }
        return ttl;
    }

    private static Duration resolveStreamIdleTimeout(Duration configured) {
        Duration idle = configured == null ? DEFAULT_STREAM_IDLE_TIMEOUT : configured;
        if (idle.isZero() || idle.isNegative()) {
            throw new NexusConfigException("streamIdleTimeout",
                    "streamIdleTimeout must be a positive duration, got " + configured
                            + " - leave it unset (null) for the default of " + DEFAULT_STREAM_IDLE_TIMEOUT);
        }
        if (idle.compareTo(MAX_STREAM_IDLE_TIMEOUT) > 0) {
            throw new NexusConfigException("streamIdleTimeout",
                    "streamIdleTimeout must not exceed " + MAX_STREAM_IDLE_TIMEOUT + ", got " + configured);
        }
        return idle;
    }

    /** The sync/stream HTTP client pair and independent ownership flags. */
    private record HttpClients(HttpClient sync, HttpClient stream, boolean ownsSync, boolean ownsStream) {}

    private static HttpClients resolveHttpClients(NexusConfig config, URI baseUri) {
        ClosedNetworkSupport.Resolved closedNet = ClosedNetworkSupport.resolve(
                config, baseUri, ClosedNetworkSupport.activeEnvLookup(WIFTokenSources.envLookup::apply));
        HttpClient customSync = config.httpClient();
        HttpClient customStream = config.streamHttpClient();
        if (customSync != null) {
            validateCustomHttpClient("httpClient", customSync);
        }
        if (customStream != null) {
            validateCustomHttpClient("streamHttpClient", customStream);
        }
        boolean ownsSync = customSync == null;
        boolean ownsStream = customStream == null;
        HttpClient sync = ownsSync ? buildHttpClient(closedNet) : customSync;
        HttpClient stream = ownsStream ? buildHttpClient(closedNet) : customStream;
        return new HttpClients(sync, stream, ownsSync, ownsStream);
    }

    private static HttpClient buildHttpClient(ClosedNetworkSupport.Resolved closedNet) {
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(HTTP_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER);
        if (closedNet.proxy() != null) {
            builder.proxy(ProxySelector.of(
                    InetSocketAddress.createUnresolved(closedNet.proxy().host(), closedNet.proxy().port())));
        }
        if (closedNet.sslContext() != null) {
            builder.sslContext(closedNet.sslContext());
        }
        return builder.build();
    }

    private static void validateCustomHttpClient(String option, HttpClient client) {
        if (client.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new NexusConfigException(option,
                    option + " must use Redirect.NEVER to prevent credential exfiltration on redirects");
        }
        if (client.cookieHandler().isPresent()) {
            throw new NexusConfigException(option,
                    option + " must not configure a CookieHandler to prevent ambient cookie leakage");
        }
    }

    // ── Public API ───────────────────────────────────────────────────────────

    /**
     * Subscribes to snapshot changes (new sync payloads or recovery from a
     * switched-off environment / locked service). Returns a handle that removes
     * the listener on {@link AutoCloseable#close()}.
     */
    public AutoCloseable onSnapshotChange(Runnable listener) {
        Objects.requireNonNull(listener, "listener must not be null");
        snapshotListeners.add(listener);
        return () -> snapshotListeners.remove(listener);
    }

    private void notifySnapshotListeners() {
        for (Runnable listener : snapshotListeners) {
            try {
                listener.run();
            } catch (RuntimeException ex) {
                logger.error("nexus: snapshot change listener threw an error", ex);
            }
        }
    }

    /**
     * Returns the resolved value for the given config key, or
     * {@link Optional#empty()} if absent.
     */
    public Optional<JsonValue> getConfig(String key) {
        ensureFresh();
        SyncSnapshot snap = snapshot.get();
        SyncSnapshot.ConfigEntry entry = snap.configs().get(key);
        if (entry == null || entry.value().isMissing()) return Optional.empty();
        return Optional.of(entry.value());
    }

    /**
     * Returns the config value bound to the requested type, or {@link Optional#empty()}
     * if the key is absent.
     *
     * @throws NexusException if the stored JSON value cannot be deserialised as {@code type}
     */
    public <T> Optional<T> getConfigAs(String key, Class<T> type) {
        return getConfig(key).map(value -> {
            try {
                return json.bind(value, type);
            } catch (NexusException ex) {
                throw new NexusException(
                        "config '" + key + "' cannot be deserialised as " + type.getSimpleName(), ex);
            }
        });
    }

    /**
     * Returns the plaintext value of a secret by key.
     *
     * @throws NexusPublicKeyException if the client uses a {@code wxp_} key
     * @throws NexusServiceKindMismatchException if the service {@code kind} reported
     *         by the server is {@code "frontend"} (frontend services are public by design)
     * @throws NexusSecretNotFoundException if the key is absent from the cache
     */
    public String getSecret(String key) {
        requireSecretAccess();
        ensureFresh();
        SyncSnapshot.SecretEntry entry = snapshot.get().secrets().get(key);
        if (entry == null) throw new NexusSecretNotFoundException(key);
        return entry.value();
    }

    private void requireSecretAccess() {
        if (isPublicKey()) throw new NexusPublicKeyException();
        if (KIND_FRONTEND.equals(getKind())) throw new NexusServiceKindMismatchException();
    }

    /**
     * Returns the {@code is_active} state of the named feature flag.
     * Returns {@code defaultValue} when the key is absent from the cache.
     * Never makes a network call - reads from the in-memory cache only.
     */
    public boolean getFlag(String key, boolean defaultValue) {
        return findFlag(key).orElse(defaultValue);
    }

    /**
     * Returns the {@code is_active} state of the named feature flag, or an empty
     * {@link Optional} when the flag is not defined.
     *
     * <p>Never makes a network call - reads from the in-memory cache only.
     */
    public Optional<Boolean> findFlag(String key) {
        ensureFresh();
        SyncSnapshot.FlagEntry entry = snapshot.get().flags().get(key);
        return entry == null ? Optional.empty() : Optional.of(entry.isActive());
    }

    /** Equivalent to {@code getFlag(key, false)}. */
    public boolean getFlag(String key) {
        return getFlag(key, false);
    }

    /**
     * Returns an unmodifiable snapshot of all config key-value pairs from the
     * in-memory cache.
     */
    public Map<String, JsonValue> getAllConfigs() {
        ensureFresh();
        SyncSnapshot snap = snapshot.get();
        Map<String, JsonValue> out = new LinkedHashMap<>(snap.configs().size());
        for (Map.Entry<String, SyncSnapshot.ConfigEntry> e : snap.configs().entrySet()) {
            out.put(e.getKey(), e.getValue().value());
        }
        return Collections.unmodifiableMap(out);
    }

    /**
     * Returns an unmodifiable snapshot of all feature flag key-is_active pairs
     * from the in-memory cache.
     */
    public Map<String, Boolean> getAllFlags() {
        ensureFresh();
        SyncSnapshot snap = snapshot.get();
        Map<String, Boolean> out = new LinkedHashMap<>(snap.flags().size());
        for (Map.Entry<String, SyncSnapshot.FlagEntry> e : snap.flags().entrySet()) {
            out.put(e.getKey(), e.getValue().isActive());
        }
        return Collections.unmodifiableMap(out);
    }

    /**
     * The effective key type: {@code "pk"} if the prefix or server sync says so,
     * otherwise the server-reported {@code key_type} (such as {@code "wif"} or {@code "sk"}).
     */
    public String getKeyType() {
        if (isPublicKey()) return KEY_TYPE_PK;
        String snapKeyType = snapshot.get().keyType();
        if (snapKeyType != null && !snapKeyType.isEmpty()) {
            return snapKeyType;
        }
        return keyType;
    }

    private boolean isPublicKey() {
        return KEY_TYPE_PK.equals(keyType) || KEY_TYPE_PK.equals(snapshot.get().keyType());
    }

    /**
     * Service kind reported by the server ({@code "backend"}, {@code "frontend"},
     * or {@code ""} when omitted), consulting the latest sync snapshot and falling
     * back to the active WIF session's {@code service_kind}.
     */
    public String getKind() {
        String snapKind = snapshot.get().kind();
        if (snapKind != null && !snapKind.isEmpty()) {
            return snapKind;
        }
        Session s = session;
        if (s != null && s.serviceKind() != null && !s.serviceKind().isEmpty()) {
            return s.serviceKind();
        }
        return "";
    }

    /**
     * {@code true} after the server returned HTTP 402 Payment Required.
     */
    public boolean isBillingOverdue() {
        return billingOverdue;
    }

    /** The timestamp of the last successful sync. */
    public Instant getSyncedAt() {
        return snapshot.get().syncedAt();
    }

    /** True while an SSE stream is connected and pushing live updates. */
    public boolean isStreamConnected() {
        return streamActive;
    }

    /**
     * Returns the absolute path to the on-disk materialised value of a
     * {@code type="file"} secret. Empty if the key is unknown or the secret is
     * of {@code type="text"}.
     *
     * @throws NexusPublicKeyException if the client uses a {@code wxp_} key
     * @throws NexusServiceKindMismatchException if the service {@code kind} is {@code "frontend"}
     */
    public Optional<String> getSecretFilePath(String key) {
        requireSecretAccess();
        ensureFresh();
        return fileSecrets.path(key).map(path -> path.toAbsolutePath().toString());
    }

    /**
     * Batch evaluation of feature flags with AB Testing semantics.
     */
    public Map<String, Boolean> evaluateAB(List<String> keys, String userId, Map<String, String> attributes) {
        Objects.requireNonNull(keys, "keys must not be null");
        Objects.requireNonNull(userId, "userId must not be null");
        if (wifCredential != null) {
            ensureSessionFresh();
        }

        Map<String, String> sent = new LinkedHashMap<>();
        if (attributes != null) {
            for (Map.Entry<String, String> e : attributes.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    sent.put(e.getKey(), e.getValue());
                }
            }
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keys", keys);
        body.put("user_id", userId);
        body.put("attributes", sent);
        String payload = json.write(body);

        HttpResponse<InputStream> resp = sendWithWif401Retry(OP_EVALUATE_AB, () -> {
            HttpRequest.Builder req = HttpRequest.newBuilder()
                    .uri(evaluateAbUrl)
                    .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                    .header(HEADER_CONTENT_TYPE, CONTENT_TYPE_JSON)
                    .header(HEADER_ACCEPT, CONTENT_TYPE_JSON)
                    .timeout(HTTP_TIMEOUT);
            applyCommonHeaders(req);
            return req;
        });

        InputStream response = expect(OP_EVALUATE_AB, resp, true, 200);
        JsonValue root;
        try {
            String raw = readBoundedBody(response, MAX_EVALUATE_AB_RESPONSE_BYTES, OP_EVALUATE_AB);
            root = json.parse(raw);
        } catch (IOException ex) {
            throw new NexusException("evaluateAB response could not be read", ex);
        } catch (NexusException ex) {
            if (ex.getMessage() != null && ex.getMessage().contains("exceeded maximum size")) {
                throw ex;
            }
            throw new NexusException("evaluateAB response was not valid JSON", ex);
        }
        Map<String, Boolean> out = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> e : root.get("results").properties().entrySet()) {
            out.put(e.getKey(), e.getValue().asBoolean(false));
        }
        return Map.copyOf(out);
    }

    // ── Write API ────────────────────────────────────────────────────────────

    /**
     * Creates or updates a secret on the Nexus backend.
     */
    public void setSecret(String key, String value) throws NexusException {
        Objects.requireNonNull(key, MSG_KEY_REQUIRED);
        Objects.requireNonNull(value, "value must not be null");
        requireSecretAccess();
        if (wifCredential != null) {
            ensureSessionFresh();
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("key", key);
        body.put(JSON_FIELD_VALUE, value);
        body.put("type", SECRET_TYPE_TEXT);
        String payload = json.write(body);

        HttpResponse<InputStream> resp = sendWithWif401Retry("setSecret", () -> {
            HttpRequest.Builder req = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/v1/secrets"))
                    .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                    .header(HEADER_CONTENT_TYPE, CONTENT_TYPE_JSON)
                    .header(HEADER_ACCEPT, CONTENT_TYPE_JSON)
                    .timeout(HTTP_TIMEOUT);
            applyCommonHeaders(req);
            return req;
        });

        closeQuietly(expect("setSecret", resp, false, 201));
    }

    /**
     * Deletes a secret from the Nexus backend (all versions).
     */
    public void deleteSecret(String key) throws NexusException {
        Objects.requireNonNull(key, MSG_KEY_REQUIRED);
        validateSecretPathKey(key);
        requireSecretAccess();
        if (wifCredential != null) {
            ensureSessionFresh();
        }

        String encoded = encodePathSegment(key);
        HttpResponse<InputStream> resp = sendWithWif401Retry("deleteSecret", () -> {
            HttpRequest.Builder req = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/v1/secrets/" + encoded))
                    .DELETE()
                    .header(HEADER_ACCEPT, CONTENT_TYPE_JSON)
                    .timeout(HTTP_TIMEOUT);
            applyCommonHeaders(req);
            return req;
        });

        closeQuietly(expect("deleteSecret", resp, false, 200, 204));
    }

    /**
     * Deletes a specific version of a secret from the Nexus backend.
     */
    public void deleteSecretVersion(String key, int version) throws NexusException {
        Objects.requireNonNull(key, MSG_KEY_REQUIRED);
        validateSecretPathKey(key);
        if (version <= 0) {
            throw new IllegalArgumentException("version must be positive, got " + version);
        }
        requireSecretAccess();
        if (wifCredential != null) {
            ensureSessionFresh();
        }

        String encoded = encodePathSegment(key);
        HttpResponse<InputStream> resp = sendWithWif401Retry("deleteSecretVersion", () -> {
            HttpRequest.Builder req = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/v1/secrets/" + encoded + "?version=" + version))
                    .DELETE()
                    .header(HEADER_ACCEPT, CONTENT_TYPE_JSON)
                    .timeout(HTTP_TIMEOUT);
            applyCommonHeaders(req);
            return req;
        });

        closeQuietly(expect("deleteSecretVersion", resp, false, 200, 204));
    }

    static void validateSecretPathKey(String key) {
        if (key.isBlank() || ".".equals(key) || "..".equals(key)) {
            throw new IllegalArgumentException("invalid secret key: '" + key + "'");
        }
        for (int i = 0; i < key.length(); i++) {
            char c = key.charAt(i);
            if (c <= 0x1F || c == 0x7F) {
                throw new IllegalArgumentException("secret key must not contain control characters");
            }
        }
    }

    /** RFC 3986 percent-encoding for a single path segment (spaces -> %20, never '+'). */
    static String encodePathSegment(String segment) {
        byte[] bytes = segment.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(bytes.length);
        for (byte b : bytes) {
            int u = b & 0xFF;
            if ((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') || (u >= '0' && u <= '9')
                    || u == '-' || u == '.' || u == '_' || u == '~') {
                sb.append((char) u);
            } else {
                sb.append('%');
                sb.append(Character.toUpperCase(Character.forDigit((u >> 4) & 0xF, 16)));
                sb.append(Character.toUpperCase(Character.forDigit(u & 0xF, 16)));
            }
        }
        return sb.toString();
    }

    // ── Sync ─────────────────────────────────────────────────────────────────

    /**
     * Fetches the latest state from {@code GET /v1/sync} and atomically
     * replaces the local cache. Concurrent calls coalesce so bursts trigger at
     * most one active plus one trailing request.
     */
    public void sync() {
        if (wifCredential != null) {
            ensureSessionFresh();
        }
        long targetGen = syncRequestGen.incrementAndGet();
        syncLock.lock();
        try {
            syncCoalesced(targetGen);
        } finally {
            syncLock.unlock();
        }
    }

    private void syncCoalesced(long targetGen) {
        if (syncCompletedGen >= targetGen) {
            return;
        }
        long startGen = syncRequestGen.get();
        syncLocked();
        syncCompletedGen = startGen;
    }

    private void syncLocked() {
        SyncSnapshot current = snapshot.get();
        SyncSnapshot next;
        try {
            next = fetchSnapshot(current.etag());
        } catch (NexusException ex) {
            throw ex;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new NexusException("sync interrupted", ex);
        } catch (Exception ex) {
            throw new NexusException("sync failed: " + describeCause(ex), ex);
        }

        // 200 and 304 alike clear the throttles - a 304 is a successful sync.
        boolean hadHold = !environmentRetryAt.equals(Instant.EPOCH) || serviceLocked.get();
        billingOverdue = false;
        environmentRetryAt = Instant.EPOCH;
        environmentWarned.set(false);
        serviceLocked.set(false);
        bgSyncFailures.set(0);
        bgSyncRetryAt = Instant.EPOCH;
        terminalHalted.set(false);

        if (next == null) {
            // 304 Not Modified - reset TTL only.
            snapshot.set(new SyncSnapshot(
                    current.keyType(), current.kind(), current.configs(), current.secrets(),
                    current.flags(), Instant.now(), current.etag(), current.errors()));
            logger.debug("nexus: sync 304 Not Modified - cache retained");
            if (hadHold) {
                notifySnapshotListeners();
            }
            return;
        }

        snapshot.set(next);
        if (!closed.get()) {
            fileSecrets.materialise(next.secrets());
        }
        reportNewSyncErrors(current.errors(), next.errors());
        notifySnapshotListeners();
        logger.debug("nexus: sync OK - configs=" + next.configs().size()
                + " secrets=" + next.secrets().size()
                + " flags=" + next.flags().size()
                + " key_type=" + next.keyType()
                + " kind=" + next.kind());
    }

    /**
     * The resources the last sync reported it did not deliver - empty when everything
     * arrived. Each reads as absent; see {@link NexusConfig#logSyncErrors()}.
     */
    public List<SyncError> getSyncErrors() {
        return snapshot.get().errors();
    }

    private void reportNewSyncErrors(List<SyncError> previous, List<SyncError> current) {
        if (!logSyncErrors) return;
        Set<List<String>> seen = new HashSet<>();
        for (SyncError e : previous) seen.add(syncErrorIdentity(e));
        for (SyncError e : current) {
            if (seen.contains(syncErrorIdentity(e))) continue;
            logger.warn(oneLine("nexus: the server did not deliver a resource - code=" + e.code()
                    + " resource_type=" + e.resourceType() + " key=" + e.key()
                    + (e.secret() == null ? "" : " secret=" + e.secret())
                    + " detail=" + e.detail()));
        }
    }

    private static List<String> syncErrorIdentity(SyncError e) {
        return java.util.Arrays.asList(e.code(), e.resourceType(), e.key(), e.secret());
    }

    // ── SSE stream ───────────────────────────────────────────────────────────

    /**
     * Starts the SSE live-update stream in a daemon background thread.
     * No-op once {@link #close()} has been called.
     */
    public void connectStream() {
        synchronized (streamLock) {
            if (closed.get() || streamThread != null) return;
            streamShutdown = false;
            Thread t = new Thread(this::runStream, "nexus-sse");
            t.setDaemon(true);
            streamThread = t;
            t.start();
        }
    }

    /** Stops the SSE stream. Safe to call multiple times. */
    public void disconnectStream() {
        boolean wasActive;
        synchronized (streamLock) {
            wasActive = streamActive;
            streamShutdown = true;
            streamActive = false;
            Thread t = streamThread;
            if (t != null) {
                t.interrupt();
                streamThread = null;
            }
            closeQuietly(streamBody.get());
        }
        if (wasActive) dispatchObserver(() -> observer.onDisconnected(null));
    }

    Thread streamThreadForTest() {
        synchronized (streamLock) {
            return streamThread;
        }
    }

    private void clearStreamOnExit() {
        boolean wasActive;
        synchronized (streamLock) {
            if (streamThread != Thread.currentThread()) return;
            wasActive = streamActive;
            streamActive = false;
            streamThread = null;
        }
        if (wasActive) dispatchObserver(() -> observer.onDisconnected(null));
    }

    private void runStream() {
        while (!streamShutdown && !Thread.currentThread().isInterrupted()) {
            if (!runStreamIteration()) {
                return;
            }
        }
    }

    private boolean runStreamIteration() {
        try {
            connectAndReadStream();
            return false; // clean shutdown
        } catch (InterruptedException ex) {
            clearStreamOnExit();
            Thread.currentThread().interrupt();
            return false;
        } catch (StreamQuarantinedException ex) {
            awaitQuarantineClear(ex);
            return true;
        } catch (StreamTooManyRequestsException ex) {
            awaitRateLimitReconnect(ex);
            return true;
        } catch (StreamBillingOverdueException ex) {
            awaitBillingRetry();
            return true;
        } catch (StreamEnvironmentDisabledException ex) {
            awaitEnvironmentEnabled();
            return true;
        } catch (StreamServiceLockedException ex) {
            streamActive = false;
            dispatchObserver(() -> observer.onFallback(NexusStreamObserver.FALLBACK_REASON_SERVICE_LOCKED));
            dispatchObserver(() -> observer.onDisconnected(null));
            logger.warn("nexus: SSE refused - the service is locked (423); stopping stream reconnects");
            return false;
        } catch (StreamTerminalRefusalException ex) {
            streamActive = false;
            dispatchObserver(() -> observer.onDisconnected(ex.getCause()));
            logger.warn("nexus: SSE refused with terminal HTTP " + ex.status() + " - stopping stream reconnects");
            return false;
        } catch (Exception ex) {
            if (streamShutdown || Thread.currentThread().isInterrupted() || hasInterruptedCause(ex)) {
                clearStreamOnExit();
                if (!streamShutdown) Thread.currentThread().interrupt();
                return false;
            }
            awaitTransportReconnect(ex);
            return true;
        }
    }

    private static boolean hasInterruptedCause(Throwable ex) {
        for (Throwable c = ex; c != null; c = c.getCause()) {
            if (c instanceof InterruptedException) return true;
        }
        return false;
    }

    /** Moves to the cooldown schedule; the attempt after it starts the count and the backoff afresh. */
    private long cooldownDelay(String reason) {
        dispatchObserver(() -> observer.onFallback(reason));
        streamFailures.set(0);
        streamBackoffIndex.set(0);
        return pollingScheduleAt(pollingScheduleMs, pollingAttempts++);
    }

    private void awaitBillingRetry() {
        streamActive = false;
        long delayMs = BILLING_RETRY_INTERVAL.toMillis();
        logger.info("nexus: SSE refused - 402 Payment Required; reconnecting in " + delayMs + "ms");
        sleepQuietly(delayMs);
    }

    private void awaitEnvironmentEnabled() {
        streamActive = false;
        long delay = cooldownDelay(NexusStreamObserver.FALLBACK_REASON_ENVIRONMENT_DISABLED);
        logger.info("nexus: SSE refused - the environment is switched off; reconnecting in " + delay + "ms");
        sleepQuietly(delay);
    }

    private void awaitQuarantineClear(StreamQuarantinedException ex) {
        streamActive = false;
        long sleepSec = Math.min(ex.sleepSeconds(), 300L);
        logger.info("nexus: SSE 429 quarantined (reason=" + ex.quarantineCause().reason()
                + ") - sleeping " + sleepSec + "s before reconnect");
        sleepQuietly(sleepSec * 1000L);
    }

    private void awaitRateLimitReconnect(StreamTooManyRequestsException ex) {
        streamActive = false;
        Long retryAfter = ex.retryAfterSeconds();
        long delayMs;
        if (retryAfter != null) {
            dispatchObserver(() -> observer.onFallback(NexusStreamObserver.FALLBACK_REASON_RATE_LIMITED));
            delayMs = retryAfter * 1000L;
        } else {
            delayMs = cooldownDelay(NexusStreamObserver.FALLBACK_REASON_RATE_LIMITED);
        }
        logger.info("nexus: SSE 429 rate-limited - reconnecting in " + delayMs + "ms"
                + (retryAfter != null ? " (honoring Retry-After)" : ""));
        sleepQuietly(delayMs);
    }

    private void awaitTransportReconnect(Exception ex) {
        boolean wasActive = streamActive;
        streamActive = false;
        if (wasActive) dispatchObserver(() -> observer.onDisconnected(ex));
        sleepQuietly(transportErrorDelay(ex));
    }

    /**
     * Counts the failure and returns the wait before the next attempt (with ±20% jitter).
     * After {@code MAX_STREAM_ERRORS} in a row the stream falls back to the cooldown schedule.
     */
    long transportErrorDelay(Exception ex) {
        int attempt = streamFailures.incrementAndGet();
        logger.error("nexus: SSE transport error (attempt " + attempt + "/" + MAX_STREAM_ERRORS + ")", ex);
        if (attempt >= MAX_STREAM_ERRORS) {
            logger.info("nexus: SSE " + MAX_STREAM_ERRORS + " consecutive transport errors - falling back to TTL polling");
            long delay = cooldownDelay(NexusStreamObserver.FALLBACK_REASON_MAX_ERRORS);
            logger.info("nexus: SSE reconnect scheduled in " + delay + "ms");
            return delay;
        }
        dispatchObserver(() -> observer.onReconnectAttempt(attempt));
        long baseMs = BACKOFF_SECONDS[Math.min(streamBackoffIndex.getAndIncrement(), BACKOFF_SECONDS.length - 1)] * 1000L;
        return applyJitter(baseMs);
    }

    private static final SecureRandom JITTER_RANDOM = new SecureRandom();

    static long applyJitter(long baseMs) {
        if (baseMs <= 0L) return baseMs;
        double factor = 0.8 + JITTER_RANDOM.nextDouble() * 0.4;
        return Math.max(1L, Math.round(baseMs * factor));
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }

    private void connectAndReadStream() throws IOException, InterruptedException {
        if (wifCredential != null) {
            try {
                ensureSessionFresh();
            } catch (NexusServiceLockedException ex) {
                throw new StreamServiceLockedException();
            } catch (NexusEnvironmentDisabledException ex) {
                throw new StreamEnvironmentDisabledException();
            }
        }
        HttpResponse<InputStream> response = openStreamResponse();
        if (response.statusCode() == 401 && wifCredential != null) {
            closeQuietly(response.body());
            try {
                refreshSession();
            } catch (NexusServiceLockedException ex) {
                throw new StreamServiceLockedException();
            } catch (NexusEnvironmentDisabledException ex) {
                throw new StreamEnvironmentDisabledException();
            }
            response = openStreamResponse();
        }

        int status = response.statusCode();
        if (status == 429) {
            handleStreamRateLimited(response);
        }
        if (status != 200) throw streamRefusal(status, response.body());

        synchronized (streamLock) {
            if (streamShutdown || closed.get()) {
                closeQuietly(response.body());
                return;
            }
            streamActive = true;
            streamBody.set(response.body());
        }

        long connectedAtNanos = System.nanoTime();
        logger.info("nexus: SSE stream connected");
        dispatchObserver(observer::onConnected);

        readSseEvents(response.body(), connectedAtNanos);
    }

    private HttpResponse<InputStream> openStreamResponse() throws IOException, InterruptedException {
        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()
                .uri(streamUrl)
                .GET()
                .header(HEADER_ACCEPT, "text/event-stream")
                .header("Cache-Control", "no-cache")
                .timeout(Duration.ofHours(24));
        applyCommonHeaders(reqBuilder);
        return streamHttpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofInputStream());
    }

    private void resetStreamStabilityIfHealthy(long connectedAtNanos) {
        if ((System.nanoTime() - connectedAtNanos) >= STREAM_STABILITY_WINDOW.toNanos()) {
            pollingAttempts = 0;
            streamFailures.set(0);
            streamBackoffIndex.set(0);
        }
    }

    private NexusException streamRefusal(int status, InputStream body) {
        NexusException mapped = apiErrors.fromBody(OP_STREAM, status, body, false);
        if (mapped instanceof NexusEnvironmentDisabledException) {
            return new StreamEnvironmentDisabledException();
        }
        if (mapped instanceof NexusServiceLockedException) {
            return new StreamServiceLockedException();
        }
        if (mapped instanceof NexusBillingException) {
            return new StreamBillingOverdueException();
        }
        if (status == 401 || status == 404 || status == 410) {
            return new StreamTerminalRefusalException(status, mapped);
        }
        return new NexusException("unexpected stream status " + status, mapped);
    }

    private void handleStreamRateLimited(HttpResponse<InputStream> response) throws IOException {
        String body429;
        try (InputStream in = response.body()) {
            byte[] bytes = in.readNBytes(ApiErrors.ERROR_BODY_BYTES + 1);
            body429 = bytes.length <= ApiErrors.ERROR_BODY_BYTES
                    ? new String(bytes, StandardCharsets.UTF_8) : "";
        }
        NexusQuarantinedException qex = apiErrors.quarantine(body429);
        if (qex != null) {
            quarantineUntil = qex.expiresAt();
            dispatchObserver(() -> observer.onQuarantined(qex.reason(), qex.expiresAt()));
            long sleepSeconds = Math.max(5L,
                    Duration.between(Instant.now(), qex.expiresAt()).getSeconds());
            throw new StreamQuarantinedException(qex, sleepSeconds);
        }
        Long retryAfter = parseRetryAfterSeconds(response.headers().firstValue(HEADER_RETRY_AFTER));
        if (retryAfter == null) {
            throw new StreamTooManyRequestsException();
        }
        throw new StreamTooManyRequestsException(retryAfter);
    }

    private void readSseEvents(InputStream body, long connectedAtNanos) throws IOException, InterruptedException {
        IdleWatchdog watchdog = new IdleWatchdog(body, streamIdleTimeout);
        try (Reader reader = new InputStreamReader(body, StandardCharsets.UTF_8)) {
            watchdog.start();
            readLines(reader, watchdog, connectedAtNanos);
        } catch (IOException ex) {
            if (watchdog.fired()) {
                throw new IOException("SSE stream idle for " + streamIdleTimeout + " - reconnecting", ex);
            }
            throw ex;
        } finally {
            resetStreamStabilityIfHealthy(connectedAtNanos);
            watchdog.stop();
            streamBody.compareAndSet(body, null);
        }
    }

    private void readLines(Reader reader, IdleWatchdog watchdog, long connectedAtNanos)
            throws IOException, InterruptedException {
        String currentEvent = "";
        while (true) {
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException();
            }
            String line = readBoundedLine(reader, MAX_SSE_LINE_LENGTH);
            if (line == null) break;
            watchdog.touch();
            resetStreamStabilityIfHealthy(connectedAtNanos);
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException();
            }
            if (line.isEmpty()) {
                dispatchSseEvent(currentEvent);
                currentEvent = "";
            } else if (line.startsWith("event:")) {
                currentEvent = line.substring(6).trim();
            }
        }
        throw new IOException("SSE stream closed by server");
    }

    /** Reads one CR/LF-terminated line up to {@code maxChars}; throws IOException on overflow. */
    static String readBoundedLine(Reader reader, int maxChars) throws IOException {
        StringBuilder sb = new StringBuilder(128);
        int ch;
        boolean readAny = false;
        while ((ch = reader.read()) != -1) {
            readAny = true;
            if (ch == '\n') {
                if (!sb.isEmpty() && sb.charAt(sb.length() - 1) == '\r') {
                    sb.setLength(sb.length() - 1);
                }
                return sb.toString();
            }
            if (sb.length() >= maxChars) {
                throw new IOException("SSE line exceeded maximum length of " + maxChars + " characters");
            }
            sb.append((char) ch);
        }
        if (!readAny) return null;
        if (!sb.isEmpty() && sb.charAt(sb.length() - 1) == '\r') {
            sb.setLength(sb.length() - 1);
        }
        return sb.toString();
    }

    /** Closes the stream body when no line has arrived within the idle timeout. */
    private static final class IdleWatchdog implements Runnable {
        private final InputStream body;
        private final long idleNanos;
        private final Thread thread;
        private volatile long lastLineNanos = System.nanoTime();
        private volatile boolean stopped;
        private volatile boolean fired;

        IdleWatchdog(InputStream body, Duration idle) {
            this.body = body;
            this.idleNanos = idle.toNanos();
            this.thread = new Thread(this, "nexus-sse-idle");
            this.thread.setDaemon(true);
        }

        void start() { thread.start(); }

        void touch() { lastLineNanos = System.nanoTime(); }

        boolean fired() { return fired; }

        void stop() {
            stopped = true;
            LockSupport.unpark(thread);
        }

        @Override
        public void run() {
            while (!stopped) {
                long remaining = idleNanos - (System.nanoTime() - lastLineNanos);
                if (remaining <= 0) {
                    fired = true;
                    closeQuietly(body);
                    return;
                }
                LockSupport.parkNanos(this, remaining);
            }
        }
    }

    private static final class StreamEnvironmentDisabledException extends NexusException {
        StreamEnvironmentDisabledException() { super("environment switched off"); }
    }

    private static final class StreamServiceLockedException extends NexusException {
        StreamServiceLockedException() { super("service locked"); }
    }

    private static final class StreamBillingOverdueException extends NexusException {
        StreamBillingOverdueException() { super("billing overdue"); }
    }

    private static final class StreamTerminalRefusalException extends NexusException {
        private final int status;

        StreamTerminalRefusalException(int status, Throwable cause) {
            super("terminal stream refusal HTTP " + status, cause);
            this.status = status;
        }

        int status() { return status; }
    }

    private void dispatchSseEvent(String currentEvent) {
        if (SSE_AUTH_EXPIRING.equals(currentEvent)) {
            handleAuthExpiring();
        } else if (SSE_EVENT_TYPES.contains(currentEvent)) {
            dispatchObserver(() -> observer.onEvent(currentEvent));
            logger.debug("nexus: SSE event=" + currentEvent + " - triggering sync");
            try {
                sync();
            } catch (Exception ex) {
                logger.error("nexus: SSE-triggered sync failed", ex);
            }
        }
    }

    private void handleAuthExpiring() {
        if (wifCredential == null || closed.get()) return;
        dispatchObserver(() -> observer.onEvent(SSE_AUTH_EXPIRING));
        if (!authRefreshInFlight.compareAndSet(false, true)) return;
        Thread t = new Thread(() -> {
            try {
                if (!closed.get()) {
                    refreshSession();
                }
            } catch (Exception ex) {
                logger.error("nexus: pre-emptive WIF refresh failed", ex);
            } finally {
                authRefreshThread.set(null);
                authRefreshInFlight.set(false);
            }
        }, "nexus-wif-refresh");
        t.setDaemon(true);
        authRefreshThread.set(t);
        t.start();
    }

    private static final class StreamQuarantinedException extends RuntimeException {
        private final NexusQuarantinedException cause;
        private final long sleepSeconds;

        StreamQuarantinedException(NexusQuarantinedException cause, long sleepSeconds) {
            this.cause = cause;
            this.sleepSeconds = sleepSeconds;
        }

        NexusQuarantinedException quarantineCause() { return cause; }
        long sleepSeconds() { return sleepSeconds; }
    }

    private static final class StreamTooManyRequestsException extends RuntimeException {
        private final Long retryAfterSeconds;

        StreamTooManyRequestsException() { this.retryAfterSeconds = null; }
        StreamTooManyRequestsException(long retryAfterSeconds) { this.retryAfterSeconds = retryAfterSeconds; }
        Long retryAfterSeconds() { return retryAfterSeconds; }
    }

    private static Long parseRetryAfterSeconds(Optional<String> headerOpt) {
        if (headerOpt.isEmpty()) return null;
        try {
            long n = Long.parseLong(headerOpt.get().trim());
            if (n <= 0L) return null;
            return Math.max(5L, Math.min(300L, n));
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    // ── WIF / session ────────────────────────────────────────────────────────

    private void ensureSessionFresh() {
        Session s = session;
        if (s != null && !s.expiringSoon()) return;
        sessionLock.lock();
        try {
            s = session;
            if (s != null && !s.expiringSoon()) return;
            try {
                refreshSessionLocked();
            } catch (NexusException ex) {
                afterFailedRefresh(ex);
            }
        } finally {
            sessionLock.unlock();
        }
    }

    private void afterFailedRefresh(NexusException ex) {
        if (ex instanceof NexusWIFNotConfiguredException) throw ex;
        NexusException unwrapped = unwrapOperationalHold(ex);
        if (unwrapped != null) throw unwrapped;

        Session held = session;
        if (held != null && !held.isExpired()) {
            logger.warn("nexus: WIF session refresh failed - using the current session until it expires ("
                    + Duration.between(Instant.now(), held.expiresAt()).toSeconds() + "s left): " + ex.getMessage());
            return;
        }
        if (!apiKey.isBlank()) {
            logger.warn("nexus: WIF session refresh failed - falling back to the api key: " + ex.getMessage());
            return;
        }
        if (ex instanceof NexusSessionExpiredException) throw ex;
        throw new NexusSessionExpiredException("WIF session expired and refreshing it failed", ex);
    }

    private static NexusException unwrapOperationalHold(NexusException ex) {
        if (ex instanceof NexusServiceLockedException || ex instanceof NexusEnvironmentDisabledException) {
            return ex;
        }
        Throwable cause = ex.getCause();
        if (cause instanceof NexusServiceLockedException locked) return locked;
        if (cause instanceof NexusEnvironmentDisabledException disabled) return disabled;
        return null;
    }

    /** Package-private so a test can force the re-read a refresh performs. */
    void refreshSession() {
        sessionLock.lock();
        try {
            refreshSessionLocked();
        } finally {
            sessionLock.unlock();
        }
    }

    private void refreshSessionLocked() {
        if (wifCredential == null) return;

        if (wifCredential instanceof WIFCredential.Direct direct) {
            DirectSessionSource.IssuedSession issued = direct.source().fetch();
            validateSessionToken(issued.token());
            session = new Session(issued.token(), issued.expiresAt(), SESSION_REFRESH_WINDOW, "", wifProvider);
            logger.info("nexus: WIF session loaded from the " + wifProvider
                    + " credential (expires_at=" + issued.expiresAt() + ")");
            return;
        }

        ExchangePayloadSource source = ((WIFCredential.Exchange) wifCredential).source();
        ExchangeCredential credential;
        try {
            credential = source.resolveCredential(wifContext);
        } catch (NexusException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new NexusWIFTokenExchangeFailedException(
                    "WIF token-source failed: " + describeCause(ex), ex);
        }
        if (credential == null) {
            throw new NexusWIFTokenExchangeFailedException("WIF token-source produced no credential");
        }
        String payload = exchangeRequestBody(credential, json);

        HttpRequest req = HttpRequest.newBuilder()
                .uri(tokenExchangeUrl)
                .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                .header(HEADER_CONTENT_TYPE, CONTENT_TYPE_JSON)
                .header(HEADER_SDK, SDK_HEADER_VALUE)
                .timeout(HTTP_TIMEOUT)
                .build();

        HttpResponse<InputStream> resp;
        try {
            resp = syncHttpClient.send(req, HttpResponse.BodyHandlers.ofInputStream());
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new NexusWIFTokenExchangeFailedException(
                    "token-exchange transport: " + describeCause(ex), ex);
        } catch (IOException ex) {
            throw new NexusWIFTokenExchangeFailedException(
                    "token-exchange transport: " + describeCause(ex), ex);
        }

        if (resp.statusCode() != 200) {
            throw new NexusWIFTokenExchangeFailedException(
                    "token-exchange returned HTTP " + resp.statusCode(),
                    apiErrors.fromBody(OP_TOKEN_EXCHANGE, resp.statusCode(), resp.body(), false,
                            resp.headers().firstValue(HEADER_RETRY_AFTER)));
        }

        String bodyStr;
        try {
            bodyStr = readBoundedBody(resp.body(), MAX_EXCHANGE_RESPONSE_BYTES, OP_TOKEN_EXCHANGE);
        } catch (IOException ex) {
            throw new NexusWIFTokenExchangeFailedException(
                    "token-exchange transport: " + describeCause(ex), ex);
        } catch (NexusException ex) {
            throw new NexusWIFTokenExchangeFailedException(describeCause(ex), ex);
        }

        JsonValue root;
        try {
            root = json.parse(bodyStr);
        } catch (NexusException ex) {
            throw new NexusWIFTokenExchangeFailedException(
                    "token-exchange response was not valid JSON", ex);
        }
        String token = root.get("session_token").asString("");
        if (token.isEmpty()) {
            throw new NexusWIFTokenExchangeFailedException(
                    "token-exchange response missing session_token");
        }
        validateSessionToken(token);

        long expiresIn = root.get("expires_in").asLong(0L);
        if (expiresIn <= 0L) {
            throw new NexusWIFTokenExchangeFailedException(
                    "token-exchange response has a non-positive expires_in - refusing to avoid a refresh storm");
        }
        long clamped = Math.max(MIN_EXPIRES_IN_SECONDS, Math.min(expiresIn, MAX_EXPIRES_IN_SECONDS));
        Duration refreshWindow = computeRefreshWindow(clamped);

        String serviceKind = root.get("service_kind").asString("");
        String provider = root.get("wif_provider").asString(wifProvider);

        session = new Session(
                token,
                Instant.now().plusSeconds(clamped),
                refreshWindow,
                serviceKind,
                provider);
        logger.info("nexus: WIF session refreshed (provider=" + provider
                + ", expires_in=" + clamped + "s)");
    }

    static Duration computeRefreshWindow(long expiresInSeconds) {
        if (expiresInSeconds <= 120L) {
            return Duration.ofSeconds(Math.max(10L, expiresInSeconds / 4L));
        }
        return SESSION_REFRESH_WINDOW;
    }

    private static void validateSessionToken(String token) {
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c <= 0x1F || c == 0x7F) {
                throw new NexusWIFTokenExchangeFailedException(
                        "session_token contains illegal control characters");
            }
        }
    }

    private void applyCommonHeaders(HttpRequest.Builder req) {
        req.header(HEADER_SDK, SDK_HEADER_VALUE);
        applyAuth(req);
    }

    private void applyAuth(HttpRequest.Builder req) {
        Session s = session;
        if (s != null && (apiKey.isBlank() || !s.isExpired())) {
            req.header(HEADER_AUTHORIZATION, "Bearer " + s.token());
        } else {
            req.header(HEADER_API_KEY, apiKey);
        }
    }

    static String exchangeRequestBody(ExchangeCredential credential, NexusJsonCodec json) {
        if (credential instanceof ExchangeCredential.Oidc oidc) {
            return json.write(Map.of("oidc_token", oidc.token()));
        }
        ExchangeCredential.AwsIam aws = (ExchangeCredential.AwsIam) credential;
        Map<String, Object> sts = new LinkedHashMap<>();
        sts.put("headers", aws.headers());
        sts.put("body", aws.body());
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("provider", WIFProvider.AWS_IAM.wireValue());
        root.put("aws_sts_request", sts);
        return json.write(root);
    }

    private record Session(
            String token,
            Instant expiresAt,
            Duration refreshWindow,
            String serviceKind,
            String wifProvider) {
        boolean expiringSoon() {
            return Instant.now().plus(refreshWindow).isAfter(expiresAt);
        }

        boolean isExpired() {
            return Instant.now().isAfter(expiresAt);
        }

        @Override
        public String toString() {
            return "Session[token=***, expiresAt=" + expiresAt + ", serviceKind=" + serviceKind
                    + ", wifProvider=" + wifProvider + "]";
        }
    }

    // ── Internal helpers ─────────────────────────────────────────────────────

    static long[] resolvePollingSchedule(int[] raw) {
        if (raw == null) return DEFAULT_POLLING_SCHEDULE_MS;
        if (raw.length == 0) {
            throw new NexusConfigException("sseReconnectCooldown",
                    "sseReconnectCooldown must not be empty - leave it unset (null) for the default schedule");
        }
        long[] s = new long[raw.length];
        for (int i = 0; i < raw.length; i++) {
            if (raw[i] < 1) {
                throw new NexusConfigException("sseReconnectCooldown",
                        "sseReconnectCooldown[" + i + "] must be at least 1 minute, got " + raw[i]);
            }
            s[i] = raw[i] * 60_000L;
        }
        return s;
    }

    static long pollingScheduleAt(long[] schedule, int attempt) {
        return schedule[Math.min(attempt, schedule.length - 1)];
    }

    // ── Requests and their failures ─────────────────────────────────────────

    private HttpResponse<InputStream> sendWithWif401Retry(String operation, Supplier<HttpRequest.Builder> reqFactory) {
        HttpResponse<InputStream> response = send(operation, reqFactory.get());
        if (response.statusCode() == 401 && wifCredential != null) {
            closeQuietly(response.body());
            refreshSession();
            return send(operation, reqFactory.get());
        }
        return response;
    }

    private HttpResponse<InputStream> send(String operation, HttpRequest.Builder req) {
        try {
            return syncHttpClient.send(req.build(), HttpResponse.BodyHandlers.ofInputStream());
        } catch (IOException ex) {
            throw new NexusException(operation + " transport: " + describeCause(ex), ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new NexusException(operation + " interrupted", ex);
        }
    }

    // Walks the cause chain so JDK exceptions with null getMessage() (e.g. ConnectException) never format as "null".
    static String describeCause(Throwable ex) {
        Throwable cur = ex;
        for (int depth = 0; cur != null && depth < 16; depth++) {
            String msg = cur.getMessage();
            if (msg != null && !msg.isBlank()) {
                return msg;
            }
            cur = cur.getCause();
        }
        if (ex == null) {
            return "unknown error";
        }
        String simple = ex.getClass().getSimpleName();
        return simple.isEmpty() ? ex.getClass().getName() : simple;
    }

    private InputStream expect(String operation, HttpResponse<InputStream> response, boolean abAddon, int... ok) {
        int status = response.statusCode();
        for (int expected : ok) {
            if (status == expected) return response.body();
        }
        throw apiErrors.fromBody(operation, status, response.body(), abAddon,
                response.headers().firstValue(HEADER_RETRY_AFTER));
    }

    static String readBoundedBody(InputStream in, int maxBytes, String operation) throws IOException {
        try (in) {
            byte[] bytes = in.readNBytes(maxBytes + 1);
            if (bytes.length > maxBytes) {
                throw new NexusException(operation + " response exceeded maximum size of " + maxBytes + " bytes");
            }
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    private final class ClientThrottles implements ApiErrors.Throttles {
        @Override
        public void billingOverdue() {
            billingOverdue = true;
            billingRetryAt = Instant.now().plus(BILLING_RETRY_INTERVAL);
        }

        @Override
        public void environmentDisabled() {
            environmentRetryAt = Instant.now().plus(ENVIRONMENT_RETRY_INTERVAL);
            if (environmentWarned.compareAndSet(false, true)) {
                logger.warn("nexus: the environment is switched off in the Nexus console - serving the cached "
                        + "snapshot and retrying every " + ENVIRONMENT_RETRY_INTERVAL.toMinutes() + " minutes");
            }
        }

        @Override
        public void serviceLocked() {
            if (serviceLocked.compareAndSet(false, true)) {
                logger.warn("nexus: the service is locked in the Nexus console (HTTP 423) - serving the cached "
                        + "snapshot and halting background refreshes");
            }
        }

        @Override
        public void quarantined(NexusQuarantinedException quarantine) {
            quarantineUntil = quarantine.expiresAt();
            dispatchObserver(() -> observer.onQuarantined(quarantine.reason(), quarantine.expiresAt()));
        }
    }

    private static void closeQuietly(InputStream in) {
        if (in == null) return;
        try {
            in.close();
        } catch (IOException ignored) {
            // Nothing left to read from it either way.
        }
    }

    private void ensureFresh() {
        if (isBackgroundSyncSuppressed()) return;
        SyncSnapshot snap = snapshot.get();
        Duration effectiveTtl = streamActive && SSE_ACTIVE_TTL.compareTo(ttl) > 0 ? SSE_ACTIVE_TTL : ttl;
        if (Duration.between(snap.syncedAt(), Instant.now()).compareTo(effectiveTtl) < 0) return;

        if (!isSyncing.compareAndSet(false, true)) return;
        if (closed.get()) {
            isSyncing.set(false);
            return;
        }
        Thread t = new Thread(this::runBackgroundSync, "nexus-bg-sync");
        t.setDaemon(true);
        t.start();
    }

    private boolean isBackgroundSyncSuppressed() {
        if (closed.get() || terminalHalted.get() || serviceLocked.get()) return true;
        Instant now = Instant.now();
        return (billingOverdue && now.isBefore(billingRetryAt))
                || (quarantineUntil != null && now.isBefore(quarantineUntil))
                || now.isBefore(environmentRetryAt)
                || now.isBefore(bgSyncRetryAt);
    }

    private void runBackgroundSync() {
        try {
            sync();
        } catch (NexusBillingException ex) {
            logger.info("nexus: 402 Payment Required - throttling background refresh (next attempt in "
                    + BILLING_RETRY_INTERVAL.toSeconds() + "s)");
        } catch (NexusEnvironmentDisabledException ex) {
            logger.debug("nexus: background sync held - the environment is switched off");
        } catch (NexusServiceLockedException ex) {
            logger.debug("nexus: background sync halted - the service is locked (423)");
        } catch (NexusUnauthorizedException | NexusNotFoundException ex) {
            terminalHalted.set(true);
            logger.warn("nexus: background sync halted due to terminal error (" + ex.getMessage() + ")");
        } catch (NexusRateLimitedException ex) {
            long delayMs = ex.retryAfter()
                    .map(d -> Math.max(5_000L, Math.min(300_000L, d.toMillis())))
                    .orElseGet(this::nextBgBackoffMs);
            bgSyncRetryAt = Instant.now().plusMillis(delayMs);
            logger.warn("nexus: background sync rate-limited - backing off for " + delayMs + "ms");
        } catch (NexusApiException ex) {
            if (ex.statusCode() == 410) {
                terminalHalted.set(true);
                logger.warn("nexus: background sync halted - HTTP 410 (" + ex.errorCode() + ")");
            } else {
                long delayMs = nextBgBackoffMs();
                bgSyncRetryAt = Instant.now().plusMillis(delayMs);
                logger.error("nexus: background sync failed, backing off " + delayMs + "ms", ex);
            }
        } catch (Exception ex) {
            long delayMs = nextBgBackoffMs();
            bgSyncRetryAt = Instant.now().plusMillis(delayMs);
            logger.error("nexus: background sync failed, backing off " + delayMs + "ms", ex);
        } finally {
            isSyncing.set(false);
        }
    }

    private long nextBgBackoffMs() {
        int idx = Math.min(bgSyncFailures.getAndIncrement(), BG_BACKOFF_SECONDS.length - 1);
        return applyJitter(BG_BACKOFF_SECONDS[idx] * 1000L);
    }

    private static String detectKeyType(String apiKey, boolean wifEnabled) {
        if (apiKey == null || apiKey.isBlank()) {
            return wifEnabled ? KEY_TYPE_WIF : KEY_TYPE_SK;
        }
        return apiKey.startsWith("wxp_") ? KEY_TYPE_PK : KEY_TYPE_SK;
    }

    static String hostHeaderAuthority(URI uri) {
        String host = uri.getHost();
        if (host == null) {
            return "";
        }
        int port = uri.getPort();
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        boolean defaultPort = ("https".equals(scheme) && port == 443)
                || ("http".equals(scheme) && port == 80);
        return port < 0 || defaultPort ? host : host + ":" + port;
    }

    static boolean isLoopbackHost(String host) {
        if (host == null) return false;
        if ("localhost".equalsIgnoreCase(host)) return true;
        String h = host;
        if (h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
        }
        int zone = h.indexOf('%');
        if (zone >= 0) {
            h = h.substring(0, zone);
        }
        if (h.equals("::1") || h.equals("0:0:0:0:0:0:0:1")) {
            return true;
        }
        return isIpv4Loopback(h);
    }

    private static boolean isIpv4Loopback(String h) {
        String[] parts = h.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return false;
            for (int c = 0; c < part.length(); c++) {
                if (!Character.isDigit(part.charAt(c))) return false;
            }
            if (Integer.parseInt(part) > 255) return false;
        }
        return Integer.parseInt(parts[0]) == 127;
    }

    private SyncSnapshot fetchSnapshot(String etag) throws IOException, InterruptedException {
        HttpResponse<InputStream> response = sendSyncRequest(etag);
        if (response.statusCode() == 401 && wifCredential != null) {
            closeQuietly(response.body());
            refreshSession();
            response = sendSyncRequest(etag);
        }

        int status = response.statusCode();
        if (status == 304) {
            closeQuietly(response.body());
            return null;
        }
        if (status != 200) {
            throw apiErrors.fromBody(OP_SYNC, status, response.body(), false,
                    response.headers().firstValue(HEADER_RETRY_AFTER));
        }

        String raw = readBoundedBody(response.body(), MAX_SYNC_RESPONSE_BYTES, OP_SYNC);
        JsonValue root = json.parse(raw);
        if (root.isMissing() || root.isNull()) {
            throw new IOException("sync response body was empty");
        }

        String snapshotKeyType = root.get("key_type").asString(keyType);
        String serviceKind = root.get("service_kind").asString("");
        Map<String, SyncSnapshot.ConfigEntry> configs = decodeConfigs(root.get("configs"));
        Map<String, SyncSnapshot.SecretEntry> secrets = decodeSecrets(root.get("secrets"));
        Map<String, SyncSnapshot.FlagEntry> flags = decodeFlags(root.get("flags"));
        List<SyncError> errors = decodeSyncErrors(root.get("errors"));

        String newEtag = response.headers().firstValue("ETag").orElse(null);
        return new SyncSnapshot(snapshotKeyType, serviceKind, configs, secrets, flags, Instant.now(), newEtag, errors);
    }

    private HttpResponse<InputStream> sendSyncRequest(String etag) throws IOException, InterruptedException {
        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(syncUrl)
                .GET()
                .timeout(HTTP_TIMEOUT);
        applyCommonHeaders(b);
        if (etag != null && !etag.isEmpty()) {
            b.header(HEADER_IF_NONE_MATCH, etag);
        }
        return syncHttpClient.send(b.build(), HttpResponse.BodyHandlers.ofInputStream());
    }

    static List<SyncError> decodeSyncErrors(JsonValue node) {
        if (!node.isArray()) return List.of();
        List<SyncError> out = new ArrayList<>();
        for (JsonValue item : node.elements()) {
            if (out.size() == MAX_SYNC_ERRORS) break;
            String code = text(item.get("code"));
            String resourceType = text(item.get("resource_type"));
            String key = text(item.get("key"));
            if (code != null && resourceType != null && key != null) {
                String detail = text(item.get("detail"));
                out.add(new SyncError(code, resourceType, key, text(item.get("secret")), detail == null ? "" : detail));
            }
        }
        return List.copyOf(out);
    }

    private static String text(JsonValue v) {
        return ApiErrors.text(v);
    }

    private static Map<String, SyncSnapshot.ConfigEntry> decodeConfigs(JsonValue node) {
        Map<String, SyncSnapshot.ConfigEntry> out = new HashMap<>();
        for (Map.Entry<String, JsonValue> e : node.properties().entrySet()) {
            JsonValue v = e.getValue();
            out.put(e.getKey(), new SyncSnapshot.ConfigEntry(
                    v.get(JSON_FIELD_VALUE),
                    v.get(JSON_FIELD_SOURCE).asString("")
            ));
        }
        return out;
    }

    private static Map<String, SyncSnapshot.SecretEntry> decodeSecrets(JsonValue node) {
        Map<String, SyncSnapshot.SecretEntry> out = new HashMap<>();
        for (Map.Entry<String, JsonValue> e : node.properties().entrySet()) {
            JsonValue v = e.getValue();
            String type = v.get("type").asString(SECRET_TYPE_TEXT);
            if (type.isEmpty()) type = SECRET_TYPE_TEXT;
            out.put(e.getKey(), new SyncSnapshot.SecretEntry(
                    v.get(JSON_FIELD_VALUE).asString(""),
                    v.get("version").asInt(0),
                    type,
                    v.get(JSON_FIELD_SOURCE).asString("")
            ));
        }
        return out;
    }

    private static Map<String, SyncSnapshot.FlagEntry> decodeFlags(JsonValue node) {
        Map<String, SyncSnapshot.FlagEntry> out = new HashMap<>();
        for (Map.Entry<String, JsonValue> e : node.properties().entrySet()) {
            JsonValue v = e.getValue();
            out.put(e.getKey(), new SyncSnapshot.FlagEntry(
                    v.get("is_active").asBoolean(false),
                    v.get(JSON_FIELD_SOURCE).asString("")
            ));
        }
        return out;
    }

    private void dispatchObserver(Runnable r) {
        try {
            r.run();
        } catch (Exception ex) {
            logger.error("nexus: stream observer callback threw an error", ex);
        }
    }

    private void closeHttpClients() {
        if (ownsSyncHttpClient) {
            WIFTokenSources.shutdownHttpClient(syncHttpClient);
        }
        if (ownsStreamHttpClient) {
            WIFTokenSources.shutdownHttpClient(streamHttpClient);
        }
    }

    private void closeWifResources() {
        if (wifCloseHook != null) {
            try {
                wifCloseHook.run();
            } catch (RuntimeException ignored) {
                // Best-effort cleanup on shutdown.
            }
        }
    }

    /**
     * Stops the background SSE thread, cancels any pending auth refresh,
     * removes any materialised file-secrets, and releases owned HTTP/WIF resources.
     * Safe to call multiple times.
     */
    @Override
    public void close() {
        closed.set(true);
        disconnectStream();
        Thread refresh = authRefreshThread.getAndSet(null);
        if (refresh != null) {
            refresh.interrupt();
        }
        // Wait for any in-flight sync so it cannot materialise files after cleanup.
        syncLock.lock();
        try {
            fileSecrets.cleanup();
        } finally {
            syncLock.unlock();
        }
        closeHttpClients();
        closeWifResources();
    }
}
