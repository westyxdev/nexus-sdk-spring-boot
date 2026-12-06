package dev.westyx.nexus;

import dev.westyx.nexus.json.JsonValue;
import dev.westyx.nexus.json.NexusJsonCodec;

import java.io.IOException;
import java.io.InputStream;
import java.net.ProxySelector;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Provider-specific exchange-payload factories.
 *
 * <p>Each factory returns an {@link ExchangePayloadSource} that produces the
 * full {@code POST /v1/auth/token-exchange} request body. OIDC-based providers
 * (kubernetes, aws, gcp, azure, custom) read/fetch a token and wrap it in
 * {@code {"oidc_token": "..."}}; the {@code aws_iam} provider SigV4-signs an
 * STS request. The source is called once per session refresh (~once an hour by
 * default), not per API call, so the I/O cost is amortised.
 *
 * <p>Internal - consumers build a {@link WIFConfig} with the factory for the
 * provider they want, or supply their own {@link ExchangePayloadSource} through
 * {@link WIFConfig#custom(ExchangePayloadSource)}.
 */
final class WIFTokenSources {

    private static final Path KUBERNETES_TOKEN_PATH =
            Path.of("/var/run/secrets/kubernetes.io/serviceaccount/token");
    private static final String AWS_TOKEN_ENV = "AWS_WEB_IDENTITY_TOKEN_FILE";
    private static final String AZURE_FEDERATED_TOKEN_ENV = "AZURE_FEDERATED_TOKEN_FILE";
    private static final String AZURE_CLIENT_ID_ENV = "AZURE_CLIENT_ID";
    private static final String AZURE_TENANT_ID_ENV = "AZURE_TENANT_ID";
    private static final String AZURE_AUTHORITY_HOST_ENV = "AZURE_AUTHORITY_HOST";
    private static final String AZURE_API_AUDIENCE_PREFIX = "api://";
    private static final String ENTRA_CLIENT_ASSERTION_TYPE =
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    private static final Runnable NOOP_CLOSE = () -> { };

    // Environment lookup seam. Defaults to System::getenv; tests override it to
    // exercise env-driven branches deterministically (the JDK has no public
    // setenv and the module system blocks reflecting into ProcessEnvironment).
    static volatile java.util.function.Function<String, String> envLookup = System::getenv;

    private static String getenv(String name) {
        return envLookup.apply(name);
    }

    // GCP identity endpoint. &format=full is required so the returned identity
    // token carries the full instance claim set the backend expects.
    private static final String GCP_IDENTITY_URL =
            "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity";
    private static final String GCP_PROBE_URL =
            "http://metadata.google.internal/computeMetadata/v1/";
    private static final String AZURE_IDENTITY_URL =
            "http://169.254.169.254/metadata/identity/oauth2/token";
    private static final String AZURE_PROBE_URL =
            "http://169.254.169.254/metadata/instance?api-version=2018-02-01";
    private static final Duration IMDS_TIMEOUT = Duration.ofSeconds(2);
    private static final Duration PROBE_TIMEOUT = Duration.ofSeconds(1);
    private static final Duration ENTRA_TOKEN_TIMEOUT = Duration.ofSeconds(10);

    // Bounded reads: metadata/IMDS bodies and projected token files are small JWTs/JSON.
    static final int MAX_METADATA_BYTES = 64 * 1024;

    // AWS SDK classes are optional at runtime (declared <optional>true</optional>
    // in the POM). Probe by name so we can fail with an actionable message
    // instead of a raw NoClassDefFoundError.
    private static final String AWS_SIGNER_CLASS = "software.amazon.awssdk.auth.signer.Aws4Signer";
    private static final String AWS_REGIONS_CLASS = "software.amazon.awssdk.regions.Region";

    private WIFTokenSources() { }

    /**
     * Resolve a {@link WIFConfig} to a concrete credential.
     *
     * @param serverId the authority this client's requests carry in {@code Host};
     *                 signed into {@code X-Nexus-Server-ID} by {@code aws_iam}
     * @param baseUrl  the trimmed base URL, matched against the developer
     *                 credential's {@code endpoint}
     * @return {@code (null, "", null, noop)} when WIF is disabled
     * @throws NexusWIFNotConfiguredException when auto-detect finds no usable provider,
     *         the aws_iam optional dependency is missing, or the Azure IMDS audience is invalid
     */
    static Resolved resolve(WIFConfig cfg, String serverId, String baseUrl,
                            NexusJsonCodec json) {
        return resolveInternal(cfg, serverId, baseUrl, json, null, false, KUBERNETES_TOKEN_PATH);
    }

    /**
     * Test seam allowing unit tests to supply an Entra HTTP client and permit
     * loopback HTTP {@code AZURE_AUTHORITY_HOST} endpoints.
     */
    static Resolved resolveForTest(WIFConfig cfg, String serverId, String baseUrl,
                                   NexusJsonCodec json, HttpClient entraClient,
                                   boolean allowLoopbackHttp) {
        return resolveInternal(cfg, serverId, baseUrl, json, entraClient, allowLoopbackHttp, KUBERNETES_TOKEN_PATH);
    }

    static Resolved resolveForTest(WIFConfig cfg, String serverId, String baseUrl,
                                   NexusJsonCodec json, HttpClient entraClient,
                                   boolean allowLoopbackHttp, Path k8sTokenPath) {
        return resolveInternal(cfg, serverId, baseUrl, json, entraClient, allowLoopbackHttp, k8sTokenPath);
    }

    private static Resolved resolveInternal(WIFConfig cfg, String serverId, String baseUrl,
                                            NexusJsonCodec json, HttpClient entraClient,
                                            boolean allowLoopbackHttp, Path k8sTokenPath) {
        if (cfg == null || !cfg.enabled()) {
            return new Resolved(null, "", null, NOOP_CLOSE);
        }
        String audience = cfg.audience() != null ? cfg.audience() : WIFConfig.DEFAULT_AUDIENCE;
        ExchangeContext context = ExchangeContext.builder()
                .serverId(serverId == null ? "" : serverId)
                .audience(audience)
                .json(json)
                .build();

        WIFProvider provider = cfg.provider();
        if (provider == null) {
            return exchange(requireCustomSource(cfg), "custom", context, NOOP_CLOSE);
        }
        return switch (provider) {
            case KUBERNETES -> exchange(ExchangePayloadSource.ofOidcToken(kubernetesSource(k8sTokenPath)),
                    WIFProvider.KUBERNETES, context, NOOP_CLOSE);
            case AWS -> exchange(ExchangePayloadSource.ofOidcToken(awsSource()),
                    WIFProvider.AWS, context, NOOP_CLOSE);
            case AWS_IAM -> resolveAwsIam(cfg, serverId, context);
            case GCP -> resolveGcp(audience, context);
            case AZURE -> resolveAzure(cfg, json, context, entraClient, allowLoopbackHttp);
            case DEVELOPER -> direct(WIFDeveloperSource.explicit(baseUrl, json, WIFTokenSources::getenv),
                    context);
            case AUTO -> autoDetect(new AutoDetectContext(
                    cfg, json, audience, baseUrl, context, entraClient, allowLoopbackHttp, k8sTokenPath));
        };
    }

    private static Resolved resolveAwsIam(WIFConfig cfg, String serverId, ExchangeContext context) {
        requireAwsSdkPresent();
        WIFAwsIamSource source = WIFAwsIamSource.create(cfg, serverId);
        return exchange(source, WIFProvider.AWS_IAM, context, source::close);
    }

    private static Resolved resolveGcp(String audience, ExchangeContext context) {
        HttpClient metadataClient = metadataClient();
        return exchange(ExchangePayloadSource.ofOidcToken(gcpSource(metadataClient, audience)),
                WIFProvider.GCP, context, () -> shutdownHttpClient(metadataClient));
    }

    private static Resolved resolveAzure(WIFConfig cfg, NexusJsonCodec json, ExchangeContext context,
                                         HttpClient entraClient, boolean allowLoopbackHttp) {
        String federatedPath = getenv(AZURE_FEDERATED_TOKEN_ENV);
        if (federatedPath != null && !federatedPath.isBlank()) {
            return resolveAzureFederated(cfg.audience(), json, context, entraClient, allowLoopbackHttp);
        }
        validateAzureImdsAudience(cfg.audience());
        HttpClient metadataClient = metadataClient();
        return exchange(azureImdsSource(metadataClient, json, cfg.audience()),
                WIFProvider.AZURE, context, () -> shutdownHttpClient(metadataClient));
    }

    /**
     * Resolves the AKS Workload Identity path when {@code $AZURE_FEDERATED_TOKEN_FILE}
     * is present: exchanges the projected JWT at Entra ID when an {@code api://}
     * audience is configured, or sends the projected JWT directly otherwise.
     */
    static Resolved resolveAzureFederated(String audience, NexusJsonCodec json,
                                          ExchangeContext context, HttpClient entraClient,
                                          boolean allowLoopbackHttp) {
        if (audience != null && audience.strip().startsWith(AZURE_API_AUDIENCE_PREFIX)) {
            validateAzureEntraAudience(audience);
            String clientId = validateAzureClientId(getenv(AZURE_CLIENT_ID_ENV));
            String tenantId = validateAzureTenantId(getenv(AZURE_TENANT_ID_ENV));
            String authorityHost = validateAzureAuthorityHost(getenv(AZURE_AUTHORITY_HOST_ENV), allowLoopbackHttp);
            boolean ownsClient = entraClient == null;
            HttpClient hc = ownsClient ? entraTokenClient() : entraClient;
            Runnable closeHook = ownsClient ? () -> shutdownHttpClient(hc) : NOOP_CLOSE;
            return exchange(
                    ExchangePayloadSource.ofOidcToken(
                            azureEntraTokenSource(hc, json, authorityHost, tenantId, clientId, audience)),
                    WIFProvider.AZURE, context, closeHook);
        }
        return exchange(ExchangePayloadSource.ofOidcToken(azureFederatedSource()),
                WIFProvider.AZURE, context, NOOP_CLOSE);
    }

    private static Resolved exchange(ExchangePayloadSource source, WIFProvider provider,
                                     ExchangeContext context, Runnable closeHook) {
        return exchange(source, provider.wireValue(), context, closeHook);
    }

    private static Resolved exchange(ExchangePayloadSource source, String label,
                                     ExchangeContext context, Runnable closeHook) {
        return new Resolved(new WIFCredential.Exchange(source), label, context, closeHook);
    }

    private static Resolved direct(DirectSessionSource source, ExchangeContext context) {
        return new Resolved(new WIFCredential.Direct(source), WIFProvider.DEVELOPER.wireValue(), context, NOOP_CLOSE);
    }

    private static ExchangePayloadSource requireCustomSource(WIFConfig cfg) {
        ExchangePayloadSource source = cfg.exchangeSource();
        if (source == null) {
            throw new NexusWIFNotConfiguredException(
                    "a WIFConfig with no provider needs an ExchangePayloadSource - "
                            + "build it with WIFConfig.custom(...), or select one of "
                            + "kubernetes, aws, aws_iam, gcp, azure, developer, auto.");
        }
        return source;
    }

    /**
     * Probe-based auto-detection. Checks local token files first (avoiding any
     * metadata HttpClient allocation when a local token file is present), then
     * probes GCE metadata and Azure IMDS, and finally checks developer credentials.
     */
    private static Resolved autoDetect(AutoDetectContext params) {
        String awsPath = getenv(AWS_TOKEN_ENV);
        if (awsPath != null && !awsPath.isBlank() && Files.exists(Path.of(awsPath))) {
            return exchange(ExchangePayloadSource.ofOidcToken(awsSource()),
                    WIFProvider.AWS, params.context(), NOOP_CLOSE);
        }
        String azurePath = getenv(AZURE_FEDERATED_TOKEN_ENV);
        if (azurePath != null && !azurePath.isBlank() && Files.exists(Path.of(azurePath))) {
            return resolveAzureFederated(params.cfg().audience(), params.json(), params.context(),
                    params.entraClient(), params.allowLoopbackHttp());
        }
        if (Files.exists(params.k8sTokenPath())) {
            return exchange(ExchangePayloadSource.ofOidcToken(kubernetesSource(params.k8sTokenPath())),
                    WIFProvider.KUBERNETES, params.context(), NOOP_CLOSE);
        }

        HttpClient metadataClient = metadataClient();
        boolean keepClient = false;
        try {
            if (probe(metadataClient, GCP_PROBE_URL, "Metadata-Flavor", "Google")) {
                keepClient = true;
                return exchange(ExchangePayloadSource.ofOidcToken(gcpSource(metadataClient, params.audience())),
                        WIFProvider.GCP, params.context(), () -> shutdownHttpClient(metadataClient));
            }
            if (probe(metadataClient, AZURE_PROBE_URL, "Metadata", "true")) {
                ExchangePayloadSource azure = azureImdsSource(metadataClient, params.json(), params.audience());
                keepClient = true;
                return exchange(azure, WIFProvider.AZURE, params.context(),
                        () -> shutdownHttpClient(metadataClient));
            }
        } finally {
            if (!keepClient) {
                shutdownHttpClient(metadataClient);
            }
        }

        Optional<WIFDeveloperSource> developer =
                WIFDeveloperSource.discover(params.baseUrl(), params.json(), WIFTokenSources::getenv);
        if (developer.isPresent()) {
            return direct(developer.get(), params.context());
        }
        throw new NexusWIFNotConfiguredException(
                "WIF auto-detect found no matching provider "
                        + "(checked: AWS IRSA token file, Azure federated token file, "
                        + "kubernetes service-account file, GCP metadata probe, Azure IMDS probe, "
                        + "developer credentials). "
                        + "Set nexus.wif.provider explicitly, run `westyx dev setup` for local "
                        + "development, or register a WIFConfig bean built with WIFConfig.custom(...).");
    }

    private record AutoDetectContext(
            WIFConfig cfg,
            NexusJsonCodec json,
            String audience,
            String baseUrl,
            ExchangeContext context,
            HttpClient entraClient,
            boolean allowLoopbackHttp,
            Path k8sTokenPath) {}

    // ── aws_iam ──────────────────────────────────────────────────────────────

    static void requireAwsSdkPresent() {
        if (!classPresent(AWS_SIGNER_CLASS) || !classPresent(AWS_REGIONS_CLASS)) {
            throw new NexusWIFNotConfiguredException("""
                    the aws_iam WIF provider requires the AWS SDK for Java v2 on the classpath, \
                    which the starter declares <optional>. Add these dependencies to your build:
                      software.amazon.awssdk:auth:2.49.4
                      software.amazon.awssdk:regions:2.49.4
                    (or the matching version from the software.amazon.awssdk:bom).""");
        }
    }

    private static boolean classPresent(String name) {
        try {
            // Optional-dependency presence check: `name` is only ever a hard-coded
            // constant (AWS_SIGNER_CLASS / AWS_REGIONS_CLASS), never external input,
            // and initialize=false means no static initializer runs.
            Class.forName(name, false, WIFTokenSources.class.getClassLoader()); // nosemgrep: java.lang.security.audit.unsafe-reflection.unsafe-reflection
            return true;
        } catch (ClassNotFoundException | LinkageError ex) {
            return false;
        }
    }

    // ── OIDC token sources (raw token producers) ─────────────────────────────

    private static Supplier<String> kubernetesSource(Path k8sTokenPath) {
        return () -> readBoundedTokenFile(k8sTokenPath, "kubernetes service-account token");
    }

    private static Supplier<String> awsSource() {
        return () -> {
            String path = getenv(AWS_TOKEN_ENV);
            if (path == null || path.isBlank()) {
                throw new NexusWIFNotConfiguredException(AWS_TOKEN_ENV + " is not set");
            }
            return readBoundedTokenFile(Path.of(path), "AWS web-identity token");
        };
    }

    /**
     * Reads the AKS Workload Identity projected token from the path in
     * {@code $AZURE_FEDERATED_TOKEN_FILE}. Kubelet rotates the file; the token's
     * audience is fixed by the federated credential on the Azure side - no IMDS
     * call and no SDK-side resource string involved.
     */
    private static Supplier<String> azureFederatedSource() {
        return () -> {
            String path = getenv(AZURE_FEDERATED_TOKEN_ENV);
            if (path == null || path.isBlank()) {
                throw new NexusWIFNotConfiguredException(AZURE_FEDERATED_TOKEN_ENV + " is not set");
            }
            return readBoundedTokenFile(Path.of(path), "Azure federated token");
        };
    }

    private static String readBoundedTokenFile(Path path, String description) {
        if (!Files.isRegularFile(path)) {
            throw new NexusWIFNotConfiguredException(
                    "Reading " + description + " at " + path + ": not a regular file");
        }
        try (InputStream in = Files.newInputStream(path)) {
            return readBoundedUtf8(in, MAX_METADATA_BYTES, description).strip();
        } catch (IOException ex) {
            throw new NexusWIFNotConfiguredException(
                    "Reading " + description + " at " + path + ": " + ex.getMessage(), ex);
        }
    }

    private static Supplier<String> gcpSource(HttpClient http, String audience) {
        return gcpSourceAt(GCP_IDENTITY_URL, http, audience);
    }

    /**
     * Endpoint-injectable GCP source. Split out so tests can point it at a local
     * mock metadata server. {@code &format=full} is always appended so the token
     * carries the full instance claim set the backend validates.
     */
    static Supplier<String> gcpSourceAt(String baseUrl, HttpClient http, String audience) {
        return () -> {
            String url = baseUrl + "?audience="
                    + URLEncoder.encode(audience, StandardCharsets.UTF_8) + "&format=full";
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .GET()
                    .header("Metadata-Flavor", "Google")
                    .timeout(IMDS_TIMEOUT)
                    .build();
            try {
                HttpResponse<InputStream> resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
                try (InputStream body = resp.body()) {
                    if (resp.statusCode() != 200) {
                        throw new NexusWIFNotConfiguredException("GCP metadata returned HTTP " + resp.statusCode());
                    }
                    return readBoundedUtf8(body, MAX_METADATA_BYTES, "GCP metadata").strip();
                }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new NexusWIFNotConfiguredException("GCP metadata: " + NexusClient.describeCause(ex), ex);
            } catch (IOException ex) {
                throw new NexusWIFNotConfiguredException("GCP metadata: " + NexusClient.describeCause(ex), ex);
            }
        };
    }

    // ── Azure (federated-file Entra ID exchange + direct fallback + IMDS) ───

    /**
     * The Azure IMDS path. Refuses any audience that is not a well-formed
     * {@code api://<client-id>} Application ID URI.
     */
    static ExchangePayloadSource azureImdsSource(HttpClient http, NexusJsonCodec json, String audience) {
        validateAzureImdsAudience(audience);
        return ExchangePayloadSource.ofOidcToken(azureImdsTokenSource(http, json, audience));
    }

    static void validateAzureImdsAudience(String audience) {
        if (!isValidAzureApiAudience(audience)) {
            throw new NexusWIFNotConfiguredException(
                    "the Azure IMDS path requires WIFConfig.audience (nexus.wif.audience) set to "
                            + "your app registration's Application ID URI (api://<client-id>) "
                            + "with no whitespace");
        }
    }

    private static void validateAzureEntraAudience(String audience) {
        if (!isValidAzureApiAudience(audience)) {
            throw new NexusWIFNotConfiguredException(
                    "the AKS Entra ID path requires WIFConfig.audience (nexus.wif.audience) set to "
                            + "your app registration's Application ID URI (api://<client-id>) "
                            + "with no whitespace");
        }
    }

    /**
     * Reports whether {@code audience} is a well-formed Entra ID Application ID URI
     * of the form {@code api://<client-id>} without whitespace, control characters,
     * query strings or fragments.
     */
    static boolean isValidAzureApiAudience(String audience) {
        if (audience == null || !audience.startsWith(AZURE_API_AUDIENCE_PREFIX)) {
            return false;
        }
        for (int i = 0; i < audience.length(); i++) {
            char c = audience.charAt(i);
            if (Character.isWhitespace(c) || c < 0x21 || c > 0x7e || c == '?' || c == '#') {
                return false;
            }
        }
        String id = stripTrailingSlashes(audience.substring(AZURE_API_AUDIENCE_PREFIX.length()));
        return !id.isEmpty();
    }

    /** Validates {@code AZURE_CLIENT_ID} (non-empty after trim, max 255, printable ASCII 0x21..0x7e). */
    static String validateAzureClientId(String raw) {
        String clientId = raw == null ? "" : raw.strip();
        if (clientId.isEmpty()) {
            throw new NexusWIFNotConfiguredException(AZURE_CLIENT_ID_ENV + " is not set");
        }
        if (clientId.length() > 255) {
            throw new NexusWIFNotConfiguredException("invalid " + AZURE_CLIENT_ID_ENV);
        }
        for (int i = 0; i < clientId.length(); i++) {
            char c = clientId.charAt(i);
            if (c < 0x21 || c > 0x7e) {
                throw new NexusWIFNotConfiguredException("invalid " + AZURE_CLIENT_ID_ENV);
            }
        }
        return clientId;
    }

    /**
     * Validates {@code AZURE_TENANT_ID} to prevent path traversal or URL injection
     * into the Entra ID token endpoint.
     */
    static String validateAzureTenantId(String raw) {
        String tenant = raw == null ? "" : raw.strip();
        if (tenant.isEmpty()) {
            throw new NexusWIFNotConfiguredException(AZURE_TENANT_ID_ENV + " is not set");
        }
        if (tenant.length() > 255 || tenant.startsWith(".") || tenant.endsWith(".") || tenant.contains("..")) {
            throw new NexusWIFNotConfiguredException("invalid " + AZURE_TENANT_ID_ENV);
        }
        for (int i = 0; i < tenant.length(); i++) {
            char c = tenant.charAt(i);
            boolean isAlpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            boolean isDigit = c >= '0' && c <= '9';
            if (!isAlpha && !isDigit && c != '-' && c != '.') {
                throw new NexusWIFNotConfiguredException("invalid " + AZURE_TENANT_ID_ENV);
            }
        }
        return tenant;
    }

    /**
     * Validates {@code AZURE_AUTHORITY_HOST}. HTTPS is required in production;
     * {@code allowLoopbackHttp} is an internal test seam for local mock servers.
     */
    static String validateAzureAuthorityHost(String raw, boolean allowLoopbackHttp) {
        String trimmed = raw == null ? "" : raw.strip();
        if (trimmed.isEmpty()) {
            throw new NexusWIFNotConfiguredException(AZURE_AUTHORITY_HOST_ENV + " is not set");
        }
        URI uri;
        try {
            uri = new URI(trimmed);
        } catch (URISyntaxException ex) {
            throw new NexusWIFNotConfiguredException(
                    "invalid " + AZURE_AUTHORITY_HOST_ENV + ": it does not parse as a URI");
        }
        String redacted = redactedEndpoint(uri);
        validateAuthorityUriParts(uri, trimmed, redacted);
        String scheme = asciiLower(uri.getScheme());
        boolean allowed = "https".equals(scheme)
                || ("http".equals(scheme) && allowLoopbackHttp && NexusClient.isLoopbackHost(uri.getHost()));
        if (!allowed) {
            throw new NexusWIFNotConfiguredException(
                    AZURE_AUTHORITY_HOST_ENV + " must use https (got " + redacted + ")");
        }
        int port = uri.getPort();
        return port >= 0
                ? scheme + "://" + uri.getHost() + ":" + port
                : scheme + "://" + uri.getHost();
    }

    private static void validateAuthorityUriParts(URI uri, String trimmed, String redacted) {
        if (uri.getRawUserInfo() != null) {
            throw new NexusWIFNotConfiguredException(
                    "invalid " + AZURE_AUTHORITY_HOST_ENV + " " + redacted
                            + ": credentials in the URL are not allowed");
        }
        if (uri.getRawQuery() != null || trimmed.contains("?")) {
            throw new NexusWIFNotConfiguredException(
                    "invalid " + AZURE_AUTHORITY_HOST_ENV + " " + redacted
                            + ": a query string is not allowed");
        }
        if (uri.getRawFragment() != null || trimmed.contains("#")) {
            throw new NexusWIFNotConfiguredException(
                    "invalid " + AZURE_AUTHORITY_HOST_ENV + " " + redacted
                            + ": a fragment is not allowed");
        }
        if (uri.isOpaque() || uri.getHost() == null || uri.getHost().isBlank()) {
            throw new NexusWIFNotConfiguredException(
                    "invalid " + AZURE_AUTHORITY_HOST_ENV + " " + redacted + ": missing host");
        }
        String path = uri.getRawPath();
        if (path != null && !path.isEmpty() && !"/".equals(path)) {
            throw new NexusWIFNotConfiguredException(
                    "invalid " + AZURE_AUTHORITY_HOST_ENV + " " + redacted + ": a path is not allowed");
        }
    }

    private static String asciiLower(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            sb.append(c >= 'A' && c <= 'Z' ? (char) (c + ('a' - 'A')) : c);
        }
        return sb.toString();
    }

    /** Validates a raw OIDC token string before sending it as a client_assertion. */
    static String validateOidcToken(String raw) {
        String token = raw == null ? "" : raw.strip();
        if (token.isEmpty()) {
            throw new NexusWIFNotConfiguredException("the OIDC token is empty");
        }
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < 0x21 || c > 0x7e) {
                throw new NexusWIFNotConfiguredException(
                        "the OIDC token contains whitespace, a control character or non-ASCII");
            }
        }
        return token;
    }

    /**
     * HTTP client for Entra ID {@code client_assertion} exchanges: refuses redirects
     * so {@code client_assertion} is never forwarded, stores no cookies, and bounds
     * connect timeout to {@link #ENTRA_TOKEN_TIMEOUT}.
     */
    static HttpClient entraTokenClient() {
        return HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(ENTRA_TOKEN_TIMEOUT)
                .build();
    }

    /**
     * Exchanges the AKS Workload Identity projected JWT from
     * {@code $AZURE_FEDERATED_TOKEN_FILE} at Entra ID's v2.0 token endpoint for an
     * Entra ID access token scoped to {@code <audience>/.default}.
     */
    static Supplier<String> azureEntraTokenSource(HttpClient http, NexusJsonCodec json,
                                                  String authorityHost, String tenantId,
                                                  String clientId, String audience) {
        URI endpoint = URI.create(authorityHost + "/" + tenantId + "/oauth2/v2.0/token");
        String scope = stripTrailingSlashes(audience) + "/.default";
        Supplier<String> readFederated = azureFederatedSource();
        return () -> {
            String assertion = validateOidcToken(readFederated.get());
            String formBody = "grant_type=client_credentials"
                    + "&client_id=" + urlEncode(clientId)
                    + "&client_assertion_type=" + urlEncode(ENTRA_CLIENT_ASSERTION_TYPE)
                    + "&client_assertion=" + urlEncode(assertion)
                    + "&scope=" + urlEncode(scope);
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(endpoint)
                    .POST(HttpRequest.BodyPublishers.ofString(formBody, StandardCharsets.UTF_8))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Accept", "application/json")
                    .timeout(ENTRA_TOKEN_TIMEOUT)
                    .build();
            try {
                HttpResponse<InputStream> resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
                try (InputStream body = resp.body()) {
                    int status = resp.statusCode();
                    if (status != 200) {
                        drainBounded(body, MAX_METADATA_BYTES);
                        throw new NexusWIFTokenExchangeFailedException(
                                "Azure Entra ID token endpoint returned HTTP " + status);
                    }
                    String text = readBoundedExchangeUtf8(body, MAX_METADATA_BYTES, "Azure Entra ID token response");
                    return parseEntraAccessToken(json, text);
                }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new NexusWIFTokenExchangeFailedException(
                        "Azure Entra ID token exchange interrupted", ex);
            } catch (IOException ex) {
                throw new NexusWIFTokenExchangeFailedException(
                        "Azure Entra ID token exchange failed: " + ex.getClass().getSimpleName(), ex);
            }
        };
    }

    private static String parseEntraAccessToken(NexusJsonCodec json, String text) {
        JsonValue root;
        try {
            root = json.parse(text);
        } catch (RuntimeException ex) {
            throw new NexusWIFTokenExchangeFailedException(
                    "decoding Azure Entra ID token response failed");
        }
        JsonValue tokenNode = root.get("access_token");
        if (tokenNode.kind() != JsonValue.Kind.STRING) {
            throw new NexusWIFTokenExchangeFailedException(
                    "Azure Entra ID returned an empty access_token");
        }
        String token = tokenNode.asString("").strip();
        if (token.isEmpty()) {
            throw new NexusWIFTokenExchangeFailedException(
                    "Azure Entra ID returned an empty access_token");
        }
        return token;
    }

    private static String stripTrailingSlashes(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '/') {
            end--;
        }
        return s.substring(0, end);
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String redactedEndpoint(URI uri) {
        if (uri == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        if (uri.getScheme() != null) {
            sb.append(uri.getScheme()).append("://");
        }
        if (uri.getHost() != null) {
            sb.append(uri.getHost());
            if (uri.getPort() >= 0) {
                sb.append(':').append(uri.getPort());
            }
        }
        if (uri.getRawPath() != null) {
            sb.append(uri.getRawPath());
        }
        return sb.toString();
    }

    private static void drainBounded(InputStream in, int maxBytes) {
        try {
            in.readNBytes(maxBytes);
        } catch (IOException ignored) {
            // Best-effort drain on error responses so the HTTP connection can be reused.
        }
    }

    private static String readBoundedExchangeUtf8(InputStream in, int maxBytes, String source) throws IOException {
        byte[] bytes = in.readNBytes(maxBytes + 1);
        if (bytes.length > maxBytes) {
            throw new NexusWIFTokenExchangeFailedException(
                    source + " exceeded maximum size of " + maxBytes + " bytes");
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static Supplier<String> azureImdsTokenSource(HttpClient http, NexusJsonCodec json, String audience) {
        return azureImdsTokenSourceAt(AZURE_IDENTITY_URL, http, json, audience);
    }

    /**
     * Endpoint-injectable Azure IMDS source. Split out so tests can point it at
     * a local mock IMDS server.
     */
    static Supplier<String> azureImdsTokenSourceAt(String baseUrl, HttpClient http,
                                                   NexusJsonCodec json, String audience) {
        return () -> {
            String url = baseUrl + "?api-version=2018-02-01&resource="
                    + URLEncoder.encode(audience, StandardCharsets.UTF_8);
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .GET()
                    .header("Metadata", "true")
                    .timeout(IMDS_TIMEOUT)
                    .build();
            try {
                HttpResponse<InputStream> resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
                try (InputStream body = resp.body()) {
                    if (resp.statusCode() != 200) {
                        throw new NexusWIFNotConfiguredException("Azure IMDS returned HTTP " + resp.statusCode());
                    }
                    String text = readBoundedUtf8(body, MAX_METADATA_BYTES, "Azure IMDS").strip();
                    JsonValue root = json.parse(text);
                    String token = root.get("access_token").asString("").strip();
                    if (token.isEmpty()) {
                        throw new NexusWIFNotConfiguredException("Azure IMDS returned an empty access_token");
                    }
                    return token;
                }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new NexusWIFNotConfiguredException("Azure IMDS: " + NexusClient.describeCause(ex), ex);
            } catch (IOException ex) {
                throw new NexusWIFNotConfiguredException("Azure IMDS: " + NexusClient.describeCause(ex), ex);
            }
        };
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    /** Reads at most {@code maxBytes}; fails closed if the stream yields more than {@code maxBytes}. */
    private static String readBoundedUtf8(InputStream in, int maxBytes, String source) throws IOException {
        byte[] bytes = in.readNBytes(maxBytes + 1);
        if (bytes.length > maxBytes) {
            throw new NexusWIFNotConfiguredException(
                    source + " exceeded maximum size of " + maxBytes + " bytes");
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }

    /**
     * A metadata-hardened HTTP client, built independently of the SDK's own
     * client: no redirect following and no system/environment proxy, so a 3xx
     * from (or a proxy in front of) a spoofed metadata endpoint cannot redirect
     * the credential-bearing request.
     */
    private static HttpClient metadataClient() {
        return HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .proxy(ProxySelector.of(null))
                .connectTimeout(PROBE_TIMEOUT)
                .build();
    }

    static void shutdownHttpClient(HttpClient client) {
        if (client == null) return;
        try {
            HttpClient.class.getMethod("shutdownNow").invoke(client); // nosemgrep: java.lang.security.audit.unsafe-reflection.unsafe-reflection
        } catch (ReflectiveOperationException | RuntimeException ignored) {
            // Java 17 has no shutdownNow(); ignore on older runtimes.
        }
    }

    /**
     * Live metadata probe used by auto-detect: a short-timeout GET that reports
     * only reachability + 200, never consuming a token.
     */
    private static boolean probe(HttpClient http, String url, String headerName, String headerValue) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .GET()
                    .header(headerName, headerValue)
                    .timeout(PROBE_TIMEOUT)
                    .build();
            HttpResponse<Void> resp = http.send(req, HttpResponse.BodyHandlers.discarding());
            return resp.statusCode() == 200;
        } catch (IOException ex) {
            return false;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** Result of {@link #resolve} - the credential, its provider label, context, and cleanup hook. */
    record Resolved(WIFCredential credential, String provider, ExchangeContext context, Runnable closeHook) { }
}
