package dev.westyx.nexus;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * Resolves closed-network HTTP/1.1 {@code CONNECT} proxy settings and custom Root CA
 * trust configuration for {@link NexusClient}.
 *
 * <p>Internal helper shared with Spring Boot auto-configuration; not part of the
 * public contract.
 */
public final class ClosedNetworkSupport {

    static final int MAX_CA_CERT_BYTES = 10 * 1024 * 1024;
    private static final String PEM_BEGIN = "-----BEGIN CERTIFICATE-----";
    private static final String PEM_END = "-----END CERTIFICATE-----";
    private static final String OPTION_CLOSED_NETWORK = "closedNetwork";
    private static final String OPTION_PROXY_PORT = "proxyPort";
    private static final String OPTION_PROXY_URL = "proxyUrl";
    private static final String OPTION_CA_CERT = "caCertFile";
    private static final String OPTION_SSL_BUNDLE = "sslBundle";

    private static final ThreadLocal<UnaryOperator<String>> SCOPED_ENV_LOOKUP = new ThreadLocal<>();

    private ClosedNetworkSupport() { }

    record ProxyTarget(String host, int port, String normalizedUrl) { }

    record Resolved(ProxyTarget proxy, String caCertFile, SSLContext sslContext) { }

    /**
     * Runs {@code action} with a thread-scoped environment lookup so Spring Boot
     * auto-configuration can pass its {@code Environment} (including blank overrides
     * and source attribution) without adding public parameters to {@link NexusClient#create}.
     */
    public static <T> T withEnvLookup(UnaryOperator<String> envLookup, Supplier<T> action) {
        UnaryOperator<String> previous = SCOPED_ENV_LOOKUP.get();
        SCOPED_ENV_LOOKUP.set(envLookup);
        try {
            return action.get();
        } finally {
            if (previous == null) {
                SCOPED_ENV_LOOKUP.remove();
            } else {
                SCOPED_ENV_LOOKUP.set(previous);
            }
        }
    }

    /** Returns the thread-scoped lookup when present, otherwise {@link WIFTokenSources#envLookup}. */
    public static UnaryOperator<String> defaultEnvLookup() {
        UnaryOperator<String> scoped = SCOPED_ENV_LOOKUP.get();
        return scoped != null ? scoped : WIFTokenSources.envLookup::apply;
    }

    /** Returns the thread-scoped lookup when present, otherwise {@code fallback}. */
    public static UnaryOperator<String> activeEnvLookup(UnaryOperator<String> fallback) {
        UnaryOperator<String> scoped = SCOPED_ENV_LOOKUP.get();
        return scoped != null ? scoped : fallback;
    }

    static Resolved resolve(NexusConfig config, URI baseUri, UnaryOperator<String> envLookup) {
        int effectivePort = resolveProxyPort(config.proxyPort(), envLookup);
        ProxyTarget proxy = resolveProxy(config, effectivePort, envLookup);

        if (proxy != null && (baseUri.getScheme() == null
                || !"https".equals(baseUri.getScheme().toLowerCase(Locale.ROOT)))) {
            throw new NexusConfigException("baseUrl",
                    "closed-network proxy mode requires an https:// Nexus endpoint");
        }

        String explicitCaCertFile = trimToNull(config.caCertFile());
        String envCaCertFile = trimToNull(envLookup.apply(NexusConfig.CA_CERT_ENV));
        String effectiveCaCertFile = explicitCaCertFile != null ? explicitCaCertFile : envCaCertFile;
        String caSource = explicitCaCertFile != null ? OPTION_CA_CERT : NexusConfig.CA_CERT_ENV;

        X509ExtendedTrustManager additionalTm = config.additionalTrustManager();
        if (additionalTm != null && effectiveCaCertFile != null) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    caSource + " cannot be combined with sslBundle / additionalTrustManager");
        }

        boolean active = proxy != null || effectiveCaCertFile != null || additionalTm != null;
        if (active) {
            if (config.httpClient() != null) {
                throw new NexusConfigException("httpClient",
                        "httpClient cannot be supplied alongside active closed-network proxy, "
                                + "caCertFile, or sslBundle settings");
            }
            if (config.streamHttpClient() != null) {
                throw new NexusConfigException("streamHttpClient",
                        "streamHttpClient cannot be supplied alongside active closed-network proxy, "
                                + "caCertFile, or sslBundle settings");
            }
        }

        SSLContext sslContext = buildSslContext(effectiveCaCertFile, caSource, additionalTm);
        return new Resolved(proxy, effectiveCaCertFile, sslContext);
    }

    /**
     * Parses a boolean environment variable ({@code true}/{@code false}/{@code 1}/{@code 0},
     * case-insensitive after trimming). Returns empty when unset or blank.
     */
    public static Optional<Boolean> parseClosedNetworkEnv(String raw, String source) {
        String trimmed = trimToNull(raw);
        if (trimmed == null) {
            return Optional.empty();
        }
        return switch (trimmed.toLowerCase(Locale.ROOT)) {
            case "true", "1" -> Optional.of(Boolean.TRUE);
            case "false", "0" -> Optional.of(Boolean.FALSE);
            default -> throw new NexusConfigException(OPTION_CLOSED_NETWORK,
                    "invalid " + source + " value '" + trimmed + "' - expected true, false, 1, or 0");
        };
    }

    /**
     * Parses and validates a TCP port environment variable in {@code 1..65535}.
     * Returns empty when unset or blank.
     */
    public static Optional<Integer> parseProxyPortEnv(String raw, String source) {
        String trimmed = trimToNull(raw);
        if (trimmed == null) {
            return Optional.empty();
        }
        int parsed;
        try {
            parsed = Integer.parseInt(trimmed);
        } catch (NumberFormatException ex) {
            throw new NexusConfigException(OPTION_PROXY_PORT,
                    "invalid " + source + " value '" + trimmed + "' - expected an integer in 1..65535");
        }
        return Optional.of(validatePort(parsed, source));
    }

    /**
     * Redacts everything before the last {@code '@'} in a URL-like string,
     * preserving the scheme prefix when present so userinfo never leaks even on
     * malformed inputs or passwords containing {@code '/'}, {@code '?'}, or {@code '#'}.
     */
    static String redactUserInfo(String rawUrl) {
        if (rawUrl == null) {
            return "null";
        }
        int at = rawUrl.lastIndexOf('@');
        if (at < 0) {
            return rawUrl;
        }
        int schemeEnd = rawUrl.indexOf("://");
        if (schemeEnd >= 0 && schemeEnd + 3 <= at) {
            String scheme = rawUrl.substring(0, schemeEnd).toLowerCase(Locale.ROOT);
            if ("http".equals(scheme) || "https".equals(scheme)) {
                return rawUrl.substring(0, schemeEnd + 3) + "***@" + rawUrl.substring(at + 1);
            }
        }
        return "***@" + rawUrl.substring(at + 1);
    }

    private static int resolveProxyPort(Integer explicitPort, UnaryOperator<String> envLookup) {
        if (explicitPort != null) {
            return validatePort(explicitPort, OPTION_PROXY_PORT);
        }
        return parseProxyPortEnv(envLookup.apply(NexusConfig.PROXY_PORT_ENV), NexusConfig.PROXY_PORT_ENV)
                .orElse(NexusConfig.DEFAULT_PROXY_PORT);
    }

    private static int validatePort(int port, String source) {
        if (port < 1 || port > 65535) {
            throw new NexusConfigException(OPTION_PROXY_PORT,
                    "invalid " + source + " value " + port + " - must be in 1..65535");
        }
        return port;
    }

    private static ProxyTarget resolveProxy(NexusConfig config, int effectivePort,
                                            UnaryOperator<String> envLookup) {
        String explicitProxyUrl = trimToNull(config.proxyUrl());
        Boolean explicitClosedNetwork = config.closedNetwork();

        if (explicitProxyUrl != null && Boolean.FALSE.equals(explicitClosedNetwork)) {
            throw new NexusConfigException(OPTION_CLOSED_NETWORK,
                    "proxyUrl cannot be set when closedNetwork is explicitly false");
        }
        if (Boolean.FALSE.equals(explicitClosedNetwork)) {
            return null;
        }

        String envProxyUrl = trimToNull(envLookup.apply(NexusConfig.PROXY_URL_ENV));
        String effectiveProxyUrl = explicitProxyUrl != null ? explicitProxyUrl : envProxyUrl;
        if (effectiveProxyUrl != null) {
            String source = explicitProxyUrl != null ? OPTION_PROXY_URL : NexusConfig.PROXY_URL_ENV;
            return parseProxyUrl(effectiveProxyUrl, source);
        }

        Boolean effectiveClosedNetwork = explicitClosedNetwork != null
                ? explicitClosedNetwork
                : parseClosedNetworkEnv(envLookup.apply(NexusConfig.CLOSED_NETWORK_ENV),
                        NexusConfig.CLOSED_NETWORK_ENV).orElse(Boolean.FALSE);
        if (Boolean.TRUE.equals(effectiveClosedNetwork)) {
            return new ProxyTarget("127.0.0.1", effectivePort, "http://127.0.0.1:" + effectivePort);
        }
        return null;
    }

    static ProxyTarget parseProxyUrl(String raw, String source) {
        String trimmed = raw.strip();
        String safeUrl = redactUserInfo(trimmed);
        // Reject any '@' before URI parsing so userinfo cannot bypass via '/', '?', '#', or missing scheme.
        if (trimmed.indexOf('@') >= 0) {
            throw new NexusConfigException(OPTION_PROXY_URL,
                    "invalid " + source + ": userinfo credentials are not permitted (" + safeUrl + ")");
        }
        URI uri;
        try {
            uri = new URI(trimmed);
        } catch (URISyntaxException ex) {
            throw new NexusConfigException(OPTION_PROXY_URL, "invalid " + source + ": " + safeUrl);
        }
        validateProxyUriParts(uri, trimmed, source, safeUrl);
        int port = resolveProxyUriPort(uri, source, safeUrl);

        String uriHost = uri.getHost();
        String socketHost = stripIpv6Brackets(uriHost);
        String normalizedUrl = "http://" + uriHost + ":" + port;
        return new ProxyTarget(socketHost, port, normalizedUrl);
    }

    private static void validateProxyUriParts(URI uri, String trimmed, String source, String safeUrl) {
        String scheme = uri.getScheme();
        if (scheme == null || !"http".equals(scheme.toLowerCase(Locale.ROOT))) {
            throw new NexusConfigException(OPTION_PROXY_URL,
                    "invalid " + source + ": only http:// proxy URLs are permitted (" + safeUrl + ")");
        }
        if (uri.isOpaque() || uri.getHost() == null || uri.getHost().isBlank()) {
            String authority = uri.getRawAuthority();
            if (authority != null && authority.indexOf('_') >= 0) {
                throw new NexusConfigException(OPTION_PROXY_URL,
                        "invalid " + source + ": hostnames containing '_' are not supported by java.net.URI ("
                                + safeUrl + ")");
            }
            throw new NexusConfigException(OPTION_PROXY_URL,
                    "invalid " + source + ": host is empty (" + safeUrl + ")");
        }
        if (uri.getRawQuery() != null || trimmed.contains("?")) {
            throw new NexusConfigException(OPTION_PROXY_URL,
                    "invalid " + source + ": query strings are not permitted (" + safeUrl + ")");
        }
        if (uri.getRawFragment() != null || trimmed.contains("#")) {
            throw new NexusConfigException(OPTION_PROXY_URL,
                    "invalid " + source + ": fragments are not permitted (" + safeUrl + ")");
        }
        String path = uri.getRawPath();
        if (path != null && !path.isEmpty() && !"/".equals(path)) {
            throw new NexusConfigException(OPTION_PROXY_URL,
                    "invalid " + source + ": paths are not permitted (" + safeUrl + ")");
        }
    }

    private static int resolveProxyUriPort(URI uri, String source, String safeUrl) {
        String rawAuthority = uri.getRawAuthority();
        int port = uri.getPort();
        if (port == -1) {
            if (rawAuthority != null && rawAuthority.endsWith(":")) {
                throw new NexusConfigException(OPTION_PROXY_URL,
                        "invalid " + source + ": empty port (" + safeUrl + ")");
            }
            return 80;
        }
        if (port < 1 || port > 65535) {
            throw new NexusConfigException(OPTION_PROXY_URL,
                    "invalid " + source + ": port " + port + " must be in 1..65535 (" + safeUrl + ")");
        }
        return port;
    }

    private static String stripIpv6Brackets(String host) {
        if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    static SSLContext buildSslContext(String caCertFile, String caSource, X509ExtendedTrustManager additionalTm) {
        if (caCertFile == null && additionalTm == null) {
            return null;
        }
        String option = additionalTm != null ? OPTION_SSL_BUNDLE : OPTION_CA_CERT;
        if (additionalTm != null && isEmptyTrustManager(additionalTm)) {
            throw new NexusConfigException(OPTION_SSL_BUNDLE,
                    "SSL bundle trust manager exposes no trusted CA issuers");
        }
        X509ExtendedTrustManager secondary = additionalTm != null
                ? additionalTm
                : loadPemTrustManager(caCertFile, caSource);
        X509ExtendedTrustManager defaultTm = loadDefaultTrustManager(additionalTm != null ? OPTION_SSL_BUNDLE : caSource);
        return buildSslContext(defaultTm, secondary, option);
    }

    static SSLContext buildSslContext(X509ExtendedTrustManager defaultTm,
                                      X509ExtendedTrustManager secondary,
                                      String option) {
        // When the JVM default trust store has no anchors, calling it throws RuntimeException
        // ("the trustAnchors parameter must be non-empty") instead of CertificateException.
        X509ExtendedTrustManager effective = isEmptyTrustManager(defaultTm)
                ? secondary
                : new CompositeX509ExtendedTrustManager(defaultTm, secondary);
        try {
            SSLContext context = SSLContext.getInstance("TLSv1.3");
            context.init(null, new TrustManager[] { effective }, null);
            return context;
        } catch (GeneralSecurityException ex) {
            throw new NexusConfigException(option,
                    "failed to initialize TLS context: " + ex.getMessage());
        }
    }

    /** Returns {@code true} when {@code tm} exposes no trusted CA issuers. */
    public static boolean isEmptyTrustManager(X509ExtendedTrustManager tm) {
        X509Certificate[] issuers = tm.getAcceptedIssuers();
        return issuers == null || issuers.length == 0;
    }

    private static X509ExtendedTrustManager loadDefaultTrustManager(String source) {
        try {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((KeyStore) null);
            return extractExtendedTrustManager(tmf.getTrustManagers(),
                    OPTION_CA_CERT, "JVM default trust store does not expose an X509ExtendedTrustManager (" + source + ")");
        } catch (GeneralSecurityException ex) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    "failed to initialize JVM default trust manager (" + source + "): " + ex.getMessage());
        }
    }

    private static X509ExtendedTrustManager loadPemTrustManager(String caCertFile, String source) {
        Path path = Path.of(caCertFile);
        if (!Files.isRegularFile(path)) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    source + " does not exist or is not a regular file: " + caCertFile);
        }
        String pem = readBoundedCaFile(path, caCertFile, source);
        List<X509Certificate> certs = parsePemCertificates(pem, caCertFile, source);
        try {
            KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
            keyStore.load(null, null);
            for (int i = 0; i < certs.size(); i++) {
                keyStore.setCertificateEntry("westyx-ca-" + i, certs.get(i));
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(keyStore);
            return extractExtendedTrustManager(tmf.getTrustManagers(),
                    OPTION_CA_CERT, source + " custom CA trust store does not expose an X509ExtendedTrustManager");
        } catch (GeneralSecurityException | IOException ex) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    "failed to build trust store from " + source + " (" + caCertFile + "): " + ex.getMessage());
        }
    }

    private static String readBoundedCaFile(Path path, String caCertFile, String source) {
        try (InputStream in = Files.newInputStream(path)) {
            byte[] bytes = in.readNBytes(MAX_CA_CERT_BYTES + 1);
            if (bytes.length > MAX_CA_CERT_BYTES) {
                throw new NexusConfigException(OPTION_CA_CERT,
                        source + " exceeds maximum size of " + MAX_CA_CERT_BYTES + " bytes: " + caCertFile);
            }
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    "failed to read " + source + " (" + caCertFile + "): " + ex.getMessage());
        }
    }

    private static List<X509Certificate> parsePemCertificates(String pem, String caCertFile, String source) {
        CertificateFactory factory;
        try {
            factory = CertificateFactory.getInstance("X.509");
        } catch (CertificateException ex) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    "X.509 CertificateFactory unavailable (" + source + "): " + ex.getMessage());
        }
        List<X509Certificate> certs = new ArrayList<>();
        Base64.Decoder decoder = Base64.getDecoder();
        int offset = 0;
        while (offset < pem.length()) {
            int begin = pem.indexOf(PEM_BEGIN, offset);
            int orphanEnd = pem.indexOf(PEM_END, offset);
            if (orphanEnd >= 0 && (begin < 0 || orphanEnd < begin)) {
                throw new NexusConfigException(OPTION_CA_CERT,
                        "malformed PEM in " + source + " (" + caCertFile + "): unexpected END CERTIFICATE marker");
            }
            if (begin < 0) {
                break;
            }
            int bodyStart = begin + PEM_BEGIN.length();
            int end = pem.indexOf(PEM_END, bodyStart);
            if (end < 0) {
                throw new NexusConfigException(OPTION_CA_CERT,
                        "malformed PEM in " + source + " (" + caCertFile + "): missing END CERTIFICATE marker");
            }
            String base64Body = pem.substring(bodyStart, end);
            certs.add(decodePemCertificate(factory, decoder, base64Body, caCertFile, source));
            offset = end + PEM_END.length();
        }
        if (certs.isEmpty()) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    "no valid PEM X.509 certificates found in " + source + " (" + caCertFile + ")");
        }
        return certs;
    }

    private static X509Certificate decodePemCertificate(
            CertificateFactory factory, Base64.Decoder decoder,
            String base64Body, String caCertFile, String source) {
        if (base64Body.contains(PEM_BEGIN)) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    "malformed PEM in " + source + " (" + caCertFile
                            + "): nested BEGIN CERTIFICATE marker before END CERTIFICATE");
        }
        byte[] der;
        try {
            der = decoder.decode(stripAsciiWhitespace(base64Body));
        } catch (IllegalArgumentException ex) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    "malformed PEM certificate encoding in " + source + " (" + caCertFile + ")");
        }
        try (ByteArrayInputStream derStream = new ByteArrayInputStream(der)) {
            Certificate parsed = factory.generateCertificate(derStream);
            if (!(parsed instanceof X509Certificate x509)) {
                throw new NexusConfigException(OPTION_CA_CERT,
                        "non-X.509 certificate in " + source + " (" + caCertFile + ")");
            }
            if (derStream.available() != 0) {
                throw new NexusConfigException(OPTION_CA_CERT,
                        "malformed PEM certificate in " + source + " (" + caCertFile
                                + "): unexpected trailing bytes after certificate");
            }
            return x509;
        } catch (CertificateException | IOException ex) {
            throw new NexusConfigException(OPTION_CA_CERT,
                    "invalid X.509 certificate in " + source + " (" + caCertFile + "): " + ex.getMessage());
        }
    }

    private static String stripAsciiWhitespace(String input) {
        StringBuilder sb = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static X509ExtendedTrustManager extractExtendedTrustManager(
            TrustManager[] managers, String option, String missingMessage) {
        if (managers != null) {
            for (TrustManager manager : managers) {
                if (manager instanceof X509ExtendedTrustManager extended) {
                    return extended;
                }
            }
        }
        throw new NexusConfigException(option, missingMessage);
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.strip();
        return trimmed.isEmpty() ? null : trimmed;
    }

    /**
     * Composite {@link X509ExtendedTrustManager} that tries the JVM default store first
     * and falls back to the custom CA / Spring Boot {@code SslBundle} trust manager,
     * delegating all three {@code checkServerTrusted} overloads so JSSE preserves full
     * HTTPS endpoint identification (hostname verification).
     */
    static final class CompositeX509ExtendedTrustManager extends X509ExtendedTrustManager {
        private final X509ExtendedTrustManager primary;
        private final X509ExtendedTrustManager secondary;
        private final X509Certificate[] acceptedIssuers;

        CompositeX509ExtendedTrustManager(X509ExtendedTrustManager primary,
                                          X509ExtendedTrustManager secondary) {
            this.primary = primary;
            this.secondary = secondary;
            X509Certificate[] first = primary.getAcceptedIssuers();
            X509Certificate[] second = secondary.getAcceptedIssuers();
            X509Certificate[] combined = Arrays.copyOf(first, first.length + second.length);
            System.arraycopy(second, 0, combined, first.length, second.length);
            this.acceptedIssuers = combined;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            primary.checkClientTrusted(chain, authType);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            primary.checkClientTrusted(chain, authType, socket);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            primary.checkClientTrusted(chain, authType, engine);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            try {
                primary.checkServerTrusted(chain, authType);
            } catch (CertificateException primaryEx) {
                try {
                    secondary.checkServerTrusted(chain, authType);
                } catch (CertificateException secondaryEx) {
                    secondaryEx.addSuppressed(primaryEx);
                    throw secondaryEx;
                }
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            try {
                primary.checkServerTrusted(chain, authType, socket);
            } catch (CertificateException primaryEx) {
                try {
                    secondary.checkServerTrusted(chain, authType, socket);
                } catch (CertificateException secondaryEx) {
                    secondaryEx.addSuppressed(primaryEx);
                    throw secondaryEx;
                }
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            try {
                primary.checkServerTrusted(chain, authType, engine);
            } catch (CertificateException primaryEx) {
                try {
                    secondary.checkServerTrusted(chain, authType, engine);
                } catch (CertificateException secondaryEx) {
                    secondaryEx.addSuppressed(primaryEx);
                    throw secondaryEx;
                }
            }
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return acceptedIssuers.clone();
        }
    }
}
