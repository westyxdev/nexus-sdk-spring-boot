package dev.westyx.nexus;

import dev.westyx.nexus.json.JsonValue;
import dev.westyx.nexus.json.NexusJsonCodec;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.UnaryOperator;

/**
 * The {@code developer} provider: a Nexus session minted by
 * {@code westyx dev setup} and used directly as the bearer.
 *
 * <p>There is no exchange - the CLI already performed it. The SDK reads only the
 * session token and its expiry; it never looks for, stores, or uses a Keycloak
 * refresh token, and cannot renew the session itself.
 */
final class WIFDeveloperSource implements DirectSessionSource {

    static final String DEV_TOKEN_ENV = "WESTYX_DEV_TOKEN";
    static final String CREDENTIALS_FILE = "dev-credentials.json";

    private static final int MAX_CREDENTIALS_BYTES = 256 * 1024;
    /** Re-read window for an env-supplied token whose expiry cannot be read. */
    private static final Duration OPAQUE_TOKEN_WINDOW = Duration.ofMinutes(5);

    private final String endpoint;
    private final Path credentialsPath;
    private final NexusJsonCodec json;
    private final UnaryOperator<String> env;

    private WIFDeveloperSource(String endpoint, Path credentialsPath,
                               NexusJsonCodec json, UnaryOperator<String> env) {
        this.endpoint = endpoint;
        this.credentialsPath = credentialsPath;
        this.json = json;
        this.env = env;
    }

    /**
     * Returns a source when a developer credential for {@code baseUrl} appears
     * to exist - the env token, or a file entry for this endpoint (expired or
     * not). An expired entry deliberately counts: the developer is who they are,
     * and "renew it" is a better answer than "no provider found".
     */
    static Optional<WIFDeveloperSource> discover(String baseUrl, NexusJsonCodec json,
                                                 UnaryOperator<String> env) {
        Path path = defaultCredentialsPath(env);
        WIFDeveloperSource source = new WIFDeveloperSource(
                normalizeEndpoint(baseUrl), path, json, env);
        String envToken = env.apply(DEV_TOKEN_ENV);
        if (envToken != null && !envToken.isBlank()) {
            return Optional.of(source);
        }
        if (path == null || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        return source.findEntry().isPresent() ? Optional.of(source) : Optional.empty();
    }

    /** Explicit selection ({@code provider: developer}) - never silently absent. */
    static WIFDeveloperSource explicit(String baseUrl, NexusJsonCodec json,
                                       UnaryOperator<String> env) {
        return new WIFDeveloperSource(normalizeEndpoint(baseUrl),
                defaultCredentialsPath(env), json, env);
    }

    @Override
    public IssuedSession fetch() {
        String envToken = env.apply(DEV_TOKEN_ENV);
        if (envToken != null && !envToken.isBlank()) {
            String token = envToken.strip();
            Instant expiry = jwtExpiry(token).orElse(Instant.now().plus(OPAQUE_TOKEN_WINDOW));
            requireUsable(expiry, "the token in $" + DEV_TOKEN_ENV);
            return new IssuedSession(token, expiry);
        }

        DevCredentialsFile.Entry entry = findEntry().orElseThrow(() ->
                new NexusWIFNotConfiguredException(
                        "no developer WIF credential for " + endpoint + " ("
                                + (credentialsPath == null ? "no user config directory"
                                                           : credentialsPath.toString())
                                + ") - run `westyx dev setup --service=<name>`, or set $"
                                + DEV_TOKEN_ENV));
        requireUsable(entry.expiresAt(),
                "the developer WIF credential for " + endpoint
                        + (entry.serviceName().isEmpty() ? "" : " (service " + entry.serviceName() + ")"));
        return new IssuedSession(entry.token(), entry.expiresAt());
    }

    /**
     * The client refreshes pre-emptively one window ahead of expiry, so a
     * credential that is already inside that window would be installed and
     * immediately refreshed - re-reading the file on every request until it
     * truly expires. Refuse it while there is still something to say about it.
     */
    private void requireUsable(Instant expiresAt, String what) {
        if (!expiresAt.isAfter(Instant.now().plus(NexusClient.SESSION_REFRESH_WINDOW))) {
            throw new NexusSessionExpiredException(
                    what + " expires at " + expiresAt
                            + " - run `westyx dev setup --service=<name>` to renew");
        }
    }

    private Optional<DevCredentialsFile.Entry> findEntry() {
        if (credentialsPath == null || !Files.isRegularFile(credentialsPath, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        requireOwnerOnly(credentialsPath);
        String text = readBounded(credentialsPath);
        for (DevCredentialsFile.Entry entry : DevCredentialsFile.parse(json, text)) {
            if (normalizeEndpoint(entry.endpoint()).equals(endpoint)) {
                return Optional.of(entry);
            }
        }
        return Optional.empty();
    }

    /**
     * The CLI writes the file 0600 inside a 0700 directory. A credential any
     * local account can read or owned by another user is not one this SDK will
     * use - refusing is the fail-closed direction. Skipped where POSIX
     * permissions do not exist (Windows), matching how the SDK writes file-secrets.
     */
    private static void requireOwnerOnly(Path path) {
        if (!path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            return;
        }
        Set<PosixFilePermission> permissions;
        try {
            permissions = Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS);
            String currentUser = System.getProperty("user.name", "");
            // Skip name comparison when the UID has no passwd entry (arbitrary-UID containers set user.name to "?").
            if (!currentUser.isBlank() && !"?".equals(currentUser)) {
                String owner = Files.getOwner(path, LinkOption.NOFOLLOW_LINKS).getName();
                if (!currentUser.equals(owner)) {
                    throw new NexusWIFNotConfiguredException(
                            path + " is not owned by the current user (" + currentUser + ")");
                }
            }
        } catch (NexusWIFNotConfiguredException ex) {
            throw ex;
        } catch (IOException ex) {
            throw new NexusWIFNotConfiguredException(
                    "reading the permissions of " + path + ": " + ex.getMessage(), ex);
        }
        for (PosixFilePermission permission : permissions) {
            if (!permission.name().startsWith("OWNER_")) {
                throw new NexusWIFNotConfiguredException(
                        path + " is readable beyond its owner and holds a session token - "
                                + "run `chmod 600 " + path + "` (the CLI writes it 0600)");
            }
        }
    }

    private static String readBounded(Path path) {
        try (SeekableByteChannel channel = Files.newByteChannel(path,
                Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
            ByteBuffer buffer = ByteBuffer.allocate(MAX_CREDENTIALS_BYTES + 1);
            while (buffer.hasRemaining() && channel.read(buffer) > 0) {
                // read up to MAX + 1 to detect oversize files
            }
            if (buffer.position() > MAX_CREDENTIALS_BYTES) {
                throw new NexusWIFNotConfiguredException(
                        path + " exceeds maximum credentials file size of " + MAX_CREDENTIALS_BYTES + " bytes");
            }
            return new String(buffer.array(), 0, buffer.position(), StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new NexusWIFNotConfiguredException(
                    "reading " + path + ": " + ex.getMessage(), ex);
        }
    }

    /**
     * The session token's own {@code exp}, read only to schedule the refresh -
     * the SDK never validates the signature, the server does that.
     */
    private Optional<Instant> jwtExpiry(String token) {
        String[] parts = token.split("\\.");
        if (parts.length < 2) {
            return Optional.empty();
        }
        try {
            String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
            JsonValue exp = json.parse(payload).get("exp");
            long seconds = exp.asLong(0L);
            return seconds > 0L ? Optional.of(Instant.ofEpochSecond(seconds)) : Optional.empty();
        } catch (IllegalArgumentException | NexusException ex) {
            return Optional.empty();
        }
    }

    /**
     * {@code os.UserConfigDir()} + {@code westyx}, matching the CLI - including
     * Go's refusal of a relative {@code XDG_CONFIG_HOME}.
     */
    static Path defaultCredentialsPath(UnaryOperator<String> env) {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        Path base;
        if (os.contains("win")) {
            base = windowsConfigBase(env);
        } else if (os.contains("mac") || os.contains("darwin")) {
            base = macConfigBase();
        } else {
            base = xdgConfigBase(env);
        }
        return base == null ? null : base.resolve("westyx").resolve(CREDENTIALS_FILE);
    }

    private static Path windowsConfigBase(UnaryOperator<String> env) {
        String appData = env.apply("AppData");
        return (appData != null && !appData.isBlank()) ? Path.of(appData) : null;
    }

    private static Path macConfigBase() {
        String home = System.getProperty("user.home", "");
        return home.isBlank() ? null : Path.of(home, "Library", "Application Support");
    }

    /** Go's {@code os.UserConfigDir} refuses a relative {@code XDG_CONFIG_HOME}, so mirror that. */
    private static Path xdgConfigBase(UnaryOperator<String> env) {
        String xdg = env.apply("XDG_CONFIG_HOME");
        if (xdg != null && !xdg.isBlank() && Path.of(xdg).isAbsolute()) {
            return Path.of(xdg);
        }
        String home = System.getProperty("user.home", "");
        return home.isBlank() ? null : Path.of(home, ".config");
    }

    /**
     * Scheme and host lower-cased, default port and trailing slashes dropped.
     *
     * <p>Every part of that is done by hand because {@code java.net.URI}
     * normalises none of it. The scheme is part of the key deliberately: with
     * the default port folded away, {@code http} and {@code https} on one host
     * are the only remaining way to name two different local services.
     */
    static String normalizeEndpoint(String url) {
        if (url == null) {
            return "";
        }
        String trimmed = url.strip();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        try {
            URI uri = new URI(trimmed);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            if (host.isEmpty()) {
                return trimmed.toLowerCase(Locale.ROOT);
            }
            int port = uri.getPort();
            if (("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80)) {
                port = -1;
            }
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            while (path.endsWith("/")) {
                path = path.substring(0, path.length() - 1);
            }
            return scheme + "://" + host + (port == -1 ? "" : ":" + port) + path;
        } catch (URISyntaxException ex) {
            return trimmed.toLowerCase(Locale.ROOT);
        }
    }

    /** Test seam: an explicit credentials file, no user-config-directory lookup. */
    static WIFDeveloperSource forTest(String baseUrl, Path credentialsPath,
                                      NexusJsonCodec json, UnaryOperator<String> env) {
        return new WIFDeveloperSource(normalizeEndpoint(baseUrl), credentialsPath, json, env);
    }
}
