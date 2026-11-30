package dev.westyx.nexus;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The {@code type="file"} secrets a client has written to a per-client private
 * temp directory ({@code 0700} on POSIX, owner-only ACLs on Windows).
 */
final class FileSecrets {

    private static final String TYPE_FILE = "file";

    /** Shared - a SecureRandom is thread-safe and seeding one per client is waste. */
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Secret key to (in-memory value hash, file): filenames stay opaque and never leak hashes. */
    private final Map<String, FileSecretRef> paths = new ConcurrentHashMap<>();

    private final Object lock = new Object();
    private boolean closed;
    private Path clientDir;

    private final NexusLogger logger;

    FileSecrets(NexusLogger logger) {
        this.logger = logger;
    }

    Optional<Path> path(String key) {
        FileSecretRef ref = paths.get(key);
        return ref == null ? Optional.empty() : Optional.of(ref.path());
    }

    /**
     * Writes any {@code type="file"} secret in the latest snapshot to the client's
     * private temp directory and remembers the resulting path for
     * {@link NexusClient#getSecretFilePath(String)} and shutdown cleanup.
     * No-op once {@link #cleanup()} has marked this instance closed.
     */
    void materialise(Map<String, SyncSnapshot.SecretEntry> secrets) {
        synchronized (lock) {
            if (closed) {
                return;
            }
            for (Map.Entry<String, SyncSnapshot.SecretEntry> e : secrets.entrySet()) {
                if (TYPE_FILE.equals(e.getValue().type())) {
                    write(e.getKey(), e.getValue().value());
                }
            }
            // Entries that no longer exist or are no longer file-type lose their file.
            for (String tracked : Map.copyOf(paths).keySet()) {
                SyncSnapshot.SecretEntry latest = secrets.get(tracked);
                if (latest == null || !TYPE_FILE.equals(latest.type())) {
                    FileSecretRef ref = paths.remove(tracked);
                    if (ref != null) deleteQuietly(ref.path());
                }
            }
        }
    }

    /** Writes one secret unless its file already holds this value; swaps pointer before deleting old file. */
    private void write(String key, String value) {
        byte[] valueBytes = value.getBytes(StandardCharsets.UTF_8);
        String hash = sha256Hex(valueBytes);
        FileSecretRef existing = paths.get(key);
        if (existing != null && existing.valueHash().equals(hash) && Files.exists(existing.path())) {
            return;
        }
        Path dir;
        try {
            dir = ensureClientDir();
        } catch (IOException ex) {
            logger.error("nexus: failed to create private temp directory for file-secrets", ex);
            return;
        }
        Path target = dir.resolve("secret-" + randomHex(12));
        try {
            writeSecretFile(target, valueBytes);
        } catch (IOException ex) {
            logger.error("nexus: failed to materialise file-secret", ex);
            return;
        }
        // Publish the new path BEFORE deleting the superseded one so concurrent readers never hit ENOENT.
        paths.put(key, new FileSecretRef(hash, target));
        if (existing != null && !existing.path().equals(target)) {
            deleteQuietly(existing.path());
        }
    }

    private Path ensureClientDir() throws IOException {
        if (clientDir != null && Files.isDirectory(clientDir, LinkOption.NOFOLLOW_LINKS)) {
            return clientDir;
        }
        Path tmpBase = Path.of(System.getProperty("java.io.tmpdir"));
        boolean posix = tmpBase.getFileSystem().supportedFileAttributeViews().contains("posix");
        Path created;
        if (posix) {
            created = Files.createTempDirectory("nexus-",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } else {
            created = Files.createDirectory(tmpBase.resolve("nexus-" + randomHex(12)));
            restrictNonPosixAcl(created);
        }
        clientDir = created;
        return created;
    }

    void cleanup() {
        synchronized (lock) {
            closed = true;
            for (Map.Entry<String, FileSecretRef> e : Map.copyOf(paths).entrySet()) {
                deleteQuietly(e.getValue().path());
            }
            paths.clear();
            if (clientDir != null) {
                deleteQuietly(clientDir);
                clientDir = null;
            }
        }
    }

    private void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ex) {
            logger.error("nexus: failed to delete temp file-secret artifact", ex);
        }
    }

    /**
     * Applies owner-only permissions at creation, not a chmod afterward (which would
     * leave a world-readable window); {@code CREATE_NEW} + {@code NOFOLLOW_LINKS}
     * block a write through a symlink or a file someone else planted at the path.
     */
    private void writeSecretFile(Path target, byte[] valueBytes) throws IOException {
        Set<OpenOption> options = new LinkedHashSet<>();
        options.add(StandardOpenOption.CREATE_NEW);
        options.add(StandardOpenOption.WRITE);
        options.add(LinkOption.NOFOLLOW_LINKS);

        boolean posix = target.getFileSystem().supportedFileAttributeViews().contains("posix");
        try (SeekableByteChannel channel = posix
                ? Files.newByteChannel(target, options,
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                : Files.newByteChannel(target, options)) {
            if (!posix) {
                restrictNonPosixAcl(target);
            }
            ByteBuffer buf = ByteBuffer.wrap(valueBytes);
            while (buf.hasRemaining()) {
                int written = channel.write(buf);
                if (written <= 0) {
                    throw new IOException("short write while materialising file-secret");
                }
            }
        } catch (IOException ex) {
            deleteQuietly(target);
            throw ex;
        }
    }

    private void restrictNonPosixAcl(Path path) throws IOException {
        AclFileAttributeView aclView = Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (aclView == null) {
            logger.warn("nexus: filesystem does not support POSIX or ACL permissions for file-secrets");
            return;
        }
        UserPrincipal owner = aclView.getOwner();
        AclEntry ownerOnly = AclEntry.newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(owner)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                .build();
        aclView.setAcl(List.of(ownerOnly));
    }

    private static String randomHex(int numBytes) {
        byte[] bytes = new byte[numBytes];
        RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    private static String sha256Hex(byte[] value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value));
        } catch (NoSuchAlgorithmException ex) {
            // SHA-256 is mandatory in every standard JDK distribution.
            throw new IllegalStateException("SHA-256 not available", ex);
        }
    }

    /** Tracking record for an on-disk materialised file-secret. */
    private record FileSecretRef(String valueHash, Path path) { }
}
