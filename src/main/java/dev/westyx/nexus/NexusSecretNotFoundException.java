package dev.westyx.nexus;

/**
 * Thrown by {@link NexusClient#getSecret(String)} when the requested key
 * does not exist in the local cache.
 */
public final class NexusSecretNotFoundException extends NexusException {

    private final String secretKey;

    public NexusSecretNotFoundException(String secretKey) {
        super("Secret '" + secretKey.substring(0, Math.min(128, secretKey.length())) + "' not found in cache.");
        this.secretKey = secretKey;
    }

    /** The secret key that was not found. */
    public String getSecretKey() {
        return secretKey;
    }
}
