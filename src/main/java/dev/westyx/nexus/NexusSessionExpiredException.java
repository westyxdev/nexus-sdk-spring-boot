package dev.westyx.nexus;

/**
 * Thrown when the WIF session has expired and could not be renewed: the refresh failed and
 * no {@code apiKey} is configured to fall back to. The refresh error is the
 * {@link Throwable#getCause() cause}. For the {@code developer} provider it is thrown when
 * the credential {@code westyx dev setup} wrote has expired. Reads keep serving the cache;
 * the next request tries the refresh again.
 */
public final class NexusSessionExpiredException extends NexusException {
    public NexusSessionExpiredException() {
        super("WIF session token expired and refresh failed.");
    }

    public NexusSessionExpiredException(String message) {
        super(message);
    }

    public NexusSessionExpiredException(String message, Throwable cause) {
        super(message, cause);
    }
}
