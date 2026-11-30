package dev.westyx.nexus;

/**
 * Thrown by {@link NexusClient#getSecret(String)} when the service
 * {@code kind} reported by the server is {@code "frontend"}. Frontend
 * services are public by design and must not hold secrets, regardless of
 * the configured key type.
 */
public final class NexusServiceKindMismatchException extends NexusException {

    public NexusServiceKindMismatchException() {
        super("Operation not allowed: secrets are not available on frontend services.");
    }
}
