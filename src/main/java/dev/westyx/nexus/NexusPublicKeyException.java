package dev.westyx.nexus;

/**
 * Thrown by {@link NexusClient#getSecret(String)} when the client was
 * initialised with a {@code wxp_} key. Secrets are never included in
 * public-key sync responses.
 */
public final class NexusPublicKeyException extends NexusException {

    public NexusPublicKeyException() {
        super("Secrets are not accessible with a public (wxp_) key.");
    }
}
