package dev.westyx.nexus;

/**
 * Thrown by {@link NexusClient#create(NexusConfig)} when the initial blocking
 * sync fails. The {@link Throwable#getCause() cause} contains the underlying
 * exception (network error, HTTP 401, JSON decode failure, etc.).
 */
public final class NexusInitException extends NexusException {

    public NexusInitException(String message, Throwable cause) {
        super(message, cause);
    }
}
