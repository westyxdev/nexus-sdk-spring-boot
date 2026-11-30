package dev.westyx.nexus;

/**
 * Thrown when the server returns HTTP 401 - invalid API key or
 * slug/key mismatch (Double-Gate failure).
 */
public final class NexusUnauthorizedException extends NexusException {

    public NexusUnauthorizedException() {
        super("Unauthorized - invalid API key or endpoint mismatch.");
    }

    public NexusUnauthorizedException(String message) {
        super(message);
    }
}
