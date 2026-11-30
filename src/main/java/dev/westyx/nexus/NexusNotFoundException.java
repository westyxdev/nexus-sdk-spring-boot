package dev.westyx.nexus;

/**
 * Thrown when the server returns HTTP 404 - unknown subdomain or resource.
 */
public final class NexusNotFoundException extends NexusException {

    public NexusNotFoundException() {
        super("Resource not found on the Nexus backend.");
    }

    public NexusNotFoundException(String message) {
        super(message);
    }
}
