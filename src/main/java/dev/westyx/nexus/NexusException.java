package dev.westyx.nexus;

/**
 * Base class for all SDK-thrown exceptions. Catch this to handle every
 * Nexus-related error in one place.
 */
public class NexusException extends RuntimeException {

    public NexusException(String message) {
        super(message);
    }

    public NexusException(String message, Throwable cause) {
        super(message, cause);
    }
}
