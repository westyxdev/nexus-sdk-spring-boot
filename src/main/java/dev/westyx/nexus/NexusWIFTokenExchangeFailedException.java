package dev.westyx.nexus;

/**
 * Thrown when {@code POST /v1/auth/token-exchange} returned a non-2xx
 * response, or the response body could not be decoded as the expected
 * session-token JSON shape.
 */
public final class NexusWIFTokenExchangeFailedException extends NexusException {

    public NexusWIFTokenExchangeFailedException(String message) {
        super(message);
    }

    public NexusWIFTokenExchangeFailedException(String message, Throwable cause) {
        super(message, cause);
    }
}
