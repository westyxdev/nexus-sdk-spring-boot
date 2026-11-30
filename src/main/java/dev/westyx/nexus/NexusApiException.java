package dev.westyx.nexus;

/**
 * Thrown when the Nexus API answers with a status no more specific exception describes.
 *
 * <p>{@link #statusCode()} is the HTTP status and {@link #errorCode()} the server's
 * {@code error} code when the body carried one - read from a bounded prefix of the body,
 * never the body text itself.
 */
public class NexusApiException extends NexusException {

    private final String operation;
    private final int statusCode;
    private final String errorCode;

    public NexusApiException(String operation, int statusCode, String errorCode) {
        this(operation, statusCode, errorCode,
                "nexus: " + operation + " failed: HTTP " + statusCode
                        + (errorCode == null ? "" : " (" + errorCode + ")"));
    }

    protected NexusApiException(String operation, int statusCode, String errorCode, String message) {
        super(message);
        this.operation = operation;
        this.statusCode = statusCode;
        this.errorCode = errorCode;
    }

    /** The SDK operation that was refused, e.g. {@code sync}, {@code setSecret}, {@code token-exchange}. */
    public String operation() { return operation; }

    /** The HTTP status the server answered with. */
    public int statusCode() { return statusCode; }

    /** The server's {@code error} code, or {@code null} when the body carried none. */
    public String errorCode() { return errorCode; }
}
