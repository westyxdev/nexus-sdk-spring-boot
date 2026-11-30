package dev.westyx.nexus;

/**
 * Thrown when the service is locked down in the Nexus console
 * ({@code 423 {"error":"service_locked"}}).
 *
 * <p>Background refreshes and the SSE stream stop immediately while the service
 * is locked; reads keep serving the cached snapshot until a manual sync succeeds.
 */
@SuppressWarnings("java:S110")
public final class NexusServiceLockedException extends NexusApiException {

    /** The server's code for a locked service. */
    public static final String CODE = "service_locked";

    public NexusServiceLockedException(String operation) {
        super(operation, 423, CODE,
                "nexus: " + operation + " refused - the service is locked in the Nexus console");
    }
}
