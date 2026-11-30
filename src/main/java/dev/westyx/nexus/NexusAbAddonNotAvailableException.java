package dev.westyx.nexus;

/**
 * Thrown when {@link NexusClient#evaluateAB(java.util.List, String, java.util.Map)}
 * receives HTTP 403 from the server, indicating that the AB Testing add-on is
 * not active for the tenant or project. The server response body is typically
 * {@code {"error": "addon not available"}}.
 *
 * <p>This is distinct from {@link NexusUnauthorizedException} (401) and from
 * generic forbidden-key-type errors; it specifically signals that the caller
 * should either enable the add-on or fall back to the standard
 * {@code /flags/evaluate} endpoint.
 */
public final class NexusAbAddonNotAvailableException extends NexusException {

    public NexusAbAddonNotAvailableException() {
        super("AB Testing add-on is not active for this project.");
    }

    public NexusAbAddonNotAvailableException(String message) {
        super(message);
    }
}
