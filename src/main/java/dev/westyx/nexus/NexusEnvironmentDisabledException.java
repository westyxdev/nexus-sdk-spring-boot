package dev.westyx.nexus;

/**
 * Thrown when the environment this service runs in has been switched off in the console
 * ({@code 403 {"error":"environment_disabled"}}). It is not a credential problem: the key
 * stays valid and the requests succeed again once the environment is switched back on.
 *
 * <p>While it holds, the background refresh and the stream wait five minutes between
 * attempts and reads keep serving the cached snapshot; any successful sync clears it.
 */
public final class NexusEnvironmentDisabledException extends NexusApiException {

    /** The server's code for a switched-off environment. */
    public static final String CODE = "environment_disabled";

    public NexusEnvironmentDisabledException(String operation) {
        super(operation, 403, CODE,
                "nexus: " + operation + " refused - the environment is switched off in the Nexus console");
    }
}
