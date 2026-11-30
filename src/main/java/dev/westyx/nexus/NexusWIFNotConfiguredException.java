package dev.westyx.nexus;

/**
 * Thrown when {@code WIFConfig.enabled = true} but no usable workload-identity
 * provider matched the running environment, the credential a provider needs is
 * missing (an empty OIDC token, no AWS credentials, no developer credential for this
 * endpoint), or the developer credential file is readable beyond its owner.
 */
public final class NexusWIFNotConfiguredException extends NexusException {

    public NexusWIFNotConfiguredException(String message) {
        super(message);
    }

    public NexusWIFNotConfiguredException(String message, Throwable cause) {
        super(message, cause);
    }
}
