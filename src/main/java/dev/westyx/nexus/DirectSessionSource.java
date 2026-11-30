package dev.westyx.nexus;

import java.time.Instant;

/** Yields an already-issued Nexus session. */
@FunctionalInterface
interface DirectSessionSource {

    /**
     * Re-read on every session refresh, so a credential the CLI has renewed in
     * the meantime is picked up without restarting the application.
     *
     * @throws NexusWIFNotConfiguredException when no credential exists for this endpoint
     * @throws NexusSessionExpiredException when the credential has expired
     */
    IssuedSession fetch();

    /**
     * A Nexus session token and the instant it stops being valid.
     *
     * <p>{@code toString} is overridden: the generated one would render the
     * token, and this type is held in a frame that can appear in a log line.
     */
    record IssuedSession(String token, Instant expiresAt) {
        @Override
        public String toString() {
            return "IssuedSession[token=***, expiresAt=" + expiresAt + "]";
        }
    }
}
