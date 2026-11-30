package dev.westyx.nexus;

import java.util.Map;
import java.util.Objects;

/**
 * The credential an {@link ExchangePayloadSource} hands the SDK; the SDK writes the
 * token-exchange request body from it.
 *
 * <p>Sealed: the server accepts exactly these shapes, so a credential the exchange cannot
 * carry does not compile. {@code toString} renders neither a token nor a signature.
 */
public sealed interface ExchangeCredential permits ExchangeCredential.Oidc, ExchangeCredential.AwsIam {

    /** A workload OIDC token (Kubernetes, GitHub Actions, GitLab CI, Azure, GCP). */
    static ExchangeCredential oidc(String token) {
        return new Oidc(token);
    }

    /** A SigV4-signed STS {@code GetCallerIdentity} request, which Nexus replays to AWS. */
    static ExchangeCredential awsIam(Map<String, String> headers, String body) {
        return new AwsIam(headers, body);
    }

    /** @param token the OIDC token; a blank one is a missing credential */
    record Oidc(String token) implements ExchangeCredential {
        public Oidc {
            if (token == null || token.isBlank()) {
                throw new NexusWIFNotConfiguredException("WIF token-source returned an empty token");
            }
        }

        @Override
        public String toString() {
            return "Oidc[token=***]";
        }
    }

    /**
     * @param headers the signed request's headers, {@code Host} included
     * @param body    the signed request's body
     */
    record AwsIam(Map<String, String> headers, String body) implements ExchangeCredential {
        public AwsIam {
            headers = Map.copyOf(Objects.requireNonNull(headers, "headers"));
            Objects.requireNonNull(body, "body");
        }

        @Override
        public String toString() {
            return "AwsIam[headers=" + headers.keySet() + "]";
        }
    }
}
