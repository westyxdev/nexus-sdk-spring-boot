package dev.westyx.nexus;

import java.util.Objects;
import java.util.function.Supplier;

/**
 * Produces the credential for {@code POST /v1/auth/token-exchange}.
 *
 * <p>This is the extension point for a credential source the SDK does not implement. It
 * returns an {@link ExchangeCredential} - an OIDC token, or a signed {@code aws_iam} STS
 * request - and the SDK writes the request body.
 *
 * <p>Called once per session refresh (about once an hour), on the calling
 * thread. Blocking I/O is expected and fine.
 *
 * <p>Register one with {@link WIFConfig#custom(ExchangePayloadSource)}.
 */
@FunctionalInterface
public interface ExchangePayloadSource {

    /**
     * @param context the service this client talks to and the resolved audience
     * @return the credential to exchange for a Nexus session
     * @throws NexusWIFNotConfiguredException when the credential material is missing
     * @throws NexusWIFTokenExchangeFailedException when the credential cannot be produced
     */
    ExchangeCredential resolveCredential(ExchangeContext context);

    /** Adapts a plain OIDC-token producer. A blank token is a missing credential. */
    static ExchangePayloadSource ofOidcToken(Supplier<String> tokenSource) {
        Objects.requireNonNull(tokenSource, "tokenSource must not be null");
        return context -> ExchangeCredential.oidc(tokenSource.get());
    }
}
