package dev.westyx.nexus;

/**
 * How this client obtains its bearer token.
 *
 * <p>Two shapes, because the {@code developer} credential is already a Nexus
 * session: {@code westyx dev setup} performed the exchange, so there is nothing
 * left to exchange.
 *
 * <p>Sealed, and discriminated with {@code instanceof} - two arms need no
 * switch, and a pattern-matching switch over a sealed type is preview until
 * Java 21 while this SDK targets 17.
 */
sealed interface WIFCredential permits WIFCredential.Exchange, WIFCredential.Direct {

    /** POST the source's payload to {@code /v1/auth/token-exchange}. */
    record Exchange(ExchangePayloadSource source) implements WIFCredential { }

    /** Use the session the source yields as the bearer, with no exchange. */
    record Direct(DirectSessionSource source) implements WIFCredential { }
}
