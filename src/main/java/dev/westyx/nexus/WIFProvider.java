package dev.westyx.nexus;

import java.util.Locale;
import java.util.Optional;

/**
 * The WIF provider vocabulary.
 *
 * <p>{@link #AUTO} selects a resolution strategy inside the SDK and is never
 * transmitted. Of the rest only {@link #AWS_IAM} reaches the wire, in the
 * {@code provider} field of its signed payload.
 *
 * <p>A consumer-supplied {@link ExchangePayloadSource} has no constant here on
 * purpose: it cannot be selected from configuration, so advertising it as a
 * bindable value would only invite an operator to set it and be refused.
 */
public enum WIFProvider {

    /** Detect the provider from the running environment. Never transmitted. */
    AUTO("auto"),
    /** Kubernetes projected service-account token. */
    KUBERNETES("kubernetes"),
    /** AWS IRSA web-identity token file. */
    AWS("aws"),
    /**
     * SigV4-signed STS {@code GetCallerIdentity} - the path for AWS compute with
     * IAM credentials but no OIDC token. Never auto-detected.
     */
    AWS_IAM("aws_iam"),
    /** GCE metadata identity token. */
    GCP("gcp"),
    /** Azure - the AKS projected token file, or the IMDS managed identity. */
    AZURE("azure"),
    /** A Nexus session issued by {@code westyx dev setup}; no exchange. */
    DEVELOPER("developer");

    private final String wireValue;

    WIFProvider(String wireValue) {
        this.wireValue = wireValue;
    }

    /** The protocol and configuration spelling, e.g. {@code aws_iam}. */
    public String wireValue() {
        return wireValue;
    }

    /**
     * Parses a provider name. An unknown name yields an empty result rather than
     * an exception, so the caller decides what unknown means at its own boundary.
     */
    public static Optional<WIFProvider> fromWireValue(String value) {
        if (value == null) {
            return Optional.empty();
        }
        String needle = value.strip().toLowerCase(Locale.ROOT);
        for (WIFProvider provider : values()) {
            if (provider.wireValue.equals(needle)) {
                return Optional.of(provider);
            }
        }
        return Optional.empty();
    }

    /** The wire spelling - what a configuration file and a log line should show. */
    @Override
    public String toString() {
        return wireValue;
    }
}
