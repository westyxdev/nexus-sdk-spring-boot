package dev.westyx.nexus.openfeature;

import dev.westyx.nexus.NexusLogger;

import java.time.Duration;

/**
 * Tuning for {@link NexusProvider}'s per-user targeting.
 *
 * <p>Every value is validated at construction and the failure names the option,
 * because all three failure modes are silent: a zero TTL turns every evaluation
 * into a network call, a zero key cap turns the memo off, and a negative
 * suppression window makes the add-on throttle expire before it starts.
 *
 * <p>Built with {@link #builder()}, matching {@code NexusConfig}:
 *
 * <pre>{@code
 * new NexusProvider(client, NexusProviderOptions.builder()
 *         .targetingTtl(Duration.ofSeconds(10))
 *         .logger(new Slf4jNexusLogger())
 *         .build());
 * }</pre>
 */
public final class NexusProviderOptions {

    private static final Duration DEFAULT_TARGETING_TTL = Duration.ofSeconds(30);
    private static final int DEFAULT_MAX_TARGETING_KEYS = 10_000;
    private static final Duration DEFAULT_ADDON_SUPPRESSION = Duration.ofMinutes(5);
    static final Duration MAX_DURATION = Duration.ofDays(365);

    private final Duration targetingTtl;
    private final int maxTargetingKeys;
    private final Duration addonSuppression;
    private final NexusLogger logger;

    private NexusProviderOptions(Builder b) {
        if (b.targetingTtl == null || b.targetingTtl.isZero() || b.targetingTtl.isNegative()
                || b.targetingTtl.compareTo(MAX_DURATION) > 0) {
            throw new IllegalArgumentException(
                    "targetingTtl must be between >0 and " + MAX_DURATION + ", got " + b.targetingTtl);
        }
        if (b.maxTargetingKeys < 1) {
            throw new IllegalArgumentException(
                    "maxTargetingKeys must be at least 1, got " + b.maxTargetingKeys
                            + " - a cap below 1 evicts every entry as soon as it is stored, disabling the memo");
        }
        if (b.addonSuppression == null || b.addonSuppression.isNegative()
                || b.addonSuppression.compareTo(MAX_DURATION) > 0) {
            throw new IllegalArgumentException(
                    "addonSuppression must be between 0 and " + MAX_DURATION + ", got " + b.addonSuppression);
        }
        this.targetingTtl = b.targetingTtl;
        this.maxTargetingKeys = b.maxTargetingKeys;
        this.addonSuppression = b.addonSuppression;
        this.logger = b.logger;
    }

    /** Options with every default: 30 s TTL, 10 000 targeting keys, 5 min suppression, no logger. */
    public static NexusProviderOptions defaults() {
        return builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    /** How long a memoised targeted evaluation stays fresh. */
    public Duration targetingTtl() {
        return targetingTtl;
    }

    /** How many distinct targeting keys are held before eviction. */
    public int maxTargetingKeys() {
        return maxTargetingKeys;
    }

    /** How long the provider stops calling evaluate-ab after a 403. */
    public Duration addonSuppression() {
        return addonSuppression;
    }

    /** Where the provider writes diagnostics; {@code null} disables them. */
    public NexusLogger logger() {
        return logger;
    }

    /** Builder for {@link NexusProviderOptions}. */
    public static final class Builder {
        private Duration targetingTtl = DEFAULT_TARGETING_TTL;
        private int maxTargetingKeys = DEFAULT_MAX_TARGETING_KEYS;
        private Duration addonSuppression = DEFAULT_ADDON_SUPPRESSION;
        private NexusLogger logger;

        private Builder() {
        }

        public Builder targetingTtl(Duration targetingTtl) {
            this.targetingTtl = targetingTtl;
            return this;
        }

        public Builder maxTargetingKeys(int maxTargetingKeys) {
            this.maxTargetingKeys = maxTargetingKeys;
            return this;
        }

        public Builder addonSuppression(Duration addonSuppression) {
            this.addonSuppression = addonSuppression;
            return this;
        }

        /**
         * The logger for provider diagnostics - dropped context attributes and a
         * failed targeted evaluation.
         *
         * <p>Typed {@link NexusLogger} rather than SLF4J directly, because that is
         * the facade this SDK's own {@code NexusConfig} already exposes; back it
         * with {@code Slf4jNexusLogger} to route into SLF4J.
         */
        public Builder logger(NexusLogger logger) {
            this.logger = logger;
            return this;
        }

        public NexusProviderOptions build() {
            return new NexusProviderOptions(this);
        }
    }
}
