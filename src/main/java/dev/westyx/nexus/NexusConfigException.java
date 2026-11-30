package dev.westyx.nexus;

/**
 * Thrown by {@link NexusClient#create(NexusConfig)} when a configuration value
 * cannot be meant - a zero or negative TTL, an empty reconnect schedule, a
 * schedule entry below one minute. {@link #option()} names the offending
 * option, which is what makes the failure actionable; {@code null} always
 * means "use the default" and is never rejected.
 */
public final class NexusConfigException extends NexusException {

    private final String option;

    public NexusConfigException(String option, String message) {
        super(message);
        this.option = option;
    }

    /** The configuration option the rejected value was supplied for. */
    public String option() {
        return option;
    }
}
