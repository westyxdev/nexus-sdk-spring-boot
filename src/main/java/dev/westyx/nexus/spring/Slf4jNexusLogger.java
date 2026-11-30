package dev.westyx.nexus.spring;

import dev.westyx.nexus.NexusLogger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * SLF4J-backed {@link NexusLogger} adapter installed by the Spring Boot
 * auto-configuration. All SDK output flows through the logger named
 * {@code dev.westyx.nexus.NexusClient}.
 */
public final class Slf4jNexusLogger implements NexusLogger {

    private static final Logger LOG = LoggerFactory.getLogger("dev.westyx.nexus.NexusClient");

    @Override
    public void debug(String message) {
        if (LOG.isDebugEnabled()) LOG.debug(singleLine(message));
    }

    @Override
    public void info(String message) {
        if (LOG.isInfoEnabled()) LOG.info(singleLine(message));
    }

    @Override
    public void warn(String message) {
        if (LOG.isWarnEnabled()) LOG.warn(singleLine(message));
    }

    @Override
    public void error(String message, Throwable cause) {
        if (LOG.isErrorEnabled()) LOG.error(singleLine(message), cause);
    }

    /**
     * Collapses line breaks so one SDK message stays one log record.
     *
     * <p>A value carrying a newline can terminate the record early and forge the
     * next one, which is how a log file stops being evidence. Nothing the SDK
     * logs today can contain one - the SSE event name is matched against a fixed
     * set before it is logged, and secret values never reach the logger at all -
     * but that is a property of every current call site, and call sites get
     * added. Enforcing it here makes it a property of the adapter instead.
     */
    private static String singleLine(String message) {
        if (message == null) return "";
        if (message.indexOf('\n') < 0 && message.indexOf('\r') < 0) return message;
        return message.replace('\n', ' ').replace('\r', ' ');
    }
}
