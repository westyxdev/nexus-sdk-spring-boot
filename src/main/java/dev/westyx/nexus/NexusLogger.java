package dev.westyx.nexus;

/**
 * Optional logger SPI for SDK diagnostic output.
 *
 * <p>Implement this with your preferred logging framework, or leave
 * {@link NexusConfig#logger()} {@code null} to discard all output (a no-op
 * logger is used by default).
 *
 * <p>The Spring Boot auto-configuration installs an SLF4J-backed adapter
 * automatically, so most users never need to provide this manually.
 */
public interface NexusLogger {

    /** Logs a debug-level message. */
    void debug(String message);

    /** Logs an informational message. */
    void info(String message);

    /** Logs a warning. A logger that does not implement it receives warnings at {@code info}. */
    default void warn(String message) {
        info(message);
    }

    /** Logs an error-level message with an optional throwable. */
    void error(String message, Throwable cause);

    /**
     * Set to {@code 1} to have a client created without a logger write its startup summary
     * - the names of the configs, secrets and flags it received, never a value - to stderr.
     */
    String LOG_STARTUP_ENV = "WESTYX_NEXUS_LOG_STARTUP";

    /** No-op logger that silently discards all output. */
    NexusLogger NOOP = new NexusLogger() {
        @Override public void debug(String message) { /* discard */ }
        @Override public void info(String message) { /* discard */ }
        @Override public void error(String message, Throwable cause) { /* discard */ }
    };
}
