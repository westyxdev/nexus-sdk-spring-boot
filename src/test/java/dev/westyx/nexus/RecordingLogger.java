package dev.westyx.nexus;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Keeps every message by level, for assertions. */
final class RecordingLogger implements NexusLogger {

    private final List<String> infos = new CopyOnWriteArrayList<>();
    private final List<String> warnings = new CopyOnWriteArrayList<>();
    private final List<String> errors = new CopyOnWriteArrayList<>();

    @Override public void debug(String message) { /* not asserted */ }
    @Override public void info(String message) { infos.add(message); }
    @Override public void warn(String message) { warnings.add(message); }
    @Override public void error(String message, Throwable cause) { errors.add(message); }

    List<String> infos() { return infos; }
    List<String> warnings() { return warnings; }
    List<String> errors() { return errors; }
}
