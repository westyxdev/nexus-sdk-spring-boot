package dev.westyx.nexus;

import dev.westyx.nexus.ScriptedServer.Reply;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the client reports: sync omissions and the startup summary. */
class ReportingTest {

    private static final String WITH_ERRORS = """
            {"synced_at":"2026-11-12T08:01:00Z","key_type":"sk","service_kind":"backend",
             "configs":{"greeting":{"value":"hi","source":"service"}},
             "errors":[
              {"code":"config_unresolved_secret","resource_type":"config","key":"database.url","secret":"DB_PASSWORD","detail":"not delivered"},
              {"code":"secret_not_set","resource_type":"secret","key":"API_TOKEN","detail":"line one\\nforged: line"},
              {"code":42,"resource_type":"secret","key":"broken"},
              "not an object"]}
            """;

    private static NexusConfig.Builder config(ScriptedServer srv) {
        return NexusConfig.builder().baseUrl(srv.url()).apiKey("wxs_test");
    }

    @Test
    void eachOmissionIsListedAndWarnedOnce() throws IOException {
        RecordingLogger logger = new RecordingLogger();
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient c = NexusClient.create(config(srv).logger(logger).build())) {
            assertTrue(c.getSyncErrors().isEmpty());
            srv.reply("/v1/sync", Reply.of(200, WITH_ERRORS));
            c.sync();
            c.sync();

            List<SyncError> errors = c.getSyncErrors();
            assertEquals(List.of(
                    new SyncError("config_unresolved_secret", "config", "database.url", "DB_PASSWORD", "not delivered"),
                    new SyncError("secret_not_set", "secret", "API_TOKEN", null, "line one\nforged: line")), errors);
            List<String> warned = logger.warnings().stream().filter(m -> m.contains("did not deliver")).toList();
            assertEquals(2, warned.size(), warned.toString());
            assertTrue(warned.get(0).contains("key=database.url secret=DB_PASSWORD"), warned.get(0));
            assertFalse(warned.get(1).contains("\n"), warned.get(1));

            srv.reply("/v1/sync", Reply.of(200, ScriptedServer.SYNC_BODY));
            c.sync();
            assertTrue(c.getSyncErrors().isEmpty());
        }
    }

    @Test
    void theListIsKeptWithoutTheWarnings() throws IOException {
        RecordingLogger logger = new RecordingLogger();
        try (ScriptedServer srv = new ScriptedServer()) {
            srv.reply("/v1/sync", Reply.of(200, WITH_ERRORS));
            try (NexusClient c = NexusClient.create(config(srv).logger(logger).logSyncErrors(false).build())) {
                assertEquals(2, c.getSyncErrors().size());
                assertTrue(logger.warnings().isEmpty(), logger.warnings().toString());
            }
        }
    }

    @Test
    void theStartupSummaryNamesWhatArrivedAndNoValue() throws IOException {
        RecordingLogger logger = new RecordingLogger();
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient ignored = NexusClient.create(config(srv).logger(logger).build())) {
            assertTrue(logger.infos().contains(
                    "nexus: client loaded configs=[greeting] secrets=[DB_PASSWORD] flags=[new.checkout]"),
                    logger.infos().toString());
            assertFalse(String.join("\n", logger.infos()).contains("s3cret"));
        }
    }

    @Test
    void longListsAreSortedAndCapped() {
        Set<String> keys = IntStream.range(0, 53).mapToObj(i -> String.format("k%02d", i)).collect(Collectors.toSet());
        String listed = NexusClient.startupNames(keys);
        assertTrue(listed.startsWith("k00, k01, "), listed);
        assertTrue(listed.endsWith("k49, +3 more"), listed);
        assertEquals("a b", NexusClient.startupNames(Set.of("a\nb")));
    }

    @Test
    void withoutALoggerTheVariableWritesItToStderr() throws IOException {
        String err = captureStderr("1", null);
        assertTrue(err.contains("westyx-nexus: client loaded configs=[greeting] secrets=[DB_PASSWORD]"), err);
    }

    @Test
    void stderrStaysQuietWithoutTheVariableOrWithALogger() throws IOException {
        assertEquals("", captureStderr(null, null));
        assertEquals("", captureStderr("1", new RecordingLogger()));
    }

    private static String captureStderr(String variable, NexusLogger logger) throws IOException {
        PrintStream original = System.err;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        Map<String, String> env = new HashMap<>();
        env.put(NexusLogger.LOG_STARTUP_ENV, variable);
        try (ScriptedServer srv = new ScriptedServer(); TestEnvironment ignored = TestEnvironment.with(env)) {
            System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
            NexusClient.create(config(srv).logger(logger).build()).close();
        } finally {
            System.setErr(original);
        }
        return captured.toString(StandardCharsets.UTF_8);
    }
}
