package dev.westyx.nexus;

import dev.westyx.nexus.ScriptedServer.Reply;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** Concurrent syncs apply one at a time. */
class SyncOrderTest {

    private static String body(String greeting) {
        return ScriptedServer.SYNC_BODY.replace("\"hi\"", "\"" + greeting + "\"");
    }

    @Test
    void anOlderResponseNeverReplacesANewerOne() throws IOException, InterruptedException {
        // Request 2 answers with the older state, and only after request 3 has arrived - or after
        // a second, when request 3 cannot arrive because syncs are serialised.
        CountDownLatch thirdArrived = new CountDownLatch(1);
        try (ScriptedServer srv = new ScriptedServer();
             NexusClient c = NexusClient.create(NexusConfig.builder().baseUrl(srv.url()).apiKey("wxs_test").build())) {
            srv.reply("/v1/sync", n -> {
                if (n == 2) {
                    awaitQuietly(thirdArrived);
                    return Reply.of(200, body("old"));
                }
                thirdArrived.countDown();
                return Reply.of(200, body("new"));
            });
            Thread slow = new Thread(c::sync);
            slow.start();
            await().atMost(Duration.ofSeconds(5)).until(() -> srv.count("/v1/sync") == 2);
            c.sync();
            slow.join();
            assertEquals("new", c.getConfig("greeting").orElseThrow().asString());
        }
    }

    /** False when the latch was not released within a second. */
    private static boolean awaitQuietly(CountDownLatch latch) {
        try {
            return latch.await(1, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
