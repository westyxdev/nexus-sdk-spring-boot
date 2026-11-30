package dev.westyx.nexus;

import org.junit.jupiter.api.Test;

import java.net.ConnectException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class DescribeCauseTest {

    @Test
    void fallsBackToSimpleClassNameWhenMessageIsNull() {
        ConnectException ex = new ConnectException();
        assertEquals("ConnectException", NexusClient.describeCause(ex));
        assertFalse(("sync failed: " + NexusClient.describeCause(ex)).contains("null"));
    }

    @Test
    void walksCauseChainToFirstNonBlankMessage() {
        RuntimeException root = new RuntimeException("DNS lookup failed");
        ConnectException wrapper = new ConnectException();
        wrapper.initCause(root);
        assertEquals("DNS lookup failed", NexusClient.describeCause(wrapper));
    }

    @Test
    void handlesBlankMessageAndNullThrowable() {
        RuntimeException blank = new RuntimeException("   ");
        assertEquals("RuntimeException", NexusClient.describeCause(blank));
        assertEquals("unknown error", NexusClient.describeCause(null));
    }

    @Test
    void fallsBackToClassNameForAnonymousExceptionWithNullMessage() {
        RuntimeException anon = new RuntimeException() {};
        String described = NexusClient.describeCause(anon);
        assertFalse(described.isBlank());
        assertEquals(anon.getClass().getName(), described);
    }
}
