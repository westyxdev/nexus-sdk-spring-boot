package dev.westyx.nexus;

import java.util.Map;
import java.util.function.Function;

/** Overrides the SDK's environment seam for tests outside this package; close restores it. */
public final class TestEnvironment implements AutoCloseable {

    private final Function<String, String> previous;

    private TestEnvironment(Map<String, String> values) {
        previous = WIFTokenSources.envLookup;
        WIFTokenSources.envLookup = name -> values.containsKey(name) ? values.get(name) : previous.apply(name);
    }

    /** Names mapped to null read as unset. */
    public static TestEnvironment with(Map<String, String> values) {
        return new TestEnvironment(values);
    }

    @Override
    public void close() {
        WIFTokenSources.envLookup = previous;
    }
}
