package dev.westyx.nexus;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The endpoint from {@code WESTYX_SERVICE_ENDPOINT} when {@link NexusConfig#baseUrl()} is unset. */
class ServiceEndpointTest {

    private static TestEnvironment variable(String value) {
        Map<String, String> values = new HashMap<>();
        values.put(NexusConfig.SERVICE_ENDPOINT_ENV, value);
        return TestEnvironment.with(values);
    }

    private static NexusConfig keyed(String baseUrl) {
        return NexusConfig.builder().baseUrl(baseUrl).apiKey("wxs_test").build();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = "   ")
    void theVariableSuppliesAnUnsetBaseUrlStripped(String unset) {
        try (TestEnvironment ignored = variable("  https://env.westyx.dev/  ")) {
            assertEquals(new NexusClient.Endpoint("https://env.westyx.dev/", NexusConfig.SERVICE_ENDPOINT_ENV),
                    NexusClient.resolveEndpoint(unset));
        }
    }

    @Test
    void theFieldWinsAndTheVariableIsNotRead() {
        try (TestEnvironment ignored = TestEnvironment.with(Map.of())) {
            WIFTokenSources.envLookup = name -> { throw new AssertionError("read " + name); };
            assertEquals(new NexusClient.Endpoint("https://field.westyx.dev", "baseUrl"),
                    NexusClient.resolveEndpoint("https://field.westyx.dev"));
        }
    }

    @Test
    void aConfigNeedsNoBaseUrl() {
        assertEquals(null, NexusConfig.builder().apiKey("wxs_test").build().baseUrl());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "NULL", value = {
            "NULL                  | NULL                   | baseUrl is required - set it in NexusConfig or set WESTYX_SERVICE_ENDPOINT",
            "'   '                 | NULL                   | baseUrl is required",
            "svc.westyx.dev        | NULL                   | invalid WESTYX_SERVICE_ENDPOINT: host is empty (svc.westyx.dev)",
            "http://svc.westyx.dev | NULL                   | WESTYX_SERVICE_ENDPOINT must use https",
            "https://env.westyx.dev | http://svc.westyx.dev | baseUrl must use https",
    })
    void errorsNameTheirSource(String variable, String field, String message) {
        try (TestEnvironment ignored = variable(variable)) {
            NexusConfig config = keyed(field);
            IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                    () -> NexusClient.create(config));
            assertTrue(ex.getMessage().startsWith(message), ex.getMessage());
        }
    }
}
