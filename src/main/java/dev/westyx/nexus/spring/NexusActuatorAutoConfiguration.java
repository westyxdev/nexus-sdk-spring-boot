package dev.westyx.nexus.spring;

import org.springframework.boot.actuate.endpoint.SanitizableData;
import org.springframework.boot.actuate.endpoint.SanitizingFunction;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

import java.util.Locale;

/**
 * Unconditionally registers the Actuator {@link SanitizingFunction} whenever
 * {@code spring-boot-actuator} is on the classpath, independent of whether
 * {@link NexusAutoConfiguration} activated.
 *
 * <p>Isolated in its own auto-configuration class so optional Actuator types
 * are never referenced on {@link NexusAutoConfiguration}'s bean signatures
 * (Spring Boot 4 / AOT requirement), and so credentials configured without an
 * active endpoint are still masked on {@code /actuator/env} and
 * {@code /actuator/configprops}.
 */
@AutoConfiguration
@ConditionalOnClass(SanitizingFunction.class)
public class NexusActuatorAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(name = "nexusApiKeySanitizingFunction")
    SanitizingFunction nexusApiKeySanitizingFunction() {
        return NexusActuatorAutoConfiguration::sanitizeNexusCredentials;
    }

    static SanitizableData sanitizeNexusCredentials(SanitizableData data) {
        if (data == null || data.getKey() == null) {
            return data;
        }
        String normalized = normalizeKey(data.getKey());
        if (isNexusCredentialKey(normalized)
                || (data.getPropertySource() == null && "apikey".equals(normalized))) {
            return data.withValue(SanitizableData.SANITIZED_VALUE);
        }
        return data;
    }

    private static boolean isNexusCredentialKey(String normalized) {
        return "nexus.apikey".equals(normalized)
                || "nexusapikey".equals(normalized)
                || "westyx.devtoken".equals(normalized)
                || "westyxdevtoken".equals(normalized);
    }

    private static String normalizeKey(String key) {
        String lower = key.toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(lower.length());
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            if (c != '-' && c != '_') {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
