package dev.westyx.nexus.spring;

import dev.westyx.nexus.NexusConfig;
import org.springframework.boot.autoconfigure.condition.ConditionMessage;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * Matches when an endpoint is available: {@code nexus.base-url} (via Spring Boot
 * relaxed binding, covering {@code NEXUS_BASE_URL}, {@code nexus.baseUrl}, and
 * {@code nexus.base_url}), or {@code WESTYX_SERVICE_ENDPOINT} in the environment.
 */
class OnNexusEndpointCondition extends SpringBootCondition {

    static final String BASE_URL_PROPERTY = "nexus.base-url";

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        ConditionMessage.Builder message = ConditionMessage.forCondition("Nexus endpoint");
        Environment env = context.getEnvironment();
        String baseUrl = Binder.get(env).bind(BASE_URL_PROPERTY, String.class).orElse(null);
        if (hasText(baseUrl))
            return ConditionOutcome.match(message.found("property").items(BASE_URL_PROPERTY));
        if (hasText(env.getProperty(NexusConfig.SERVICE_ENDPOINT_ENV)))
            return ConditionOutcome.match(message.found("environment variable").items(NexusConfig.SERVICE_ENDPOINT_ENV));
        return ConditionOutcome.noMatch(message.didNotFind("property or environment variable")
                .items(BASE_URL_PROPERTY, NexusConfig.SERVICE_ENDPOINT_ENV));
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
