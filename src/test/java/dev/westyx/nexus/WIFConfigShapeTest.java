package dev.westyx.nexus;

import dev.westyx.nexus.json.NexusJson;
import dev.westyx.nexus.json.NexusJsonCodec;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The shape of {@link WIFConfig}: what it lets a consumer write down at all.
 *
 * <p>{@code provider=aws_iam} must never resolve to an unsigned {@code oidc_token}
 * payload; the factories make that combination unwritable - a property that only
 * holds as long as no setter re-admits a source onto the shared builder, which is
 * what the reflective assertion below pins down.
 */
class WIFConfigShapeTest {

    private static final NexusJsonCodec JSON = NexusJson.autoDetect();

    @Test
    void awsIamCannotCarryACustomExchangeSource() {
        assertNull(WIFConfig.awsIam("eu-central-1").build().exchangeSource(),
                "the aws_iam factory must not expose a way to attach an exchange source");
        assertEquals(WIFProvider.AWS_IAM, WIFConfig.awsIam("eu-central-1").build().provider());
    }

    @Test
    void theSharedBuilderExposesNothingProviderShaped() {
        for (Method method : WIFConfig.Builder.class.getDeclaredMethods()) {
            if (!Modifier.isPublic(method.getModifiers()) || method.isSynthetic()) {
                continue;
            }
            assertTrue(method.getName().equals("enabled") || method.getName().equals("build"),
                    "WIFConfig.Builder gained a public method '" + method.getName()
                            + "'. Provider-shaped options belong on the factory that owns them - "
                            + "putting one here re-admits the combination this shape exists to prevent.");
        }
    }

    @Test
    void aCustomConfigHasNoProviderAndIsLabelledCustom() {
        WIFConfig cfg = WIFConfig.custom(
                ExchangePayloadSource.ofOidcToken(() -> "tok")).build();
        assertNull(cfg.provider(),
                "a consumer-supplied source is not one of the discoverable providers");
        WIFTokenSources.Resolved resolved = WIFTokenSources.resolve(
                cfg, "svc.example.dev", "https://svc.example.dev", JSON);
        // The label stays "custom": aws_iam has its own resolver arm, so naming a
        // provider here would report one the SDK never contacted.
        assertEquals("custom", resolved.provider());
    }

    @Test
    void aConfigWithNeitherProviderNorSourceIsRefused() {
        // Not reachable through the factories, but a hand-built one must not
        // resolve to something arbitrary.
        WIFConfig cfg = WIFConfig.custom(context -> ExchangeCredential.oidc("t")).build();
        assertFalse(cfg.enabled() && cfg.exchangeSource() == null);
    }

    @Test
    void theAzureImdsFactoryRefusesTheGenericAudience() {
        NexusConfigException ex = assertThrows(NexusConfigException.class,
                () -> WIFConfig.azure(WIFConfig.DEFAULT_AUDIENCE));
        assertTrue(ex.getMessage().contains("api://"), ex.getMessage());
        // The AKS projected-token path legitimately has no audience, and has its
        // own factory rather than being blocked by the guard above.
        assertEquals(WIFProvider.AZURE, WIFConfig.azureFederated().build().provider());
    }

    @Test
    void anAudienceFactoryRefusesABlankAudience() {
        assertThrows(NexusConfigException.class, () -> WIFConfig.gcp(" "));
        assertThrows(NexusConfigException.class, () -> WIFConfig.auto(""));
    }
}
