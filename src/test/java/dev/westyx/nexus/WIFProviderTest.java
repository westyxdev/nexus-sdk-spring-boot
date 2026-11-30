package dev.westyx.nexus;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The provider vocabulary: the wire spellings, the parser, and the round trip. */
class WIFProviderTest {

    /**
     * Table-driven on purpose: a renamed constant must not be able to change a
     * value the protocol and every application.yml already use.
     */
    private static final Map<WIFProvider, String> WIRE_VALUES = Map.of(
            WIFProvider.AUTO, "auto",
            WIFProvider.KUBERNETES, "kubernetes",
            WIFProvider.AWS, "aws",
            WIFProvider.AWS_IAM, "aws_iam",
            WIFProvider.GCP, "gcp",
            WIFProvider.AZURE, "azure",
            WIFProvider.DEVELOPER, "developer");

    @Test
    void everyConstantHasItsProtocolSpelling() {
        assertEquals(WIFProvider.values().length, WIRE_VALUES.size(),
                "a constant was added or removed without updating this table");
        WIRE_VALUES.forEach((provider, wire) -> assertEquals(wire, provider.wireValue()));
    }

    @Test
    void thereIsNoCustomConstant() {
        // A consumer-supplied source cannot be selected from configuration, so
        // advertising it as a bindable value would only invite the operator to
        // set it and be refused.
        assertTrue(WIFProvider.fromWireValue("custom").isEmpty());
    }

    @Test
    void fromWireValueAcceptsTheSpellingsAnOperatorWrites() {
        assertSame(WIFProvider.AWS_IAM, WIFProvider.fromWireValue("aws_iam").orElseThrow());
        assertSame(WIFProvider.AWS_IAM, WIFProvider.fromWireValue("AWS_IAM").orElseThrow());
        assertSame(WIFProvider.AWS_IAM, WIFProvider.fromWireValue("  aws_iam  ").orElseThrow());
    }

    @Test
    void fromWireValueRejectsWhatIsNotOne() {
        assertEquals(Optional.empty(), WIFProvider.fromWireValue("okta"));
        assertEquals(Optional.empty(), WIFProvider.fromWireValue(""));
        assertEquals(Optional.empty(), WIFProvider.fromWireValue(null));
    }

    @Test
    void everyConstantRoundTrips() {
        for (WIFProvider provider : WIFProvider.values()) {
            assertSame(provider, WIFProvider.fromWireValue(provider.wireValue()).orElseThrow());
        }
    }

    @Test
    void toStringIsTheWireSpelling() {
        // BindFailureAnalyzer renders the constants with Object::toString for its
        // "the following values are valid" action, so this is what an operator
        // is told to type.
        assertEquals("aws_iam", WIFProvider.AWS_IAM.toString());
        assertEquals("developer", WIFProvider.DEVELOPER.toString());
    }
}
