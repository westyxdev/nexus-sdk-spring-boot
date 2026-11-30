package dev.westyx.nexus;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the property that lets one artifact serve Spring Boot 3 and Spring
 * Boot 4: no Jackson type may appear outside the two adapter packages.
 *
 * <p>The moment a {@code com.fasterxml.jackson} or {@code tools.jackson} import
 * appears in the core, the SDK is pinned to one Jackson major again - and with
 * it to one Spring Boot major, because Boot 3 ships Jackson 2 and Boot 4 ships
 * Jackson 3. That regression would compile, pass every functional test, and
 * only surface as a {@code NoClassDefFoundError} in a consumer's application.
 *
 * <p>So this test does not check behaviour; it checks the shape of the source,
 * which is the only place the mistake is visible.
 */
class JsonIndependenceTest {

    private static final Path MAIN_SOURCES = Path.of("src", "main", "java");

    /** The only two packages allowed to name a Jackson type. */
    private static final List<String> ADAPTER_PACKAGES = List.of(
            "dev/westyx/nexus/json/jackson2",
            "dev/westyx/nexus/json/jackson3");

    /**
     * The auto-configuration is the one deliberate exception: bridging the
     * application's own mapper means naming both mapper types, each inside a
     * nested configuration that Spring only loads once its
     * {@code @ConditionalOnClass} has passed.
     */
    private static final String AUTO_CONFIGURATION =
            "dev/westyx/nexus/spring/NexusAutoConfiguration.java";

    @Test
    void noJacksonTypeOutsideTheAdapters() throws IOException {
        List<String> offenders = new ArrayList<>();

        try (Stream<Path> sources = Files.walk(MAIN_SOURCES)) {
            for (Path file : sources.filter(p -> p.toString().endsWith(".java")).toList()) {
                String relative = MAIN_SOURCES.relativize(file).toString().replace('\\', '/');
                if (isExempt(relative)) continue;

                String source = Files.readString(file, StandardCharsets.UTF_8);
                int lineNumber = 0;
                boolean inTextBlock = false;
                for (String line : source.split("\n", -1)) {
                    lineNumber++;
                    String trimmed = line.strip();
                    // A text block is multi-line string data - the resolver names
                    // the coordinates in one, in its error message. Skip its
                    // content, toggling on each odd """ fence.
                    int fences = countTripleQuotes(trimmed);
                    if (inTextBlock) {
                        if (fences % 2 == 1) inTextBlock = false;
                        continue;
                    }
                    if (fences % 2 == 1) {
                        inTextBlock = true;
                        continue;
                    }
                    // Comments explain the Jackson situation all over the SDK;
                    // only real code references pin the artifact to a major.
                    if (trimmed.startsWith("*") || trimmed.startsWith("//") || trimmed.startsWith("/*")) {
                        continue;
                    }
                    // Nor does naming a class in a string: that is how the
                    // resolver probes the classpath and how it names the
                    // coordinates in its error message. An import or a type
                    // reference has no quotes around it and still fails here.
                    String code = withoutStringLiterals(trimmed);
                    if (code.contains("com.fasterxml.jackson") || code.contains("tools.jackson")) {
                        offenders.add(relative + ":" + lineNumber + " -> " + trimmed);
                    }
                }
            }
        }

        assertTrue(offenders.isEmpty(),
                "Jackson leaked out of the adapter packages, which re-pins this artifact to one "
                        + "Jackson major (and so to one Spring Boot major):\n  "
                        + String.join("\n  ", offenders));
    }

    private static int countTripleQuotes(String line) {
        int count = 0;
        int idx = 0;
        while ((idx = line.indexOf("\"\"\"", idx)) >= 0) {
            count++;
            idx += 3;
        }
        return count;
    }

    /** Blanks out {@code "..."} segments so only real code is inspected. */
    private static String withoutStringLiterals(String line) {
        StringBuilder out = new StringBuilder(line.length());
        boolean inString = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"' && (i == 0 || line.charAt(i - 1) != '\\')) {
                inString = !inString;
                continue;
            }
            if (!inString) out.append(c);
        }
        return out.toString();
    }

    private static boolean isExempt(String relativePath) {
        if (relativePath.equals(AUTO_CONFIGURATION)) return true;
        return ADAPTER_PACKAGES.stream().anyMatch(relativePath::startsWith);
    }

    /**
     * The developer provider reads a JSON file, which is exactly where reaching
     * for {@code ObjectMapper.readValue} is one line away and would re-pin the
     * artifact. Named explicitly so the reason is visible at the point of risk.
     */
    @Test
    void theDeveloperProviderGoesThroughTheCodecSeam() throws IOException {
        for (String file : List.of("DevCredentialsFile.java", "WIFDeveloperSource.java")) {
            String source = Files.readString(
                    MAIN_SOURCES.resolve(Path.of("dev", "westyx", "nexus", file)),
                    StandardCharsets.UTF_8);
            assertTrue(source.contains("NexusJsonCodec"), file + " must read through the codec seam");
            assertTrue(!source.contains("com.fasterxml.jackson") && !source.contains("tools.jackson"),
                    file + " must name no Jackson type");
        }
    }

    /** The public surface must speak {@code JsonValue}, never a Jackson node. */
    @Test
    void thePublicApiReturnsJsonValue() throws NoSuchMethodException {
        assertTrue(NexusClient.class.getMethod("getConfig", String.class)
                        .getGenericReturnType().getTypeName()
                        .contains("dev.westyx.nexus.json.JsonValue"),
                "getConfig must return Optional<JsonValue>");
        assertTrue(NexusClient.class.getMethod("getAllConfigs")
                        .getGenericReturnType().getTypeName()
                        .contains("dev.westyx.nexus.json.JsonValue"),
                "getAllConfigs must return Map<String, JsonValue>");
    }
}
