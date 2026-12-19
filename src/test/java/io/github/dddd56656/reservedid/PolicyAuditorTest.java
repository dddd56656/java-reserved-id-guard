package io.github.dddd56656.reservedid;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PolicyAuditorTest {
    private final PolicyAuditor auditor = new PolicyAuditor();

    private static Set<String> ruleIds(PolicyAuditReport report) {
        return report.findings().stream().map(Finding::ruleId).collect(Collectors.toSet());
    }

    @Test
    void cleanSamplePolicyPassesWithZeroFindings() throws IOException {
        PolicyAuditReport report = auditor.auditFile(Path.of("samples", "policy-clean.json"));
        assertTrue(report.clean());
        assertEquals(0, report.findingCount());
        assertEquals("json", report.format());
    }

    @Test
    void flawedJsonSampleTriggersAllSixAuditRules() throws IOException {
        PolicyAuditReport report = auditor.auditFile(Path.of("samples", "policy-flawed.json"));
        assertFalse(report.clean());
        assertEquals(Set.of("AUD001", "AUD002", "AUD003", "AUD004", "AUD005", "AUD006"), ruleIds(report));
    }

    @Test
    void flawedPropertiesSampleTriggersAllSixAuditRules() throws IOException {
        PolicyAuditReport report = auditor.auditFile(Path.of("samples", "policy-flawed.properties"));
        assertFalse(report.clean());
        assertEquals("properties", report.format());
        assertEquals(Set.of("AUD001", "AUD002", "AUD003", "AUD004", "AUD005", "AUD006"), ruleIds(report));
    }

    @Test
    void flagsWeakAllowlistRegexAsAud001() {
        PolicyAuditReport report = auditor.auditMap("inline", "map", Map.of(
                "mode", "allowlist",
                "allowedPattern", ".*",
                "normalization", "NFKC_CASEFOLD",
                "caseFolding", true,
                "localeSensitive", false,
                "blockConfusables", true,
                "blockMixedScripts", true,
                "blockInvisibleAndBidi", true,
                "blockPercentEncoding", true,
                "reservedIdentities", ReservedIdentitySet.DEFAULT_RESERVED_LIST
        ));
        assertFalse(report.clean());
        assertEquals(Set.of("AUD001"), ruleIds(report));
    }

    @Test
    void rejectsMissingUnsupportedAndMalformedFiles(@TempDir Path tempDir) throws IOException {
        assertThrows(IOException.class, () -> auditor.auditFile(tempDir.resolve("missing.json")));

        Path yaml = tempDir.resolve("policy.yaml");
        Files.writeString(yaml, "mode: allowlist\n", StandardCharsets.UTF_8);
        assertThrows(IllegalArgumentException.class, () -> auditor.auditFile(yaml));

        Path brokenJson = tempDir.resolve("broken.json");
        Files.writeString(brokenJson, "{not valid json", StandardCharsets.UTF_8);
        assertThrows(IOException.class, () -> auditor.auditFile(brokenJson));
    }
}
