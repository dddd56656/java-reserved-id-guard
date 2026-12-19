package io.github.dddd56656.reservedid;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class IdentityGuardTest {
    private final IdentityGuard usernameGuard = new IdentityGuard();
    private final IdentityGuard emailGuard = new IdentityGuard(
            IdentityPolicy.emailDefaultPolicy(),
            ReservedIdentitySet.defaults()
    );

    private static Set<String> ruleIds(CheckResult result) {
        return result.findings().stream().map(Finding::ruleId).collect(Collectors.toSet());
    }

    @ParameterizedTest
    @ValueSource(strings = {"alice", "Bob.Smith", "charlie_99", "dev-user-42", "u12345"})
    void allowsBenignAsciiUsernames(String input) {
        CheckResult res = usernameGuard.check(input);
        assertTrue(res.allowed(), () -> "Expected allowed for " + input + ", got " + res.findings());
        assertTrue(res.findings().isEmpty());
        assertNull(res.matchedReserved());
    }

    @ParameterizedTest
    @ValueSource(strings = {"alice@example.com", "Alice+news@example.com", "bob.smith@sub.example.com"})
    void allowsBenignEmails(String input) {
        CheckResult res = emailGuard.check(input);
        assertTrue(res.allowed(), () -> "Expected allowed for " + input + ", got " + res.findings());
        assertTrue(res.findings().isEmpty());
        assertNull(res.matchedReserved());
    }

    @Test
    void blocksEmptyWhitespaceLengthAndControlsAsIdg001() {
        assertTrue(ruleIds(usernameGuard.check("")).contains("IDG001"));
        assertTrue(ruleIds(usernameGuard.check("   ")).contains("IDG001"));
        assertTrue(ruleIds(usernameGuard.check("ab")).contains("IDG001"));
        assertTrue(ruleIds(usernameGuard.check("a".repeat(65))).contains("IDG001"));
        CheckResult ws = usernameGuard.check(" admin ");
        assertFalse(ws.allowed());
        assertTrue(ruleIds(ws).containsAll(Set.of("IDG001", "IDG006")));

        CheckResult ctrl = usernameGuard.check("admin\u0000");
        assertFalse(ctrl.allowed());
        assertTrue(ruleIds(ctrl).containsAll(Set.of("IDG001", "IDG006")));
    }

    @Test
    void rejectsNullAndCapsOversizedInput() {
        assertThrows(IllegalArgumentException.class, () -> usernameGuard.check(null));

        String huge = "a".repeat(IdentityPolicy.HARD_MAX_INPUT_LENGTH + 50);
        CheckResult res = usernameGuard.check(huge);
        assertFalse(res.allowed());
        assertEquals(Set.of("IDG001"), ruleIds(res));
        assertTrue(res.safeInput().length() < 120);
    }

    @Test
    void blocksInvisibleZeroWidthAndBidiOverridesAsIdg002() {
        for (String sample : List.of("adm\u200Bin", "ro\u200Dot", "\u202Eadmin", "ad\u2066min", "\uFEFFroot")) {
            CheckResult res = usernameGuard.check(sample);
            assertFalse(res.allowed(), "Expected blocked for escaped " + res.safeInput());
            assertTrue(ruleIds(res).contains("IDG002"), "Expected IDG002 for " + res.safeInput());
            assertTrue(ruleIds(res).contains("IDG006"), "Expected IDG006 for " + res.safeInput());
        }
    }

    @Test
    void blocksPercentEncodingAndInvalidDelimitersAsIdg003() {
        CheckResult pct = usernameGuard.check("%61dmin");
        assertFalse(pct.allowed());
        assertTrue(ruleIds(pct).containsAll(Set.of("IDG003", "IDG006")));

        CheckResult doublePct = usernameGuard.check("%2561dmin");
        assertFalse(doublePct.allowed());
        assertTrue(ruleIds(doublePct).containsAll(Set.of("IDG003", "IDG006")));

        CheckResult nulPct = usernameGuard.check("alice%00");
        assertFalse(nulPct.allowed());
        assertTrue(ruleIds(nulPct).containsAll(Set.of("IDG001", "IDG003")));

        assertTrue(ruleIds(usernameGuard.check(".admin")).contains("IDG003"));
        assertTrue(ruleIds(usernameGuard.check("admin.")).contains("IDG003"));
        assertTrue(ruleIds(usernameGuard.check("ad/min")).contains("IDG003"));
        assertTrue(ruleIds(usernameGuard.check("alice@example.com")).contains("IDG003"));
        assertTrue(ruleIds(emailGuard.check("alice..bob@example.com")).contains("IDG003"));
    }

    @Test
    void blocksNfkcAndCasefoldTrapsAsIdg004() {
        CheckResult fullwidth = usernameGuard.check("\uFF41\uFF44\uFF4D\uFF49\uFF4E");
        assertTrue(ruleIds(fullwidth).containsAll(Set.of("IDG004", "IDG006", "IDG008")));

        CheckResult ligature = usernameGuard.check("adm\uFB01n");
        assertTrue(ruleIds(ligature).containsAll(Set.of("IDG004", "IDG008")));

        CheckResult turkishDotted = usernameGuard.check("ADM\u0130N");
        assertTrue(ruleIds(turkishDotted).containsAll(Set.of("IDG004", "IDG008")));

        CheckResult turkishDotless = usernameGuard.check("adm\u0131n");
        assertTrue(ruleIds(turkishDotless).containsAll(Set.of("IDG004", "IDG008")));

        CheckResult kelvin = usernameGuard.check("\u212Aadmin");
        assertTrue(ruleIds(kelvin).containsAll(Set.of("IDG004", "IDG008")));

        CheckResult romanI = usernameGuard.check("adm\u2170n");
        assertTrue(ruleIds(romanI).containsAll(Set.of("IDG004", "IDG006", "IDG008")));
    }

    @Test
    void blocksUts39ConfusableCollisionsAsIdg005() {
        CheckResult cyrillic = usernameGuard.check("\u0430dmin");
        assertFalse(cyrillic.allowed());
        assertEquals("admin", cyrillic.matchedReserved());
        assertTrue(ruleIds(cyrillic).containsAll(Set.of("IDG005", "IDG007", "IDG008")));

        CheckResult greek = usernameGuard.check("\u0391dmin");
        assertFalse(greek.allowed());
        assertEquals("admin", greek.matchedReserved());
        assertTrue(ruleIds(greek).containsAll(Set.of("IDG005", "IDG007", "IDG008")));

        CheckResult rnToM = usernameGuard.check("systern");
        assertFalse(rnToM.allowed());
        assertEquals("system", rnToM.matchedReserved());
        assertTrue(ruleIds(rnToM).contains("IDG005"));
    }

    @Test
    void blocksExactAndEmailSubaddressOrDotFoldedReservedAsIdg006() {
        CheckResult plain = usernameGuard.check("Admin");
        assertFalse(plain.allowed());
        assertEquals(Set.of("IDG006"), ruleIds(plain));
        assertEquals("admin", plain.matchedReserved());

        CheckResult plus = emailGuard.check("Admin+test@example.com");
        assertFalse(plus.allowed());
        assertEquals("admin", plus.matchedReserved());
        assertTrue(ruleIds(plus).contains("IDG006"));

        CheckResult dotted = emailGuard.check("a.d.m.i.n@example.com");
        assertFalse(dotted.allowed());
        assertEquals("admin", dotted.matchedReserved());
        assertTrue(ruleIds(dotted).contains("IDG006"));

        IdentityPolicy noDotFold = IdentityPolicy.emailDefaultPolicy().toBuilder()
                .stripDotsInLocalPart(false)
                .build();
        IdentityGuard guardNoDotFold = new IdentityGuard(noDotFold, ReservedIdentitySet.defaults());
        assertTrue(guardNoDotFold.check("a.d.m.i.n@example.com").allowed());
    }

    @Test
    void blocksMixedScriptAndAllowlistViolationsAsIdg007AndIdg008() {
        CheckResult mixed = usernameGuard.check("al\u0456ce");
        assertFalse(mixed.allowed());
        assertTrue(ruleIds(mixed).containsAll(Set.of("IDG007", "IDG008")));

        CheckResult badPunct = usernameGuard.check("alice$bad");
        assertFalse(badPunct.allowed());
        assertEquals(Set.of("IDG008"), ruleIds(badPunct));

        CheckResult badDomain = emailGuard.check("alice@localhost");
        assertFalse(badDomain.allowed());
        assertTrue(ruleIds(badDomain).contains("IDG008"));
    }

    @Test
    void loadsCustomReservedFilesAndPolicyJson(@TempDir Path tempDir) throws IOException {
        Path txtList = tempDir.resolve("reserved.txt");
        Files.writeString(txtList, "# custom\nportal_owner\n\nbreakglass\n", StandardCharsets.UTF_8);
        ReservedIdentitySet txtSet = ReservedIdentitySet.loadFromFile(txtList);
        IdentityGuard customGuard = new IdentityGuard(IdentityPolicy.defaultPolicy(), txtSet);
        CheckResult blocked = customGuard.check("BreakGlass");
        assertFalse(blocked.allowed());
        assertEquals("breakglass", blocked.matchedReserved());

        Path jsonList = tempDir.resolve("reserved.json");
        Files.writeString(jsonList, "[\"vaultadmin\",\"auditbot\"]", StandardCharsets.UTF_8);
        ReservedIdentitySet jsonSet = ReservedIdentitySet.loadFromFile(jsonList);
        assertTrue(jsonSet.containsExact("vaultadmin"));

        Path badPolicy = tempDir.resolve("bad-policy.json");
        Files.writeString(badPolicy, "{\"minLength\":10,\"maxLength\":3}", StandardCharsets.UTF_8);
        assertThrows(IllegalArgumentException.class, () -> IdentityPolicy.fromJsonFile(badPolicy));

        Path cleanPolicy = Path.of("samples", "policy-clean.json");
        IdentityPolicy loaded = IdentityPolicy.fromJsonFile(cleanPolicy);
        assertTrue(loaded.allowEmailFormat());
        assertNotNull(loaded.compiledPattern());
    }

    @Test
    void demoHarnessBlocksAllBypassVectorsWithZeroFalsePositives() {
        DemoRunner.DemoReport report = new DemoRunner().run();
        assertEquals(report.bypassTotal(), report.guardBlocked());
        assertEquals(0, report.guardMissed());
        assertEquals(0, report.benignFalsePositives());
        assertEquals(report.benignTotal(), report.benignAllowed());
        assertTrue(report.naiveRootBypassed() > 0);
        assertTrue(report.naiveTurkishBypassed() > 0);
        DemoRunner.VectorComparison asciiUpper = report.results().stream()
                .filter(v -> "turkish_ascii_upper".equals(v.label()))
                .findFirst().orElseThrow();
        assertTrue(asciiUpper.naiveRootBlocked());
        assertFalse(asciiUpper.naiveTurkishBlocked());
        assertFalse(asciiUpper.guardAllowed());
        DemoRunner.VectorComparison dottedI = report.results().stream()
                .filter(v -> "turkish_dotted_i".equals(v.label()))
                .findFirst().orElseThrow();
        assertFalse(dottedI.naiveRootBlocked());
        assertTrue(dottedI.naiveTurkishBlocked());
        assertFalse(dottedI.guardAllowed());
    }
}
