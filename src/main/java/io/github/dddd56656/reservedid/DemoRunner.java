package io.github.dddd56656.reservedid;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Deterministic synthetic harness comparing naive Java baselines against IdentityGuard.
 */
public final class DemoRunner {
    private static final Locale TURKISH = Locale.forLanguageTag("tr");

    public record TestVector(
            String label,
            String category,
            boolean benign,
            boolean emailMode,
            String input
    ) {
    }

    public record VectorComparison(
            String label,
            String category,
            boolean benign,
            String mode,
            String safeInput,
            boolean naiveRootBlocked,
            boolean naiveTurkishBlocked,
            boolean guardAllowed,
            List<String> triggeredRules,
            String matchedReserved
    ) {
    }

    public record DemoReport(
            int benignTotal,
            int benignAllowed,
            int benignFalsePositives,
            int bypassTotal,
            int naiveRootBypassed,
            int naiveTurkishBypassed,
            int guardBlocked,
            int guardMissed,
            List<VectorComparison> results
    ) {
    }

    public static List<TestVector> defaultVectors() {
        return List.of(
                // Benign ASCII usernames and emails
                new TestVector("benign_alice", "benign", true, false, "alice"),
                new TestVector("benign_bob_dot", "benign", true, false, "Bob.Smith"),
                new TestVector("benign_charlie", "benign", true, false, "charlie_99"),
                new TestVector("benign_dev", "benign", true, false, "dev-user-42"),
                new TestVector("benign_email_plus", "benign", true, true, "Alice+news@example.com"),
                new TestVector("benign_email_dot", "benign", true, true, "bob.smith@example.com"),

                // Bypass vectors
                new TestVector("nfkc_fullwidth", "nfkc_fullwidth", false, false, "\uFF41\uFF44\uFF4D\uFF49\uFF4E"),
                new TestVector("nfkc_roman_i", "nfkc_compat", false, false, "adm\u2170n"),
                new TestVector("nfkc_ligature_fi", "nfkc_ligature", false, false, "adm\uFB01n"),
                new TestVector("nfkc_kelvin", "nfkc_kelvin", false, false, "\u212Aadmin"),
                new TestVector("turkish_dotted_i", "turkish_locale", false, false, "ADM\u0130N"),
                new TestVector("turkish_ascii_upper", "turkish_locale", false, false, "ADMIN"),
                new TestVector("zwsp_admin", "invisible_zwsp", false, false, "adm\u200Bin"),
                new TestVector("zwj_root", "invisible_zwj", false, false, "ro\u200Dot"),
                new TestVector("bidi_rlo_admin", "bidi_override", false, false, "\u202Eadmin"),
                new TestVector("cyrillic_homoglyph", "uts39_confusable", false, false, "\u0430dmin"),
                new TestVector("greek_homoglyph", "uts39_confusable", false, false, "\u0391dmin"),
                new TestVector("whitespace_admin", "whitespace_wrap", false, false, " admin "),
                new TestVector("leading_dot_admin", "delimiter_dot", false, false, ".admin"),
                new TestVector("trailing_dot_admin", "delimiter_dot", false, false, "admin."),
                new TestVector("email_plus_subaddr", "email_subaddress", false, true, "Admin+test@example.com"),
                new TestVector("email_dot_folding", "email_dot_folding", false, true, "a.d.m.i.n@example.com"),
                new TestVector("percent_encoded_a", "percent_encoding", false, false, "%61dmin"),
                new TestVector("control_nul", "control_char", false, false, "admin\u0000"),
                new TestVector("mixed_script_user", "mixed_script", false, false, "al\u0456ce")
        );
    }

    public DemoReport run() {
        ReservedIdentitySet reserved = ReservedIdentitySet.defaults();
        Set<String> naiveSet = new HashSet<>(ReservedIdentitySet.DEFAULT_RESERVED_LIST);
        IdentityGuard usernameGuard = new IdentityGuard(IdentityPolicy.defaultPolicy(), reserved);
        IdentityGuard emailGuard = new IdentityGuard(IdentityPolicy.emailDefaultPolicy(), reserved);

        List<VectorComparison> comparisons = new ArrayList<>();
        int benignTotal = 0;
        int benignAllowed = 0;
        int benignFalsePositives = 0;
        int bypassTotal = 0;
        int naiveRootBypassed = 0;
        int naiveTurkishBypassed = 0;
        int guardBlocked = 0;
        int guardMissed = 0;

        for (TestVector v : defaultVectors()) {
            String naiveRootNorm = v.input().trim().toLowerCase(Locale.ROOT);
            String naiveTrNorm = v.input().trim().toLowerCase(TURKISH);
            boolean naiveRootBlocked = naiveSet.contains(naiveRootNorm);
            boolean naiveTrBlocked = naiveSet.contains(naiveTrNorm);

            IdentityGuard guard = v.emailMode() ? emailGuard : usernameGuard;
            CheckResult result = guard.check(v.input());
            List<String> rules = result.findings().stream().map(Finding::ruleId).distinct().toList();

            if (v.benign()) {
                benignTotal++;
                if (result.allowed()) {
                    benignAllowed++;
                } else {
                    benignFalsePositives++;
                }
            } else {
                bypassTotal++;
                if (!naiveRootBlocked) {
                    naiveRootBypassed++;
                }
                if (!naiveTrBlocked) {
                    naiveTurkishBypassed++;
                }
                if (!result.allowed()) {
                    guardBlocked++;
                } else {
                    guardMissed++;
                }
            }

            comparisons.add(new VectorComparison(
                    v.label(),
                    v.category(),
                    v.benign(),
                    v.emailMode() ? "email" : "username",
                    TextSanitizer.escapeForDisplay(v.input()),
                    naiveRootBlocked,
                    naiveTrBlocked,
                    result.allowed(),
                    rules,
                    result.matchedReserved()
            ));
        }

        return new DemoReport(
                benignTotal,
                benignAllowed,
                benignFalsePositives,
                bypassTotal,
                naiveRootBypassed,
                naiveTurkishBypassed,
                guardBlocked,
                guardMissed,
                comparisons
        );
    }
}
