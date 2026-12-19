package io.github.dddd56656.reservedid;

import com.ibm.icu.text.Normalizer2;
import com.ibm.icu.text.SpoofChecker;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Deterministic multi-stage identity canonicalizer and CWE-184 guard backed by ICU4J (UTS #39).
 */
public final class IdentityGuard {
    private static final Normalizer2 NFKC = Normalizer2.getNFKCInstance();
    private static final Normalizer2 NFKC_CASEFOLD = Normalizer2.getNFKCCasefoldInstance();
    private static final Pattern PERCENT_ENCODED = Pattern.compile("%[0-9A-Fa-f]{2}");
    private static final Pattern EMAIL_DOMAIN = Pattern.compile(
            "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
    );
    private static final Pattern PLUS_TAG = Pattern.compile("^[a-z0-9._-]+$");
    private static final int MAX_EMAIL_LENGTH = 254;
    private static final int MAX_EMAIL_LOCAL_LENGTH = 64;

    private final IdentityPolicy policy;
    private final ReservedIdentitySet reservedSet;
    private final SpoofChecker restrictionChecker;
    private final SpoofChecker skeletonChecker;

    public IdentityGuard() {
        this(IdentityPolicy.defaultPolicy(), ReservedIdentitySet.defaults());
    }

    public IdentityGuard(IdentityPolicy policy, ReservedIdentitySet reservedSet) {
        this.policy = Objects.requireNonNull(policy, "policy must not be null");
        this.reservedSet = Objects.requireNonNull(reservedSet, "reservedSet must not be null");
        this.restrictionChecker = new SpoofChecker.Builder()
                .setChecks(SpoofChecker.RESTRICTION_LEVEL | SpoofChecker.MIXED_NUMBERS)
                .setRestrictionLevel(SpoofChecker.RestrictionLevel.SINGLE_SCRIPT_RESTRICTIVE)
                .build();
        this.skeletonChecker = new SpoofChecker.Builder()
                .setChecks(SpoofChecker.CONFUSABLE)
                .build();
    }

    public IdentityPolicy policy() {
        return policy;
    }

    public ReservedIdentitySet reservedSet() {
        return reservedSet;
    }

    public CheckResult check(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("identity must not be null");
        }
        if (raw.length() > IdentityPolicy.HARD_MAX_INPUT_LENGTH) {
            String preview = TextSanitizer.escapeForDisplay(raw.substring(0, 64)) + "...";
            Finding finding = Finding.of(
                    RuleCode.IDG001,
                    "Input length " + raw.length() + " exceeds hard safety limit " + IdentityPolicy.HARD_MAX_INPUT_LENGTH
            );
            return new CheckResult(
                    false,
                    preview,
                    "",
                    "",
                    null,
                    "UNCHECKED",
                    List.of(finding),
                    "Blocked: input exceeds hard length limit (IDG001)"
            );
        }

        List<Finding> findings = new ArrayList<>();
        Set<String> seenRuleDetails = new LinkedHashSet<>();
        String safeInput = TextSanitizer.escapeForDisplay(raw);

        // Stage 1: empty, leading/trailing whitespace, control characters (IDG001)
        boolean emptyOrBlank = raw.isEmpty() || TextSanitizer.trimUnicodeWhitespace(raw).isEmpty();
        if (emptyOrBlank) {
            addFinding(findings, seenRuleDetails, RuleCode.IDG001, "Identity is empty or whitespace-only");
        }
        if (!emptyOrBlank && TextSanitizer.hasLeadingOrTrailingWhitespace(raw)) {
            addFinding(findings, seenRuleDetails, RuleCode.IDG001, "Leading or trailing whitespace detected");
        }
        List<String> controlPoints = TextSanitizer.findControlCodePoints(raw);
        if (!controlPoints.isEmpty()) {
            addFinding(findings, seenRuleDetails, RuleCode.IDG001, "Control characters (Cc): " + String.join(", ", controlPoints));
        }

        if (emptyOrBlank) {
            return buildResult(safeInput, "", "", null, "ASCII", findings);
        }

        String trimmed = TextSanitizer.trimUnicodeWhitespace(raw);

        // Stage 2: invisible / zero-width / format / bidi override chars (IDG002)
        List<String> invisiblePoints = TextSanitizer.findInvisibleCodePoints(trimmed);
        if (!invisiblePoints.isEmpty() && policy.blockInvisibleAndBidi()) {
            addFinding(
                    findings,
                    seenRuleDetails,
                    RuleCode.IDG002,
                    "Invisible/format/bidi characters: " + String.join(", ", invisiblePoints)
            );
        }
        String cleaned = TextSanitizer.stripInvisibleAndControls(trimmed);

        // Stage 3: percent-encoding and delimiter sanity (IDG003)
        String decoded = cleaned;
        if (PERCENT_ENCODED.matcher(cleaned).find()) {
            if (policy.blockPercentEncoding()) {
                addFinding(findings, seenRuleDetails, RuleCode.IDG003, "Percent-encoded sequence detected");
            }
            decoded = TextSanitizer.stripInvisibleAndControls(TextSanitizer.percentDecodeBounded(cleaned));
            List<String> decodedControls = TextSanitizer.findControlCodePoints(TextSanitizer.percentDecodeBounded(cleaned));
            if (!decodedControls.isEmpty()) {
                addFinding(
                        findings,
                        seenRuleDetails,
                        RuleCode.IDG001,
                        "Percent-decoded control characters (Cc): " + String.join(", ", decodedControls)
                );
            }
        }

        boolean hasInternalWhitespace = containsInternalWhitespace(cleaned);
        if (hasInternalWhitespace) {
            addFinding(findings, seenRuleDetails, RuleCode.IDG003, "Whitespace inside identifier");
        }
        if (containsDangerousDelimiters(cleaned)) {
            addFinding(findings, seenRuleDetails, RuleCode.IDG003, "Forbidden delimiter or path separator detected");
        }

        String rawLocal = cleaned;
        String decodedLocal = decoded;
        String domain = null;
        boolean emailSplitOk = false;
        int atCount = countChar(cleaned, '@');
        if (policy.allowEmailFormat()) {
            if (atCount == 1) {
                int idx = cleaned.indexOf('@');
                rawLocal = cleaned.substring(0, idx);
                domain = cleaned.substring(idx + 1);
                if (rawLocal.isEmpty() || domain.isEmpty()) {
                    addFinding(findings, seenRuleDetails, RuleCode.IDG003, "Empty email local-part or domain");
                } else {
                    emailSplitOk = true;
                    validateEmailDomain(domain, findings, seenRuleDetails);
                }
                int decAt = decoded.indexOf('@');
                decodedLocal = decAt >= 0 ? decoded.substring(0, decAt) : decoded;
            } else if (atCount > 1) {
                addFinding(findings, seenRuleDetails, RuleCode.IDG003, "Multiple '@' delimiters in email mode");
            }
        } else if (atCount > 0) {
            addFinding(findings, seenRuleDetails, RuleCode.IDG003, "Unexpected '@' delimiter in username mode");
        }

        if (hasInvalidDotPlacement(rawLocal)) {
            addFinding(findings, seenRuleDetails, RuleCode.IDG003, "Leading, trailing, or consecutive dot detected");
        }

        // Split +tag for email mode checks (retain rawLocal for NFKC/restriction/allowlist checks)
        String rawBaseForCompare = rawLocal;
        String decodedBaseForCompare = decodedLocal;
        String plusTag = null;
        if (policy.allowEmailFormat() && emailSplitOk && policy.stripPlusSubaddress()) {
            int plusIdx = rawLocal.indexOf('+');
            if (plusIdx >= 0) {
                rawBaseForCompare = rawLocal.substring(0, plusIdx);
                plusTag = rawLocal.substring(plusIdx + 1);
                if (rawBaseForCompare.isEmpty() || plusTag.isEmpty()) {
                    addFinding(findings, seenRuleDetails, RuleCode.IDG003, "Empty email base or '+' subaddress tag");
                }
            }
            int decPlusIdx = decodedLocal.indexOf('+');
            if (decPlusIdx >= 0) {
                decodedBaseForCompare = decodedLocal.substring(0, decPlusIdx);
            }
        }

        // Stage 4: NFKC + case-fold normalization (IDG004)
        String nfkcLocal = NFKC.normalize(rawLocal);
        String foldedLocal = NFKC_CASEFOLD.normalize(rawLocal);
        String asciiLowerLocal = TextSanitizer.asciiLower(rawLocal);
        if (!rawLocal.equals(nfkcLocal)
                || !foldedLocal.equals(asciiLowerLocal)
                || TextSanitizer.containsCaseFoldTrap(rawLocal)) {
            addFinding(
                    findings,
                    seenRuleDetails,
                    RuleCode.IDG004,
                    "Normalization changed input: " + TextSanitizer.escapeForDisplay(rawLocal)
                            + " -> " + TextSanitizer.escapeForDisplay(foldedLocal)
            );
        } else if (!decodedLocal.equals(rawLocal)) {
            String nfkcDecoded = NFKC.normalize(decodedLocal);
            String foldedDecoded = NFKC_CASEFOLD.normalize(decodedLocal);
            if (!decodedLocal.equals(nfkcDecoded)
                    || !foldedDecoded.equals(TextSanitizer.asciiLower(decodedLocal))
                    || TextSanitizer.containsCaseFoldTrap(decodedLocal)) {
                addFinding(
                        findings,
                        seenRuleDetails,
                        RuleCode.IDG004,
                        "Percent-decoded form triggered NFKC/case-fold delta"
                );
            }
        }

        // Build canonical representation (apply email +tag and optional dot-folding)
        String canonicalLocal = NFKC_CASEFOLD.normalize(rawBaseForCompare);
        String decodedCanonicalLocal = NFKC_CASEFOLD.normalize(decodedBaseForCompare);
        if (policy.allowEmailFormat() && emailSplitOk && policy.stripDotsInLocalPart()) {
            canonicalLocal = canonicalLocal.replace(".", "");
            decodedCanonicalLocal = decodedCanonicalLocal.replace(".", "");
        }
        String canonicalDisplay = (policy.allowEmailFormat() && emailSplitOk && domain != null)
                ? canonicalLocal + "@" + NFKC_CASEFOLD.normalize(domain)
                : canonicalLocal;

        // Enforce min/max length bounds (IDG001)
        if (emailSplitOk) {
            int fullLen = cleaned.length();
            if (fullLen > Math.max(policy.maxLength(), MAX_EMAIL_LENGTH)) {
                addFinding(findings, seenRuleDetails, RuleCode.IDG001, "Email exceeds maximum allowed length");
            }
            if (rawLocal.length() < policy.minLength() || rawLocal.length() > Math.min(policy.maxLength(), MAX_EMAIL_LOCAL_LENGTH)) {
                addFinding(
                        findings,
                        seenRuleDetails,
                        RuleCode.IDG001,
                        "Email local-part length " + rawLocal.length() + " outside ["
                                + policy.minLength() + ", " + Math.min(policy.maxLength(), MAX_EMAIL_LOCAL_LENGTH) + "]"
                );
            }
        } else {
            if (cleaned.length() < policy.minLength() || cleaned.length() > policy.maxLength()) {
                addFinding(
                        findings,
                        seenRuleDetails,
                        RuleCode.IDG001,
                        "Identity length " + cleaned.length() + " outside ["
                                + policy.minLength() + ", " + policy.maxLength() + "]"
                );
            }
        }

        // Stage 5: Mixed-script / restriction-level check (IDG007)
        SpoofChecker.CheckResult spoofResult = new SpoofChecker.CheckResult();
        boolean spoofFailed = restrictionChecker.failsChecks(rawLocal, spoofResult);
        String restrictionLevel = spoofResult.restrictionLevel == null
                ? "UNKNOWN"
                : spoofResult.restrictionLevel.name();
        if (policy.blockMixedScripts() && spoofFailed) {
            if ((spoofResult.checks & SpoofChecker.RESTRICTION_LEVEL) != 0) {
                addFinding(
                        findings,
                        seenRuleDetails,
                        RuleCode.IDG007,
                        "Restriction level " + restrictionLevel + " violates SINGLE_SCRIPT_RESTRICTIVE"
                );
            }
            if ((spoofResult.checks & SpoofChecker.MIXED_NUMBERS) != 0) {
                addFinding(findings, seenRuleDetails, RuleCode.IDG007, "Mixed numbering systems detected");
            }
        }

        // Stage 6: UTS #39 confusable skeleton collision (IDG005)
        String skeletonSource = rawBaseForCompare;
        String decodedSkeletonSource = decodedBaseForCompare;
        if (policy.allowEmailFormat() && emailSplitOk && policy.stripDotsInLocalPart()) {
            skeletonSource = skeletonSource.replace(".", "");
            decodedSkeletonSource = decodedSkeletonSource.replace(".", "");
        }
        String skeletonRaw = skeletonChecker.getSkeleton(skeletonSource).toLowerCase(Locale.ROOT);
        String skeletonFolded = skeletonChecker.getSkeleton(canonicalLocal).toLowerCase(Locale.ROOT);
        String skeletonDecoded = skeletonChecker.getSkeleton(decodedSkeletonSource).toLowerCase(Locale.ROOT);

        String matchedReserved = null;
        if (policy.blockConfusables()) {
            String confusableHit = firstNonNull(
                    reservedSet.matchSkeleton(skeletonRaw),
                    reservedSet.matchSkeleton(skeletonFolded),
                    reservedSet.matchSkeleton(skeletonDecoded)
            );
            if (confusableHit != null) {
                boolean exactPureAscii = TextSanitizer.isPureAscii(rawBaseForCompare)
                        && canonicalLocal.equals(confusableHit)
                        && TextSanitizer.isPureAscii(decodedBaseForCompare);
                if (!exactPureAscii) {
                    addFinding(
                            findings,
                            seenRuleDetails,
                            RuleCode.IDG005,
                            "Skeleton '" + TextSanitizer.escapeForDisplay(skeletonRaw)
                                    + "' collides with reserved identity '" + confusableHit + "'"
                    );
                    matchedReserved = confusableHit;
                }
            }
        }

        // Stage 7: Reserved identity exact match after canonicalization (IDG006)
        if (reservedSet.containsExact(canonicalLocal)) {
            matchedReserved = canonicalLocal;
            addFinding(
                    findings,
                    seenRuleDetails,
                    RuleCode.IDG006,
                    "Canonical identity '" + TextSanitizer.escapeForDisplay(canonicalLocal) + "' is reserved"
            );
        } else if (reservedSet.containsExact(decodedCanonicalLocal)) {
            matchedReserved = decodedCanonicalLocal;
            addFinding(
                    findings,
                    seenRuleDetails,
                    RuleCode.IDG006,
                    "Percent-decoded identity '" + TextSanitizer.escapeForDisplay(decodedCanonicalLocal) + "' is reserved"
            );
        }

        // Stage 8: Allowlist-first pattern check (IDG008)
        String baseAllowlistTarget = TextSanitizer.asciiLower(
                (policy.allowEmailFormat() && emailSplitOk && policy.stripPlusSubaddress() && plusTag != null)
                        ? rawBaseForCompare
                        : rawLocal
        );
        if (!policy.compiledPattern().matcher(baseAllowlistTarget).matches()) {
            addFinding(
                    findings,
                    seenRuleDetails,
                    RuleCode.IDG008,
                    "Value does not match allowlist pattern " + policy.allowedPattern()
            );
        }
        if (plusTag != null && !plusTag.isEmpty()) {
            if (!PLUS_TAG.matcher(TextSanitizer.asciiLower(plusTag)).matches()) {
                addFinding(
                        findings,
                        seenRuleDetails,
                        RuleCode.IDG008,
                        "Email '+' subaddress tag fails allowlist pattern"
                );
            }
        }

        return buildResult(safeInput, canonicalDisplay, skeletonRaw, matchedReserved, restrictionLevel, findings);
    }

    private void validateEmailDomain(String domain, List<Finding> findings, Set<String> seen) {
        String lowerDomain = TextSanitizer.asciiLower(domain);
        if (hasInvalidDotPlacement(domain) || domain.startsWith("-") || domain.endsWith("-")) {
            addFinding(findings, seen, RuleCode.IDG003, "Invalid email domain delimiter placement");
        }
        if (!TextSanitizer.isPureAscii(domain)) {
            if (!domain.equals(NFKC.normalize(domain)) || !NFKC_CASEFOLD.normalize(domain).equals(lowerDomain)) {
                addFinding(findings, seen, RuleCode.IDG004, "Email domain changed under NFKC/case-fold");
            }
            SpoofChecker.CheckResult domainSpoof = new SpoofChecker.CheckResult();
            if (policy.blockMixedScripts() && restrictionChecker.failsChecks(domain, domainSpoof)) {
                addFinding(findings, seen, RuleCode.IDG007, "Email domain violates script restriction level");
            }
        }
        if (!EMAIL_DOMAIN.matcher(lowerDomain).matches()) {
            addFinding(findings, seen, RuleCode.IDG008, "Email domain fails strict ASCII hostname allowlist");
        }
    }

    private static boolean containsInternalWhitespace(String s) {
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            if (TextSanitizer.isWhiteSpaceCodePoint(cp)) {
                return true;
            }
            i += Character.charCount(cp);
        }
        return false;
    }

    private static boolean containsDangerousDelimiters(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '/' || c == '\\' || c == ';' || c == ',' || c == ':' || c == '\0' || c == '\r' || c == '\n') {
                return true;
            }
        }
        return false;
    }

    private static boolean hasInvalidDotPlacement(String s) {
        return s.startsWith(".") || s.endsWith(".") || s.contains("..");
    }

    private static int countChar(String s, char target) {
        int count = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == target) {
                count++;
            }
        }
        return count;
    }

    private static String firstNonNull(String... values) {
        for (String v : values) {
            if (v != null) {
                return v;
            }
        }
        return null;
    }

    private static void addFinding(List<Finding> findings, Set<String> seen, RuleCode code, String detail) {
        String key = code.code() + "|" + detail;
        if (seen.add(key)) {
            findings.add(Finding.of(code, detail));
        }
    }

    private static CheckResult buildResult(
            String safeInput,
            String canonical,
            String skeleton,
            String matchedReserved,
            String restrictionLevel,
            List<Finding> findings
    ) {
        boolean allowed = findings.isEmpty();
        String summary;
        if (allowed) {
            summary = "Allowed: passed all CWE-184 and UTS #39 checks";
        } else {
            List<String> codes = new ArrayList<>(new LinkedHashSet<>(
                    findings.stream().map(Finding::ruleId).toList()
            ));
            summary = "Blocked by " + String.join(", ", codes) + " (" + findings.size() + " findings)";
        }
        return new CheckResult(
                allowed,
                safeInput,
                TextSanitizer.escapeForDisplay(canonical),
                TextSanitizer.escapeForDisplay(skeleton),
                matchedReserved,
                restrictionLevel,
                findings,
                summary
        );
    }
}
