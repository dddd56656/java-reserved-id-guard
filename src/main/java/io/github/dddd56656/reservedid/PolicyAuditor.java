package io.github.dddd56656.reservedid;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.icu.text.Normalizer2;
import com.ibm.icu.text.SpoofChecker;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Audits IAM reserved-identity / disallowed-input policy configs (.json or .properties)
 * for CWE-184 anti-patterns (AUD001-AUD006).
 */
public final class PolicyAuditor {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Normalizer2 NFKC_CASEFOLD = Normalizer2.getNFKCCasefoldInstance();
    private static final SpoofChecker SKELETON_CHECKER = new SpoofChecker.Builder()
            .setChecks(SpoofChecker.CONFUSABLE)
            .build();
    private static final Set<String> WEAK_PATTERNS = Set.of(".*", "^.*$", ".+", "^.+$", "^[\\s\\S]*$", "[\\s\\S]+");
    private static final Set<String> SENSITIVE_LOCALES = Set.of("tr", "tr-tr", "tr_tr", "az", "az-az", "az_az", "lt", "lt-lt", "lt_lt");

    public PolicyAuditReport auditFile(Path path) throws IOException {
        Objects.requireNonNull(path, "policy file path must not be null");
        if (!Files.isRegularFile(path)) {
            throw new IOException("Policy file not found: " + path.getFileName());
        }
        if (Files.size(path) > IdentityPolicy.MAX_CONFIG_FILE_BYTES) {
            throw new IOException("Policy file exceeds 1 MiB safety limit");
        }
        String fileName = path.getFileName().toString();
        String lowerName = fileName.toLowerCase(Locale.ROOT);
        Map<String, Object> config;
        String format;
        if (lowerName.endsWith(".json")) {
            format = "json";
            config = loadJson(path);
        } else if (lowerName.endsWith(".properties")) {
            format = "properties";
            config = loadProperties(path);
        } else {
            throw new IllegalArgumentException("Unsupported policy format (expected .json or .properties): " + fileName);
        }
        return auditMap(fileName, format, config);
    }

    public PolicyAuditReport auditMap(String label, String format, Map<String, Object> config) {
        Objects.requireNonNull(config, "config map must not be null");
        List<Finding> findings = new ArrayList<>();

        // AUD001: Denylist-only policy missing allowlist regex/profile
        String mode = getString(config, "mode");
        String allowedPattern = getString(config, "allowedPattern");
        if (mode != null && (mode.equalsIgnoreCase("denylist") || mode.equalsIgnoreCase("blacklist"))) {
            findings.add(Finding.of(RuleCode.AUD001, "Policy mode is '" + mode + "' instead of allowlist-first"));
        } else if (allowedPattern == null || allowedPattern.isBlank()) {
            findings.add(Finding.of(RuleCode.AUD001, "Missing allowedPattern allowlist regex"));
        } else if (WEAK_PATTERNS.contains(allowedPattern.trim())) {
            findings.add(Finding.of(RuleCode.AUD001, "Overly permissive allowlist pattern: " + allowedPattern));
        } else {
            try {
                Pattern.compile(allowedPattern);
            } catch (PatternSyntaxException ex) {
                findings.add(Finding.of(RuleCode.AUD001, "Invalid allowedPattern regex: " + ex.getDescription()));
            }
        }

        // AUD002: Normalization disabled or missing NFKC/Unicode folding
        String normalization = getString(config, "normalization");
        Boolean normalizeFlag = getBoolean(config, "normalize");
        if (Boolean.FALSE.equals(normalizeFlag)) {
            findings.add(Finding.of(RuleCode.AUD002, "normalize is explicitly disabled"));
        } else if (normalization == null || normalization.isBlank() || normalization.equalsIgnoreCase("NONE")) {
            findings.add(Finding.of(RuleCode.AUD002, "normalization is missing or NONE (expected NFKC_CASEFOLD)"));
        } else if (!normalization.toUpperCase(Locale.ROOT).contains("NFKC")) {
            findings.add(Finding.of(RuleCode.AUD002, "normalization '" + normalization + "' does not include NFKC"));
        }

        // AUD003: Case-folding disabled or locale-sensitive folding declared
        Boolean caseFolding = getBoolean(config, "caseFolding");
        Boolean localeSensitive = getBoolean(config, "localeSensitive");
        String locale = getString(config, "locale");
        String caseHint = getString(config, "caseTransformHint");
        List<String> aud003Reasons = new ArrayList<>();
        if (Boolean.FALSE.equals(caseFolding) || caseFolding == null) {
            aud003Reasons.add("caseFolding is disabled or unset");
        }
        if (Boolean.TRUE.equals(localeSensitive)) {
            aud003Reasons.add("localeSensitive=true");
        }
        if (locale != null && !locale.isBlank() && !locale.equalsIgnoreCase("ROOT") && !locale.equalsIgnoreCase("und")) {
            if (SENSITIVE_LOCALES.contains(locale.toLowerCase(Locale.ROOT))) {
                aud003Reasons.add("locale-sensitive locale '" + locale + "'");
            } else {
                aud003Reasons.add("non-ROOT locale '" + locale + "'");
            }
        }
        if (caseHint != null && containsUnsafeLowerCaseHint(caseHint)) {
            aud003Reasons.add("unsafe case transform hint '" + caseHint + "'");
        }
        if (!aud003Reasons.isEmpty()) {
            findings.add(Finding.of(RuleCode.AUD003, String.join("; ", aud003Reasons)));
        }

        // AUD004: Confusable / UTS #39 skeleton checking disabled
        Boolean blockConfusables = getBoolean(config, "blockConfusables");
        Boolean blockMixedScripts = getBoolean(config, "blockMixedScripts");
        List<String> aud004Reasons = new ArrayList<>();
        if (!Boolean.TRUE.equals(blockConfusables)) {
            aud004Reasons.add("blockConfusables is disabled or unset");
        }
        if (!Boolean.TRUE.equals(blockMixedScripts)) {
            aud004Reasons.add("blockMixedScripts is disabled or unset");
        }
        if (!aud004Reasons.isEmpty()) {
            findings.add(Finding.of(RuleCode.AUD004, String.join("; ", aud004Reasons)));
        }

        // AUD005: Reserved list missing core privileged identities or un-normalized/confusable duplicates
        List<String> reserved = getStringList(config, "reservedIdentities");
        List<String> aud005Reasons = auditReservedList(reserved);
        if (!aud005Reasons.isEmpty()) {
            findings.add(Finding.of(RuleCode.AUD005, String.join("; ", aud005Reasons)));
        }

        // AUD006: Invisible / bidi / percent-encoding checks disabled
        Boolean blockInvisible = getBoolean(config, "blockInvisibleAndBidi");
        Boolean blockPercent = getBoolean(config, "blockPercentEncoding");
        List<String> aud006Reasons = new ArrayList<>();
        if (!Boolean.TRUE.equals(blockInvisible)) {
            aud006Reasons.add("blockInvisibleAndBidi is disabled or unset");
        }
        if (!Boolean.TRUE.equals(blockPercent)) {
            aud006Reasons.add("blockPercentEncoding is disabled or unset");
        }
        if (!aud006Reasons.isEmpty()) {
            findings.add(Finding.of(RuleCode.AUD006, String.join("; ", aud006Reasons)));
        }

        boolean clean = findings.isEmpty();
        String summary = clean
                ? "Clean: no CWE-184 policy anti-patterns detected"
                : "Found " + findings.size() + " CWE-184 policy finding(s)";
        return new PolicyAuditReport(label, format, clean, findings.size(), findings, summary);
    }

    private static List<String> auditReservedList(List<String> reserved) {
        List<String> reasons = new ArrayList<>();
        if (reserved.isEmpty()) {
            reasons.add("reservedIdentities list is empty");
            return reasons;
        }
        Set<String> canonicalPresent = new LinkedHashSet<>();
        Map<String, String> skeletonOwners = new LinkedHashMap<>();
        List<String> unnormalized = new ArrayList<>();
        List<String> duplicates = new ArrayList<>();

        for (String entry : reserved) {
            String trimmed = TextSanitizer.trimUnicodeWhitespace(entry);
            String stripped = TextSanitizer.stripInvisibleAndControls(trimmed);
            String folded = NFKC_CASEFOLD.normalize(stripped);
            if (!entry.equals(folded)) {
                unnormalized.add(TextSanitizer.escapeForDisplay(entry));
            }
            String skel = SKELETON_CHECKER.getSkeleton(stripped).toLowerCase(Locale.ROOT);
            String prev = skeletonOwners.putIfAbsent(skel, TextSanitizer.escapeForDisplay(entry));
            if (prev != null) {
                duplicates.add(TextSanitizer.escapeForDisplay(entry) + "~=" + prev);
            }
            canonicalPresent.add(folded);
        }

        List<String> missing = new ArrayList<>();
        for (String core : ReservedIdentitySet.DEFAULT_RESERVED_LIST) {
            if (!canonicalPresent.contains(core)) {
                missing.add(core);
            }
        }
        if (!missing.isEmpty()) {
            reasons.add("missing core reserved identities: " + String.join(", ", missing));
        }
        if (!unnormalized.isEmpty()) {
            reasons.add("un-normalized entries: " + String.join(", ", unnormalized));
        }
        if (!duplicates.isEmpty()) {
            reasons.add("duplicate/confusable entries: " + String.join(", ", duplicates));
        }
        return reasons;
    }

    private static boolean containsUnsafeLowerCaseHint(String hint) {
        String lower = hint.toLowerCase(Locale.ROOT);
        return (lower.contains("tolowercase()") || lower.contains("touppercase()"))
                && !lower.contains("locale.root");
    }

    private static Map<String, Object> loadJson(Path path) throws IOException {
        JsonNode root = MAPPER.readTree(Files.readString(path, StandardCharsets.UTF_8));
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Policy JSON root must be an object");
        }
        Map<String, Object> map = new LinkedHashMap<>();
        root.fields().forEachRemaining(entry -> {
            JsonNode val = entry.getValue();
            if (val.isBoolean()) {
                map.put(entry.getKey(), val.asBoolean());
            } else if (val.isTextual()) {
                map.put(entry.getKey(), val.asText());
            } else if (val.isNumber()) {
                map.put(entry.getKey(), val.numberValue());
            } else if (val.isArray()) {
                List<String> items = new ArrayList<>();
                for (JsonNode n : val) {
                    if (n.isTextual()) {
                        items.add(n.asText());
                    }
                }
                map.put(entry.getKey(), items);
            }
        });
        return map;
    }

    private static Map<String, Object> loadProperties(Path path) throws IOException {
        Properties props = new Properties();
        try (InputStreamReader reader = new InputStreamReader(Files.newInputStream(path), StandardCharsets.UTF_8)) {
            props.load(reader);
        }
        Map<String, Object> map = new LinkedHashMap<>();
        for (String name : props.stringPropertyNames()) {
            String value = props.getProperty(name);
            if ("reservedIdentities".equals(name)) {
                List<String> items = Arrays.stream(value.split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .toList();
                map.put(name, items);
            } else {
                map.put(name, value);
            }
        }
        return map;
    }

    private static String getString(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v == null ? null : String.valueOf(v);
    }

    private static Boolean getBoolean(Map<String, Object> map, String key) {
        Object v = map.get(key);
        if (v instanceof Boolean b) {
            return b;
        }
        if (v instanceof String s) {
            if (s.equalsIgnoreCase("true")) {
                return Boolean.TRUE;
            }
            if (s.equalsIgnoreCase("false")) {
                return Boolean.FALSE;
            }
        }
        return null;
    }

    private static List<String> getStringList(Map<String, Object> map, String key) {
        Object v = map.get(key);
        if (v instanceof List<?> list) {
            List<String> result = new ArrayList<>(list.size());
            for (Object item : list) {
                if (item != null) {
                    result.add(String.valueOf(item));
                }
            }
            return result;
        }
        if (v instanceof String s && !s.isBlank()) {
            return Arrays.stream(s.split(",")).map(String::trim).filter(x -> !x.isEmpty()).toList();
        }
        return List.of();
    }
}
