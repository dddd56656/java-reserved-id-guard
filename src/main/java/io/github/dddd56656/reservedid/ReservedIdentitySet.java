package io.github.dddd56656.reservedid;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.icu.text.Normalizer2;
import com.ibm.icu.text.SpoofChecker;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Canonicalized reserved-identity registry with precomputed UTS #39 skeletons.
 */
public final class ReservedIdentitySet {
    public static final int MAX_ENTRIES = 10_000;
    public static final List<String> DEFAULT_RESERVED_LIST = List.of(
            "admin",
            "administrator",
            "root",
            "system",
            "superuser",
            "anonymous",
            "guest",
            "support",
            "security",
            "operator",
            "amadmin",
            "service",
            "owner",
            "noreply",
            "postmaster"
    );

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Normalizer2 NFKC_CASEFOLD = Normalizer2.getNFKCCasefoldInstance();
    private static final SpoofChecker SKELETON_CHECKER = new SpoofChecker.Builder()
            .setChecks(SpoofChecker.CONFUSABLE)
            .build();

    private final List<String> rawEntries;
    private final Set<String> canonicalEntries;
    private final Map<String, Set<String>> skeletonToCanonical;

    private ReservedIdentitySet(List<String> rawEntries) {
        if (rawEntries.size() > MAX_ENTRIES) {
            throw new IllegalArgumentException("Reserved list exceeds max entries: " + MAX_ENTRIES);
        }
        this.rawEntries = List.copyOf(rawEntries);
        Set<String> canonical = new LinkedHashSet<>();
        Map<String, Set<String>> skeletons = new LinkedHashMap<>();
        for (String raw : rawEntries) {
            String cleaned = TextSanitizer.stripInvisibleAndControls(TextSanitizer.trimUnicodeWhitespace(raw));
            String folded = NFKC_CASEFOLD.normalize(cleaned);
            if (folded.isEmpty()) {
                continue;
            }
            canonical.add(folded);
            String skel = SKELETON_CHECKER.getSkeleton(cleaned).toLowerCase(Locale.ROOT);
            skeletons.computeIfAbsent(skel, k -> new LinkedHashSet<>()).add(folded);
            String skelFolded = SKELETON_CHECKER.getSkeleton(folded).toLowerCase(Locale.ROOT);
            skeletons.computeIfAbsent(skelFolded, k -> new LinkedHashSet<>()).add(folded);
        }
        this.canonicalEntries = Collections.unmodifiableSet(canonical);
        Map<String, Set<String>> frozen = new LinkedHashMap<>();
        for (Map.Entry<String, Set<String>> e : skeletons.entrySet()) {
            frozen.put(e.getKey(), Collections.unmodifiableSet(e.getValue()));
        }
        this.skeletonToCanonical = Collections.unmodifiableMap(frozen);
    }

    public static ReservedIdentitySet defaults() {
        return new ReservedIdentitySet(DEFAULT_RESERVED_LIST);
    }

    public static ReservedIdentitySet of(List<String> entries) {
        Objects.requireNonNull(entries, "entries must not be null");
        List<String> validated = new ArrayList<>(entries.size());
        for (String entry : entries) {
            if (entry == null || entry.isBlank()) {
                throw new IllegalArgumentException("Reserved identity entry must not be null or blank");
            }
            if (entry.length() > IdentityPolicy.HARD_MAX_INPUT_LENGTH) {
                throw new IllegalArgumentException("Reserved identity entry exceeds safety limit");
            }
            validated.add(entry);
        }
        return new ReservedIdentitySet(validated);
    }

    public static ReservedIdentitySet loadFromFile(Path path) throws IOException {
        Objects.requireNonNull(path, "reserved file path must not be null");
        if (!Files.isRegularFile(path)) {
            throw new IOException("Reserved identity file not found: " + path.getFileName());
        }
        if (Files.size(path) > IdentityPolicy.MAX_CONFIG_FILE_BYTES) {
            throw new IOException("Reserved identity file exceeds 1 MiB safety limit");
        }
        String content = Files.readString(path, StandardCharsets.UTF_8);
        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
        if (name.endsWith(".json")) {
            return parseJson(content);
        }
        return parseLines(content);
    }

    private static ReservedIdentitySet parseJson(String content) throws IOException {
        JsonNode root = MAPPER.readTree(content);
        if (root == null) {
            throw new IllegalArgumentException("Reserved identity JSON must not be empty");
        }
        JsonNode array;
        if (root.isArray()) {
            array = root;
        } else if (root.isObject() && root.has("reservedIdentities") && root.get("reservedIdentities").isArray()) {
            array = root.get("reservedIdentities");
        } else {
            throw new IllegalArgumentException("JSON must be an array or object with reservedIdentities array");
        }
        List<String> entries = new ArrayList<>(array.size());
        for (JsonNode item : array) {
            if (!item.isTextual() || item.asText().isBlank()) {
                throw new IllegalArgumentException("reservedIdentities items must be non-blank strings");
            }
            entries.add(item.asText());
        }
        return of(entries);
    }

    private static ReservedIdentitySet parseLines(String content) {
        List<String> entries = new ArrayList<>();
        String[] lines = content.split("\\R");
        for (String line : lines) {
            String trimmed = TextSanitizer.trimUnicodeWhitespace(line);
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            if (trimmed.length() > IdentityPolicy.HARD_MAX_INPUT_LENGTH) {
                throw new IllegalArgumentException("Reserved identity entry exceeds safety limit");
            }
            entries.add(trimmed);
        }
        return new ReservedIdentitySet(entries);
    }

    public List<String> rawEntries() {
        return rawEntries;
    }

    public Set<String> canonicalEntries() {
        return canonicalEntries;
    }

    public boolean containsExact(String canonicalCandidate) {
        return canonicalCandidate != null && canonicalEntries.contains(canonicalCandidate);
    }

    public String matchSkeleton(String skeletonLower) {
        if (skeletonLower == null || skeletonLower.isEmpty()) {
            return null;
        }
        Set<String> matches = skeletonToCanonical.get(skeletonLower);
        if (matches == null || matches.isEmpty()) {
            return null;
        }
        return matches.iterator().next();
    }
}
