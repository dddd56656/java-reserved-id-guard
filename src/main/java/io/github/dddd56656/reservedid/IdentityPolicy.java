package io.github.dddd56656.reservedid;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Immutable allowlist-first policy configuration for IdentityGuard.
 */
public final class IdentityPolicy {
    public static final int HARD_MAX_INPUT_LENGTH = 4096;
    public static final long MAX_CONFIG_FILE_BYTES = 1024L * 1024L;
    public static final String DEFAULT_ALLOWED_PATTERN = "^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final int minLength;
    private final int maxLength;
    private final boolean allowEmailFormat;
    private final String allowedPattern;
    private final Pattern compiledPattern;
    private final boolean blockMixedScripts;
    private final boolean blockConfusables;
    private final boolean blockInvisibleAndBidi;
    private final boolean blockPercentEncoding;
    private final boolean stripPlusSubaddress;
    private final boolean stripDotsInLocalPart;

    private IdentityPolicy(Builder builder) {
        if (builder.minLength < 1 || builder.minLength > HARD_MAX_INPUT_LENGTH) {
            throw new IllegalArgumentException("minLength must be in [1, " + HARD_MAX_INPUT_LENGTH + "]");
        }
        if (builder.maxLength < builder.minLength || builder.maxLength > HARD_MAX_INPUT_LENGTH) {
            throw new IllegalArgumentException("maxLength must be in [minLength, " + HARD_MAX_INPUT_LENGTH + "]");
        }
        Objects.requireNonNull(builder.allowedPattern, "allowedPattern must not be null");
        if (builder.allowedPattern.isBlank()) {
            throw new IllegalArgumentException("allowedPattern must not be blank");
        }
        try {
            this.compiledPattern = Pattern.compile(builder.allowedPattern);
        } catch (PatternSyntaxException ex) {
            throw new IllegalArgumentException("Invalid allowedPattern regex: " + ex.getDescription(), ex);
        }
        this.minLength = builder.minLength;
        this.maxLength = builder.maxLength;
        this.allowEmailFormat = builder.allowEmailFormat;
        this.allowedPattern = builder.allowedPattern;
        this.blockMixedScripts = builder.blockMixedScripts;
        this.blockConfusables = builder.blockConfusables;
        this.blockInvisibleAndBidi = builder.blockInvisibleAndBidi;
        this.blockPercentEncoding = builder.blockPercentEncoding;
        this.stripPlusSubaddress = builder.stripPlusSubaddress;
        this.stripDotsInLocalPart = builder.stripDotsInLocalPart;
    }

    public static IdentityPolicy defaultPolicy() {
        return new Builder().build();
    }

    public static IdentityPolicy emailDefaultPolicy() {
        return new Builder().allowEmailFormat(true).build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public static IdentityPolicy fromJsonFile(Path path) throws IOException {
        Objects.requireNonNull(path, "policy path must not be null");
        if (!Files.isRegularFile(path)) {
            throw new IOException("Policy file not found: " + path.getFileName());
        }
        long size = Files.size(path);
        if (size > MAX_CONFIG_FILE_BYTES) {
            throw new IOException("Policy file exceeds 1 MiB safety limit");
        }
        JsonNode root = MAPPER.readTree(Files.readString(path, java.nio.charset.StandardCharsets.UTF_8));
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Policy JSON root must be an object");
        }
        Builder b = new Builder();
        if (root.has("minLength")) {
            b.minLength(requireInt(root, "minLength"));
        }
        if (root.has("maxLength")) {
            b.maxLength(requireInt(root, "maxLength"));
        }
        if (root.has("allowEmailFormat")) {
            b.allowEmailFormat(requireBool(root, "allowEmailFormat"));
        }
        if (root.has("allowedPattern")) {
            JsonNode p = root.get("allowedPattern");
            if (!p.isTextual()) {
                throw new IllegalArgumentException("allowedPattern must be a string");
            }
            b.allowedPattern(p.asText());
        }
        if (root.has("blockMixedScripts")) {
            b.blockMixedScripts(requireBool(root, "blockMixedScripts"));
        }
        if (root.has("blockConfusables")) {
            b.blockConfusables(requireBool(root, "blockConfusables"));
        }
        if (root.has("blockInvisibleAndBidi")) {
            b.blockInvisibleAndBidi(requireBool(root, "blockInvisibleAndBidi"));
        }
        if (root.has("blockPercentEncoding")) {
            b.blockPercentEncoding(requireBool(root, "blockPercentEncoding"));
        }
        if (root.has("stripPlusSubaddress")) {
            b.stripPlusSubaddress(requireBool(root, "stripPlusSubaddress"));
        }
        if (root.has("stripDotsInLocalPart")) {
            b.stripDotsInLocalPart(requireBool(root, "stripDotsInLocalPart"));
        }
        return b.build();
    }

    private static int requireInt(JsonNode root, String field) {
        JsonNode n = root.get(field);
        if (!n.isIntegralNumber()) {
            throw new IllegalArgumentException(field + " must be an integer");
        }
        return n.asInt();
    }

    private static boolean requireBool(JsonNode root, String field) {
        JsonNode n = root.get(field);
        if (!n.isBoolean()) {
            throw new IllegalArgumentException(field + " must be a boolean");
        }
        return n.asBoolean();
    }

    public int minLength() {
        return minLength;
    }

    public int maxLength() {
        return maxLength;
    }

    public boolean allowEmailFormat() {
        return allowEmailFormat;
    }

    public String allowedPattern() {
        return allowedPattern;
    }

    public Pattern compiledPattern() {
        return compiledPattern;
    }

    public boolean blockMixedScripts() {
        return blockMixedScripts;
    }

    public boolean blockConfusables() {
        return blockConfusables;
    }

    public boolean blockInvisibleAndBidi() {
        return blockInvisibleAndBidi;
    }

    public boolean blockPercentEncoding() {
        return blockPercentEncoding;
    }

    public boolean stripPlusSubaddress() {
        return stripPlusSubaddress;
    }

    public boolean stripDotsInLocalPart() {
        return stripDotsInLocalPart;
    }

    public Builder toBuilder() {
        return new Builder()
                .minLength(minLength)
                .maxLength(maxLength)
                .allowEmailFormat(allowEmailFormat)
                .allowedPattern(allowedPattern)
                .blockMixedScripts(blockMixedScripts)
                .blockConfusables(blockConfusables)
                .blockInvisibleAndBidi(blockInvisibleAndBidi)
                .blockPercentEncoding(blockPercentEncoding)
                .stripPlusSubaddress(stripPlusSubaddress)
                .stripDotsInLocalPart(stripDotsInLocalPart);
    }

    public static final class Builder {
        private int minLength = 3;
        private int maxLength = 64;
        private boolean allowEmailFormat = false;
        private String allowedPattern = DEFAULT_ALLOWED_PATTERN;
        private boolean blockMixedScripts = true;
        private boolean blockConfusables = true;
        private boolean blockInvisibleAndBidi = true;
        private boolean blockPercentEncoding = true;
        private boolean stripPlusSubaddress = true;
        private boolean stripDotsInLocalPart = true;

        public Builder minLength(int minLength) {
            this.minLength = minLength;
            return this;
        }

        public Builder maxLength(int maxLength) {
            this.maxLength = maxLength;
            return this;
        }

        public Builder allowEmailFormat(boolean allowEmailFormat) {
            this.allowEmailFormat = allowEmailFormat;
            return this;
        }

        public Builder allowedPattern(String allowedPattern) {
            this.allowedPattern = allowedPattern;
            return this;
        }

        public Builder blockMixedScripts(boolean blockMixedScripts) {
            this.blockMixedScripts = blockMixedScripts;
            return this;
        }

        public Builder blockConfusables(boolean blockConfusables) {
            this.blockConfusables = blockConfusables;
            return this;
        }

        public Builder blockInvisibleAndBidi(boolean blockInvisibleAndBidi) {
            this.blockInvisibleAndBidi = blockInvisibleAndBidi;
            return this;
        }

        public Builder blockPercentEncoding(boolean blockPercentEncoding) {
            this.blockPercentEncoding = blockPercentEncoding;
            return this;
        }

        public Builder stripPlusSubaddress(boolean stripPlusSubaddress) {
            this.stripPlusSubaddress = stripPlusSubaddress;
            return this;
        }

        public Builder stripDotsInLocalPart(boolean stripDotsInLocalPart) {
            this.stripDotsInLocalPart = stripDotsInLocalPart;
            return this;
        }

        public IdentityPolicy build() {
            return new IdentityPolicy(this);
        }
    }
}
