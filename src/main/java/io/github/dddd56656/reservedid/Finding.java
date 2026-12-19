package io.github.dddd56656.reservedid;

import java.util.Objects;

/**
 * Immutable structured finding produced by IdentityGuard or PolicyAuditor.
 */
public record Finding(String ruleId, String severity, String message, String detail) {
    public Finding {
        Objects.requireNonNull(ruleId, "ruleId must not be null");
        Objects.requireNonNull(severity, "severity must not be null");
        Objects.requireNonNull(message, "message must not be null");
        detail = detail == null ? "" : detail;
    }

    public static Finding of(RuleCode rule, String detail) {
        Objects.requireNonNull(rule, "rule must not be null");
        return new Finding(rule.code(), rule.severity(), rule.title(), detail);
    }
}
