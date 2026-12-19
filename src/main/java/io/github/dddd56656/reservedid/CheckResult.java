package io.github.dddd56656.reservedid;

import java.util.List;
import java.util.Objects;

/**
 * Immutable evaluation result for a single identity check.
 */
public record CheckResult(
        boolean allowed,
        String safeInput,
        String canonical,
        String skeleton,
        String matchedReserved,
        String restrictionLevel,
        List<Finding> findings,
        String summary
) {
    public CheckResult {
        safeInput = safeInput == null ? "" : safeInput;
        canonical = canonical == null ? "" : canonical;
        skeleton = skeleton == null ? "" : skeleton;
        restrictionLevel = restrictionLevel == null ? "UNKNOWN" : restrictionLevel;
        findings = List.copyOf(Objects.requireNonNull(findings, "findings must not be null"));
        summary = summary == null ? "" : summary;
    }
}
