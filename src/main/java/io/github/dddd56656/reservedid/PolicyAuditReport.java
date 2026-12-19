package io.github.dddd56656.reservedid;

/**
 * Immutable report returned by PolicyAuditor.
 */
public record PolicyAuditReport(
        String file,
        String format,
        boolean clean,
        int findingCount,
        java.util.List<Finding> findings,
        String summary
) {
    public PolicyAuditReport {
        findings = java.util.List.copyOf(findings);
    }
}
