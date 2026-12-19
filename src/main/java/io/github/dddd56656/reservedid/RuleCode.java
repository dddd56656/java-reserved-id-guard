package io.github.dddd56656.reservedid;

/**
 * Stable rule identifiers for identity checks (IDG001-IDG008) and
 * CWE-184 policy audits (AUD001-AUD006).
 */
public enum RuleCode {
    IDG001("IDG001", "HIGH", "Length, whitespace, or control character violation"),
    IDG002("IDG002", "HIGH", "Invisible, zero-width, format, or bidi override character detected"),
    IDG003("IDG003", "HIGH", "Percent-encoding or invalid delimiter placement detected"),
    IDG004("IDG004", "MEDIUM", "NFKC or non-ASCII case-fold normalization change detected"),
    IDG005("IDG005", "CRITICAL", "UTS #39 confusable skeleton collision with reserved identity"),
    IDG006("IDG006", "CRITICAL", "Matches reserved identity after canonicalization"),
    IDG007("IDG007", "HIGH", "Mixed-script or restriction-level violation"),
    IDG008("IDG008", "HIGH", "Allowlist pattern check failed (CWE-184)"),

    AUD001("AUD001", "CRITICAL", "Denylist-only policy missing strict allowlist pattern"),
    AUD002("AUD002", "HIGH", "Unicode NFKC normalization disabled or incomplete"),
    AUD003("AUD003", "HIGH", "Case-folding disabled or locale-sensitive folding configured"),
    AUD004("AUD004", "HIGH", "UTS #39 confusable or mixed-script checking disabled"),
    AUD005("AUD005", "MEDIUM", "Reserved identity list incomplete or contains un-normalized/confusable entries"),
    AUD006("AUD006", "HIGH", "Invisible/bidi or percent-encoding checks disabled");

    private final String code;
    private final String severity;
    private final String title;

    RuleCode(String code, String severity, String title) {
        this.code = code;
        this.severity = severity;
        this.title = title;
    }

    public String code() {
        return code;
    }

    public String severity() {
        return severity;
    }

    public String title() {
        return title;
    }
}
