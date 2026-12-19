package io.github.dddd56656.reservedid;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * CLI entry point emitting UTF-8 JSON to stdout.
 * Exit codes: 0 = allowed/clean, 2 = blocked/findings, 1 = usage/config/IO error.
 */
public final class Main {
    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(SerializationFeature.INDENT_OUTPUT);

    private Main() {
    }

    public static void main(String[] args) {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(System.err, true, StandardCharsets.UTF_8);
        int code = execute(args, out, err);
        System.exit(code);
    }

    static int execute(String[] args, PrintStream out, PrintStream err) {
        if (args.length == 0 || "--help".equals(args[0]) || "-h".equals(args[0])) {
            printUsage(out);
            return args.length == 0 ? 1 : 0;
        }
        String command = args[0];
        try {
            return switch (command) {
                case "check" -> runCheck(args, out);
                case "audit-policy" -> runAuditPolicy(args, out);
                case "demo" -> runDemo(args, out);
                default -> {
                    writeError(err, "Unknown subcommand: " + command);
                    yield 1;
                }
            };
        } catch (IllegalArgumentException | IOException ex) {
            writeError(err, ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage());
            return 1;
        }
    }

    private static int runCheck(String[] args, PrintStream out) throws IOException {
        String identity = null;
        Path reservedFile = null;
        Path policyFile = null;
        boolean emailMode = false;

        for (int i = 1; i < args.length; i++) {
            String flag = args[i];
            switch (flag) {
                case "--identity" -> identity = requireValue(args, ++i, "--identity");
                case "--reserved-file" -> reservedFile = Path.of(requireValue(args, ++i, "--reserved-file"));
                case "--policy" -> policyFile = Path.of(requireValue(args, ++i, "--policy"));
                case "--email-mode" -> emailMode = true;
                default -> throw new IllegalArgumentException("Unknown flag for check: " + flag);
            }
        }
        if (identity == null) {
            throw new IllegalArgumentException("Missing required flag: --identity <val>");
        }
        IdentityPolicy policy = policyFile != null
                ? IdentityPolicy.fromJsonFile(policyFile)
                : IdentityPolicy.defaultPolicy();
        if (emailMode && !policy.allowEmailFormat()) {
            policy = policy.toBuilder().allowEmailFormat(true).build();
        }
        ReservedIdentitySet reserved = reservedFile != null
                ? ReservedIdentitySet.loadFromFile(reservedFile)
                : ReservedIdentitySet.defaults();

        IdentityGuard guard = new IdentityGuard(policy, reserved);
        CheckResult result = guard.check(identity);
        writeJson(out, result);
        return result.allowed() ? 0 : 2;
    }

    private static int runAuditPolicy(String[] args, PrintStream out) throws IOException {
        Path file = null;
        for (int i = 1; i < args.length; i++) {
            String flag = args[i];
            if ("--file".equals(flag)) {
                file = Path.of(requireValue(args, ++i, "--file"));
            } else {
                throw new IllegalArgumentException("Unknown flag for audit-policy: " + flag);
            }
        }
        if (file == null) {
            throw new IllegalArgumentException("Missing required flag: --file <path>");
        }
        PolicyAuditReport report = new PolicyAuditor().auditFile(file);
        writeJson(out, report);
        return report.clean() ? 0 : 2;
    }

    private static int runDemo(String[] args, PrintStream out) throws IOException {
        if (args.length > 1) {
            throw new IllegalArgumentException("Unexpected argument for demo: " + args[1]);
        }
        DemoRunner.DemoReport report = new DemoRunner().run();
        writeJson(out, report);
        return (report.guardMissed() == 0 && report.benignFalsePositives() == 0) ? 0 : 2;
    }

    private static String requireValue(String[] args, int index, String flag) {
        if (index >= args.length) {
            throw new IllegalArgumentException("Missing value for flag: " + flag);
        }
        return args[index];
    }

    private static void writeJson(PrintStream out, Object value) throws IOException {
        out.println(MAPPER.writeValueAsString(value));
    }

    private static void writeError(PrintStream err, String message) {
        Map<String, String> payload = new LinkedHashMap<>();
        payload.put("error", message);
        try {
            err.println(MAPPER.writeValueAsString(payload));
        } catch (IOException ex) {
            err.println("{\"error\":\"serialization failure\"}");
        }
    }

    private static void printUsage(PrintStream out) {
        out.println("Usage:");
        out.println("  check --identity <val> [--reserved-file <path>] [--policy <path>] [--email-mode]");
        out.println("  audit-policy --file <path>");
        out.println("  demo");
        out.println("Exit codes: 0 = allowed/clean, 2 = blocked/findings, 1 = usage/config/IO error");
    }
}
