package io.github.dddd56656.reservedid;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MainCliTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private record CliRun(int exitCode, String stdout, String stderr) {
    }

    private static CliRun run(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        try (PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
             PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8)) {
            int code = Main.execute(args, out, err);
            return new CliRun(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
        }
    }

    @Test
    void checkReturnsZeroForBenignAndTwoForBlocked() throws IOException {
        CliRun ok = run("check", "--identity", "alice");
        assertEquals(0, ok.exitCode());
        JsonNode okJson = MAPPER.readTree(ok.stdout());
        assertTrue(okJson.get("allowed").asBoolean());

        CliRun blocked = run("check", "--identity", "\u0430dmin");
        assertEquals(2, blocked.exitCode());
        JsonNode blockedJson = MAPPER.readTree(blocked.stdout());
        assertFalse(blockedJson.get("allowed").asBoolean());
        assertEquals("admin", blockedJson.get("matchedReserved").asText());

        CliRun emailBlocked = run("check", "--identity", "Admin+tag@example.com", "--email-mode");
        assertEquals(2, emailBlocked.exitCode());

        CliRun empty = run("check", "--identity", "");
        assertEquals(2, empty.exitCode());

        CliRun huge = run("check", "--identity", "x".repeat(IdentityPolicy.HARD_MAX_INPUT_LENGTH + 1));
        assertEquals(2, huge.exitCode());
    }

    @Test
    void auditPolicyExitCodesMatchCleanAndFlawed() throws IOException {
        CliRun clean = run("audit-policy", "--file", "samples/policy-clean.json");
        assertEquals(0, clean.exitCode());
        assertTrue(MAPPER.readTree(clean.stdout()).get("clean").asBoolean());

        CliRun flawedJson = run("audit-policy", "--file", "samples/policy-flawed.json");
        assertEquals(2, flawedJson.exitCode());
        assertEquals(6, MAPPER.readTree(flawedJson.stdout()).get("findingCount").asInt());

        CliRun flawedProps = run("audit-policy", "--file", "samples/policy-flawed.properties");
        assertEquals(2, flawedProps.exitCode());
        assertEquals(6, MAPPER.readTree(flawedProps.stdout()).get("findingCount").asInt());
    }

    @Test
    void demoReturnsZeroWithValidSummaryJson() throws IOException {
        CliRun demo = run("demo");
        assertEquals(0, demo.exitCode());
        JsonNode json = MAPPER.readTree(demo.stdout());
        assertEquals(0, json.get("guardMissed").asInt());
        assertEquals(0, json.get("benignFalsePositives").asInt());
        assertEquals(json.get("bypassTotal").asInt(), json.get("guardBlocked").asInt());
        assertTrue(json.get("naiveRootBypassed").asInt() > 0);
    }

    @Test
    void invalidUsageMissingFilesAndBadJsonReturnOne(@TempDir Path tempDir) throws IOException {
        assertEquals(1, run().exitCode());
        assertEquals(0, run("--help").exitCode());
        assertEquals(1, run("unknown-cmd").exitCode());
        assertEquals(1, run("check", "--bogus", "x").exitCode());
        assertEquals(1, run("check").exitCode());
        assertEquals(1, run("check", "--identity", "alice", "--reserved-file", tempDir.resolve("nope.txt").toString()).exitCode());
        assertEquals(1, run("audit-policy", "--file", tempDir.resolve("missing.json").toString()).exitCode());

        Path invalidJson = tempDir.resolve("invalid.json");
        Files.writeString(invalidJson, "{bad", StandardCharsets.UTF_8);
        CliRun bad = run("audit-policy", "--file", invalidJson.toString());
        assertEquals(1, bad.exitCode());
        assertTrue(MAPPER.readTree(bad.stderr()).has("error"));
    }
}
