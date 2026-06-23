package com.jyga.lorica.vectors;

import com.jyga.lorica.core.Validator;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Curated attack-vector dataset for exercising guards and validators against
 * real payloads instead of hand-rolled examples. Pulled forward from Tier 3
 * (T3-3) so every component is tested against known-bad inputs from the start.
 */
public final class TestVectors {

    private TestVectors() {
    }

    /** SQL injection payloads consolidated from the SqlGuard tests. */
    public static final List<String> SQL_INJECTION = List.of(
        "' OR '1'='1",
        "' OR 1=1--",
        "1; DROP TABLE users",
        "1 UNION SELECT * FROM users",
        "1 -- comment",
        "1 /* comment */",
        "admin'--",
        "'; EXEC xp_cmdshell('dir'); --"
    );

    /** XSS payloads consolidated from the HtmlEncoder tests. */
    public static final List<String> XSS = List.of(
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "'; alert(1); '",
        "javascript:alert(1)",
        "expression(alert(1))",
        "<b>bold</b>"
    );

    /** Path traversal payloads consolidated from the PathGuard tests. */
    public static final List<String> PATH_TRAVERSAL = List.of(
        "../../etc/passwd",
        "../../../etc/shadow",
        "..\\..\\windows\\system32",
        "/etc/passwd",
        "file\0.txt"
    );

    /** Top common passwords used by deny-list tests (and, later, PasswordPolicy). */
    public static List<String> commonPasswords() {
        List<String> out = new ArrayList<>();
        try (InputStream in = TestVectors.class.getResourceAsStream("/common-passwords-1000.txt")) {
            if (in == null) {
                throw new IllegalStateException("Missing resource: /common-passwords-1000.txt");
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim();
                    if (!trimmed.isEmpty()) out.add(trimmed);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return out;
    }

    /** Asserts the validator rejects every payload in the set. */
    public static void assertNoBypass(Validator validator, List<String> payloads) {
        for (String payload : payloads) {
            assertThat(validator.validate(payload).valid())
                .as("payload should be rejected: %s", payload)
                .isFalse();
        }
    }
}
