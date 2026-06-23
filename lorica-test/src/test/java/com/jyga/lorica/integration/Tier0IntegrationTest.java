package com.jyga.lorica.integration;

import com.jyga.lorica.core.ProcessedInput;
import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.encode.EncodingContext;
import com.jyga.lorica.encode.HtmlEncoder;
import com.jyga.lorica.guard.ByteInputGuard;
import com.jyga.lorica.guard.GuardMode;
import com.jyga.lorica.guard.PathGuard;
import com.jyga.lorica.guard.SqlDialect;
import com.jyga.lorica.guard.SqlGuard;
import com.jyga.lorica.hash.HashConfig;
import com.jyga.lorica.pipeline.SecurityPipeline;
import com.jyga.lorica.pipeline.ViolationPolicy;
import com.jyga.lorica.validation.InputValidator;
import com.jyga.lorica.validation.rules.CharsetRule;
import com.jyga.lorica.validation.rules.LengthRule;
import com.jyga.lorica.validation.rules.NotBlankRule;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end integration test exercising all Tier 0 components together.
 */
class Tier0IntegrationTest {

    @Test
    void fullPipelineValidatesAndSanitizesUserInput() {
        InputValidator validator = InputValidator.builder()
            .add(NotBlankRule.INSTANCE)
            .add(LengthRule.between(1, 200))
            .add(CharsetRule.printableAscii())
            .build();

        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.TEXT);
        SqlGuard sqlGuard = SqlGuard.builder()
            .dialect(SqlDialect.POSTGRES)
            .mode(GuardMode.IDENTIFIER_ONLY)
            .build();

        SecurityPipeline pipeline = SecurityPipeline.builder()
            .validate(validator)
            .validate(sqlGuard)
            .sanitize(encoder)
            .onViolation(ViolationPolicy.REJECT)
            .build();

        ProcessedInput result = pipeline.process("Hello World");
        assertThat(result.valid()).isTrue();
        assertThat(result.value()).isEqualTo("Hello World");
    }

    @Test
    void pipelineRejectsSqlInjectionAttempt() {
        SqlGuard sqlGuard = SqlGuard.builder().build();
        SecurityPipeline pipeline = SecurityPipeline.builder()
            .validate(sqlGuard)
            .onViolation(ViolationPolicy.REJECT)
            .build();

        ProcessedInput result = pipeline.process("' OR 1=1 --");
        assertThat(result.valid()).isFalse();
    }

    @Test
    void pipelineEncodesXssPayload() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.TEXT);
        SecurityPipeline pipeline = SecurityPipeline.builder()
            .sanitize(encoder)
            .build();

        ProcessedInput result = pipeline.process("<script>alert('xss')</script>");
        assertThat(result.value()).doesNotContain("<script>");
        assertThat(result.valid()).isTrue();
    }

    @Test
    void passwordHashRoundTrip() {
        HashConfig config = HashConfig.recommended();
        char[] password = "integration-test-pass!".toCharArray();
        String hash = config.hash(password);

        assertThat(config.verify(password, hash)).isTrue();
        assertThat(config.verify("wrong".toCharArray(), hash)).isFalse();
    }

    @Test
    void pathGuardRejectsTraversalInPipeline(@TempDir Path jail) {
        PathGuard pathGuard = PathGuard.builder().jailRoot(jail).build();

        ValidationResult result = pathGuard.validate("../../etc/passwd");
        assertThat(result.valid()).isFalse();
    }

    @Test
    void byteInputGuardValidatesPngSignature() {
        byte[] pngMagic = {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
        ByteInputGuard guard = ByteInputGuard.builder()
            .maxLength(10 * 1024 * 1024)
            .requireMagicBytes(pngMagic)
            .rejectNullBytes(false)
            .build();

        byte[] validPng = new byte[16];
        System.arraycopy(pngMagic, 0, validPng, 0, pngMagic.length);

        assertThat(guard.validate(validPng).valid()).isTrue();
        assertThat(guard.validate(new byte[]{0x00, 0x01}).valid()).isFalse();
    }

    @Test
    void sqlGuardEscapesIdentifierForPostgres() {
        SqlGuard guard = SqlGuard.builder().dialect(SqlDialect.POSTGRES).build();
        String escaped = guard.escapeIdentifier("user input column");
        assertThat(escaped).isEqualTo("\"user input column\"");
    }

    @Test
    void htmlEncoderAllContextsHandleNull() {
        for (EncodingContext ctx : EncodingContext.values()) {
            assertThat(HtmlEncoder.forContext(ctx).encode(null)).isNull();
        }
    }
}
