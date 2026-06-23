package com.jyga.lorica.guard;

import com.jyga.lorica.core.ValidationResult;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ByteInputGuardTest {

    // PDF magic bytes: %PDF
    private static final byte[] PDF_MAGIC = {0x25, 0x50, 0x44, 0x46};
    // PNG magic bytes
    private static final byte[] PNG_MAGIC = {(byte)0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};

    @Test
    void validPayloadPasses() {
        ByteInputGuard guard = ByteInputGuard.builder().maxLength(100).build();
        assertThat(guard.validate(new byte[]{1, 2, 3}).valid()).isTrue();
    }

    @Test
    void oversizedPayloadRejected() {
        ByteInputGuard guard = ByteInputGuard.builder().maxLength(10).build();
        ValidationResult result = guard.validate(new byte[11]);
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("byte.length.max");
    }

    @Test
    void undersizedPayloadRejected() {
        ByteInputGuard guard = ByteInputGuard.builder().minLength(5).build();
        ValidationResult result = guard.validate(new byte[3]);
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("byte.length.min");
    }

    @Test
    void correctMagicBytesPass() {
        ByteInputGuard guard = ByteInputGuard.builder().requireMagicBytes(PDF_MAGIC).build();
        byte[] pdf = {0x25, 0x50, 0x44, 0x46, 0x2D, 0x31, 0x2E, 0x34};
        assertThat(guard.validate(pdf).valid()).isTrue();
    }

    @Test
    void wrongMagicBytesRejected() {
        ByteInputGuard guard = ByteInputGuard.builder().requireMagicBytes(PDF_MAGIC).build();
        byte[] notPdf = {0x00, 0x01, 0x02, 0x03, 0x04};
        ValidationResult result = guard.validate(notPdf);
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("byte.magic");
    }

    @Test
    void pngMagicBytesValidated() {
        ByteInputGuard guard = ByteInputGuard.builder().requireMagicBytes(PNG_MAGIC).build();
        byte[] png = new byte[16];
        System.arraycopy(PNG_MAGIC, 0, png, 0, PNG_MAGIC.length);
        assertThat(guard.validate(png).valid()).isTrue();
    }

    @Test
    void nullByteDetectedWhenEnabled() {
        ByteInputGuard guard = ByteInputGuard.builder().rejectNullBytes(true).build();
        ValidationResult result = guard.validate(new byte[]{1, 0, 2});
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("byte.null_byte");
    }

    @Test
    void nullByteAllowedWhenDisabled() {
        ByteInputGuard guard = ByteInputGuard.builder().rejectNullBytes(false).build();
        assertThat(guard.validate(new byte[]{1, 0, 2}).valid()).isTrue();
    }

    @Test
    void nullInputReturnsNullViolation() {
        ByteInputGuard guard = ByteInputGuard.builder().build();
        ValidationResult result = guard.validate(null);
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("byte.null");
    }

    @Test
    void multiplViolationsCollected() {
        ByteInputGuard guard = ByteInputGuard.builder()
            .minLength(10)
            .requireMagicBytes(PDF_MAGIC)
            .build();
        // 3 bytes, wrong magic
        ValidationResult result = guard.validate(new byte[]{1, 2, 3});
        assertThat(result.violations()).hasSize(2);
    }
}
