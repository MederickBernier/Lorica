package com.jyga.lorica.guard;

import com.jyga.lorica.core.ByteValidator;
import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Violation;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Validation for binary input: files, protocol payloads.
 * Magic byte check validates file/protocol headers; pair with length bounds
 * and null-byte detection for robust binary input validation.
 */
public final class ByteInputGuard implements ByteValidator {

    private final int minLength;
    private final int maxLength;
    private final byte[] magicBytes;
    private final boolean rejectNullBytes;

    private ByteInputGuard(Builder builder) {
        this.minLength = builder.minLength;
        this.maxLength = builder.maxLength;
        this.magicBytes = builder.magicBytes;
        this.rejectNullBytes = builder.rejectNullBytes;
    }

    @Override
    public ValidationResult validate(byte[] input) {
        List<Violation> violations = new ArrayList<>();

        if (input == null) {
            return ValidationResult.fail(new Violation("byte.null", "Input must not be null"));
        }

        if (input.length < minLength) {
            violations.add(new Violation("byte.length.min",
                "Length " + input.length + " is below minimum " + minLength));
        }

        if (input.length > maxLength) {
            violations.add(new Violation("byte.length.max",
                "Length " + input.length + " exceeds maximum " + maxLength));
        }

        if (magicBytes != null && !hasMagicBytes(input)) {
            violations.add(new Violation("byte.magic",
                "Input does not start with required magic bytes"));
        }

        if (rejectNullBytes && containsNullByte(input)) {
            violations.add(new Violation("byte.null_byte", "Input contains null byte"));
        }

        return violations.isEmpty() ? ValidationResult.ok() : ValidationResult.fail(violations);
    }

    private boolean hasMagicBytes(byte[] input) {
        if (input.length < magicBytes.length) return false;
        return Arrays.equals(
            Arrays.copyOf(input, magicBytes.length),
            magicBytes
        );
    }

    private boolean containsNullByte(byte[] input) {
        for (byte b : input) {
            if (b == 0) return true;
        }
        return false;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private int minLength = 0;
        private int maxLength = Integer.MAX_VALUE;
        private byte[] magicBytes = null;
        private boolean rejectNullBytes = false;

        public Builder minLength(int minLength) {
            this.minLength = minLength;
            return this;
        }

        public Builder maxLength(int maxLength) {
            this.maxLength = maxLength;
            return this;
        }

        public Builder requireMagicBytes(byte[] magicBytes) {
            this.magicBytes = Arrays.copyOf(magicBytes, magicBytes.length);
            return this;
        }

        public Builder rejectNullBytes(boolean rejectNullBytes) {
            this.rejectNullBytes = rejectNullBytes;
            return this;
        }

        public ByteInputGuard build() {
            return new ByteInputGuard(this);
        }
    }
}
