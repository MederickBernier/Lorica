package com.jyga.lorica.password;

import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Violation;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Configurable password strength policy. Validates a {@code char[]} against
 * length bounds, character-class requirements, a bundled common-password list,
 * and a caller-supplied deny list, returning every failed rule as a
 * {@link Violation}.
 *
 * <p>Following modern OWASP guidance, {@link #owasp()} favours length plus a
 * breached/common-password check over forced composition rules.
 */
public final class PasswordPolicy {

    private static final String COMMON_PASSWORDS_RESOURCE =
        "/com/jyga/lorica/password/common-passwords.txt";

    private static volatile Set<String> commonPasswordsCache;

    private final int minLength;
    private final int maxLength;
    private final boolean requireUppercase;
    private final boolean requireLowercase;
    private final boolean requireDigit;
    private final boolean requireSpecial;
    private final boolean denyCommon;
    private final Set<String> denyList;

    private PasswordPolicy(Builder builder) {
        this.minLength = builder.minLength;
        this.maxLength = builder.maxLength;
        this.requireUppercase = builder.requireUppercase;
        this.requireLowercase = builder.requireLowercase;
        this.requireDigit = builder.requireDigit;
        this.requireSpecial = builder.requireSpecial;
        this.denyCommon = builder.denyCommon;
        this.denyList = builder.denyList;
    }

    /** OWASP-aligned baseline: 8–128 chars, common-password check, no forced composition. */
    public static PasswordPolicy owasp() {
        return builder()
            .minLength(8)
            .maxLength(128)
            .denyCommonPasswords()
            .build();
    }

    public ValidationResult validate(char[] password) {
        if (password == null) {
            return ValidationResult.fail(new Violation("password.null", "Password must not be null"));
        }
        List<Violation> violations = new ArrayList<>();

        if (password.length < minLength) {
            violations.add(new Violation("password.length.min",
                "Password must be at least " + minLength + " characters"));
        }
        if (password.length > maxLength) {
            violations.add(new Violation("password.length.max",
                "Password must be at most " + maxLength + " characters"));
        }

        boolean hasUpper = false, hasLower = false, hasDigit = false, hasSpecial = false;
        for (char c : password) {
            if (Character.isUpperCase(c)) hasUpper = true;
            else if (Character.isLowerCase(c)) hasLower = true;
            else if (Character.isDigit(c)) hasDigit = true;
            else if (!Character.isWhitespace(c)) hasSpecial = true;
        }
        if (requireUppercase && !hasUpper) {
            violations.add(new Violation("password.uppercase", "Password must contain an uppercase letter"));
        }
        if (requireLowercase && !hasLower) {
            violations.add(new Violation("password.lowercase", "Password must contain a lowercase letter"));
        }
        if (requireDigit && !hasDigit) {
            violations.add(new Violation("password.digit", "Password must contain a digit"));
        }
        if (requireSpecial && !hasSpecial) {
            violations.add(new Violation("password.special", "Password must contain a special character"));
        }

        if (denyCommon || !denyList.isEmpty()) {
            String candidate = new String(password).toLowerCase();
            if (denyCommon && commonPasswords().contains(candidate)) {
                violations.add(new Violation("password.common", "Password is among the most common passwords"));
            }
            if (denyList.contains(candidate)) {
                violations.add(new Violation("password.denied", "Password is on the deny list"));
            }
        }

        return violations.isEmpty() ? ValidationResult.ok() : ValidationResult.fail(violations);
    }

    private static Set<String> commonPasswords() {
        Set<String> cached = commonPasswordsCache;
        if (cached == null) {
            synchronized (PasswordPolicy.class) {
                cached = commonPasswordsCache;
                if (cached == null) {
                    cached = loadCommonPasswords();
                    commonPasswordsCache = cached;
                }
            }
        }
        return cached;
    }

    private static Set<String> loadCommonPasswords() {
        Set<String> set = new HashSet<>();
        try (InputStream in = PasswordPolicy.class.getResourceAsStream(COMMON_PASSWORDS_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource: " + COMMON_PASSWORDS_RESOURCE);
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim().toLowerCase();
                    if (!trimmed.isEmpty()) set.add(trimmed);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return set;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private int minLength = 8;
        private int maxLength = 128;
        private boolean requireUppercase;
        private boolean requireLowercase;
        private boolean requireDigit;
        private boolean requireSpecial;
        private boolean denyCommon;
        private final Set<String> denyList = new HashSet<>();

        public Builder minLength(int minLength) {
            this.minLength = minLength;
            return this;
        }

        public Builder maxLength(int maxLength) {
            this.maxLength = maxLength;
            return this;
        }

        public Builder requireUppercase() {
            this.requireUppercase = true;
            return this;
        }

        public Builder requireLowercase() {
            this.requireLowercase = true;
            return this;
        }

        public Builder requireDigit() {
            this.requireDigit = true;
            return this;
        }

        public Builder requireSpecial() {
            this.requireSpecial = true;
            return this;
        }

        public Builder denyCommonPasswords() {
            this.denyCommon = true;
            return this;
        }

        public Builder denyList(List<String> denied) {
            for (String d : denied) {
                this.denyList.add(d.toLowerCase());
            }
            return this;
        }

        public PasswordPolicy build() {
            if (minLength > maxLength) {
                throw new IllegalStateException("minLength must not exceed maxLength");
            }
            return new PasswordPolicy(this);
        }
    }
}
