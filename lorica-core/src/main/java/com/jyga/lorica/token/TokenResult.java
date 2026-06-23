package com.jyga.lorica.token;

import com.jyga.lorica.core.Violation;

import java.util.List;
import java.util.Optional;

/**
 * Outcome of {@link TokenUtil#validate}. On success {@code valid} is true and
 * {@code subject} holds the signed subject; on failure {@code violations}
 * explains why (rules {@code token.malformed}, {@code token.signature},
 * {@code token.expired}).
 */
public record TokenResult(boolean valid, String subject, List<Violation> violations) {

    public TokenResult {
        violations = List.copyOf(violations);
    }

    static TokenResult ok(String subject) {
        return new TokenResult(true, subject, List.of());
    }

    static TokenResult fail(String rule, String message) {
        return new TokenResult(false, null, List.of(new Violation(rule, message)));
    }

    /** The subject if validation succeeded, otherwise empty. */
    public Optional<String> subjectIfValid() {
        return valid ? Optional.of(subject) : Optional.empty();
    }
}
