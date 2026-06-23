package com.jyga.lorica.core;

import java.util.Collections;
import java.util.List;

public record ValidationResult(boolean valid, List<Violation> violations) {

    public ValidationResult {
        violations = List.copyOf(violations);
    }

    public static ValidationResult ok() {
        return new ValidationResult(true, Collections.<Violation>emptyList());
    }

    public static ValidationResult fail(List<Violation> violations) {
        return new ValidationResult(false, violations);
    }

    public static ValidationResult fail(Violation violation) {
        return new ValidationResult(false, Collections.singletonList(violation));
    }
}
