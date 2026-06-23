package com.jyga.lorica.validation.rules;

import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Validator;
import com.jyga.lorica.core.Violation;

public final class LengthRule implements Validator {

    private final int min;
    private final int max;

    private LengthRule(int min, int max) {
        this.min = min;
        this.max = max;
    }

    public static LengthRule min(int min) {
        return new LengthRule(min, Integer.MAX_VALUE);
    }

    public static LengthRule max(int max) {
        return new LengthRule(0, max);
    }

    public static LengthRule between(int min, int max) {
        return new LengthRule(min, max);
    }

    @Override
    public ValidationResult validate(String input) {
        if (input == null) {
            return ValidationResult.fail(new Violation("length", "Input is null"));
        }
        int len = input.length();
        if (len < min) {
            return ValidationResult.fail(new Violation("length.min",
                "Length " + len + " is below minimum " + min));
        }
        if (len > max) {
            return ValidationResult.fail(new Violation("length.max",
                "Length " + len + " exceeds maximum " + max));
        }
        return ValidationResult.ok();
    }
}
