package com.jyga.lorica.validation.rules;

import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Validator;
import com.jyga.lorica.core.Violation;

public final class NotBlankRule implements Validator {

    public static final NotBlankRule INSTANCE = new NotBlankRule();

    @Override
    public ValidationResult validate(String input) {
        if (input == null || input.trim().isEmpty()) {
            return ValidationResult.fail(new Violation("not_blank",
                "Input must not be null, empty, or whitespace-only"));
        }
        return ValidationResult.ok();
    }
}
