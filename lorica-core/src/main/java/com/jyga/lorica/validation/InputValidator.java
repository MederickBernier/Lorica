package com.jyga.lorica.validation;

import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Validator;
import com.jyga.lorica.core.Violation;

import java.util.ArrayList;
import java.util.List;

public final class InputValidator implements Validator {

    private final List<Validator> validators;

    private InputValidator(List<Validator> validators) {
        this.validators = new ArrayList<>(validators);
    }

    @Override
    public ValidationResult validate(String input) {
        List<Violation> violations = new ArrayList<>();
        for (Validator v : validators) {
            ValidationResult result = v.validate(input);
            if (!result.valid()) {
                violations.addAll(result.violations());
            }
        }
        return violations.isEmpty() ? ValidationResult.ok() : ValidationResult.fail(violations);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final List<Validator> validators = new ArrayList<>();

        public Builder add(Validator validator) {
            validators.add(validator);
            return this;
        }

        public InputValidator build() {
            return new InputValidator(validators);
        }
    }
}
