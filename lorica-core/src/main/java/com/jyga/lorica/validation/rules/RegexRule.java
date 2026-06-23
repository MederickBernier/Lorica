package com.jyga.lorica.validation.rules;

import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Validator;
import com.jyga.lorica.core.Violation;

import java.util.regex.Pattern;

public final class RegexRule implements Validator {

    private final Pattern pattern;
    private final boolean mustMatch;

    private RegexRule(Pattern pattern, boolean mustMatch) {
        this.pattern = pattern;
        this.mustMatch = mustMatch;
    }

    public static RegexRule matches(Pattern pattern) {
        return new RegexRule(pattern, true);
    }

    public static RegexRule notMatches(Pattern pattern) {
        return new RegexRule(pattern, false);
    }

    @Override
    public ValidationResult validate(String input) {
        if (input == null) {
            return ValidationResult.fail(new Violation("regex", "Input is null"));
        }
        boolean matched = pattern.matcher(input).find();
        if (mustMatch && !matched) {
            return ValidationResult.fail(new Violation("regex.matches",
                "Input does not match required pattern"));
        }
        if (!mustMatch && matched) {
            return ValidationResult.fail(new Violation("regex.not_matches",
                "Input matches forbidden pattern"));
        }
        return ValidationResult.ok();
    }
}
