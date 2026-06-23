package com.jyga.lorica.validation.rules;

import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Validator;
import com.jyga.lorica.core.Violation;

import java.util.regex.Pattern;

public final class CharsetRule implements Validator {

    private static final Pattern ASCII = Pattern.compile("^[\\x00-\\x7F]*$");
    private static final Pattern PRINTABLE_ASCII = Pattern.compile("^[\\x20-\\x7E]*$");
    private static final Pattern ALPHANUMERIC = Pattern.compile("^[a-zA-Z0-9]*$");

    private final Pattern pattern;
    private final String ruleName;

    private CharsetRule(Pattern pattern, String ruleName) {
        this.pattern = pattern;
        this.ruleName = ruleName;
    }

    public static CharsetRule ascii() {
        return new CharsetRule(ASCII, "charset.ascii");
    }

    public static CharsetRule printableAscii() {
        return new CharsetRule(PRINTABLE_ASCII, "charset.printable_ascii");
    }

    public static CharsetRule alphanumeric() {
        return new CharsetRule(ALPHANUMERIC, "charset.alphanumeric");
    }

    public static CharsetRule custom(Pattern pattern) {
        return new CharsetRule(pattern, "charset.custom");
    }

    @Override
    public ValidationResult validate(String input) {
        if (input == null) {
            return ValidationResult.fail(new Violation(ruleName, "Input is null"));
        }
        if (!pattern.matcher(input).matches()) {
            return ValidationResult.fail(new Violation(ruleName,
                "Input contains characters not allowed by rule " + ruleName));
        }
        return ValidationResult.ok();
    }
}
