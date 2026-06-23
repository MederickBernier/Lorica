package com.jyga.lorica.validation;

import com.jyga.lorica.core.ProcessedInput;
import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.pipeline.SecurityPipeline;
import com.jyga.lorica.validation.rules.CharsetRule;
import com.jyga.lorica.validation.rules.LengthRule;
import com.jyga.lorica.validation.rules.NotBlankRule;
import com.jyga.lorica.validation.rules.RegexRule;
import org.junit.jupiter.api.Test;

import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class InputValidatorTest {

    @Test
    void lengthRuleMin() {
        assertThat(LengthRule.min(5).validate("hi").valid()).isFalse();
        assertThat(LengthRule.min(5).validate("hello").valid()).isTrue();
        assertThat(LengthRule.min(5).validate("hello!").valid()).isTrue();
    }

    @Test
    void lengthRuleMax() {
        assertThat(LengthRule.max(3).validate("hi").valid()).isTrue();
        assertThat(LengthRule.max(3).validate("hey").valid()).isTrue();
        assertThat(LengthRule.max(3).validate("heyy").valid()).isFalse();
    }

    @Test
    void lengthRuleBetweenBoundaries() {
        LengthRule rule = LengthRule.between(2, 5);
        assertThat(rule.validate("a").valid()).isFalse();
        assertThat(rule.validate("ab").valid()).isTrue();
        assertThat(rule.validate("abcde").valid()).isTrue();
        assertThat(rule.validate("abcdef").valid()).isFalse();
    }

    @Test
    void charsetRuleAscii() {
        assertThat(CharsetRule.ascii().validate("hello").valid()).isTrue();
        assertThat(CharsetRule.ascii().validate("héllo").valid()).isFalse();
    }

    @Test
    void charsetRulePrintableAscii() {
        assertThat(CharsetRule.printableAscii().validate("hello!").valid()).isTrue();
        assertThat(CharsetRule.printableAscii().validate("hello").valid()).isFalse();
    }

    @Test
    void charsetRuleAlphanumeric() {
        assertThat(CharsetRule.alphanumeric().validate("abc123").valid()).isTrue();
        assertThat(CharsetRule.alphanumeric().validate("abc!").valid()).isFalse();
    }

    @Test
    void charsetRuleCustom() {
        CharsetRule rule = CharsetRule.custom(Pattern.compile("^[a-z]+$"));
        assertThat(rule.validate("abc").valid()).isTrue();
        assertThat(rule.validate("Abc").valid()).isFalse();
    }

    @Test
    void regexRuleMatches() {
        RegexRule rule = RegexRule.matches(Pattern.compile("^[0-9]+$"));
        assertThat(rule.validate("123").valid()).isTrue();
        assertThat(rule.validate("abc").valid()).isFalse();
    }

    @Test
    void regexRuleNotMatches() {
        RegexRule rule = RegexRule.notMatches(Pattern.compile("<script"));
        assertThat(rule.validate("hello").valid()).isTrue();
        assertThat(rule.validate("<script>alert(1)</script>").valid()).isFalse();
    }

    @Test
    void notBlankRuleRejectsNullEmptyWhitespace() {
        assertThat(NotBlankRule.INSTANCE.validate(null).valid()).isFalse();
        assertThat(NotBlankRule.INSTANCE.validate("").valid()).isFalse();
        assertThat(NotBlankRule.INSTANCE.validate("   ").valid()).isFalse();
        assertThat(NotBlankRule.INSTANCE.validate("x").valid()).isTrue();
    }

    @Test
    void violationMessageIsDescriptive() {
        ValidationResult result = LengthRule.max(3).validate("toolong");
        assertThat(result.violations().get(0).message()).contains("7");
        assertThat(result.violations().get(0).message()).contains("3");
    }

    @Test
    void inputValidatorChainsRules() {
        InputValidator validator = InputValidator.builder()
            .add(NotBlankRule.INSTANCE)
            .add(LengthRule.between(2, 10))
            .add(CharsetRule.alphanumeric())
            .build();

        assertThat(validator.validate("abc123").valid()).isTrue();
        assertThat(validator.validate("").valid()).isFalse();
        assertThat(validator.validate("a!").valid()).isFalse();
    }

    @Test
    void inputValidatorIntegrationViaPipeline() {
        InputValidator validator = InputValidator.builder()
            .add(NotBlankRule.INSTANCE)
            .add(LengthRule.max(20))
            .build();

        ProcessedInput result = SecurityPipeline.builder()
            .validate(validator)
            .build()
            .process("valid input");

        assertThat(result.valid()).isTrue();
    }
}
