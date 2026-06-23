package com.jyga.lorica.password;

import com.jyga.lorica.core.ValidationResult;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PasswordPolicyTest {

    private static boolean hasRule(ValidationResult result, String rule) {
        return result.violations().stream().anyMatch(v -> v.rule().equals(rule));
    }

    @Test
    void minLengthEnforced() {
        PasswordPolicy policy = PasswordPolicy.builder().minLength(8).build();
        assertThat(hasRule(policy.validate("short".toCharArray()), "password.length.min")).isTrue();
        assertThat(policy.validate("longenough".toCharArray()).valid()).isTrue();
    }

    @Test
    void maxLengthEnforced() {
        PasswordPolicy policy = PasswordPolicy.builder().minLength(1).maxLength(4).build();
        assertThat(hasRule(policy.validate("toolong".toCharArray()), "password.length.max")).isTrue();
    }

    @Test
    void characterClassRulesEnforcedIndependently() {
        PasswordPolicy policy = PasswordPolicy.builder()
            .minLength(1)
            .requireUppercase().requireLowercase().requireDigit().requireSpecial()
            .build();
        ValidationResult result = policy.validate("abc".toCharArray());
        assertThat(hasRule(result, "password.uppercase")).isTrue();
        assertThat(hasRule(result, "password.digit")).isTrue();
        assertThat(hasRule(result, "password.special")).isTrue();
        assertThat(hasRule(result, "password.lowercase")).isFalse();

        assertThat(policy.validate("Abc1!xyz".toCharArray()).valid()).isTrue();
    }

    @Test
    void commonPasswordRejected() {
        PasswordPolicy policy = PasswordPolicy.builder().minLength(1).denyCommonPasswords().build();
        assertThat(hasRule(policy.validate("password".toCharArray()), "password.common")).isTrue();
        assertThat(hasRule(policy.validate("Password".toCharArray()), "password.common")).isTrue();
        assertThat(policy.validate("z9x8c7v6-unique".toCharArray()).valid()).isTrue();
    }

    @Test
    void denyListRejected() {
        PasswordPolicy policy = PasswordPolicy.builder()
            .minLength(1)
            .denyList(List.of("companyname", "projectx"))
            .build();
        assertThat(hasRule(policy.validate("CompanyName".toCharArray()), "password.denied")).isTrue();
    }

    @Test
    void owaspPresetAcceptsStrongAndRejectsCommon() {
        PasswordPolicy policy = PasswordPolicy.owasp();
        assertThat(policy.validate("correct horse battery staple".toCharArray()).valid()).isTrue();
        assertThat(hasRule(policy.validate("12345678".toCharArray()), "password.common")).isTrue();
        assertThat(hasRule(policy.validate("short".toCharArray()), "password.length.min")).isTrue();
    }

    @Test
    void nullRejected() {
        assertThat(hasRule(PasswordPolicy.owasp().validate(null), "password.null")).isTrue();
    }
}
