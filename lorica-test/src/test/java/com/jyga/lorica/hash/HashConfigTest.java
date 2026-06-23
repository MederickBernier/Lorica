package com.jyga.lorica.hash;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HashConfigTest {

    @Test
    void argon2idHashIsNonDeterministic() {
        HashConfig config = HashConfig.recommended();
        char[] password = "s3cr3t!".toCharArray();
        String hash1 = config.hash(password);
        String hash2 = config.hash(password);
        assertThat(hash1).isNotEqualTo(hash2);
    }

    @Test
    void argon2idVerifiesMatchingPassword() {
        HashConfig config = HashConfig.recommended();
        char[] password = "correct-horse-battery".toCharArray();
        String hash = config.hash(password);
        assertThat(config.verify(password, hash)).isTrue();
    }

    @Test
    void argon2idRejectsMismatchedPassword() {
        HashConfig config = HashConfig.recommended();
        String hash = config.hash("correct".toCharArray());
        assertThat(config.verify("wrong".toCharArray(), hash)).isFalse();
    }

    @Test
    void argon2idHashStartsWithExpectedPrefix() {
        HashConfig config = HashConfig.recommended();
        String hash = config.hash("test".toCharArray());
        assertThat(hash).startsWith("$argon2id$");
    }

    @Test
    void bcryptHashIsNonDeterministic() {
        HashConfig config = HashConfig.builder()
            .algorithm(HashAlgorithm.BCRYPT)
            .iterations(10)
            .build();
        char[] password = "bcrypt-test".toCharArray();
        String hash1 = config.hash(password);
        String hash2 = config.hash(password);
        assertThat(hash1).isNotEqualTo(hash2);
    }

    @Test
    void bcryptVerifiesMatchingPassword() {
        HashConfig config = HashConfig.builder()
            .algorithm(HashAlgorithm.BCRYPT)
            .iterations(10)
            .build();
        char[] password = "bcrypt-password".toCharArray();
        String hash = config.hash(password);
        assertThat(config.verify(password, hash)).isTrue();
    }

    @Test
    void bcryptRejectsMismatchedPassword() {
        HashConfig config = HashConfig.builder()
            .algorithm(HashAlgorithm.BCRYPT)
            .iterations(10)
            .build();
        String hash = config.hash("correct".toCharArray());
        assertThat(config.verify("wrong".toCharArray(), hash)).isFalse();
    }

    @Test
    void verifyReturnsFalseForNullInputs() {
        HashConfig config = HashConfig.recommended();
        assertThat(config.verify(null, "some-hash")).isFalse();
        assertThat(config.verify("pass".toCharArray(), null)).isFalse();
    }

    @Test
    void nullPasswordThrowsOnHash() {
        HashConfig config = HashConfig.recommended();
        assertThatThrownBy(() -> config.hash(null))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void recommendedPresetUsesArgon2id() {
        HashConfig config = HashConfig.recommended();
        String hash = config.hash("test".toCharArray());
        assertThat(hash).contains("m=65536").contains("t=3").contains("p=2");
    }
}
