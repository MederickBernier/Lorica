package com.jyga.lorica.secret;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class SecretsUtilTest {

    @Test
    void constantTimeEqualsTrueForEqualBytes() {
        byte[] a = "hello".getBytes(StandardCharsets.UTF_8);
        byte[] b = "hello".getBytes(StandardCharsets.UTF_8);
        assertThat(SecretsUtil.constantTimeEquals(a, b)).isTrue();
    }

    @Test
    void constantTimeEqualsFalseForDifferentContent() {
        byte[] a = "hello".getBytes(StandardCharsets.UTF_8);
        byte[] b = "hellp".getBytes(StandardCharsets.UTF_8);
        assertThat(SecretsUtil.constantTimeEquals(a, b)).isFalse();
    }

    @Test
    void constantTimeEqualsFalseForDifferentLength() {
        byte[] a = "hello".getBytes(StandardCharsets.UTF_8);
        byte[] b = "hell".getBytes(StandardCharsets.UTF_8);
        assertThat(SecretsUtil.constantTimeEquals(a, b)).isFalse();
    }

    @Test
    void constantTimeEqualsHandlesNullBytes() {
        assertThat(SecretsUtil.constantTimeEquals((byte[]) null, null)).isTrue();
        assertThat(SecretsUtil.constantTimeEquals(new byte[0], null)).isFalse();
        assertThat(SecretsUtil.constantTimeEquals(null, new byte[0])).isFalse();
    }

    @Test
    void constantTimeEqualsForStrings() {
        assertThat(SecretsUtil.constantTimeEquals("token", "token")).isTrue();
        assertThat(SecretsUtil.constantTimeEquals("token", "tokem")).isFalse();
        assertThat(SecretsUtil.constantTimeEquals((String) null, null)).isTrue();
        assertThat(SecretsUtil.constantTimeEquals("token", null)).isFalse();
    }

    @Test
    void zeroOverwritesCharArray() {
        char[] secret = {'p', 'a', 's', 's'};
        SecretsUtil.zero(secret);
        assertThat(secret).containsOnly('\0');
    }

    @Test
    void zeroOverwritesByteArray() {
        byte[] secret = {1, 2, 3, 4};
        SecretsUtil.zero(secret);
        assertThat(secret).containsOnly((byte) 0);
    }

    @Test
    void zeroIsNullSafe() {
        SecretsUtil.zero((char[]) null);
        SecretsUtil.zero((byte[]) null);
    }
}
