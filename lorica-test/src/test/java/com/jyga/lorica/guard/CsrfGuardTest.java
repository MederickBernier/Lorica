package com.jyga.lorica.guard;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CsrfGuardTest {

    private final CsrfGuard guard = CsrfGuard.builder().build();

    @Test
    void generatedTokensAreUniqueAndNonEmpty() {
        String a = guard.generateToken();
        String b = guard.generateToken();
        assertThat(a).isNotEmpty();
        assertThat(a).isNotEqualTo(b);
    }

    @Test
    void doubleSubmitPassesForMatchingPair() {
        String token = guard.generateToken();
        assertThat(guard.validateDoubleSubmit(token, token)).isTrue();
    }

    @Test
    void doubleSubmitFailsForMismatchedPair() {
        assertThat(guard.validateDoubleSubmit(guard.generateToken(), guard.generateToken())).isFalse();
    }

    @Test
    void doubleSubmitFailsForNullOrEmpty() {
        String token = guard.generateToken();
        assertThat(guard.validateDoubleSubmit(null, token)).isFalse();
        assertThat(guard.validateDoubleSubmit(token, null)).isFalse();
        assertThat(guard.validateDoubleSubmit("", "")).isFalse();
    }

    @Test
    void synchronizerPassesForMatchingPair() {
        String token = guard.generateToken();
        assertThat(guard.validateSynchronizer(token, token)).isTrue();
        assertThat(guard.validateSynchronizer(token, "wrong")).isFalse();
    }

    @Test
    void defaultHeaderAndCookieNames() {
        assertThat(guard.headerName()).isEqualTo("X-CSRF-Token");
        assertThat(guard.cookieName()).isEqualTo("CSRF-TOKEN");
    }

    @Test
    void buildRejectsShortTokenLength() {
        assertThatThrownBy(() -> CsrfGuard.builder().tokenLength(8).build())
            .isInstanceOf(IllegalStateException.class);
    }
}
