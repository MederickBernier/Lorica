package com.jyga.lorica.http;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityHeadersTest {

    @Test
    void onlyConfiguredHeadersAppear() {
        Map<String, String> headers = SecurityHeaders.builder().noSniff(true).build().asMap();
        assertThat(headers).containsOnlyKeys("X-Content-Type-Options");
        assertThat(headers).containsEntry("X-Content-Type-Options", "nosniff");
    }

    @Test
    void hstsAssembledWithSubDomains() {
        Map<String, String> headers = SecurityHeaders.builder().hsts(365, true).build().asMap();
        assertThat(headers).containsEntry("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    }

    @Test
    void xssProtectionUnsetByDefault() {
        assertThat(SecurityHeaders.builder().build().asMap()).doesNotContainKey("X-XSS-Protection");
        assertThat(SecurityHeaders.builder().xssProtection(false).build().asMap())
            .containsEntry("X-XSS-Protection", "0");
    }

    @Test
    void cspStringAssembledWithNonceAndMixedContent() {
        CspPolicy csp = CspPolicy.builder()
            .defaultSrc("'self'")
            .scriptSrc("'self'")
            .nonce("abc123")
            .blockMixedContent()
            .build();
        assertThat(csp.toHeaderValue())
            .isEqualTo("default-src 'self'; script-src 'self' 'nonce-abc123'; block-all-mixed-content");
    }

    @Test
    void permissionsPolicyAssembled() {
        PermissionsPolicy pp = PermissionsPolicy.builder()
            .deny("geolocation")
            .allow("camera", "self")
            .build();
        assertThat(pp.toHeaderValue()).isEqualTo("geolocation=(), camera=(self)");
    }

    @Test
    void strictPresetHasHardenedValues() {
        Map<String, String> headers = SecurityHeaders.strict().asMap();
        assertThat(headers).containsEntry("X-Frame-Options", "DENY");
        assertThat(headers).containsEntry("Referrer-Policy", "no-referrer");
        assertThat(headers).containsEntry("Content-Security-Policy", "default-src 'self'");
        assertThat(headers).containsKey("Strict-Transport-Security");
        assertThat(headers).containsKey("Permissions-Policy");
    }

    @Test
    void recommendedPresetIsLessRestrictive() {
        Map<String, String> headers = SecurityHeaders.recommended().asMap();
        assertThat(headers).containsEntry("X-Frame-Options", "SAMEORIGIN");
        assertThat(headers).containsEntry("Referrer-Policy", "strict-origin-when-cross-origin");
    }
}
