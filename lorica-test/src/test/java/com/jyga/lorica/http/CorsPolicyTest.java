package com.jyga.lorica.http;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CorsPolicyTest {

    @Test
    void exactOriginMatching() {
        CorsPolicy policy = CorsPolicy.builder().allowOrigins("https://app.example.com").build();
        assertThat(policy.isOriginAllowed("https://app.example.com")).isTrue();
        assertThat(policy.isOriginAllowed("https://evil.example.com")).isFalse();
        assertThat(policy.isOriginAllowed(null)).isFalse();
    }

    @Test
    void wildcardAllowsAnyOrigin() {
        CorsPolicy policy = CorsPolicy.builder().allowOrigins("*").build();
        assertThat(policy.isOriginAllowed("https://anything.test")).isTrue();
        assertThat(policy.buildResponseHeaders("https://anything.test"))
            .containsEntry("Access-Control-Allow-Origin", "*");
    }

    @Test
    void disallowedOriginYieldsEmptyHeaders() {
        CorsPolicy policy = CorsPolicy.builder().allowOrigins("https://app.example.com").build();
        assertThat(policy.buildResponseHeaders("https://evil.example.com")).isEmpty();
        assertThat(policy.buildPreflightHeaders("https://evil.example.com")).isEmpty();
    }

    @Test
    void responseHeadersEchoOriginWithCredentials() {
        CorsPolicy policy = CorsPolicy.builder()
            .allowOrigins("https://app.example.com")
            .allowCredentials(true)
            .exposeHeaders("X-Total-Count")
            .build();
        Map<String, String> headers = policy.buildResponseHeaders("https://app.example.com");
        assertThat(headers).containsEntry("Access-Control-Allow-Origin", "https://app.example.com");
        assertThat(headers).containsEntry("Access-Control-Allow-Credentials", "true");
        assertThat(headers).containsEntry("Access-Control-Expose-Headers", "X-Total-Count");
        assertThat(headers).containsEntry("Vary", "Origin");
    }

    @Test
    void preflightHeadersIncludeMethodsAndMaxAge() {
        CorsPolicy policy = CorsPolicy.builder()
            .allowOrigins("https://app.example.com")
            .allowMethods("GET", "PUT", "DELETE")
            .allowHeaders("Authorization", "Content-Type")
            .maxAgeSeconds(600)
            .build();
        Map<String, String> headers = policy.buildPreflightHeaders("https://app.example.com");
        assertThat(headers).containsEntry("Access-Control-Allow-Methods", "GET, PUT, DELETE");
        assertThat(headers).containsEntry("Access-Control-Allow-Headers", "Authorization, Content-Type");
        assertThat(headers).containsEntry("Access-Control-Max-Age", "600");
    }

    @Test
    void strictDeniesEverything() {
        assertThat(CorsPolicy.strict().isOriginAllowed("https://app.example.com")).isFalse();
    }

    @Test
    void credentialsWithWildcardRejected() {
        assertThatThrownBy(() -> CorsPolicy.builder().allowOrigins("*").allowCredentials(true).build())
            .isInstanceOf(IllegalStateException.class);
    }
}
