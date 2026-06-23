package com.jyga.lorica.http;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Permissions-Policy builder. Each feature maps to an allowlist; an empty
 * allowlist ({@code feature=()}) disables the feature entirely.
 */
public final class PermissionsPolicy {

    private final Map<String, String> features;

    private PermissionsPolicy(Builder builder) {
        this.features = builder.features;
    }

    /** Assembles the header value, e.g. {@code geolocation=(), camera=(self)}. */
    public String toHeaderValue() {
        return features.entrySet().stream()
            .map(e -> e.getKey() + "=" + e.getValue())
            .collect(Collectors.joining(", "));
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final Map<String, String> features = new LinkedHashMap<>();

        /** Allows the feature for the given allowlist (e.g. {@code "self"}, {@code "https://x.test"}). */
        public Builder allow(String feature, String... allowlist) {
            String list = Arrays.stream(allowlist)
                .map(a -> a.equals("self") || a.equals("*") ? a : "\"" + a + "\"")
                .collect(Collectors.joining(" "));
            features.put(feature, "(" + list + ")");
            return this;
        }

        /** Disables the feature for all origins. */
        public Builder deny(String feature) {
            features.put(feature, "()");
            return this;
        }

        public PermissionsPolicy build() {
            return new PermissionsPolicy(this);
        }
    }
}
