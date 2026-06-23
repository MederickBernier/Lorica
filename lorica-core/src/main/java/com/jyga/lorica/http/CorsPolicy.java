package com.jyga.lorica.http;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Cross-Origin Resource Sharing policy. Origins are matched against an explicit
 * allowlist (no pattern matching); {@code "*"} may be listed to allow any origin
 * but is never combined with credentials. Header builders return the headers to
 * apply to a response; an empty map means the origin is not allowed.
 */
public final class CorsPolicy {

    private final Set<String> allowOrigins;
    private final List<String> allowMethods;
    private final List<String> allowHeaders;
    private final List<String> exposeHeaders;
    private final long maxAgeSeconds;
    private final boolean allowCredentials;

    private CorsPolicy(Builder builder) {
        this.allowOrigins = builder.allowOrigins;
        this.allowMethods = builder.allowMethods;
        this.allowHeaders = builder.allowHeaders;
        this.exposeHeaders = builder.exposeHeaders;
        this.maxAgeSeconds = builder.maxAgeSeconds;
        this.allowCredentials = builder.allowCredentials;
    }

    /** Deny-by-default: empty allowlist, no credentials. Callers add origins explicitly. */
    public static CorsPolicy strict() {
        return builder().build();
    }

    public boolean isOriginAllowed(String origin) {
        if (origin == null) return false;
        return allowOrigins.contains(origin) || allowOrigins.contains("*");
    }

    /** Headers for an actual (non-preflight) response. Empty if the origin is not allowed. */
    public Map<String, String> buildResponseHeaders(String requestOrigin) {
        Map<String, String> headers = new TreeMap<>();
        if (!isOriginAllowed(requestOrigin)) {
            return headers;
        }
        headers.put("Access-Control-Allow-Origin", originHeaderValue(requestOrigin));
        headers.put("Vary", "Origin");
        if (allowCredentials) {
            headers.put("Access-Control-Allow-Credentials", "true");
        }
        if (!exposeHeaders.isEmpty()) {
            headers.put("Access-Control-Expose-Headers", String.join(", ", exposeHeaders));
        }
        return headers;
    }

    /** Headers for a preflight (OPTIONS) response. Empty if the origin is not allowed. */
    public Map<String, String> buildPreflightHeaders(String requestOrigin) {
        Map<String, String> headers = buildResponseHeaders(requestOrigin);
        if (headers.isEmpty()) {
            return headers;
        }
        headers.put("Access-Control-Allow-Methods", String.join(", ", allowMethods));
        if (!allowHeaders.isEmpty()) {
            headers.put("Access-Control-Allow-Headers", String.join(", ", allowHeaders));
        }
        if (maxAgeSeconds > 0) {
            headers.put("Access-Control-Max-Age", Long.toString(maxAgeSeconds));
        }
        return headers;
    }

    private String originHeaderValue(String requestOrigin) {
        // Wildcard is only safe without credentials; otherwise echo the exact origin.
        if (allowOrigins.contains("*") && !allowCredentials && !allowOrigins.contains(requestOrigin)) {
            return "*";
        }
        return requestOrigin;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final Set<String> allowOrigins = new LinkedHashSet<>();
        private List<String> allowMethods = Arrays.asList("GET", "POST");
        private List<String> allowHeaders = List.of();
        private List<String> exposeHeaders = List.of();
        private long maxAgeSeconds = 0;
        private boolean allowCredentials = false;

        public Builder allowOrigins(String... origins) {
            this.allowOrigins.addAll(Arrays.asList(origins));
            return this;
        }

        public Builder allowMethods(String... methods) {
            this.allowMethods = Arrays.asList(methods);
            return this;
        }

        public Builder allowHeaders(String... headers) {
            this.allowHeaders = Arrays.asList(headers);
            return this;
        }

        public Builder exposeHeaders(String... headers) {
            this.exposeHeaders = Arrays.asList(headers);
            return this;
        }

        public Builder maxAgeSeconds(long maxAgeSeconds) {
            this.maxAgeSeconds = maxAgeSeconds;
            return this;
        }

        public Builder allowCredentials(boolean allowCredentials) {
            this.allowCredentials = allowCredentials;
            return this;
        }

        public CorsPolicy build() {
            if (allowCredentials && allowOrigins.contains("*")) {
                throw new IllegalStateException("Credentials cannot be combined with wildcard origin");
            }
            return new CorsPolicy(this);
        }
    }
}
