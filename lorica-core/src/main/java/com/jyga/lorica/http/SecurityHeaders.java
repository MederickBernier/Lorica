package com.jyga.lorica.http;

import java.util.Map;
import java.util.TreeMap;

/**
 * Assembles a set of HTTP security response headers from a fluent config.
 * Only the headers that were configured appear in {@link #asMap()}.
 */
public final class SecurityHeaders {

    private final Long hstsMaxAgeSeconds;
    private final boolean hstsIncludeSubDomains;
    private final CspPolicy csp;
    private final XFrameOption xFrameOption;
    private final ReferrerPolicy referrerPolicy;
    private final boolean noSniff;
    private final Boolean xssProtection;
    private final PermissionsPolicy permissionsPolicy;

    private SecurityHeaders(Builder builder) {
        this.hstsMaxAgeSeconds = builder.hstsMaxAgeSeconds;
        this.hstsIncludeSubDomains = builder.hstsIncludeSubDomains;
        this.csp = builder.csp;
        this.xFrameOption = builder.xFrameOption;
        this.referrerPolicy = builder.referrerPolicy;
        this.noSniff = builder.noSniff;
        this.xssProtection = builder.xssProtection;
        this.permissionsPolicy = builder.permissionsPolicy;
    }

    /** Maximum hardening: long HSTS, restrictive CSP, frame deny, no-referrer. */
    public static SecurityHeaders strict() {
        return builder()
            .hsts(365, true)
            .csp(CspPolicy.builder().defaultSrc("'self'").build())
            .xFrameOptions(XFrameOption.DENY)
            .referrerPolicy(ReferrerPolicy.NO_REFERRER)
            .noSniff(true)
            .permissionsPolicy(PermissionsPolicy.builder()
                .deny("geolocation").deny("camera").deny("microphone").build())
            .build();
    }

    /** Sensible defaults for most apps without breaking same-origin framing/navigation. */
    public static SecurityHeaders recommended() {
        return builder()
            .hsts(180, true)
            .xFrameOptions(XFrameOption.SAMEORIGIN)
            .referrerPolicy(ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN)
            .noSniff(true)
            .build();
    }

    public Map<String, String> asMap() {
        Map<String, String> headers = new TreeMap<>();
        if (hstsMaxAgeSeconds != null) {
            String value = "max-age=" + hstsMaxAgeSeconds;
            if (hstsIncludeSubDomains) value += "; includeSubDomains";
            headers.put("Strict-Transport-Security", value);
        }
        if (csp != null) {
            headers.put("Content-Security-Policy", csp.toHeaderValue());
        }
        if (xFrameOption != null) {
            headers.put("X-Frame-Options", xFrameOption.headerValue());
        }
        if (referrerPolicy != null) {
            headers.put("Referrer-Policy", referrerPolicy.headerValue());
        }
        if (noSniff) {
            headers.put("X-Content-Type-Options", "nosniff");
        }
        if (xssProtection != null) {
            headers.put("X-XSS-Protection", xssProtection ? "1; mode=block" : "0");
        }
        if (permissionsPolicy != null) {
            headers.put("Permissions-Policy", permissionsPolicy.toHeaderValue());
        }
        return headers;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private Long hstsMaxAgeSeconds;
        private boolean hstsIncludeSubDomains;
        private CspPolicy csp;
        private XFrameOption xFrameOption;
        private ReferrerPolicy referrerPolicy;
        private boolean noSniff;
        private Boolean xssProtection;
        private PermissionsPolicy permissionsPolicy;

        public Builder hsts(long days, boolean includeSubDomains) {
            this.hstsMaxAgeSeconds = days * 86400L;
            this.hstsIncludeSubDomains = includeSubDomains;
            return this;
        }

        public Builder csp(CspPolicy csp) {
            this.csp = csp;
            return this;
        }

        public Builder xFrameOptions(XFrameOption xFrameOption) {
            this.xFrameOption = xFrameOption;
            return this;
        }

        public Builder referrerPolicy(ReferrerPolicy referrerPolicy) {
            this.referrerPolicy = referrerPolicy;
            return this;
        }

        public Builder noSniff(boolean noSniff) {
            this.noSniff = noSniff;
            return this;
        }

        /** Legacy {@code X-XSS-Protection}. Off (unset) by default; modern browsers ignore it. */
        public Builder xssProtection(boolean enabled) {
            this.xssProtection = enabled;
            return this;
        }

        public Builder permissionsPolicy(PermissionsPolicy permissionsPolicy) {
            this.permissionsPolicy = permissionsPolicy;
            return this;
        }

        public SecurityHeaders build() {
            return new SecurityHeaders(this);
        }
    }
}
