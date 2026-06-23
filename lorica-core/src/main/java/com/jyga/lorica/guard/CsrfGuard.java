package com.jyga.lorica.guard;

import com.jyga.lorica.encode.Encoders;
import com.jyga.lorica.secret.SecretsUtil;

/**
 * CSRF token generation and verification. Supports the two common stateless
 * patterns: double-submit cookie (cookie token compared to header token) and
 * synchronizer token (server-session token compared to submitted token).
 * All comparisons are constant-time.
 *
 * <p>CSRF is HTTP/browser-session specific — irrelevant for non-browser APIs
 * that do not rely on ambient cookie authentication.
 */
public final class CsrfGuard {

    private final int tokenLength;
    private final String headerName;
    private final String cookieName;

    private CsrfGuard(Builder builder) {
        this.tokenLength = builder.tokenLength;
        this.headerName = builder.headerName;
        this.cookieName = builder.cookieName;
    }

    /** A new cryptographically random token, URL-safe Base64 encoded. */
    public String generateToken() {
        return Encoders.toBase64Url(Encoders.secureRandomBytes(tokenLength));
    }

    /** Double-submit: cookie token must equal header token (both present). */
    public boolean validateDoubleSubmit(String cookieToken, String headerToken) {
        return bothPresentAndEqual(cookieToken, headerToken);
    }

    /** Synchronizer: server-session token must equal the submitted token. */
    public boolean validateSynchronizer(String sessionToken, String submittedToken) {
        return bothPresentAndEqual(sessionToken, submittedToken);
    }

    private static boolean bothPresentAndEqual(String a, String b) {
        if (a == null || b == null || a.isEmpty() || b.isEmpty()) {
            return false;
        }
        return SecretsUtil.constantTimeEquals(a, b);
    }

    public String headerName() {
        return headerName;
    }

    public String cookieName() {
        return cookieName;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private int tokenLength = 32;
        private String headerName = "X-CSRF-Token";
        private String cookieName = "CSRF-TOKEN";

        public Builder tokenLength(int tokenLength) {
            this.tokenLength = tokenLength;
            return this;
        }

        public Builder headerName(String headerName) {
            this.headerName = headerName;
            return this;
        }

        public Builder cookieName(String cookieName) {
            this.cookieName = cookieName;
            return this;
        }

        public CsrfGuard build() {
            if (tokenLength < 16) {
                throw new IllegalStateException("Token length must be at least 16 bytes");
            }
            return new CsrfGuard(this);
        }
    }
}
