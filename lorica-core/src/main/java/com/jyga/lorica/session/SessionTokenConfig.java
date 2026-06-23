package com.jyga.lorica.session;

import com.jyga.lorica.encode.Encoders;
import com.jyga.lorica.secret.SecretsUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.time.Instant;

/**
 * Issues and validates {@link SessionToken}s against a {@link SessionStore}.
 * Token ids are random and HMAC-bound to the signing key, so an id minted under
 * a different key fails integrity verification before the store is even checked.
 * The store is the source of truth for active/invalidated state.
 */
public final class SessionTokenConfig {

    private static final String MAC_ALGORITHM = "HmacSHA256";

    private final long ttlSeconds;
    private final boolean rotateOnUse;
    private final byte[] signingKey;
    private final SessionStore store;

    private SessionTokenConfig(Builder builder) {
        this.ttlSeconds = builder.ttlSeconds;
        this.rotateOnUse = builder.rotateOnUse;
        this.signingKey = builder.signingKey;
        this.store = builder.store;
    }

    /** Issues a new active session token for the subject. */
    public SessionToken issue(String subject) {
        if (subject == null) {
            throw new IllegalArgumentException("Subject must not be null");
        }
        byte[] random = Encoders.secureRandomBytes(32);
        String tokenId = Encoders.toBase64Url(random) + "." + Encoders.toBase64Url(sign(random));
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plusSeconds(ttlSeconds);
        SessionToken token = new SessionToken(tokenId, subject, issuedAt, expiresAt);
        store.register(tokenId);
        return token;
    }

    /** True if the token id is key-bound, store-active, and not expired. */
    public boolean validate(SessionToken token) {
        if (token == null || token.tokenId() == null) {
            return false;
        }
        if (!hasValidSignature(token.tokenId())) {
            return false;
        }
        if (!store.isActive(token.tokenId())) {
            return false;
        }
        return token.expiresAt() != null && !Instant.now().isAfter(token.expiresAt());
    }

    /** Invalidates the old token and issues a fresh one for the same subject. */
    public SessionToken rotate(SessionToken token) {
        if (!validate(token)) {
            throw new IllegalArgumentException("Cannot rotate an invalid session token");
        }
        invalidate(token);
        return issue(token.subject());
    }

    /** Ends the session for the given token. */
    public void invalidate(SessionToken token) {
        if (token != null && token.tokenId() != null) {
            store.invalidate(token.tokenId());
        }
    }

    /** Advisory flag: when true, callers should rotate the token after each use. */
    public boolean rotateOnUse() {
        return rotateOnUse;
    }

    private boolean hasValidSignature(String tokenId) {
        String[] parts = tokenId.split("\\.");
        if (parts.length != 2) {
            return false;
        }
        try {
            byte[] random = Encoders.fromBase64Url(parts[0]);
            byte[] presented = Encoders.fromBase64Url(parts[1]);
            return SecretsUtil.constantTimeEquals(sign(random), presented);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private byte[] sign(byte[] data) {
        try {
            Mac mac = Mac.getInstance(MAC_ALGORITHM);
            mac.init(new SecretKeySpec(signingKey, MAC_ALGORITHM));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign session token id", e);
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private long ttlSeconds = 1800;
        private boolean rotateOnUse;
        private byte[] signingKey;
        private SessionStore store = new InMemorySessionStore();

        public Builder ttlSeconds(long ttlSeconds) {
            this.ttlSeconds = ttlSeconds;
            return this;
        }

        public Builder rotateOnUse(boolean rotateOnUse) {
            this.rotateOnUse = rotateOnUse;
            return this;
        }

        public Builder signingKey(byte[] signingKey) {
            this.signingKey = signingKey;
            return this;
        }

        public Builder store(SessionStore store) {
            this.store = store;
            return this;
        }

        public SessionTokenConfig build() {
            if (signingKey == null || signingKey.length == 0) {
                throw new IllegalStateException("Signing key must not be null or empty");
            }
            if (store == null) {
                throw new IllegalStateException("Store must not be null");
            }
            return new SessionTokenConfig(this);
        }
    }
}
