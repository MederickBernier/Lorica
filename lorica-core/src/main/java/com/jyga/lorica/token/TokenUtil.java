package com.jyga.lorica.token;

import com.jyga.lorica.encode.Encoders;
import com.jyga.lorica.secret.SecretsUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;

/**
 * Stateless signed-token issuer. Tokens are HMAC-signed (no encryption) and
 * self-describing: subject, issued-at, and expiry travel in the token and are
 * verified against the signing key and current time. Signature comparison is
 * constant-time. Do not put secrets in the subject — the payload is readable.
 */
public final class TokenUtil {

    private final byte[] signingKey;
    private final TokenAlgorithm algorithm;
    private final long ttlSeconds;

    private TokenUtil(Builder builder) {
        this.signingKey = builder.signingKey;
        this.algorithm = builder.algorithm;
        this.ttlSeconds = builder.ttlSeconds;
    }

    /** Issues a signed token for the subject, valid for the configured TTL. */
    public String generate(String subject) {
        if (subject == null) {
            throw new IllegalArgumentException("Subject must not be null");
        }
        long issuedAt = Instant.now().getEpochSecond();
        long expiresAt = issuedAt + ttlSeconds;
        String payload = encode(subject) + "." + encode(Long.toString(issuedAt))
            + "." + encode(Long.toString(expiresAt));
        String signature = Encoders.toBase64Url(sign(payload));
        return payload + "." + signature;
    }

    /** Verifies signature and expiry, returning the subject on success. */
    public TokenResult validate(String token) {
        if (token == null) {
            return TokenResult.fail("token.malformed", "Token must not be null");
        }
        String[] parts = token.split("\\.");
        if (parts.length != 4) {
            return TokenResult.fail("token.malformed", "Token must have 4 segments");
        }
        String payload = parts[0] + "." + parts[1] + "." + parts[2];
        byte[] expectedSig = sign(payload);
        byte[] presentedSig;
        String subject;
        long expiresAt;
        try {
            presentedSig = Encoders.fromBase64Url(parts[3]);
            subject = new String(Encoders.fromBase64Url(parts[0]), StandardCharsets.UTF_8);
            expiresAt = Long.parseLong(new String(Encoders.fromBase64Url(parts[2]), StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            return TokenResult.fail("token.malformed", "Token segments are not decodable");
        }
        if (!SecretsUtil.constantTimeEquals(expectedSig, presentedSig)) {
            return TokenResult.fail("token.signature", "Token signature does not match");
        }
        if (Instant.now().getEpochSecond() > expiresAt) {
            return TokenResult.fail("token.expired", "Token expired");
        }
        return TokenResult.ok(subject);
    }

    /** Cryptographically random bytes, e.g. for deriving a signing key. */
    public static byte[] generateSecureRandom(int byteLength) {
        return Encoders.secureRandomBytes(byteLength);
    }

    private static String encode(String value) {
        return Encoders.toBase64Url(value.getBytes(StandardCharsets.UTF_8));
    }

    private byte[] sign(String payload) {
        try {
            Mac mac = Mac.getInstance(algorithm.jcaName());
            mac.init(new SecretKeySpec(signingKey, algorithm.jcaName()));
            return mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign token", e);
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private byte[] signingKey;
        private TokenAlgorithm algorithm = TokenAlgorithm.HMAC_SHA256;
        private long ttlSeconds = 3600;

        public Builder signingKey(byte[] signingKey) {
            this.signingKey = signingKey;
            return this;
        }

        public Builder algorithm(TokenAlgorithm algorithm) {
            this.algorithm = algorithm;
            return this;
        }

        public Builder ttlSeconds(long ttlSeconds) {
            this.ttlSeconds = ttlSeconds;
            return this;
        }

        public TokenUtil build() {
            if (signingKey == null || signingKey.length == 0) {
                throw new IllegalStateException("Signing key must not be null or empty");
            }
            return new TokenUtil(this);
        }
    }
}
