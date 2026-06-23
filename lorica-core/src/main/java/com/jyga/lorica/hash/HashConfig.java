package com.jyga.lorica.hash;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.BCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;

import com.jyga.lorica.secret.SecretsUtil;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Password hashing with Argon2id (preferred) or BCrypt fallback.
 * Accepts char[] only — callers must zero the array after use to prevent
 * plaintext living in the string pool. No hash(String) method is provided.
 */
public final class HashConfig {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    // Argon2id output length (bytes)
    private static final int HASH_LENGTH = 32;

    private final HashAlgorithm algorithm;
    private final int memoryCost;
    private final int parallelism;
    private final int iterations;
    private final int saltLength;

    private HashConfig(Builder builder) {
        this.algorithm = builder.algorithm;
        this.memoryCost = builder.memoryCost;
        this.parallelism = builder.parallelism;
        this.iterations = builder.iterations;
        this.saltLength = builder.saltLength;
    }

    /**
     * Hashes a password. Returns an encoded string containing algorithm params + salt + hash.
     * The char[] is not zeroed by this method — callers are responsible for zeroing.
     */
    public String hash(char[] password) {
        if (password == null) throw new IllegalArgumentException("Password must not be null");
        byte[] salt = generateSalt();
        switch (algorithm) {
            case ARGON2ID:
                return hashArgon2id(password, salt);
            case BCRYPT:
                return hashBcrypt(password, salt);
            default:
                throw new IllegalStateException("Unknown algorithm: " + algorithm);
        }
    }

    /**
     * Verifies a password against a previously produced hash string.
     * Uses constant-time comparison to prevent timing attacks.
     */
    public boolean verify(char[] password, String hash) {
        if (password == null || hash == null) return false;
        try {
            if (hash.startsWith("$argon2id$")) {
                return verifyArgon2id(password, hash);
            } else if (hash.startsWith("$bcrypt$")) {
                return verifyBcrypt(password, hash);
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    /** Recommended preset: Argon2id with OWASP-aligned parameters. */
    public static HashConfig recommended() {
        return builder()
            .algorithm(HashAlgorithm.ARGON2ID)
            .memoryCost(65536)
            .parallelism(2)
            .iterations(3)
            .saltLength(16)
            .build();
    }

    private String hashArgon2id(char[] password, byte[] salt) {
        byte[] passwordBytes = charArrayToBytes(password);
        try {
            Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withSalt(salt)
                .withMemoryAsKB(memoryCost)
                .withParallelism(parallelism)
                .withIterations(iterations)
                .build();

            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(params);

            byte[] hashBytes = new byte[HASH_LENGTH];
            generator.generateBytes(passwordBytes, hashBytes);

            String encoded = "$argon2id$v=19$m=" + memoryCost + ",t=" + iterations +
                ",p=" + parallelism + "$" +
                Base64.getEncoder().encodeToString(salt) + "$" +
                Base64.getEncoder().encodeToString(hashBytes);

            Arrays.fill(hashBytes, (byte) 0);
            return encoded;
        } finally {
            Arrays.fill(passwordBytes, (byte) 0);
        }
    }

    private boolean verifyArgon2id(char[] password, String hash) {
        String[] parts = hash.split("\\$");
        // format: $argon2id$v=19$m=X,t=Y,p=Z$salt$hash
        // parts[0]="" parts[1]="argon2id" parts[2]="v=19" parts[3]="m=...,t=...,p=..." parts[4]=salt parts[5]=hashB64
        if (parts.length < 6) return false;

        String[] costParams = parts[3].split(",");
        int m = Integer.parseInt(costParams[0].split("=")[1]);
        int t = Integer.parseInt(costParams[1].split("=")[1]);
        int p = Integer.parseInt(costParams[2].split("=")[1]);
        byte[] salt = Base64.getDecoder().decode(parts[4]);
        byte[] expected = Base64.getDecoder().decode(parts[5]);

        byte[] passwordBytes = charArrayToBytes(password);
        try {
            Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withSalt(salt)
                .withMemoryAsKB(m)
                .withParallelism(p)
                .withIterations(t)
                .build();

            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(params);

            byte[] actual = new byte[expected.length];
            generator.generateBytes(passwordBytes, actual);

            boolean match = SecretsUtil.constantTimeEquals(expected, actual);
            Arrays.fill(actual, (byte) 0);
            return match;
        } finally {
            Arrays.fill(passwordBytes, (byte) 0);
        }
    }

    private String hashBcrypt(char[] password, byte[] salt) {
        // BCrypt expects a 16-byte salt
        byte[] salt16 = Arrays.copyOf(salt, 16);
        byte[] passwordBytes = charArrayToBytes(password);
        try {
            byte[] hashBytes = BCrypt.generate(passwordBytes, salt16, iterations);
            return "$bcrypt$c=" + iterations + "$" +
                Base64.getEncoder().encodeToString(salt16) + "$" +
                Base64.getEncoder().encodeToString(hashBytes);
        } finally {
            Arrays.fill(passwordBytes, (byte) 0);
        }
    }

    private boolean verifyBcrypt(char[] password, String hash) {
        String[] parts = hash.split("\\$");
        if (parts.length < 5) return false;
        int cost = Integer.parseInt(parts[2].split("=")[1]);
        byte[] salt = Base64.getDecoder().decode(parts[3]);
        byte[] expected = Base64.getDecoder().decode(parts[4]);
        byte[] passwordBytes = charArrayToBytes(password);
        try {
            byte[] actual = BCrypt.generate(passwordBytes, salt, cost);
            return SecretsUtil.constantTimeEquals(expected, actual);
        } finally {
            Arrays.fill(passwordBytes, (byte) 0);
        }
    }

    private byte[] generateSalt() {
        byte[] salt = new byte[saltLength];
        SECURE_RANDOM.nextBytes(salt);
        return salt;
    }

    private static byte[] charArrayToBytes(char[] chars) {
        byte[] bytes = new byte[chars.length];
        for (int i = 0; i < chars.length; i++) {
            bytes[i] = (byte) chars[i];
        }
        return bytes;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private HashAlgorithm algorithm = HashAlgorithm.ARGON2ID;
        private int memoryCost = 65536;
        private int parallelism = 2;
        private int iterations = 3;
        private int saltLength = 16;

        public Builder algorithm(HashAlgorithm algorithm) {
            this.algorithm = algorithm;
            return this;
        }

        public Builder memoryCost(int memoryCost) {
            this.memoryCost = memoryCost;
            return this;
        }

        public Builder parallelism(int parallelism) {
            this.parallelism = parallelism;
            return this;
        }

        public Builder iterations(int iterations) {
            this.iterations = iterations;
            return this;
        }

        public Builder saltLength(int saltLength) {
            this.saltLength = saltLength;
            return this;
        }

        public HashConfig build() {
            return new HashConfig(this);
        }
    }
}
