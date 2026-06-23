package com.jyga.lorica.encode;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * Byte/string codec helpers used across Lorica: URL-safe Base64, hex, secure
 * random bytes, and filename sanitization. Stateless; all methods are static.
 */
public final class Encoders {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private Encoders() {
    }

    /** URL-safe Base64 without padding. */
    public static String toBase64Url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    /** Decodes URL-safe Base64 (with or without padding). */
    public static byte[] fromBase64Url(String text) {
        return Base64.getUrlDecoder().decode(text);
    }

    /** Lower-case hex encoding. */
    public static String toHex(byte[] data) {
        char[] out = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            int v = data[i] & 0xFF;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(out);
    }

    /** Decodes hex (case-insensitive). Rejects odd-length or non-hex input. */
    public static byte[] fromHex(String text) {
        if (text.length() % 2 != 0) {
            throw new IllegalArgumentException("Hex string must have even length");
        }
        byte[] out = new byte[text.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(text.charAt(i * 2), 16);
            int lo = Character.digit(text.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    /**
     * Reduces an arbitrary string to a safe filename: keeps {@code [A-Za-z0-9._-]},
     * replaces every other run with a single underscore, and rejects results that
     * would resolve to an empty name or to {@code .}/{@code ..}.
     */
    public static String toSafeFilename(String input) {
        if (input == null) {
            throw new IllegalArgumentException("Input must not be null");
        }
        String cleaned = input.replaceAll("[^A-Za-z0-9._-]+", "_");
        cleaned = cleaned.replaceAll("^_+|_+$", "");
        if (cleaned.isEmpty() || cleaned.equals(".") || cleaned.equals("..")) {
            throw new IllegalArgumentException("Input does not yield a safe filename: " + input);
        }
        return cleaned;
    }

    /** Returns {@code length} cryptographically random bytes. */
    public static byte[] secureRandomBytes(int length) {
        byte[] out = new byte[length];
        SECURE_RANDOM.nextBytes(out);
        return out;
    }
}
