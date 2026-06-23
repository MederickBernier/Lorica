package com.jyga.lorica.secret;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Utilities for handling secrets: memory zeroing and constant-time comparison.
 * Constant-time comparison avoids leaking, via timing, how many leading bytes
 * of two values match — required when comparing MACs, tokens, or password hashes.
 */
public final class SecretsUtil {

    private SecretsUtil() {
    }

    /** Overwrites the array with zeroes. Null-safe no-op. */
    public static void zero(char[] a) {
        if (a != null) Arrays.fill(a, '\0');
    }

    /** Overwrites the array with zeroes. Null-safe no-op. */
    public static void zero(byte[] a) {
        if (a != null) Arrays.fill(a, (byte) 0);
    }

    /**
     * Constant-time equality for byte arrays. Two null arrays are equal; a null
     * and a non-null are not. When both are non-null the running time depends on
     * length but not on content.
     */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == b) return true;
        if (a == null || b == null) return false;
        if (a.length != b.length) return false;
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff == 0;
    }

    /**
     * Constant-time equality for strings, compared as UTF-8 bytes. Two null
     * strings are equal; a null and a non-null are not.
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return a == b;
        return constantTimeEquals(a.getBytes(StandardCharsets.UTF_8),
            b.getBytes(StandardCharsets.UTF_8));
    }
}
