package com.jyga.lorica.token;

/** HMAC algorithm used to sign and verify tokens. */
public enum TokenAlgorithm {
    HMAC_SHA256("HmacSHA256"),
    HMAC_SHA512("HmacSHA512");

    private final String jcaName;

    TokenAlgorithm(String jcaName) {
        this.jcaName = jcaName;
    }

    /** The JCA {@code Mac} algorithm name. */
    public String jcaName() {
        return jcaName;
    }
}
