package com.jyga.lorica.http;

/** Values for the {@code X-Frame-Options} header. */
public enum XFrameOption {
    DENY("DENY"),
    SAMEORIGIN("SAMEORIGIN");

    private final String headerValue;

    XFrameOption(String headerValue) {
        this.headerValue = headerValue;
    }

    public String headerValue() {
        return headerValue;
    }
}
