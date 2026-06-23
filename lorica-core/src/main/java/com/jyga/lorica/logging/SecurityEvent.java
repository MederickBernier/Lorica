package com.jyga.lorica.logging;

import java.time.Instant;

public record SecurityEvent(Instant timestamp, Severity severity, String component, String message) {

    public static SecurityEvent of(Severity severity, String component, String message) {
        return new SecurityEvent(Instant.now(), severity, component, message);
    }
}
