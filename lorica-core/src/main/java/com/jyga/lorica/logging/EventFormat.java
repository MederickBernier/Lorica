package com.jyga.lorica.logging;

/** Shared one-line rendering of a {@link SecurityEvent}, used by all loggers. */
final class EventFormat {

    private EventFormat() {
    }

    static String format(SecurityEvent event) {
        return event.timestamp() + " [" + event.severity() + "] "
            + event.component() + " - " + event.message();
    }
}
