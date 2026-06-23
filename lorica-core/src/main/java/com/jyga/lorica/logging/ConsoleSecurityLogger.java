package com.jyga.lorica.logging;

public class ConsoleSecurityLogger implements SecurityLogger {
    @Override
    public void log(SecurityEvent event) {
        System.out.println(
            event.timestamp() + " [" + event.severity() + "] " +
            event.component() + " - " + event.message()
        );
    }
}
