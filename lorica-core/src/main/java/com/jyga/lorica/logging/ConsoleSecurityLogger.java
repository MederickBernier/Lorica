package com.jyga.lorica.logging;

public class ConsoleSecurityLogger implements SecurityLogger {
    @Override
    public void log(SecurityEvent event) {
        System.out.println(EventFormat.format(event));
    }
}
