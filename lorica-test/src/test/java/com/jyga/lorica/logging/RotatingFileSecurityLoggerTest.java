package com.jyga.lorica.logging;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RotatingFileSecurityLoggerTest {

    private static SecurityEvent event(String day, String message) {
        return new SecurityEvent(Instant.parse(day + "T10:00:00Z"), Severity.WARN, "Test", message);
    }

    @Test
    void sizeRotationCreatesNumberedArchive(@TempDir Path dir) throws IOException {
        Path log = dir.resolve("security.log");
        try (RotatingFileSecurityLogger logger =
                 RotatingFileSecurityLogger.builder().path(log).maxBytes(80).build()) {
            for (int i = 0; i < 6; i++) {
                logger.log(event("2026-06-23", "message-" + i));
            }
        }
        assertThat(Files.exists(dir.resolve("security.log.1"))).isTrue();
        assertThat(Files.exists(log)).isTrue();
        // Active file holds only the most recent (post-rotation) lines.
        assertThat(Files.readAllLines(log)).isNotEmpty();
    }

    @Test
    void dailyRotationOnDateChange(@TempDir Path dir) throws IOException {
        Path log = dir.resolve("security.log");
        try (RotatingFileSecurityLogger logger =
                 RotatingFileSecurityLogger.builder().path(log).rotateDaily(true).build()) {
            logger.log(event("2026-06-22", "day-one"));
            logger.log(event("2026-06-23", "day-two"));
        }
        Path archive = dir.resolve("security.log.2026-06-22");
        assertThat(Files.exists(archive)).isTrue();
        assertThat(Files.readAllLines(archive)).anyMatch(l -> l.contains("day-one"));
        assertThat(Files.readAllLines(log)).anyMatch(l -> l.contains("day-two"));
    }

    @Test
    void noRotationWhenDayAndSizeStable(@TempDir Path dir) throws IOException {
        Path log = dir.resolve("security.log");
        try (RotatingFileSecurityLogger logger =
                 RotatingFileSecurityLogger.builder().path(log).rotateDaily(true).build()) {
            logger.log(event("2026-06-23", "a"));
            logger.log(event("2026-06-23", "b"));
        }
        assertThat(Files.readAllLines(log)).hasSize(2);
        assertThat(Files.list(dir).count()).isEqualTo(1);
    }

    @Test
    void buildRejectsNoRotationStrategy(@TempDir Path dir) {
        assertThatThrownBy(() -> RotatingFileSecurityLogger.builder().path(dir.resolve("x.log")).build())
            .isInstanceOf(IllegalStateException.class);
    }
}
