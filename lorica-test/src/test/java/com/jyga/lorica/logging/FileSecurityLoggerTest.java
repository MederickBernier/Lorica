package com.jyga.lorica.logging;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FileSecurityLoggerTest {

    private static SecurityEvent event(String message) {
        return new SecurityEvent(Instant.parse("2026-06-23T10:00:00Z"), Severity.WARN, "Test", message);
    }

    @Test
    void writesOneLinePerEvent(@TempDir Path dir) throws IOException {
        Path log = dir.resolve("security.log");
        try (FileSecurityLogger logger = FileSecurityLogger.builder().path(log).build()) {
            logger.log(event("first"));
            logger.log(event("second"));
        }
        List<String> lines = Files.readAllLines(log);
        assertThat(lines).hasSize(2);
        assertThat(lines.get(0)).contains("[WARN]", "Test", "first");
        assertThat(lines.get(1)).contains("second");
    }

    @Test
    void appendModePreservesExistingContent(@TempDir Path dir) throws IOException {
        Path log = dir.resolve("security.log");
        try (FileSecurityLogger first = FileSecurityLogger.builder().path(log).build()) {
            first.log(event("one"));
        }
        try (FileSecurityLogger second = FileSecurityLogger.builder().path(log).append(true).build()) {
            second.log(event("two"));
        }
        assertThat(Files.readAllLines(log)).hasSize(2);
    }

    @Test
    void truncateModeReplacesContent(@TempDir Path dir) throws IOException {
        Path log = dir.resolve("security.log");
        try (FileSecurityLogger first = FileSecurityLogger.builder().path(log).build()) {
            first.log(event("one"));
        }
        try (FileSecurityLogger second = FileSecurityLogger.builder().path(log).append(false).build()) {
            second.log(event("two"));
        }
        List<String> lines = Files.readAllLines(log);
        assertThat(lines).hasSize(1);
        assertThat(lines.get(0)).contains("two");
    }

    @Test
    void createsParentDirectories(@TempDir Path dir) {
        Path log = dir.resolve("nested/deep/security.log");
        try (FileSecurityLogger logger = FileSecurityLogger.builder().path(log).build()) {
            logger.log(event("x"));
        }
        assertThat(Files.exists(log)).isTrue();
    }

    @Test
    void buildRejectsNullPath() {
        assertThatThrownBy(() -> FileSecurityLogger.builder().build())
            .isInstanceOf(IllegalStateException.class);
    }
}
