package com.jyga.lorica.guard;

import com.jyga.lorica.core.ValidationResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PathGuardTest {

    @TempDir
    Path tempDir;

    @Test
    void validRelativePathPasses(@TempDir Path jail) {
        PathGuard guard = PathGuard.builder().jailRoot(jail).build();
        ValidationResult result = guard.validate("subdir/file.txt");
        assertThat(result.valid()).isTrue();
    }

    @Test
    void traversalUpRejectsPath(@TempDir Path jail) {
        PathGuard guard = PathGuard.builder().jailRoot(jail).build();
        ValidationResult result = guard.validate("../../etc/passwd");
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("path.traversal");
    }

    @Test
    void absolutePathOutsideJailRejected(@TempDir Path jail) {
        PathGuard guard = PathGuard.builder().jailRoot(jail).build();
        ValidationResult result = guard.validate("/etc/passwd");
        assertThat(result.valid()).isFalse();
    }

    @Test
    void nullByteRejectedWhenEnabled(@TempDir Path jail) {
        PathGuard guard = PathGuard.builder().jailRoot(jail).rejectNullBytes(true).build();
        ValidationResult result = guard.validate("file\0.txt");
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("path.null_byte");
    }

    @Test
    void nullByteAllowedWhenDisabled(@TempDir Path jail) {
        // null byte not enabled — traversal check still runs, but no null_byte violation
        PathGuard guard = PathGuard.builder().jailRoot(jail).rejectNullBytes(false).build();
        ValidationResult result = guard.validate("file\0.txt");
        // Path normalizer on most OS treats \0 as part of the filename, not traversal
        assertThat(result.violations()).noneMatch(v -> v.rule().equals("path.null_byte"));
    }

    @Test
    void nullInputReturnsNullViolation(@TempDir Path jail) {
        PathGuard guard = PathGuard.builder().jailRoot(jail).build();
        ValidationResult result = guard.validate(null);
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("path.null");
    }

    @Test
    void sanitizeThrowsOnTraversal(@TempDir Path jail) {
        PathGuard guard = PathGuard.builder().jailRoot(jail).build();
        assertThatThrownBy(() -> guard.sanitize("../../etc/passwd"))
            .isInstanceOf(SecurityException.class)
            .hasMessageContaining("Path rejected");
    }

    @Test
    void strictPresetRejectsNullBytes() {
        PathGuard guard = PathGuard.strict();
        ValidationResult result = guard.validate("file\0.txt");
        assertThat(result.violations()).anyMatch(v -> v.rule().equals("path.null_byte"));
    }
}
