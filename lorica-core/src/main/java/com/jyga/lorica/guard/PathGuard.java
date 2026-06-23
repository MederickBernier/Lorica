package com.jyga.lorica.guard;

import com.jyga.lorica.core.Sanitizer;
import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Validator;
import com.jyga.lorica.core.Violation;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/**
 * Path traversal prevention. Always configure jailRoot in production;
 * strict() defaults to CWD which may not be appropriate for all deployments.
 */
public final class PathGuard implements Sanitizer, Validator {

    private final Path jailRoot;
    private final boolean rejectNullBytes;

    private PathGuard(Builder builder) {
        this.jailRoot = builder.jailRoot;
        this.rejectNullBytes = builder.rejectNullBytes;
    }

    /** Returns the canonical safe path string, or throws if path escapes jail. */
    @Override
    public String sanitize(String input) {
        ValidationResult result = validate(input);
        if (!result.valid()) {
            throw new SecurityException("Path rejected: " + result.violations().get(0).message());
        }
        try {
            return jailRoot.resolve(input).toRealPath().toString();
        } catch (IOException e) {
            // File doesn't exist yet — normalize instead of resolving real path
            return jailRoot.resolve(input).normalize().toString();
        }
    }

    @Override
    public ValidationResult validate(String input) {
        List<Violation> violations = new ArrayList<>();

        if (input == null) {
            return ValidationResult.fail(new Violation("path.null", "Path must not be null"));
        }

        boolean hasNullByte = input.indexOf('\0') >= 0;
        if (hasNullByte) {
            if (rejectNullBytes) {
                violations.add(new Violation("path.null_byte", "Path contains null byte"));
            }
            // Cannot resolve path with null byte — strip it for containment check
            input = input.replace("\0", "");
        }

        // Normalize and check jail containment
        Path normalized = jailRoot.resolve(input).normalize();
        if (!normalized.startsWith(jailRoot.normalize())) {
            violations.add(new Violation("path.traversal",
                "Path escapes jail root: " + jailRoot));
        }

        return violations.isEmpty() ? ValidationResult.ok() : ValidationResult.fail(violations);
    }

    /** Strict preset: rejects null bytes, jail root = current working directory. */
    public static PathGuard strict() {
        return builder()
            .jailRoot(Paths.get("").toAbsolutePath())
            .rejectNullBytes(true)
            .build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private Path jailRoot = Paths.get("").toAbsolutePath();
        private boolean rejectNullBytes = false;

        public Builder jailRoot(Path jailRoot) {
            this.jailRoot = jailRoot;
            return this;
        }

        public Builder rejectNullBytes(boolean rejectNullBytes) {
            this.rejectNullBytes = rejectNullBytes;
            return this;
        }

        public PathGuard build() {
            return new PathGuard(this);
        }
    }
}
