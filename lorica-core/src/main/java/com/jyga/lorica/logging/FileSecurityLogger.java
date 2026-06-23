package com.jyga.lorica.logging;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * Appends structured event lines to a file. Thread-safe; each {@link #log} call
 * writes one line and flushes. Holds the file open — {@link #close()} when done
 * (implements {@link AutoCloseable}).
 */
public final class FileSecurityLogger implements SecurityLogger, AutoCloseable {

    private final BufferedWriter writer;

    private FileSecurityLogger(Builder builder) {
        try {
            Path parent = builder.path.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            OpenOption mode = builder.append
                ? StandardOpenOption.APPEND : StandardOpenOption.TRUNCATE_EXISTING;
            this.writer = Files.newBufferedWriter(builder.path, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.WRITE, mode);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to open log file: " + builder.path, e);
        }
    }

    @Override
    public synchronized void log(SecurityEvent event) {
        try {
            writer.write(EventFormat.format(event));
            writer.newLine();
            writer.flush();
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to write log line", e);
        }
    }

    @Override
    public synchronized void close() {
        try {
            writer.close();
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to close log file", e);
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private Path path;
        private boolean append = true;

        public Builder path(Path path) {
            this.path = path;
            return this;
        }

        public Builder append(boolean append) {
            this.append = append;
            return this;
        }

        public FileSecurityLogger build() {
            if (path == null) {
                throw new IllegalStateException("Path must not be null");
            }
            return new FileSecurityLogger(this);
        }
    }
}
