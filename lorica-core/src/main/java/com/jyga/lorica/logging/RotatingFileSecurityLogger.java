package com.jyga.lorica.logging;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDate;
import java.time.ZoneOffset;

/**
 * Appends structured event lines to a file, rotating when the file exceeds a
 * configured size and/or when the calendar day (UTC, from the event timestamp)
 * changes. Rotated files keep the base name plus a suffix: {@code base.N} for
 * size rolls, {@code base.yyyy-MM-dd} for daily rolls. Thread-safe; holds the
 * file open until {@link #close()}.
 */
public final class RotatingFileSecurityLogger implements SecurityLogger, AutoCloseable {

    private final Path basePath;
    private final long maxBytes;
    private final boolean rotateDaily;

    private BufferedWriter writer;
    private long currentSize;
    private LocalDate currentDate;
    private int sizeRollIndex;

    private RotatingFileSecurityLogger(Builder builder) {
        this.basePath = builder.path;
        this.maxBytes = builder.maxBytes;
        this.rotateDaily = builder.rotateDaily;
        try {
            Path parent = basePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            openWriter();
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to open log file: " + basePath, e);
        }
    }

    @Override
    public synchronized void log(SecurityEvent event) {
        String line = EventFormat.format(event);
        long lineBytes = line.getBytes(StandardCharsets.UTF_8).length + 1L;
        LocalDate eventDate = LocalDate.ofInstant(event.timestamp(), ZoneOffset.UTC);

        try {
            if (rotateDaily && currentDate != null && !eventDate.equals(currentDate)) {
                rotate(suffixFor(currentDate.toString()));
            } else if (maxBytes > 0 && currentSize > 0 && currentSize + lineBytes > maxBytes) {
                rotate(suffixFor(Integer.toString(++sizeRollIndex)));
            }

            writer.write(line);
            writer.newLine();
            writer.flush();
            currentSize += lineBytes;
            currentDate = eventDate;
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to write log line", e);
        }
    }

    private void rotate(Path archive) throws IOException {
        writer.close();
        Files.move(basePath, archive);
        openWriter();
        currentSize = 0;
    }

    private void openWriter() throws IOException {
        this.writer = Files.newBufferedWriter(basePath, StandardCharsets.UTF_8,
            StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND);
        this.currentSize = Files.exists(basePath) ? Files.size(basePath) : 0;
    }

    /** Resolves a non-colliding archive path: {@code base.label}, then {@code base.label.2}, ... */
    private Path suffixFor(String label) {
        Path candidate = basePath.resolveSibling(basePath.getFileName() + "." + label);
        int dedupe = 1;
        while (Files.exists(candidate)) {
            candidate = basePath.resolveSibling(basePath.getFileName() + "." + label + "." + (++dedupe));
        }
        return candidate;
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
        private long maxBytes = 0;
        private boolean rotateDaily = false;

        public Builder path(Path path) {
            this.path = path;
            return this;
        }

        /** Rotate once the file would exceed this many bytes. 0 disables size rotation. */
        public Builder maxBytes(long maxBytes) {
            this.maxBytes = maxBytes;
            return this;
        }

        public Builder rotateDaily(boolean rotateDaily) {
            this.rotateDaily = rotateDaily;
            return this;
        }

        public RotatingFileSecurityLogger build() {
            if (path == null) {
                throw new IllegalStateException("Path must not be null");
            }
            if (maxBytes <= 0 && !rotateDaily) {
                throw new IllegalStateException("Enable size and/or daily rotation");
            }
            return new RotatingFileSecurityLogger(this);
        }
    }
}
