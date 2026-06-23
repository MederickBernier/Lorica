package com.jyga.lorica.secret;

import java.util.function.Consumer;

/**
 * Wraps a secret value so it cannot leak through {@code toString()}, logs, or
 * accidental equality checks. The value is only reachable via {@link #use},
 * keeping its lifetime explicit at the call site.
 */
public final class Sensitive<T> {

    private final T value;

    private Sensitive(T value) {
        this.value = value;
    }

    public static <T> Sensitive<T> of(T value) {
        return new Sensitive<>(value);
    }

    /** The sole read path: hands the wrapped value to the action. */
    public void use(Consumer<T> action) {
        action.accept(value);
    }

    @Override
    public String toString() {
        return "[REDACTED]";
    }

    @Override
    public boolean equals(Object obj) {
        throw new UnsupportedOperationException("Sensitive values must not be compared");
    }

    @Override
    public int hashCode() {
        throw new UnsupportedOperationException("Sensitive values must not be hashed");
    }
}
