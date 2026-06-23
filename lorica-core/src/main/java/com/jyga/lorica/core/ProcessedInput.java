package com.jyga.lorica.core;

import java.util.List;
import java.util.function.Consumer;

public record ProcessedInput(String value, List<Violation> violations, boolean valid) {

    public ProcessedInput {
        violations = List.copyOf(violations);
    }

    public void ifValid(Consumer<String> action) {
        if (valid) action.accept(value);
    }

    public void ifViolated(Consumer<List<Violation>> action) {
        if (!valid) action.accept(violations);
    }
}
