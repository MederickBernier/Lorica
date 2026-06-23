package com.jyga.lorica.pipeline;

import com.jyga.lorica.core.ProcessedInput;
import com.jyga.lorica.core.Sanitizer;
import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Validator;
import com.jyga.lorica.core.Violation;
import com.jyga.lorica.context.SecurityContext;
import com.jyga.lorica.logging.ConsoleSecurityLogger;
import com.jyga.lorica.logging.SecurityEvent;
import com.jyga.lorica.logging.SecurityLogger;
import com.jyga.lorica.logging.Severity;

import java.util.ArrayList;
import java.util.List;

public final class SecurityPipeline {

    private enum StepRole { VALIDATE, SANITIZE }

    private static final class Step {
        final StepRole role;
        final Object impl;

        Step(StepRole role, Object impl) {
            this.role = role;
            this.impl = impl;
        }
    }

    private final List<Step> steps;
    private final ViolationPolicy policy;
    private final SecurityLogger logger;

    private SecurityPipeline(Builder builder) {
        this.steps = new ArrayList<>(builder.steps);
        this.policy = builder.policy;
        this.logger = builder.logger;
    }

    public ProcessedInput process(String input) {
        if (input == null) {
            throw new IllegalArgumentException("Input must not be null");
        }

        String current = input;
        List<Violation> collected = new ArrayList<>();

        for (Step step : steps) {
            if (step.role == StepRole.VALIDATE) {
                ValidationResult result = ((Validator) step.impl).validate(current);
                if (!result.valid()) {
                    for (Violation v : result.violations()) {
                        logger.log(SecurityEvent.of(Severity.WARN, component(), v.toString()));
                        collected.add(v);
                    }
                    if (policy == ViolationPolicy.REJECT) {
                        return new ProcessedInput(current, collected, false);
                    }
                }
            } else {
                current = ((Sanitizer) step.impl).sanitize(current);
            }
        }

        return new ProcessedInput(current, collected, collected.isEmpty());
    }

    /** Component label for emitted events, enriched with the request id when a context is bound. */
    private static String component() {
        SecurityContext ctx = SecurityContext.getCurrent();
        if (ctx != null && ctx.requestId() != null) {
            return "SecurityPipeline[" + ctx.requestId() + "]";
        }
        return "SecurityPipeline";
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final List<Step> steps = new ArrayList<>();
        private ViolationPolicy policy = ViolationPolicy.REJECT;
        private SecurityLogger logger = new ConsoleSecurityLogger();

        public Builder validate(Validator validator) {
            steps.add(new Step(StepRole.VALIDATE, validator));
            return this;
        }

        public Builder sanitize(Sanitizer sanitizer) {
            steps.add(new Step(StepRole.SANITIZE, sanitizer));
            return this;
        }

        public Builder onViolation(ViolationPolicy policy) {
            this.policy = policy;
            return this;
        }

        public Builder logger(SecurityLogger logger) {
            this.logger = logger;
            return this;
        }

        public SecurityPipeline build() {
            if (logger == null) {
                throw new IllegalStateException("Logger must not be null");
            }
            return new SecurityPipeline(this);
        }
    }
}
