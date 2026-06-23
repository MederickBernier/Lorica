package com.jyga.lorica.pipeline;

import com.jyga.lorica.core.ProcessedInput;
import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Violation;
import com.jyga.lorica.logging.SecurityEvent;
import com.jyga.lorica.logging.SecurityLogger;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecurityPipelineTest {

    @Test
    void emptyPipelinePassesInputUnchanged() {
        SecurityPipeline pipeline = SecurityPipeline.builder().build();
        ProcessedInput result = pipeline.process("hello");
        assertThat(result.value()).isEqualTo("hello");
        assertThat(result.valid()).isTrue();
        assertThat(result.violations()).isEmpty();
    }

    @Test
    void rejectPolicyStopsOnFirstViolation() {
        SecurityPipeline pipeline = SecurityPipeline.builder()
            .validate(input -> ValidationResult.fail(new Violation("rule1", "first violation")))
            .validate(input -> ValidationResult.fail(new Violation("rule2", "second violation")))
            .onViolation(ViolationPolicy.REJECT)
            .build();

        ProcessedInput result = pipeline.process("bad");
        assertThat(result.valid()).isFalse();
        assertThat(result.violations()).hasSize(1);
        assertThat(result.violations().get(0).rule()).isEqualTo("rule1");
    }

    @Test
    void sanitizeAndContinueCollectsAllViolations() {
        SecurityPipeline pipeline = SecurityPipeline.builder()
            .validate(input -> ValidationResult.fail(new Violation("rule1", "first")))
            .validate(input -> ValidationResult.fail(new Violation("rule2", "second")))
            .onViolation(ViolationPolicy.SANITIZE_AND_CONTINUE)
            .build();

        ProcessedInput result = pipeline.process("bad");
        assertThat(result.valid()).isFalse();
        assertThat(result.violations()).hasSize(2);
    }

    @Test
    void nullInputRejectedWithClearMessage() {
        SecurityPipeline pipeline = SecurityPipeline.builder().build();
        assertThatThrownBy(() -> pipeline.process(null))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("null");
    }

    @Test
    void loggerReceivesEventOnViolation() {
        List<SecurityEvent> events = new ArrayList<>();
        SecurityLogger capturingLogger = events::add;

        SecurityPipeline pipeline = SecurityPipeline.builder()
            .validate(input -> ValidationResult.fail(new Violation("rule", "msg")))
            .logger(capturingLogger)
            .build();

        pipeline.process("bad");
        assertThat(events).hasSize(1);
    }

    @Test
    void sanitizerTransformsInput() {
        SecurityPipeline pipeline = SecurityPipeline.builder()
            .sanitize(input -> input.toUpperCase())
            .build();

        ProcessedInput result = pipeline.process("hello");
        assertThat(result.value()).isEqualTo("HELLO");
        assertThat(result.valid()).isTrue();
    }
}
