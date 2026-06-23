package com.jyga.lorica.secret;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SensitiveTest {

    @Test
    void useDeliversWrappedValue() {
        Sensitive<String> secret = Sensitive.of("hunter2");
        AtomicReference<String> seen = new AtomicReference<>();
        secret.use(seen::set);
        assertThat(seen.get()).isEqualTo("hunter2");
    }

    @Test
    void toStringIsRedacted() {
        assertThat(Sensitive.of("hunter2").toString()).isEqualTo("[REDACTED]");
    }

    @Test
    void equalsThrows() {
        Sensitive<String> secret = Sensitive.of("hunter2");
        assertThatThrownBy(() -> secret.equals(secret))
            .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void hashCodeThrows() {
        Sensitive<String> secret = Sensitive.of("hunter2");
        assertThatThrownBy(secret::hashCode)
            .isInstanceOf(UnsupportedOperationException.class);
    }
}
