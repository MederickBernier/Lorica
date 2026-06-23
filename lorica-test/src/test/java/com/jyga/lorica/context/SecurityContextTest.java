package com.jyga.lorica.context;

import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityContextTest {

    @Test
    void setGetClearCycle() {
        assertThat(SecurityContext.getCurrent()).isNull();
        SecurityContext ctx = new SecurityContext("req-1", "user-1", "login");
        SecurityContext.setCurrent(ctx);
        assertThat(SecurityContext.getCurrent()).isEqualTo(ctx);
        SecurityContext.clear();
        assertThat(SecurityContext.getCurrent()).isNull();
    }

    @Test
    void contextIsIsolatedPerThread() throws InterruptedException {
        SecurityContext.setCurrent(new SecurityContext("main-req", "user-main", "main"));
        AtomicReference<SecurityContext> seenInOther = new AtomicReference<>(new SecurityContext("x", "x", "x"));
        CountDownLatch done = new CountDownLatch(1);

        Thread other = new Thread(() -> {
            seenInOther.set(SecurityContext.getCurrent());
            SecurityContext.setCurrent(new SecurityContext("other-req", "user-other", "other"));
            done.countDown();
        });
        other.start();
        done.await();

        assertThat(seenInOther.get()).isNull();
        assertThat(SecurityContext.getCurrent().requestId()).isEqualTo("main-req");
        SecurityContext.clear();
    }
}
