package com.jyga.lorica.vectors;

import com.jyga.lorica.guard.SqlDialect;
import com.jyga.lorica.guard.SqlGuard;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TestVectorsTest {

    @Test
    void sqlGuardRejectsAllInjectionVectors() {
        SqlGuard guard = SqlGuard.builder().dialect(SqlDialect.POSTGRES).build();
        TestVectors.assertNoBypass(guard, TestVectors.SQL_INJECTION);
    }

    @Test
    void commonPasswordsLoadFromResource() {
        assertThat(TestVectors.commonPasswords())
            .contains("password", "123456", "qwerty")
            .doesNotContainNull();
    }
}
