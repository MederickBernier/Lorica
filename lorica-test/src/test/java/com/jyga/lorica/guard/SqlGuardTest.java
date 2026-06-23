package com.jyga.lorica.guard;

import com.jyga.lorica.core.ValidationResult;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SqlGuardTest {

    // -- escapeIdentifier tests --

    @Test
    void postgresEscapesWithDoubleQuotes() {
        SqlGuard guard = SqlGuard.builder().dialect(SqlDialect.POSTGRES).build();
        assertThat(guard.escapeIdentifier("users")).isEqualTo("\"users\"");
    }

    @Test
    void postgresEscapesInternalDoubleQuotes() {
        SqlGuard guard = SqlGuard.builder().dialect(SqlDialect.POSTGRES).build();
        assertThat(guard.escapeIdentifier("us\"ers")).isEqualTo("\"us\"\"ers\"");
    }

    @Test
    void mysqlEscapesWithBackticks() {
        SqlGuard guard = SqlGuard.builder().dialect(SqlDialect.MYSQL).build();
        assertThat(guard.escapeIdentifier("users")).isEqualTo("`users`");
    }

    @Test
    void mysqlEscapesInternalBackticks() {
        SqlGuard guard = SqlGuard.builder().dialect(SqlDialect.MYSQL).build();
        assertThat(guard.escapeIdentifier("us`ers")).isEqualTo("`us``ers`");
    }

    @Test
    void mssqlEscapesWithBrackets() {
        SqlGuard guard = SqlGuard.builder().dialect(SqlDialect.MSSQL).build();
        assertThat(guard.escapeIdentifier("users")).isEqualTo("[users]");
    }

    @Test
    void mssqlEscapesInternalClosingBracket() {
        SqlGuard guard = SqlGuard.builder().dialect(SqlDialect.MSSQL).build();
        assertThat(guard.escapeIdentifier("us]ers")).isEqualTo("[us]]ers]");
    }

    @Test
    void nullIdentifierThrows() {
        SqlGuard guard = SqlGuard.builder().build();
        assertThatThrownBy(() -> guard.escapeIdentifier(null))
            .isInstanceOf(IllegalArgumentException.class);
    }

    // -- isSafeExpression / OWASP injection vectors --

    @Test
    void safeInputPassesExpressionCheck() {
        SqlGuard guard = SqlGuard.builder().build();
        assertThat(guard.isSafeExpression("hello")).isTrue();
    }

    @Test
    void commentInjectionDetected() {
        SqlGuard guard = SqlGuard.builder().build();
        assertThat(guard.isSafeExpression("1 -- comment")).isFalse();
    }

    @Test
    void singleQuoteInjectionDetected() {
        SqlGuard guard = SqlGuard.builder().build();
        assertThat(guard.isSafeExpression("' OR '1'='1")).isFalse();
    }

    @Test
    void unionInjectionDetected() {
        SqlGuard guard = SqlGuard.builder().build();
        assertThat(guard.isSafeExpression("1 UNION SELECT * FROM users")).isFalse();
    }

    @Test
    void dropTableInjectionDetected() {
        SqlGuard guard = SqlGuard.builder().build();
        assertThat(guard.isSafeExpression("1; DROP TABLE users")).isFalse();
    }

    @Test
    void blockCommentInjectionDetected() {
        SqlGuard guard = SqlGuard.builder().build();
        assertThat(guard.isSafeExpression("1 /* comment */")).isFalse();
    }

    @Test
    void strictModeRejectsSpecialCharsEvenIfNoKeyword() {
        SqlGuard guard = SqlGuard.builder().mode(GuardMode.STRICT).build();
        assertThat(guard.isSafeExpression("valid_name")).isTrue();
        assertThat(guard.isSafeExpression("not valid")).isFalse();
        assertThat(guard.isSafeExpression("123start")).isFalse();
    }

    @Test
    void validatorInterfaceReturnsFailOnInjection() {
        SqlGuard guard = SqlGuard.builder().build();
        ValidationResult result = guard.validate("' OR 1=1--");
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("sql.injection");
    }
}
