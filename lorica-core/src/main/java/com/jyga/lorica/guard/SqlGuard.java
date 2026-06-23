package com.jyga.lorica.guard;

import com.jyga.lorica.core.Sanitizer;
import com.jyga.lorica.core.ValidationResult;
import com.jyga.lorica.core.Validator;
import com.jyga.lorica.core.Violation;

import java.util.regex.Pattern;

/**
 * SQL injection prevention via identifier escaping and expression validation.
 * Use escapeIdentifier for dynamic column/table names; use isSafeExpression
 * for user-supplied values that must be verified safe before embedding.
 * Prefer parameterized queries over SqlGuard wherever possible.
 */
public final class SqlGuard implements Sanitizer, Validator {

    // Patterns that indicate SQL injection attempts
    private static final Pattern INJECTION_PATTERN = Pattern.compile(
        "(?i)(--|;|'|\"|\\bOR\\b|\\bAND\\b|\\bUNION\\b|\\bSELECT\\b|\\bINSERT\\b|" +
        "\\bUPDATE\\b|\\bDELETE\\b|\\bDROP\\b|\\bTRUNCATE\\b|\\bEXEC\\b|\\bEXECUTE\\b|" +
        "\\bXP_|\\bSP_|/\\*|\\*/)");

    private static final Pattern SAFE_IDENTIFIER = Pattern.compile("^[a-zA-Z_][a-zA-Z0-9_]*$");

    private final SqlDialect dialect;
    private final GuardMode mode;

    private SqlGuard(Builder builder) {
        this.dialect = builder.dialect;
        this.mode = builder.mode;
    }

    /** Sanitizer implementation — escapes the input as an identifier. */
    @Override
    public String sanitize(String input) {
        return escapeIdentifier(input);
    }

    /** Validator implementation — checks whether input is a safe expression. */
    @Override
    public ValidationResult validate(String input) {
        if (isSafeExpression(input)) {
            return ValidationResult.ok();
        }
        return ValidationResult.fail(new Violation("sql.injection",
            "Input contains SQL injection patterns"));
    }

    /**
     * Wraps an identifier in dialect-appropriate quotes and escapes internal
     * quote characters. Only safe for identifiers (table/column names), not values.
     */
    public String escapeIdentifier(String identifier) {
        if (identifier == null) {
            throw new IllegalArgumentException("Identifier must not be null");
        }
        return switch (dialect) {
            case MYSQL -> "`" + identifier.replace("`", "``") + "`";
            case MSSQL -> "[" + identifier.replace("]", "]]") + "]";
            case POSTGRES, ANSI -> "\"" + identifier.replace("\"", "\"\"") + "\"";
        };
    }

    /**
     * Returns true if input contains no known SQL injection patterns.
     * In STRICT mode, also requires the input to match a safe identifier pattern.
     */
    public boolean isSafeExpression(String input) {
        if (input == null) return false;
        if (INJECTION_PATTERN.matcher(input).find()) return false;
        if (mode == GuardMode.STRICT) {
            return SAFE_IDENTIFIER.matcher(input).matches();
        }
        return true;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private SqlDialect dialect = SqlDialect.ANSI;
        private GuardMode mode = GuardMode.IDENTIFIER_ONLY;

        public Builder dialect(SqlDialect dialect) {
            this.dialect = dialect;
            return this;
        }

        public Builder mode(GuardMode mode) {
            this.mode = mode;
            return this;
        }

        public SqlGuard build() {
            return new SqlGuard(this);
        }
    }
}
