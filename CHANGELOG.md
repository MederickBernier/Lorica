# Changelog

All notable changes to Lorica will be documented here.

## [0.1.0] - 2026-06-03

### Added
- **T0-1** Maven multi-module project: `lorica-bom`, `lorica-core`, `lorica-test`
- **T0-2** Core interfaces: `Validator`, `Sanitizer`, `ByteValidator`, `SecurityPipelineStep`, `ValidationResult`, `Violation`, `ProcessedInput`, `SecurityLogger`, `SecurityEvent`, `Severity`, `ConsoleSecurityLogger`
- **T0-3** `SecurityPipeline` with `ViolationPolicy` (REJECT / SANITIZE_AND_CONTINUE)
- **T0-4** `InputValidator` builder + rules: `LengthRule`, `CharsetRule`, `RegexRule`, `NotBlankRule`
- **T0-5** `SqlGuard` — SQL injection prevention (identifier escaping + expression validation, 4 dialects)
- **T0-6** `HtmlEncoder` — context-aware XSS prevention via OWASP Java Encoder (TEXT, ATTRIBUTE, JS_STRING, CSS_STRING, URL)
- **T0-7** `PathGuard` — path traversal prevention with jail-root enforcement, null-byte detection
- **T0-8** `HashConfig` — password hashing with Argon2id (recommended) and BCrypt via Bouncy Castle; `char[]`-only API
- **T0-9** `ByteInputGuard` — binary input validation (length, magic bytes, null bytes)
- 80 unit + integration tests; all passing
- Fat JAR (`lorica-core-0.1.0-SNAPSHOT-shaded.jar`) verified on Java 8

## [Unreleased]
