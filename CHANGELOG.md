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

### Added
- **T2-3** `FileSecurityLogger` (append, thread-safe, `AutoCloseable`) and `RotatingFileSecurityLogger` (size and/or daily rotation; archives `base.N` / `base.yyyy-MM-dd`). Shared `EventFormat` now backs `ConsoleSecurityLogger` too.
- **T2-1** `lorica-web` module — Jakarta Servlet adapter filters (servlet-api `provided`, not bundled): `LoricaFilter` (runs `SecurityPipeline` over request params, rejects with 400 or rewrites sanitized values via `SanitizedRequestWrapper`, applies `SecurityHeaders`/`CorsPolicy`), `CsrfFilter` (double-submit via `CsrfGuard`), `ServletRequestAdapter`/`ServletResponseAdapter`. Mockito-based tests (subclass mock maker for JDK 25).

## [0.2.0] - 2026-06-23

### Changed
- **Retargeted from Java 8 to Java 25.** `maven.compiler.release=25`; bumped compiler/surefire/shade plugins. Bouncy Castle `bcprov-jdk15on:1.70` → `bcprov-jdk18on:1.84`; JUnit 5.11.4, AssertJ 3.26.3.
- Tier 0 value objects (`Violation`, `ValidationResult`, `ProcessedInput`, `SecurityEvent`) converted to records — accessors are now `x()` not `getX()`; `SecurityEvent.of(...)` factory. `HtmlEncoder`/`SqlGuard` use switch expressions.

### Added
- **T1-1** `SecretsUtil` (`zero`, `constantTimeEquals`) + `Sensitive<T>` redacting wrapper; `HashConfig` now delegates its constant-time compare to `SecretsUtil`.
- **T1-7** `Encoders` — URL-safe Base64, hex, `toSafeFilename`, `secureRandomBytes`.
- **T1-2** `TokenUtil` — HMAC-signed tokens (JCE `Mac`, no Bouncy Castle), `TokenAlgorithm` (HMAC_SHA256/512), `TokenResult`.
- **T1-5** `CsrfGuard` — `generateToken` + constant-time `validateDoubleSubmit`/`validateSynchronizer`.
- **T1-3** `PasswordPolicy` — length/character-class rules, `denyCommonPasswords` (bundled top-1000 wordlist from SecLists `xato-net-10-million-passwords-1000`), `denyList`, `owasp()` preset; `char[]` API.
- **T1-8** `SessionToken` + `SessionTokenConfig` (issue/validate/rotate/invalidate) with key-bound token ids; `SessionStore` interface + `InMemorySessionStore`.
- **T1-4** `CorsPolicy` — exact-origin allowlist, `isOriginAllowed`, preflight/response header builders, `strict()` preset.
- **T1-6** `SecurityHeaders` (`asMap`, `strict()`/`recommended()`) + `CspPolicy`, `PermissionsPolicy`, `XFrameOption`, `ReferrerPolicy`.
- **T1-9** `SecurityContext` — thread-local request metadata; `SecurityPipeline` tags emitted events with the request id when a context is bound.
- `TestVectors` attack-vector dataset in `lorica-test` (SQLi/XSS/traversal + common-password seed list), pulled forward from T3-3.
- **T1-10** Tier 1 integration test (registration → login flow); version bumped to `0.2.0-SNAPSHOT`.
