# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Lorica is a Java 25 application security library — drop-in input validation, sanitization, encoding, password hashing, tokens/sessions, and HTTP security headers. Distributed as a fat (shaded) JAR. `groupId` `com.jyga.lorica`, version `0.2.0-SNAPSHOT` (Tier 0 + Tier 1 complete).

## Build & test commands

```bash
mvn clean package        # build all modules + produce fat JAR
mvn test                 # run full suite (lives in lorica-test module)
mvn -pl lorica-test test # build/test only the test module (after core is installed)
```

Run a single test class or method (Surefire):

```bash
mvn -pl lorica-test test -Dtest=SqlGuardTest
mvn -pl lorica-test test -Dtest=SqlGuardTest#escapesPostgresIdentifier
```

Fat JAR output: `lorica-core/target/lorica-core-0.2.0-SNAPSHOT-shaded.jar`

## Hard constraints

- **Java 25.** `<maven.compiler.release>25</maven.compiler.release>`. Build requires a JDK 25 (with `javac`) — set `JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64`. Bytecode major version is 69. Modern idioms (records, `var`, switch expressions, sealed) are fine.
- **Bouncy Castle is `bcprov-jdk18on`** (modern-JDK build), never `bcprov-jdk15on` (the EOL Java-8 artifact).
- **Password hashing API is `char[]`-only** — no `String` overloads. Callers zero the array after use (`SecretsUtil.zero(pw)`). Do not add `hash(String)`.
- **Value objects are records** (`Violation`, `ValidationResult`, `ProcessedInput`, `SecurityEvent`). Accessors are `x()`, not `getX()` (e.g. `result.valid()`, `v.rule()`). `SecurityEvent` is built via `SecurityEvent.of(severity, component, message)`.

## Module layout

Maven multi-module under root `lorica-parent` POM:

- `lorica-bom` — dependency version management only (BOM, `pom` packaging). All versions (Bouncy Castle, OWASP encoder, JUnit 5, AssertJ) declared here; other modules import it. Bump versions here, not in module POMs.
- `lorica-core` — all production code. Has the Shade plugin (fat JAR). Runtime deps: Bouncy Castle + OWASP Java Encoder.
- `lorica-web` — thin Jakarta Servlet adapter module (`jakarta.servlet`, **provided** scope, never bundled). Filters (`LoricaFilter`, `CsrfFilter`) + adapters wire core components onto `HttpServletRequest`/`Response`. No shade plugin. Tests use Mockito with the **subclass** mock maker (`src/test/resources/mockito-extensions/org.mockito.plugins.MockMaker`) because the inline maker can't self-attach as an agent on JDK 25.
- `lorica-test` — **all Tier 0/1 core tests live here, not in lorica-core.** Depends on lorica-core. This is why single-test commands use `-pl lorica-test`. (`lorica-web` keeps its own tests in-module.)

Note: `src/main/java/org/jyga/Main.java` at repo root is stray IntelliJ scaffolding (`org.jyga`, not `com.jyga.lorica`) and is not part of any Maven module — ignore it.

## Architecture

Core abstractions in `lorica-core/.../core/`:

- `Validator` → returns `ValidationResult` (immutable; `ok()` / `fail(violations)`, carries `List<Violation>`).
- `Sanitizer` → transforms a `String`, returns cleaned `String`.
- `ByteValidator` → validates `byte[]` (binary input).
- `SecurityPipelineStep extends Validator, Sanitizer` — a step that does both.
- `ProcessedInput` — pipeline output; immutable, exposes `ifValid(Consumer)` / `ifViolated(Consumer)`.

**SecurityPipeline** (`pipeline/`) composes ordered validate/sanitize steps via builder. On a validation failure it logs each `Violation` through a `SecurityLogger` then applies `ViolationPolicy`: `REJECT` short-circuits and returns invalid `ProcessedInput`; `SANITIZE_AND_CONTINUE` collects violations and keeps going. Sanitize steps mutate the running value.

Guard/component packages, each a self-contained tool with its own `Builder` (and most with `GuardMode`):

- `validation/InputValidator` + rules (`LengthRule`, `CharsetRule`, `RegexRule`, `NotBlankRule`)
- `guard/SqlGuard` — SQLi: identifier escaping + expression checks, per `SqlDialect`
- `guard/PathGuard` — path traversal: jail-root enforcement, null-byte rejection
- `guard/ByteInputGuard` — binary: length, magic-byte prefix, null-byte checks
- `encode/HtmlEncoder` — XSS via OWASP Java Encoder, context-aware (`EncodingContext`: TEXT/ATTRIBUTE/JS_STRING/CSS_STRING/URL)
- `hash/HashConfig` — Argon2id (`recommended()`) + BCrypt via Bouncy Castle
- `logging/` — `SecurityLogger`, `SecurityEvent`, `Severity`, `ConsoleSecurityLogger`

Tier 1 foundation primitives (reused by later Tier 1 components):

- `secret/SecretsUtil` — static: `zero(char[]/byte[])`, `constantTimeEquals(...)` (the shared constant-time compare; `HashConfig` delegates to it). `secret/Sensitive<T>` — redacting wrapper, value reachable only via `use(Consumer)`.
- `encode/Encoders` — static: URL-safe Base64, hex, `toSafeFilename`, `secureRandomBytes`.
- `token/TokenUtil` — HMAC-signed tokens via JCE `Mac` (**not** Bouncy Castle); builder with `signingKey`/`algorithm`/`ttlSeconds`; `validate` returns `token/TokenResult` (carries subject + violations `token.malformed`/`token.signature`/`token.expired`).

Test attack-vector dataset: `lorica-test/.../vectors/TestVectors` (SQLi/XSS/traversal payload lists + `commonPasswords()` from `src/test/resources/common-passwords-1000.txt`).

### Conventions to follow

- **Builder pattern** for every configurable component (`X.builder()...build()`); constructors private. New components match this shape.
- Rules/policies exposed as singletons or static factories (e.g. `NotBlankRule.INSTANCE`, `LengthRule.max(n)`, `HtmlEncoder.forContext(ctx)`).
- Validation reports problems via `ValidationResult`/`Violation` — do not throw for expected invalid input; `sanitize`-style methods may throw on hard violations (e.g. `PathGuard.sanitize` on traversal).
- Result/value objects are records with defensive `List.copyOf` in the compact constructor.

## Roadmap

`lorica-plan.md` holds the tiered plan. Tier 0 and Tier 1 are complete (Tier 1 added `secret/`, `encode/Encoders`, `token/`, `password/`, `session/`, `http/` (CorsPolicy + SecurityHeaders), `context/`). Tier 2 adds `lorica-web`/`lorica-mobile` adapters; Tier 3 adds RateLimiter/TOTP and the full attack-vector dataset. Maintain `CHANGELOG.md` per change (component IDs like `T1-6`).
