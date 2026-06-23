# Lorica — Project Plan
*lorica (n.) — Roman segmented armor; the hardened outer shell worn by the soldier.*

**Version:** 0.1-DRAFT  
**Last updated:** June 2026  
**Context:** Mixed personal/work time. Side project with potential JYGA application.

---

## Working Principles

- **Fail early, document first.** Each component gets a spec comment block before implementation starts.
- **One component at a time.** No component is considered done until it has unit tests and a usage example.
- **Java 25 is the target.** (Originally Java 8; retargeted to Java 25 during Tier 1 — modern idioms such as records, `var`, switch expressions, and sealed types are now allowed.) Every PR/commit must compile and pass on JDK 25.
- **JAR distribution first.** No publishing infrastructure until Tier 2 is stable.
- **CHANGELOG.md is maintained from day one.** Even on solo work.

---

## Repository Structure (target)

```
lorica/
├── lorica-bom/
├── lorica-core/
├── lorica-web/
├── lorica-mobile/
├── lorica-test/
├── CHANGELOG.md
├── README.md
└── pom.xml
```

---

## Tier 0 — MVP Core
> **Goal:** A usable JAR you can drop into any Java 8+ project for input validation, sanitization, and password hashing.  
> **Exit criteria:** All listed components implemented, tested, and packaged as a fat JAR.

---

### T0-1 — Project Scaffolding

**Why first:** Everything else depends on this. Get it right once, never touch it again.

- [ ] Initialize Maven multi-module project (`lorica-bom`, `lorica-core`, `lorica-test`)
- [ ] Configure `pom.xml` for Java 8 source/target (`maven.compiler.source=8`)
- [ ] Add Bouncy Castle `bcprov-jdk15on` to `lorica-core`
- [ ] Add OWASP Java Encoder to `lorica-core`
- [ ] Add JUnit 5 + AssertJ to `lorica-test`
- [ ] Configure Maven Shade plugin for fat JAR output
- [ ] Create `CHANGELOG.md` and `README.md` stubs
- [ ] Verify fat JAR compiles and runs on Java 8

**Notes:** Verify `bcprov-jdk15on` — never `jdk18on`. Confirm Java 8 compatibility with `javap -verbose` on output classes if in doubt.

---

### T0-2 — Core Interfaces

**Why here:** All components implement these. Define them before any component so the contract is stable.

- [ ] `Validator` interface — `ValidationResult validate(String input)`
- [ ] `Sanitizer` interface — `String sanitize(String input)`
- [ ] `ByteValidator` interface — `ValidationResult validate(byte[] input)`
- [ ] `SecurityPipelineStep` extends `Validator, Sanitizer`
- [ ] `ValidationResult` — plain final class, fields: `boolean valid`, `List<Violation>` 
- [ ] `Violation` — plain final class, fields: `String rule`, `String message`
- [ ] `ProcessedInput` — plain final class, fields: `String value`, `List<Violation> violations`, `boolean valid`
- [ ] `SecurityLogger` interface — `void log(SecurityEvent event)`
- [ ] `SecurityEvent` — plain final class, fields: `Instant timestamp`, `Severity severity`, `String component`, `String message`
- [ ] `Severity` enum — `DEBUG, INFO, WARN, ERROR`
- [ ] `ConsoleSecurityLogger` — default implementation, writes structured lines to stdout
- [ ] Unit tests for all value objects (equals, hashCode, null safety)

**Notes:** No records. No var. All value objects are plain final classes with getters. `ProcessedInput` may expose `ifValid(Consumer<String>)` and `ifViolated(Consumer<List<Violation>>)` as convenience — these use `java.util.function.Consumer` which exists in Java 8.

---

### T0-3 — SecurityPipeline

**Why here:** The pipeline is the composition backbone. Build it before components so components can be verified through it from the start.

- [ ] `ViolationPolicy` enum — `REJECT`, `SANITIZE_AND_CONTINUE`
- [ ] `SecurityPipeline` builder
  - [ ] `.validate(Validator)` — adds a validation step
  - [ ] `.sanitize(Sanitizer)` — adds a sanitization step
  - [ ] `.onViolation(ViolationPolicy)` — sets policy
  - [ ] `.logger(SecurityLogger)` — optional, defaults to `ConsoleSecurityLogger`
  - [ ] `.build()` — validates config, throws `IllegalStateException` on misconfiguration
- [ ] `SecurityPipeline.process(String input)` → `ProcessedInput`
- [ ] Unit tests
  - [ ] Empty pipeline passes input through unchanged
  - [ ] REJECT policy stops on first violation
  - [ ] SANITIZE_AND_CONTINUE runs all steps, collects all violations
  - [ ] Null input rejected at entry with clear message
  - [ ] Logger receives event on violation

---

### T0-4 — InputValidator & Rules

- [ ] `InputValidator` builder — chains multiple `Validator` instances
- [ ] `LengthRule` — `min(int)`, `max(int)`, `between(int, int)`
- [ ] `CharsetRule` — `ascii()`, `printableAscii()`, `alphanumeric()`, `custom(Pattern)`
- [ ] `RegexRule` — `matches(Pattern)`, `notMatches(Pattern)`
- [ ] `NotBlankRule` — rejects null, empty, and whitespace-only
- [ ] Unit tests per rule
  - [ ] Valid inputs pass
  - [ ] Boundary values (min/max length edges)
  - [ ] Violation carries the rule name and a readable message
- [ ] Integration test through `SecurityPipeline`

---

### T0-5 — SqlGuard

- [ ] `SqlDialect` enum — `POSTGRES`, `MYSQL`, `MSSQL`, `ANSI`
- [ ] `GuardMode` enum — `IDENTIFIER_ONLY`, `STRICT`
- [ ] `SqlGuard` builder — `dialect(SqlDialect)`, `mode(GuardMode)`
- [ ] `escapeIdentifier(String)` → `String`
- [ ] `isSafeExpression(String)` → `boolean`
- [ ] Implements `Sanitizer` (escapeIdentifier as sanitize path)
- [ ] Implements `Validator` (isSafeExpression as validate path)
- [ ] Unit tests
  - [ ] OWASP SQL injection test vectors (from `lorica-test` dataset)
  - [ ] Dialect-specific quoting rules (double-quote vs backtick vs bracket)
  - [ ] Identifier with special chars is escaped, not rejected
  - [ ] Expression with injection attempt is rejected

---

### T0-6 — HtmlEncoder

- [ ] `EncodingContext` enum — `TEXT`, `ATTRIBUTE`, `JS_STRING`, `CSS_STRING`, `URL`
- [ ] `HtmlEncoder` builder — `context(EncodingContext)`
- [ ] `encode(String)` → `String`
- [ ] Static shortcut `HtmlEncoder.forContext(EncodingContext)` → configured instance
- [ ] Implements `Sanitizer`
- [ ] Unit tests
  - [ ] OWASP XSS test vectors per context
  - [ ] Each context produces different output for the same input (proves context-awareness)
  - [ ] Null input produces clear exception, not NullPointerException

---

### T0-7 — PathGuard

- [ ] `PathGuard` builder — `jailRoot(Path)`, `rejectNullBytes(boolean)`
- [ ] `sanitize(String)` → canonical safe path string
- [ ] `validate(String)` → `ValidationResult`
- [ ] Internal: canonical normalization, jail-root enforcement, null-byte detection, separator injection detection
- [ ] Static preset `PathGuard.strict()` — rejects null bytes, enforces jail root to CWD
- [ ] Unit tests
  - [ ] `../` traversal attempts
  - [ ] Null byte injection (`path\0.txt`)
  - [ ] Absolute path outside jail rejected
  - [ ] Valid relative path within jail passes

---

### T0-8 — HashConfig

- [ ] `HashAlgorithm` enum — `ARGON2ID`, `BCRYPT`
- [ ] `HashConfig` builder
  - [ ] `algorithm(HashAlgorithm)`
  - [ ] `memoryCost(int)` — Argon2id only
  - [ ] `parallelism(int)` — Argon2id only
  - [ ] `iterations(int)`
  - [ ] `saltLength(int)` — defaults to 16
- [ ] `hash(char[])` → `String` — accepts char array, not String, to allow zeroing
- [ ] `verify(char[], String)` → `boolean` — constant-time comparison
- [ ] Static preset `HashConfig.recommended()` — Argon2id, memoryCost 65536, parallelism 2, iterations 3
- [ ] Unit tests
  - [ ] Hash is non-deterministic (same input, different output)
  - [ ] Verify returns true for matching input
  - [ ] Verify returns false for wrong input
  - [ ] Constant-time property (timing test — approximate)
  - [ ] Bcrypt fallback works independently

**Notes:** `hash(String)` is intentionally not provided. Forcing `char[]` prevents the plaintext from being interned in the string pool.

---

### T0-9 — ByteInputGuard

- [ ] `ByteInputGuard` builder
  - [ ] `maxLength(int)`
  - [ ] `minLength(int)`
  - [ ] `requireMagicBytes(byte[])` — validates file/protocol magic header
  - [ ] `rejectNullBytes(boolean)`
- [ ] `validate(byte[])` → `ValidationResult`
- [ ] Implements `ByteValidator`
- [ ] Unit tests
  - [ ] Oversized payload rejected
  - [ ] Wrong magic bytes rejected
  - [ ] Null byte in non-null-byte context rejected
  - [ ] Valid payload passes

---

### T0-10 — Tier 0 Integration & Packaging

- [ ] Full pipeline integration test using all Tier 0 components together
- [ ] Fat JAR build verified (`mvn package`)
- [ ] JAR tested in a blank Java 8 project (no Maven, just classpath)
- [ ] `README.md` updated with Tier 0 usage examples
- [ ] `CHANGELOG.md` entry for `0.1.0`
- [ ] Git tag `v0.1.0`

---

## Tier 1 — Full Security Surfaces
> **Goal:** Complete the security surface coverage. Lorica handles everything a non-framework app needs at the application security layer.  
> **Exit criteria:** All listed components implemented and tested. JAR updated to `0.2.0`.

---

### T1-1 — SecretsUtil

- [ ] `SecretsUtil.zero(char[])` — overwrites array with zeroes
- [ ] `SecretsUtil.zero(byte[])` — overwrites array with zeroes
- [ ] `SecretsUtil.constantTimeEquals(String, String)` → `boolean`
- [ ] `SecretsUtil.constantTimeEquals(byte[], byte[])` → `boolean`
- [ ] `Sensitive<T>` — wrapper class
  - [ ] `Sensitive.of(T value)` static factory
  - [ ] `use(Consumer<T>)` — only access path to the value
  - [ ] `toString()` returns `"[REDACTED]"` always
  - [ ] `equals/hashCode` disabled (throw `UnsupportedOperationException`)
- [ ] Unit tests — constant-time equality, zero verification, toString redaction

---

### T1-2 — TokenUtil

- [ ] `TokenUtil` builder — `signingKey(byte[])`, `algorithm(TokenAlgorithm)`, `ttlSeconds(long)`
- [ ] `TokenAlgorithm` enum — `HMAC_SHA256`, `HMAC_SHA512`
- [ ] `generate(String subject)` → signed token string
- [ ] `validate(String token)` → `ValidationResult` with subject on success
- [ ] `generateSecureRandom(int byteLength)` → `byte[]`
- [ ] Internal: constant-time comparison on validation
- [ ] Unit tests
  - [ ] Valid token validates
  - [ ] Expired token rejected
  - [ ] Tampered token rejected
  - [ ] Wrong key rejected

---

### T1-3 — PasswordPolicy

- [ ] `PasswordPolicy` builder
  - [ ] `minLength(int)`, `maxLength(int)`
  - [ ] `requireUppercase()`, `requireLowercase()`, `requireDigit()`, `requireSpecial()`
  - [ ] `denyCommonPasswords()` — bundled wordlist (top 1000)
  - [ ] `denyList(List<String>)` — caller-supplied additional denials
- [ ] `validate(char[])` → `ValidationResult` with per-rule violation detail
- [ ] Static preset `PasswordPolicy.owasp()` — current OWASP minimum recommendations
- [ ] Unit tests — each rule independently, combined rules, deny-list hit

---

### T1-4 — CorsPolicy

- [ ] `CorsPolicy` builder
  - [ ] `allowOrigins(String...)` — exact match allowlist
  - [ ] `allowMethods(String...)` — defaults to GET, POST
  - [ ] `allowHeaders(String...)`
  - [ ] `exposeHeaders(String...)`
  - [ ] `maxAgeSeconds(long)`
  - [ ] `allowCredentials(boolean)`
- [ ] `isOriginAllowed(String origin)` → `boolean`
- [ ] `buildPreflightHeaders(String requestOrigin)` → `Map<String, String>`
- [ ] `buildResponseHeaders(String requestOrigin)` → `Map<String, String>`
- [ ] Static preset `CorsPolicy.strict()` — no origins, no credentials, explicit allowlist required
- [ ] Unit tests — origin matching, preflight headers, credential flag behavior

---

### T1-5 — CsrfGuard

- [ ] `CsrfGuard` builder — `tokenLength(int)`, `headerName(String)`, `cookieName(String)`
- [ ] `generateToken()` → `String` — cryptographically random
- [ ] `validateDoubleSubmit(String cookieToken, String headerToken)` → `boolean`
- [ ] `validateSynchronizer(String sessionToken, String submittedToken)` → `boolean`
- [ ] Unit tests — valid pair passes, tampered header fails, mismatched pair fails

**Notes:** CSRF is optional and HTTP-specific. Document clearly that it is irrelevant outside browser-session contexts.

---

### T1-6 — SecurityHeaders

- [ ] `SecurityHeaders` builder
  - [ ] `hsts(long days, boolean includeSubDomains)`
  - [ ] `csp(CspPolicy)`
  - [ ] `xFrameOptions(XFrameOption)`
  - [ ] `referrerPolicy(ReferrerPolicy)`
  - [ ] `noSniff(boolean)`
  - [ ] `xssProtection(boolean)` — legacy, off by default
  - [ ] `permissionsPolicy(PermissionsPolicy)`
- [ ] `asMap()` → `Map<String, String>`
- [ ] `CspPolicy` builder — `defaultSrc`, `scriptSrc`, `styleSrc`, `imgSrc`, `connectSrc`, `nonce(String)`, `blockMixedContent()`
- [ ] `XFrameOption` enum — `DENY`, `SAMEORIGIN`
- [ ] `ReferrerPolicy` enum — full set of valid values
- [ ] Static preset `SecurityHeaders.strict()`, `SecurityHeaders.recommended()`
- [ ] Unit tests — header name/value correctness per spec, CSP string assembly

---

### T1-7 — Encoders

- [ ] `Encoders.toBase64Url(byte[])` → `String` — no padding
- [ ] `Encoders.fromBase64Url(String)` → `byte[]`
- [ ] `Encoders.toHex(byte[])` → `String`
- [ ] `Encoders.fromHex(String)` → `byte[]`
- [ ] `Encoders.toSafeFilename(String)` → `String` — strips/replaces unsafe chars
- [ ] `Encoders.secureRandomBytes(int length)` → `byte[]`
- [ ] Unit tests — round-trip for Base64url and hex, filename edge cases

---

### T1-8 — SessionToken

- [ ] `SessionTokenConfig` builder — `ttlSeconds(long)`, `rotateOnUse(boolean)`, `signingKey(byte[])`
- [ ] `SessionToken` value object — `tokenId`, `subject`, `issuedAt`, `expiresAt`
- [ ] `SessionTokenConfig.issue(String subject)` → `SessionToken`
- [ ] `SessionTokenConfig.validate(SessionToken)` → `boolean`
- [ ] `SessionTokenConfig.rotate(SessionToken)` → `SessionToken` (new token, old invalidated in internal store)
- [ ] `SessionTokenConfig.invalidate(SessionToken)`
- [ ] Internal: in-memory invalidation set (pluggable store interface for external backing)
- [ ] Unit tests — issue/validate cycle, expiry, rotation, invalidation

---

### T1-9 — SecurityContext

- [ ] `SecurityContext` value object — `requestId`, `userId`, `component`
- [ ] `SecurityContext.setCurrent(SecurityContext)` — thread-local set
- [ ] `SecurityContext.getCurrent()` → `SecurityContext` (nullable)
- [ ] `SecurityContext.clear()` — always call in finally
- [ ] Components attach current context to emitted `SecurityEvent` if present
- [ ] Unit tests — set/get/clear cycle, thread isolation (two threads, independent contexts)

---

### T1-10 — Tier 1 Integration & Packaging

- [ ] Integration test: full pipeline using Tier 0 + Tier 1 components
- [ ] FAT JAR updated and tested on Java 8
- [ ] `README.md` updated with Tier 1 examples
- [ ] `CHANGELOG.md` entry for `0.2.0`
- [ ] Git tag `v0.2.0`
- [ ] Consider `mvn install` to local `.m2` for consumption by other local projects

---

## Tier 2 — Platform Adapters
> **Goal:** Thin adapter modules for web and mobile contexts. Core remains untouched.  
> **Exit criteria:** `lorica-web` and `lorica-mobile` modules build and pass tests. `lorica-core` unchanged.

---

### T2-1 — lorica-web

- [ ] `LoricaFilter` — servlet filter that applies a configurable `SecurityPipeline` to request parameters
- [ ] `ServletRequestAdapter` — extracts parameters and headers from `HttpServletRequest` as plain strings for pipeline consumption
- [ ] `ServletResponseAdapter` — applies `SecurityHeaders.asMap()` to `HttpServletResponse`
- [ ] `CsrfFilter` — servlet filter implementing double-submit cookie pattern via `CsrfGuard`
- [ ] Unit tests with mock servlet objects

---

### T2-2 — lorica-mobile

- [ ] Verify all `lorica-core` classes compile against Android SDK minimum target (API 26 / Java 8 equivalent)
- [ ] Identify and document any Bouncy Castle or OWASP Encoder compatibility notes for Android
- [ ] `AndroidSecurityLogger` — implementation using `android.util.Log`
- [ ] Proguard/R8 keep rules for `lorica-core` classes
- [ ] Document integration steps for Android projects

---

### T2-3 — SecurityLogger Implementations

- [ ] `FileSecurityLogger` — appends structured lines to a file, configurable path
- [ ] `RotatingFileSecurityLogger` — rotates at configurable size or daily
- [ ] Both tested independently of servlet context

---

### T2-4 — Tier 2 Packaging

- [ ] All three modules (`lorica-core`, `lorica-web`, `lorica-mobile`) build cleanly from root POM
- [ ] `lorica-web` JAR does not include servlet API (provided scope verified)
- [ ] `CHANGELOG.md` entry for `0.3.0`
- [ ] Git tag `v0.3.0`

---

## Tier 3 — Extras
> **Goal:** Quality-of-life additions and the test infrastructure that makes Lorica trustworthy as a shared library.  
> **Exit criteria:** Rate limiter, TOTP, and attack vector test dataset complete. Optional Spring adapter scaffolded if relevant.

---

### T3-1 — RateLimiter

- [ ] `RateLimiter` builder — `maxRequests(int)`, `windowSeconds(long)`, `keyExtractor(Function<T, String>)`
- [ ] In-memory implementation (sliding window, thread-safe)
- [ ] `RateLimiterStore` interface — for external backing (Redis, DB) by caller
- [ ] `RateLimiter.check(T context)` → `RateLimitResult` (allowed/denied + remaining)
- [ ] Unit tests — window behavior, concurrent access, store interface contract

---

### T3-2 — TOTP (TokenUtil extension)

- [ ] `TotpConfig` builder — `secretKey(byte[])`, `digits(int)`, `windowSteps(int)`
- [ ] `TotpConfig.generate()` → current TOTP code
- [ ] `TotpConfig.validate(String code)` → `boolean` — validates within window
- [ ] `TotpConfig.generateSecret()` → `byte[]` — for enrollment
- [ ] Unit tests — valid code in window, expired code outside window, window tolerance

---

### T3-3 — lorica-test Attack Vector Dataset

- [ ] OWASP SQL injection test vectors — curated list as a `TestVectors` utility class
- [ ] OWASP XSS test vectors — per encoding context
- [ ] Path traversal payloads
- [ ] Common password deny-list (top 1000) — also used by `PasswordPolicy`
- [ ] `AttackVectorRunner` — utility to run any `Validator` or `Sanitizer` against a named vector set and assert no bypasses

---

### T3-4 — Documentation Pass

- [ ] `README.md` — complete with all tiers, install options (fat JAR / local Maven), and component index
- [ ] Each component has a Javadoc class comment with: purpose, usage example, preset description, Java 8 note if relevant
- [ ] `CONTRIBUTING.md` — build instructions, Java 8 constraint, test requirements
- [ ] `CHANGELOG.md` entry for `1.0.0`
- [ ] Git tag `v1.0.0`

---

## Deferred / Out of Scope for v1.0

| Item | Reason deferred |
|---|---|
| Maven Central publishing | Requires GPG signing, POM metadata, release pipeline. Not needed until external consumers exist. |
| Spring Boot autoconfigure starter | Separate repo, separate concern. Lorica core must never depend on Spring. |
| Gradle build support | Maven is sufficient for now. Gradle wrapper can be added post-1.0 if needed. |
| Reactive/async pipeline | Out of Java 8 scope cleanly. Deferred to a potential 2.0. |
| Database-backed session store | `RateLimiterStore` and `SessionToken` store interfaces are the hook. Implementations are caller responsibility. |

---

## Notes on Working Pace

Since this is mixed personal/work time, a few practical notes:

- **Tier 0 is the only hard commitment.** Everything from Tier 1 onward is additive.
- **Components are independently shippable.** If you need `HashConfig` in a project before `TokenUtil` exists, that is fine. Drop the JAR, use what works.
- **Don't gold-plate Tier 0.** The interfaces and pipeline are the foundation — get them right. The component implementations in T0 can be lean first passes that get hardened in Tier 1.
- **The test dataset in T3-3 is worth pulling forward.** Even partial, having OWASP vectors in `lorica-test` early means every component is tested against real attack payloads from the start rather than hand-rolled examples.
