# Lorica

A Java 25 application security library.

> *Lorica* — Roman segmented armor. A hardened security layer you drop into any Java 25+ project.

## Status

**v0.2.0-SNAPSHOT** — Tier 0 + Tier 1 complete; retargeted to Java 25.

## Modules

| Module | Purpose |
|---|---|
| `lorica-core` | Core security components |
| `lorica-web` | Jakarta Servlet adapter filters (`LoricaFilter`, `CsrfFilter`) |
| `lorica-bom` | Dependency version management |
| `lorica-test` | Unit + integration test suite |

## Requirements

- Java 25+ (JDK with `javac`)
- Maven 3.6+

## Quick Start

Add the fat JAR to your classpath (no Maven required):

```
lorica-core-0.2.0-SNAPSHOT-shaded.jar
```

Or install to local Maven and declare the dependency:

```xml
<dependency>
    <groupId>com.jyga.lorica</groupId>
    <artifactId>lorica-core</artifactId>
    <version>0.2.0-SNAPSHOT</version>
</dependency>
```

## Tier 0 Components

### SecurityPipeline

Compose validation and sanitization steps:

```java
SecurityPipeline pipeline = SecurityPipeline.builder()
    .validate(InputValidator.builder()
        .add(NotBlankRule.INSTANCE)
        .add(LengthRule.max(200))
        .build())
    .sanitize(HtmlEncoder.forContext(EncodingContext.TEXT))
    .onViolation(ViolationPolicy.REJECT)
    .build();

ProcessedInput result = pipeline.process(userInput);
result.ifValid(safe -> saveToDb(safe));
result.ifViolated(violations -> log(violations));
```

### SqlGuard — SQL injection prevention

```java
SqlGuard guard = SqlGuard.builder()
    .dialect(SqlDialect.POSTGRES)
    .build();

// Escape a dynamic identifier (table/column name)
String safeCol = guard.escapeIdentifier(userColumnName);

// Check an expression
boolean safe = guard.isSafeExpression(value);
```

### HtmlEncoder — XSS prevention

```java
// Context-aware — always use the most specific context
HtmlEncoder textEncoder = HtmlEncoder.forContext(EncodingContext.TEXT);
HtmlEncoder attrEncoder = HtmlEncoder.forContext(EncodingContext.ATTRIBUTE);
HtmlEncoder jsEncoder   = HtmlEncoder.forContext(EncodingContext.JS_STRING);

String safeHtml = textEncoder.encode(userInput);
```

### PathGuard — Path traversal prevention

```java
PathGuard guard = PathGuard.builder()
    .jailRoot(Paths.get("/var/uploads"))
    .rejectNullBytes(true)
    .build();

ValidationResult result = guard.validate(userPath);
// Or throw on traversal:
String safePath = guard.sanitize(userPath);
```

### HashConfig — Password hashing

```java
HashConfig config = HashConfig.recommended(); // Argon2id
char[] password = getPasswordFromUser();

String hash = config.hash(password);
Arrays.fill(password, '\0'); // zero after use

boolean ok = config.verify(submittedPassword, hash);
```

**Important:** `hash(String)` is not provided. Use `char[]` to allow memory zeroing.

### InputValidator & Rules

```java
InputValidator validator = InputValidator.builder()
    .add(NotBlankRule.INSTANCE)
    .add(LengthRule.between(8, 64))
    .add(CharsetRule.printableAscii())
    .build();

ValidationResult result = validator.validate(input);
```

### ByteInputGuard — Binary input validation

```java
byte[] pngMagic = {(byte)0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};

ByteInputGuard guard = ByteInputGuard.builder()
    .maxLength(5 * 1024 * 1024) // 5 MB
    .requireMagicBytes(pngMagic)
    .rejectNullBytes(false)
    .build();

ValidationResult result = guard.validate(fileBytes);
```

## Building

```bash
mvn clean package
```

Fat JAR: `lorica-core/target/lorica-core-*-shaded.jar`

## Running Tests

```bash
mvn test
```

133 tests, all passing.
