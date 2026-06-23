package com.jyga.lorica.session;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SessionTokenConfigTest {

    private static final byte[] KEY = "session-signing-key-0123456789ab".getBytes(StandardCharsets.UTF_8);

    private SessionTokenConfig config() {
        return SessionTokenConfig.builder().signingKey(KEY).ttlSeconds(1800).build();
    }

    @Test
    void issuedTokenValidates() {
        SessionTokenConfig config = config();
        SessionToken token = config.issue("user-1");
        assertThat(token.subject()).isEqualTo("user-1");
        assertThat(config.validate(token)).isTrue();
    }

    @Test
    void expiredTokenRejected() {
        SessionTokenConfig config = SessionTokenConfig.builder().signingKey(KEY).ttlSeconds(-10).build();
        SessionToken token = config.issue("user-1");
        assertThat(config.validate(token)).isFalse();
    }

    @Test
    void invalidatedTokenRejected() {
        SessionTokenConfig config = config();
        SessionToken token = config.issue("user-1");
        config.invalidate(token);
        assertThat(config.validate(token)).isFalse();
    }

    @Test
    void rotationInvalidatesOldAndIssuesNew() {
        SessionTokenConfig config = config();
        SessionToken original = config.issue("user-1");
        SessionToken rotated = config.rotate(original);

        assertThat(rotated.tokenId()).isNotEqualTo(original.tokenId());
        assertThat(rotated.subject()).isEqualTo("user-1");
        assertThat(config.validate(original)).isFalse();
        assertThat(config.validate(rotated)).isTrue();
    }

    @Test
    void rotateRejectsInvalidToken() {
        SessionTokenConfig config = config();
        SessionToken token = config.issue("user-1");
        config.invalidate(token);
        assertThatThrownBy(() -> config.rotate(token)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void tokenFromDifferentKeyFailsSignature() {
        SessionTokenConfig issuer = config();
        SessionToken token = issuer.issue("user-1");
        SessionTokenConfig other = SessionTokenConfig.builder()
            .signingKey("a-different-session-signing-key!!".getBytes(StandardCharsets.UTF_8))
            .store(new InMemorySessionStore())
            .build();
        assertThat(other.validate(token)).isFalse();
    }

    @Test
    void forgedTokenIdNotInStoreRejected() {
        SessionTokenConfig config = config();
        SessionToken forged = new SessionToken("deadbeef.cafebabe", "attacker",
            java.time.Instant.now(), java.time.Instant.now().plusSeconds(3600));
        assertThat(config.validate(forged)).isFalse();
    }

    @Test
    void buildRejectsEmptyKey() {
        assertThatThrownBy(() -> SessionTokenConfig.builder().signingKey(new byte[0]).build())
            .isInstanceOf(IllegalStateException.class);
    }
}
