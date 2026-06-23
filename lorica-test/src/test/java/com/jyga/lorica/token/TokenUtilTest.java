package com.jyga.lorica.token;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TokenUtilTest {

    private static final byte[] KEY = "super-secret-signing-key-0123456".getBytes(StandardCharsets.UTF_8);

    private TokenUtil tokenUtil() {
        return TokenUtil.builder().signingKey(KEY).ttlSeconds(3600).build();
    }

    @Test
    void validTokenValidatesAndYieldsSubject() {
        TokenUtil util = tokenUtil();
        TokenResult result = util.validate(util.generate("user-42"));
        assertThat(result.valid()).isTrue();
        assertThat(result.subject()).isEqualTo("user-42");
        assertThat(result.subjectIfValid()).contains("user-42");
    }

    @Test
    void expiredTokenRejected() {
        TokenUtil util = TokenUtil.builder().signingKey(KEY).ttlSeconds(-10).build();
        TokenResult result = util.validate(util.generate("user-42"));
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("token.expired");
    }

    @Test
    void tamperedPayloadRejected() {
        TokenUtil util = tokenUtil();
        String token = util.generate("user-42");
        String[] parts = token.split("\\.");
        String forged = util.generate("admin").split("\\.")[0] + "." + parts[1] + "." + parts[2] + "." + parts[3];
        TokenResult result = util.validate(forged);
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("token.signature");
    }

    @Test
    void tamperedSignatureRejected() {
        TokenUtil util = tokenUtil();
        String token = util.generate("user-42");
        String forged = token.substring(0, token.length() - 4) + "AAAA";
        TokenResult result = util.validate(forged);
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("token.signature");
    }

    @Test
    void wrongKeyRejected() {
        TokenUtil signer = tokenUtil();
        TokenUtil verifier = TokenUtil.builder()
            .signingKey("a-totally-different-signing-key!!".getBytes(StandardCharsets.UTF_8))
            .build();
        TokenResult result = verifier.validate(signer.generate("user-42"));
        assertThat(result.valid()).isFalse();
        assertThat(result.violations().get(0).rule()).isEqualTo("token.signature");
    }

    @Test
    void malformedTokenRejected() {
        TokenUtil util = tokenUtil();
        assertThat(util.validate("not-a-token").violations().get(0).rule()).isEqualTo("token.malformed");
        assertThat(util.validate(null).violations().get(0).rule()).isEqualTo("token.malformed");
        assertThat(util.validate("a.b.c.d").valid()).isFalse();
    }

    @Test
    void sha512AlgorithmRoundTrips() {
        TokenUtil util = TokenUtil.builder()
            .signingKey(KEY).algorithm(TokenAlgorithm.HMAC_SHA512).ttlSeconds(3600).build();
        assertThat(util.validate(util.generate("user-42")).valid()).isTrue();
    }

    @Test
    void buildRejectsEmptyKey() {
        assertThatThrownBy(() -> TokenUtil.builder().signingKey(new byte[0]).build())
            .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> TokenUtil.builder().build())
            .isInstanceOf(IllegalStateException.class);
    }
}
