package com.jyga.lorica.integration;

import com.jyga.lorica.context.SecurityContext;
import com.jyga.lorica.guard.CsrfGuard;
import com.jyga.lorica.hash.HashConfig;
import com.jyga.lorica.http.CorsPolicy;
import com.jyga.lorica.http.SecurityHeaders;
import com.jyga.lorica.password.PasswordPolicy;
import com.jyga.lorica.session.SessionToken;
import com.jyga.lorica.session.SessionTokenConfig;
import com.jyga.lorica.token.TokenResult;
import com.jyga.lorica.token.TokenUtil;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Exercises Tier 1 components together along a realistic registration → login flow.
 */
class Tier1IntegrationTest {

    private static final byte[] KEY = "tier1-integration-signing-key-32".getBytes(StandardCharsets.UTF_8);

    @Test
    void registrationAndLoginFlow() {
        SecurityContext.setCurrent(new SecurityContext("req-100", "anonymous", "signup"));
        try {
            // 1. Enforce password policy, then hash with Argon2id.
            PasswordPolicy policy = PasswordPolicy.owasp();
            char[] password = "a-Strong-Passphrase-99".toCharArray();
            assertThat(policy.validate(password).valid()).isTrue();

            HashConfig hashConfig = HashConfig.recommended();
            String stored = hashConfig.hash(password);
            assertThat(hashConfig.verify("a-Strong-Passphrase-99".toCharArray(), stored)).isTrue();

            // 2. Issue a signed session + a bearer token for the authenticated user.
            SessionTokenConfig sessions = SessionTokenConfig.builder()
                .signingKey(KEY).ttlSeconds(1800).build();
            SessionToken session = sessions.issue("user-100");
            assertThat(sessions.validate(session)).isTrue();

            TokenUtil tokens = TokenUtil.builder().signingKey(KEY).ttlSeconds(900).build();
            TokenResult tokenResult = tokens.validate(tokens.generate("user-100"));
            assertThat(tokenResult.valid()).isTrue();
            assertThat(tokenResult.subject()).isEqualTo("user-100");

            // 3. CSRF double-submit holds for a matching pair.
            CsrfGuard csrf = CsrfGuard.builder().build();
            String csrfToken = csrf.generateToken();
            assertThat(csrf.validateDoubleSubmit(csrfToken, csrfToken)).isTrue();

            // 4. Response carries CORS + security headers for the allowed origin.
            CorsPolicy cors = CorsPolicy.builder()
                .allowOrigins("https://app.example.com").allowCredentials(true).build();
            Map<String, String> corsHeaders = cors.buildResponseHeaders("https://app.example.com");
            assertThat(corsHeaders).containsEntry("Access-Control-Allow-Credentials", "true");

            Map<String, String> secHeaders = SecurityHeaders.recommended().asMap();
            assertThat(secHeaders).containsEntry("X-Content-Type-Options", "nosniff");

            // 5. Rotating the session invalidates the old handle.
            SessionToken rotated = sessions.rotate(session);
            assertThat(sessions.validate(session)).isFalse();
            assertThat(sessions.validate(rotated)).isTrue();
        } finally {
            SecurityContext.clear();
        }
    }
}
