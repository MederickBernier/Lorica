package com.jyga.lorica.session;

import java.time.Instant;

/**
 * An issued session. {@code tokenId} is the opaque server-side handle; the rest
 * is metadata. Validity is decided by {@link SessionTokenConfig}/{@link SessionStore},
 * not by trusting fields on a caller-constructed instance.
 */
public record SessionToken(String tokenId, String subject, Instant issuedAt, Instant expiresAt) {
}
