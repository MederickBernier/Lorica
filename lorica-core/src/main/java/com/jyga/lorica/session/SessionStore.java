package com.jyga.lorica.session;

/**
 * Backing store for active session token ids. The default is in-memory; a
 * caller can supply a shared/external implementation (Redis, DB) to invalidate
 * across nodes. Implementations must be thread-safe.
 */
public interface SessionStore {

    /** Marks a token id as active. */
    void register(String tokenId);

    /** True if the token id is currently active (registered and not invalidated). */
    boolean isActive(String tokenId);

    /** Removes a token id, ending its session. Idempotent. */
    void invalidate(String tokenId);
}
