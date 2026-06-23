package com.jyga.lorica.session;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Thread-safe in-memory {@link SessionStore}. Suitable for single-node use. */
public final class InMemorySessionStore implements SessionStore {

    private final Set<String> active = ConcurrentHashMap.newKeySet();

    @Override
    public void register(String tokenId) {
        active.add(tokenId);
    }

    @Override
    public boolean isActive(String tokenId) {
        return active.contains(tokenId);
    }

    @Override
    public void invalidate(String tokenId) {
        active.remove(tokenId);
    }
}
