package com.jyga.lorica.context;

/**
 * Per-request security metadata, carried on a thread-local so components can
 * attach it to emitted events without threading it through every call.
 *
 * <p>Always {@link #clear()} in a {@code finally} block at the end of a request
 * to avoid leaking context onto a pooled thread.
 */
public record SecurityContext(String requestId, String userId, String component) {

    private static final ThreadLocal<SecurityContext> CURRENT = new ThreadLocal<>();

    /** Binds the context to the current thread. */
    public static void setCurrent(SecurityContext context) {
        CURRENT.set(context);
    }

    /** The context bound to the current thread, or {@code null} if none. */
    public static SecurityContext getCurrent() {
        return CURRENT.get();
    }

    /** Removes any context bound to the current thread. */
    public static void clear() {
        CURRENT.remove();
    }
}
