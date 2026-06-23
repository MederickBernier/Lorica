package com.jyga.lorica.web;

import jakarta.servlet.http.HttpServletResponse;

import java.util.Map;

/**
 * Applies header maps produced by core components (e.g.
 * {@code SecurityHeaders.asMap()}, {@code CorsPolicy.buildResponseHeaders(...)})
 * onto a {@link HttpServletResponse}.
 */
public final class ServletResponseAdapter {

    private ServletResponseAdapter() {
    }

    /** Sets each entry as a response header, overwriting any existing value. */
    public static void applyHeaders(HttpServletResponse response, Map<String, String> headers) {
        headers.forEach(response::setHeader);
    }
}
