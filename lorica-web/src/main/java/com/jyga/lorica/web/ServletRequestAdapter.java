package com.jyga.lorica.web;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Extracts plain data from a {@link HttpServletRequest} for consumption by
 * {@code lorica-core} components, keeping core free of any servlet dependency.
 */
public final class ServletRequestAdapter {

    private ServletRequestAdapter() {
    }

    /** All request parameters as a name → values map. */
    public static Map<String, String[]> parameters(HttpServletRequest request) {
        return request.getParameterMap();
    }

    /** All request headers as a name → (first) value map, in request order. */
    public static Map<String, String> headers(HttpServletRequest request) {
        Map<String, String> headers = new LinkedHashMap<>();
        java.util.Enumeration<String> names = request.getHeaderNames();
        if (names != null) {
            for (String name : Collections.list(names)) {
                headers.put(name, request.getHeader(name));
            }
        }
        return headers;
    }

    /** The {@code Origin} header, or {@code null} if absent. */
    public static String origin(HttpServletRequest request) {
        return request.getHeader("Origin");
    }

    /** Value of the named cookie, or {@code null} if not present. */
    public static String cookieValue(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        for (Cookie cookie : cookies) {
            if (cookie.getName().equals(name)) {
                return cookie.getValue();
            }
        }
        return null;
    }
}
