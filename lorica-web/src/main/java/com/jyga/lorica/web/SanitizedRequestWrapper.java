package com.jyga.lorica.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import java.util.Collections;
import java.util.Enumeration;
import java.util.Map;

/**
 * Wraps a request so downstream code sees pipeline-sanitized parameter values
 * instead of the raw ones. Only the parameter accessors are overridden; every
 * other call delegates to the wrapped request.
 */
public final class SanitizedRequestWrapper extends HttpServletRequestWrapper {

    private final Map<String, String[]> sanitized;

    public SanitizedRequestWrapper(HttpServletRequest request, Map<String, String[]> sanitized) {
        super(request);
        this.sanitized = sanitized;
    }

    @Override
    public String getParameter(String name) {
        String[] values = sanitized.get(name);
        return (values != null && values.length > 0) ? values[0] : null;
    }

    @Override
    public String[] getParameterValues(String name) {
        return sanitized.get(name);
    }

    @Override
    public Map<String, String[]> getParameterMap() {
        return Collections.unmodifiableMap(sanitized);
    }

    @Override
    public Enumeration<String> getParameterNames() {
        return Collections.enumeration(sanitized.keySet());
    }
}
