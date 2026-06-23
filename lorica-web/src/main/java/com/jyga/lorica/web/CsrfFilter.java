package com.jyga.lorica.web;

import com.jyga.lorica.guard.CsrfGuard;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.util.HashSet;
import java.util.Set;

/**
 * Enforces the CSRF double-submit cookie pattern via {@link CsrfGuard} on
 * state-changing methods. Safe methods (GET/HEAD/OPTIONS) pass through; a
 * protected method without a matching cookie/header pair is rejected with the
 * configured status (default 403).
 */
public final class CsrfFilter implements Filter {

    private final CsrfGuard csrfGuard;
    private final Set<String> protectedMethods;
    private final int rejectStatus;

    private CsrfFilter(Builder builder) {
        this.csrfGuard = builder.csrfGuard;
        this.protectedMethods = builder.protectedMethods;
        this.rejectStatus = builder.rejectStatus;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;

        if (protectedMethods.contains(httpRequest.getMethod().toUpperCase())) {
            String cookieToken = ServletRequestAdapter.cookieValue(httpRequest, csrfGuard.cookieName());
            String headerToken = httpRequest.getHeader(csrfGuard.headerName());
            if (!csrfGuard.validateDoubleSubmit(cookieToken, headerToken)) {
                httpResponse.sendError(rejectStatus);
                return;
            }
        }

        chain.doFilter(request, response);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private CsrfGuard csrfGuard;
        private Set<String> protectedMethods = new HashSet<>(Set.of("POST", "PUT", "DELETE", "PATCH"));
        private int rejectStatus = 403;

        public Builder csrfGuard(CsrfGuard csrfGuard) {
            this.csrfGuard = csrfGuard;
            return this;
        }

        public Builder protectedMethods(Set<String> protectedMethods) {
            Set<String> upper = new HashSet<>();
            for (String method : protectedMethods) {
                upper.add(method.toUpperCase());
            }
            this.protectedMethods = upper;
            return this;
        }

        public Builder rejectStatus(int rejectStatus) {
            this.rejectStatus = rejectStatus;
            return this;
        }

        public CsrfFilter build() {
            if (csrfGuard == null) {
                throw new IllegalStateException("CsrfGuard must not be null");
            }
            return new CsrfFilter(this);
        }
    }
}
