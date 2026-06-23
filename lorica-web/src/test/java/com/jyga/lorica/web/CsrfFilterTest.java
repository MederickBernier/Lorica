package com.jyga.lorica.web;

import com.jyga.lorica.guard.CsrfGuard;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CsrfFilterTest {

    private final CsrfGuard guard = CsrfGuard.builder().build();
    private final CsrfFilter filter = CsrfFilter.builder().csrfGuard(guard).build();

    private HttpServletRequest request(String method, String cookieToken, String headerToken) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getMethod()).thenReturn(method);
        if (cookieToken != null) {
            when(request.getCookies()).thenReturn(new Cookie[]{new Cookie(guard.cookieName(), cookieToken)});
        } else {
            when(request.getCookies()).thenReturn(null);
        }
        when(request.getHeader(guard.headerName())).thenReturn(headerToken);
        return request;
    }

    @Test
    void safeMethodPassesThrough() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getMethod()).thenReturn("GET");
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
        verify(response, never()).sendError(org.mockito.ArgumentMatchers.anyInt());
    }

    @Test
    void postWithMatchingTokensPasses() throws Exception {
        String token = guard.generateToken();
        HttpServletRequest request = request("POST", token, token);
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
    }

    @Test
    void postWithMismatchedTokensRejected() throws Exception {
        HttpServletRequest request = request("POST", guard.generateToken(), guard.generateToken());
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verify(response).sendError(403);
        verify(chain, never()).doFilter(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void postWithMissingTokenRejected() throws Exception {
        HttpServletRequest request = request("POST", null, null);
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verify(response).sendError(403);
    }
}
