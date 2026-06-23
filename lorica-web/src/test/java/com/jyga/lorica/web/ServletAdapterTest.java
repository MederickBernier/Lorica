package com.jyga.lorica.web;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ServletAdapterTest {

    @Test
    void applyHeadersSetsEachEntry() {
        HttpServletResponse response = mock(HttpServletResponse.class);
        ServletResponseAdapter.applyHeaders(response, Map.of("X-A", "1", "X-B", "2"));
        verify(response).setHeader("X-A", "1");
        verify(response).setHeader("X-B", "2");
    }

    @Test
    void headersReadFromRequest() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeaderNames()).thenReturn(Collections.enumeration(java.util.List.of("Origin", "Accept")));
        when(request.getHeader("Origin")).thenReturn("https://app.test");
        when(request.getHeader("Accept")).thenReturn("text/html");

        Map<String, String> headers = ServletRequestAdapter.headers(request);
        assertThat(headers).containsEntry("Origin", "https://app.test").containsEntry("Accept", "text/html");
        assertThat(ServletRequestAdapter.origin(request)).isEqualTo("https://app.test");
    }

    @Test
    void cookieValueFoundByName() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getCookies()).thenReturn(new Cookie[]{new Cookie("CSRF-TOKEN", "abc"), new Cookie("sid", "x")});
        assertThat(ServletRequestAdapter.cookieValue(request, "CSRF-TOKEN")).isEqualTo("abc");
        assertThat(ServletRequestAdapter.cookieValue(request, "missing")).isNull();
    }

    @Test
    void cookieValueNullWhenNoCookies() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getCookies()).thenReturn(null);
        assertThat(ServletRequestAdapter.cookieValue(request, "CSRF-TOKEN")).isNull();
    }
}
