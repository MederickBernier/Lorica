package com.jyga.lorica.web;

import com.jyga.lorica.encode.EncodingContext;
import com.jyga.lorica.encode.HtmlEncoder;
import com.jyga.lorica.http.SecurityHeaders;
import com.jyga.lorica.pipeline.SecurityPipeline;
import com.jyga.lorica.pipeline.ViolationPolicy;
import com.jyga.lorica.validation.InputValidator;
import com.jyga.lorica.validation.rules.LengthRule;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class LoricaFilterTest {

    private HttpServletRequest requestWithParams(Map<String, String[]> params) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getParameterMap()).thenReturn(params);
        return request;
    }

    @Test
    void validInputProceedsAndAppliesHeaders() throws Exception {
        SecurityPipeline pipeline = SecurityPipeline.builder()
            .validate(InputValidator.builder().add(LengthRule.max(50)).build())
            .onViolation(ViolationPolicy.REJECT)
            .build();
        LoricaFilter filter = LoricaFilter.builder()
            .pipeline(pipeline)
            .securityHeaders(SecurityHeaders.recommended())
            .build();

        HttpServletRequest request = requestWithParams(Map.of("q", new String[]{"hello"}));
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verify(response).setHeader("X-Content-Type-Options", "nosniff");
        verify(chain).doFilter(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.eq(response));
    }

    @Test
    void invalidInputRejectedWithoutChain() throws Exception {
        SecurityPipeline pipeline = SecurityPipeline.builder()
            .validate(InputValidator.builder().add(LengthRule.max(3)).build())
            .onViolation(ViolationPolicy.REJECT)
            .build();
        LoricaFilter filter = LoricaFilter.builder().pipeline(pipeline).rejectStatus(400).build();

        HttpServletRequest request = requestWithParams(Map.of("q", new String[]{"toolong"}));
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verify(response).sendError(400);
        verify(chain, never()).doFilter(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void sanitizePipelineRewritesParameterValue() throws Exception {
        SecurityPipeline pipeline = SecurityPipeline.builder()
            .sanitize(HtmlEncoder.forContext(EncodingContext.TEXT))
            .onViolation(ViolationPolicy.SANITIZE_AND_CONTINUE)
            .build();
        LoricaFilter filter = LoricaFilter.builder().pipeline(pipeline).build();

        HttpServletRequest request = requestWithParams(Map.of("q", new String[]{"<script>"}));
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        ArgumentCaptor<ServletRequest> wrapped = ArgumentCaptor.forClass(ServletRequest.class);
        verify(chain).doFilter(wrapped.capture(), org.mockito.ArgumentMatchers.eq(response));
        String value = ((HttpServletRequest) wrapped.getValue()).getParameter("q");
        assertThat(value).doesNotContain("<script>").contains("&lt;");
    }

    @Test
    void buildRejectsMissingPipeline() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> LoricaFilter.builder().build())
            .isInstanceOf(IllegalStateException.class);
    }
}
