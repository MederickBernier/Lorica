package com.jyga.lorica.web;

import com.jyga.lorica.core.ProcessedInput;
import com.jyga.lorica.http.CorsPolicy;
import com.jyga.lorica.http.SecurityHeaders;
import com.jyga.lorica.pipeline.SecurityPipeline;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Applies a {@link SecurityPipeline} to every request parameter and, optionally,
 * {@link SecurityHeaders} and a {@link CorsPolicy} to the response.
 *
 * <p>If any value fails validation the request is rejected with the configured
 * status (default 400) and the chain is not invoked. Otherwise the request is
 * wrapped so downstream code sees the pipeline's (possibly sanitized) values.
 */
public final class LoricaFilter implements Filter {

    private final SecurityPipeline pipeline;
    private final SecurityHeaders securityHeaders;
    private final CorsPolicy cors;
    private final int rejectStatus;

    private LoricaFilter(Builder builder) {
        this.pipeline = builder.pipeline;
        this.securityHeaders = builder.securityHeaders;
        this.cors = builder.cors;
        this.rejectStatus = builder.rejectStatus;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;

        applyResponseHeaders(httpRequest, httpResponse);

        Map<String, String[]> sanitized = new LinkedHashMap<>();
        for (Map.Entry<String, String[]> entry : ServletRequestAdapter.parameters(httpRequest).entrySet()) {
            String[] rawValues = entry.getValue();
            String[] cleanValues = new String[rawValues.length];
            for (int i = 0; i < rawValues.length; i++) {
                ProcessedInput processed = pipeline.process(rawValues[i]);
                if (!processed.valid()) {
                    httpResponse.sendError(rejectStatus);
                    return;
                }
                cleanValues[i] = processed.value();
            }
            sanitized.put(entry.getKey(), cleanValues);
        }

        chain.doFilter(new SanitizedRequestWrapper(httpRequest, sanitized), httpResponse);
    }

    private void applyResponseHeaders(HttpServletRequest request, HttpServletResponse response) {
        if (securityHeaders != null) {
            ServletResponseAdapter.applyHeaders(response, securityHeaders.asMap());
        }
        if (cors != null) {
            String origin = ServletRequestAdapter.origin(request);
            if (cors.isOriginAllowed(origin)) {
                ServletResponseAdapter.applyHeaders(response, cors.buildResponseHeaders(origin));
            }
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private SecurityPipeline pipeline;
        private SecurityHeaders securityHeaders;
        private CorsPolicy cors;
        private int rejectStatus = 400;

        public Builder pipeline(SecurityPipeline pipeline) {
            this.pipeline = pipeline;
            return this;
        }

        public Builder securityHeaders(SecurityHeaders securityHeaders) {
            this.securityHeaders = securityHeaders;
            return this;
        }

        public Builder cors(CorsPolicy cors) {
            this.cors = cors;
            return this;
        }

        public Builder rejectStatus(int rejectStatus) {
            this.rejectStatus = rejectStatus;
            return this;
        }

        public LoricaFilter build() {
            if (pipeline == null) {
                throw new IllegalStateException("Pipeline must not be null");
            }
            return new LoricaFilter(this);
        }
    }
}
