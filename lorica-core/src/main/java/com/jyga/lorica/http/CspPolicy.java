package com.jyga.lorica.http;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Content-Security-Policy builder. Directives are emitted in insertion order;
 * only directives that were set appear in the header. A nonce, when supplied,
 * is appended to {@code script-src} as {@code 'nonce-...'}.
 */
public final class CspPolicy {

    private final Map<String, List<String>> directives;
    private final String nonce;
    private final boolean blockMixedContent;

    private CspPolicy(Builder builder) {
        this.directives = builder.directives;
        this.nonce = builder.nonce;
        this.blockMixedContent = builder.blockMixedContent;
    }

    /** Assembles the header value, e.g. {@code default-src 'self'; script-src 'self'}. */
    public String toHeaderValue() {
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, List<String>> entry : directives.entrySet()) {
            List<String> sources = new ArrayList<>(entry.getValue());
            if (entry.getKey().equals("script-src") && nonce != null) {
                sources.add("'nonce-" + nonce + "'");
            }
            parts.add(entry.getKey() + " " + String.join(" ", sources));
        }
        if (blockMixedContent) {
            parts.add("block-all-mixed-content");
        }
        return String.join("; ", parts);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final Map<String, List<String>> directives = new LinkedHashMap<>();
        private String nonce;
        private boolean blockMixedContent;

        public Builder defaultSrc(String... sources) {
            return directive("default-src", sources);
        }

        public Builder scriptSrc(String... sources) {
            return directive("script-src", sources);
        }

        public Builder styleSrc(String... sources) {
            return directive("style-src", sources);
        }

        public Builder imgSrc(String... sources) {
            return directive("img-src", sources);
        }

        public Builder connectSrc(String... sources) {
            return directive("connect-src", sources);
        }

        public Builder nonce(String nonce) {
            this.nonce = nonce;
            return this;
        }

        public Builder blockMixedContent() {
            this.blockMixedContent = true;
            return this;
        }

        private Builder directive(String name, String... sources) {
            directives.put(name, Arrays.asList(sources));
            return this;
        }

        public CspPolicy build() {
            return new CspPolicy(this);
        }
    }
}
