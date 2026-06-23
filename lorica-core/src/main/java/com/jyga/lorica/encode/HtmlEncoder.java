package com.jyga.lorica.encode;

import com.jyga.lorica.core.Sanitizer;
import org.owasp.encoder.Encode;

/**
 * Context-aware XSS prevention. Delegates to OWASP Java Encoder for all encoding.
 * Always use the most specific context — using TEXT in an attribute context is unsafe.
 */
public final class HtmlEncoder implements Sanitizer {

    private final EncodingContext context;

    private HtmlEncoder(EncodingContext context) {
        this.context = context;
    }

    public static HtmlEncoder forContext(EncodingContext context) {
        return new HtmlEncoder(context);
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    public String sanitize(String input) {
        return encode(input);
    }

    public String encode(String input) {
        if (input == null) return null;
        return switch (context) {
            case TEXT -> Encode.forHtml(input);
            case ATTRIBUTE -> Encode.forHtmlAttribute(input);
            case JS_STRING -> Encode.forJavaScript(input);
            case CSS_STRING -> Encode.forCssString(input);
            case URL -> Encode.forUriComponent(input);
        };
    }

    public static final class Builder {
        private EncodingContext context = EncodingContext.TEXT;

        public Builder context(EncodingContext context) {
            this.context = context;
            return this;
        }

        public HtmlEncoder build() {
            return new HtmlEncoder(context);
        }
    }
}
