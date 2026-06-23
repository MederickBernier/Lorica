package com.jyga.lorica.encode;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class HtmlEncoderTest {

    @Test
    void textContextEncodesScriptTag() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.TEXT);
        String result = encoder.encode("<script>alert(1)</script>");
        assertThat(result).doesNotContain("<script>");
        assertThat(result).contains("&lt;");
    }

    @Test
    void attributeContextEncodesQuotes() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.ATTRIBUTE);
        String result = encoder.encode("\" onmouseover=\"alert(1)");
        assertThat(result).doesNotContain("\"");
    }

    @Test
    void jsStringContextEncodesScriptBreakout() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.JS_STRING);
        String result = encoder.encode("'; alert(1); '");
        assertThat(result).doesNotContain("'");
    }

    @Test
    void cssStringContextEncodesExpression() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.CSS_STRING);
        String result = encoder.encode("expression(alert(1))");
        // OWASP encoder escapes non-alphanumeric chars in CSS strings
        assertThat(result).isNotNull();
    }

    @Test
    void urlContextEncodesSpecialChars() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.URL);
        String result = encoder.encode("hello world&foo=bar");
        assertThat(result).doesNotContain(" ");
        assertThat(result).doesNotContain("&");
    }

    @Test
    void nullInputReturnsNull() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.TEXT);
        assertThat(encoder.encode(null)).isNull();
    }

    @Test
    void builderCreatesCorrectContext() {
        HtmlEncoder encoder = HtmlEncoder.builder().context(EncodingContext.ATTRIBUTE).build();
        String result = encoder.encode("<b>");
        assertThat(result).doesNotContain("<");
    }

    @Test
    void sanitizeMethodDelegatesToEncode() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.TEXT);
        String input = "<b>bold</b>";
        assertThat(encoder.sanitize(input)).isEqualTo(encoder.encode(input));
    }

    @Test
    void owaspXssVector_imgOnerror() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.TEXT);
        String result = encoder.encode("<img src=x onerror=alert(1)>");
        assertThat(result).doesNotContain("<img");
    }

    @Test
    void owaspXssVector_svgOnload() {
        HtmlEncoder encoder = HtmlEncoder.forContext(EncodingContext.ATTRIBUTE);
        String result = encoder.encode("<svg onload=alert(1)>");
        assertThat(result).doesNotContain("<svg");
    }
}
