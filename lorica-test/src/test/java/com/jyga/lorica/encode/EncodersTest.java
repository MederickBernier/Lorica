package com.jyga.lorica.encode;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EncodersTest {

    @Test
    void base64UrlRoundTrips() {
        byte[] data = "lorica?/+secret".getBytes(StandardCharsets.UTF_8);
        String encoded = Encoders.toBase64Url(data);
        assertThat(encoded).doesNotContain("=", "/", "+");
        assertThat(Encoders.fromBase64Url(encoded)).isEqualTo(data);
    }

    @Test
    void hexRoundTrips() {
        byte[] data = {0x00, (byte) 0xFF, 0x10, (byte) 0xAB};
        String hex = Encoders.toHex(data);
        assertThat(hex).isEqualTo("00ff10ab");
        assertThat(Encoders.fromHex(hex)).isEqualTo(data);
    }

    @Test
    void fromHexAcceptsUpperCase() {
        assertThat(Encoders.fromHex("00FF10AB")).isEqualTo(new byte[]{0x00, (byte) 0xFF, 0x10, (byte) 0xAB});
    }

    @Test
    void fromHexRejectsOddLength() {
        assertThatThrownBy(() -> Encoders.fromHex("abc"))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void fromHexRejectsNonHex() {
        assertThatThrownBy(() -> Encoders.fromHex("zz"))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void toSafeFilenameStripsUnsafeChars() {
        assertThat(Encoders.toSafeFilename("../etc/passwd")).isEqualTo(".._etc_passwd");
        assertThat(Encoders.toSafeFilename("my report (final).txt")).isEqualTo("my_report_final_.txt");
        assertThat(Encoders.toSafeFilename("café.png")).isEqualTo("caf_.png");
    }

    @Test
    void toSafeFilenameRejectsEmptyResult() {
        assertThatThrownBy(() -> Encoders.toSafeFilename("///"))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Encoders.toSafeFilename(".."))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void secureRandomBytesHasRequestedLength() {
        assertThat(Encoders.secureRandomBytes(32)).hasSize(32);
    }

    @Test
    void secureRandomBytesAreNotRepeated() {
        byte[] a = Encoders.secureRandomBytes(32);
        byte[] b = Encoders.secureRandomBytes(32);
        assertThat(Arrays.equals(a, b)).isFalse();
    }
}
