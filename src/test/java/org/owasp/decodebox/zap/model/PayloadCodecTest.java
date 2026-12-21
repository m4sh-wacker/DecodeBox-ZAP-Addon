/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 Mohammad Hossein Sadeghian
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.owasp.decodebox.zap.model;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class PayloadCodecTest {

    @Test
    void shouldEncodeAndDecodeUtf8AndPreserveUnicode() {
        String text = "café ☕ سلام";
        byte[] encoded = PayloadCodec.encodeInput(text, InputEncoding.UTF8);
        assertArrayEquals(text.getBytes(StandardCharsets.UTF_8), encoded);

        String latin1ByteString = new String(encoded, StandardCharsets.ISO_8859_1);
        DecodedPayload payload = PayloadCodec.fromSdkByteString(latin1ByteString);
        assertFalse(payload.isBinary());
        assertEquals(text, payload.render(OutputViewMode.AUTO));
        assertEquals(text, payload.getText());
    }

    @Test
    void shouldPreserveExactBinaryBytesIncludingNulAndHighBytes() {
        String sdkByteString = "\u0000\u0080\u00ff\rA";
        DecodedPayload payload = PayloadCodec.fromSdkByteString(sdkByteString);

        assertTrue(payload.isBinary());
        assertArrayEquals(
                new byte[] {0x00, (byte) 0x80, (byte) 0xFF, 0x0D, 0x41}, payload.getRawBytes());
        assertEquals("00 80 ff 0d 41", payload.render(OutputViewMode.HEX));
        assertEquals("AID/DUE=", payload.render(OutputViewMode.BASE64));
        assertTrue(payload.render(OutputViewMode.AUTO).contains("00000000  00 80 ff 0d 41"));
    }

    @Test
    void shouldDecodeHexAndBase64InputsAndRejectInvalidInputs() {
        assertArrayEquals(
                new byte[] {0x00, (byte) 0x80, (byte) 0xFF},
                PayloadCodec.encodeInput("0x00 80 FF", InputEncoding.HEX));
        assertArrayEquals(
                new byte[] {0x00, (byte) 0x80, (byte) 0xFF},
                PayloadCodec.encodeInput("AID/", InputEncoding.BASE64));

        assertThrows(
                IllegalArgumentException.class,
                () -> PayloadCodec.encodeInput("ABC", InputEncoding.HEX));
        assertThrows(
                IllegalArgumentException.class,
                () -> PayloadCodec.encodeInput("ZZ", InputEncoding.HEX));
        assertThrows(
                IllegalArgumentException.class,
                () -> PayloadCodec.encodeInput("☕", InputEncoding.RAW_BYTES));
    }

    @Test
    void shouldTreatCrlfPlainTextAsDisplayableText() {
        DecodedPayload payload = PayloadCodec.fromSdkByteString("Line1\r\nLine2");
        assertFalse(payload.isBinary());
        assertEquals("Line1\r\nLine2", payload.getText());
    }
}
