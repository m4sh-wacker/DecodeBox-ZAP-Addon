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
package org.owasp.decodebox.zap.sdk;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

class BundledSdkTest {
    @Test
    void verifiesExactClasspathBytesIncludingTheUtf8Signature() throws Exception {
        try (var in = BundledSdk.class.getResourceAsStream(BundledSdk.RESOURCE)) {
            assertNotNull(in);
            byte[] original = in.readAllBytes();
            assertEquals(
                    SdkSecurityPolicy.SDK_SHA256,
                    HexFormat.of()
                            .formatHex(MessageDigest.getInstance("SHA-256").digest(original)));
            assertArrayEquals(original, BundledSdk.load().getBytes(UTF_8));
            original[original.length - 1] ^= 1;
            assertRejected(original, DecodeBoxSdkException.CHECKSUM_MISMATCH);
        }
    }

    @Test
    void rejectsMissingEmptyMalformedAndNonJavaScriptResources() {
        assertEquals(
                DecodeBoxSdkException.INVALID_JS_BUNDLE,
                assertThrows(DecodeBoxSdkException.class, () -> BundledSdk.read(null))
                        .getErrorCode());
        for (String input :
                new String[] {"", "  ", "\ufeff  <html>", "<?xml", "<script>", "var x;\0"}) {
            assertRejected(input.getBytes(UTF_8), DecodeBoxSdkException.INVALID_JS_BUNDLE);
        }
        assertRejected(new byte[] {(byte) 0xc3}, DecodeBoxSdkException.INVALID_JS_BUNDLE);
        assertRejected(
                "globalThis.DecodeBox = {};".getBytes(UTF_8),
                DecodeBoxSdkException.CHECKSUM_MISMATCH);
    }

    @Test
    void stopsReadingAtTheSizeLimitPlusOne() {
        var stream = new ByteArrayInputStream(new byte[SdkSecurityPolicy.MAX_SDK_BYTES + 50]);
        var failure = assertThrows(DecodeBoxSdkException.class, () -> BundledSdk.read(stream));
        assertEquals(DecodeBoxSdkException.SIZE_LIMIT_EXCEEDED, failure.getErrorCode());
        assertEquals(49, stream.available());
    }

    @Test
    void requiresTheSupportedApiMajor() {
        assertTrue(SdkSecurityPolicy.isApiVersionCompatible("1.0.0"));
        assertTrue(SdkSecurityPolicy.isApiVersionCompatible("1.1.0"));
        assertFalse(SdkSecurityPolicy.isApiVersionCompatible("2.0.0"));
        assertFalse(SdkSecurityPolicy.isApiVersionCompatible("1.bad"));
        assertFalse(SdkSecurityPolicy.isApiVersionCompatible(null));
    }

    private static void assertRejected(byte[] bytes, String code) {
        assertEquals(
                code,
                assertThrows(
                                DecodeBoxSdkException.class,
                                () -> BundledSdk.read(new ByteArrayInputStream(bytes)))
                        .getErrorCode());
    }
}
