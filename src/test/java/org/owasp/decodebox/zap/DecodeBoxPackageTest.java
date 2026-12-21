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
package org.owasp.decodebox.zap;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.util.zip.ZipFile;
import org.junit.jupiter.api.Test;
import org.owasp.decodebox.zap.sdk.BundledSdk;
import org.owasp.decodebox.zap.sdk.SdkSecurityPolicy;
import org.zaproxy.zap.control.AddOn;

class DecodeBoxPackageTest {
    @Test
    void zapCanReadTheManifestAndTheArchiveContainsTheVerifiedSdk() throws Exception {
        Path path = Path.of(System.getProperty("decodebox.archive"));
        AddOn addon = new AddOn(path);
        assertEquals("decodebox", addon.getId());
        assertEquals("DecodeBox", addon.getName());
        assertEquals(System.getProperty("decodebox.version"), addon.getVersion().toString());
        assertEquals(System.getProperty("decodebox.zapVersion"), addon.getNotBeforeVersion());
        assertTrue(addon.getExtensions().contains(ExtensionDecodeBox.class.getName()));
        assertTrue(addon.getIdsAddOnDependencies().contains("graaljs"));

        try (ZipFile zip = new ZipFile(path.toFile())) {
            String sdk =
                    SdkSecurityPolicy.validateAndDecodeBundleBytes(
                            read(zip, BundledSdk.RESOURCE.substring(1)), path.toString());
            assertEquals(BundledSdk.load(), sdk);
            assertTrue(sdk.contains("The OWASP Foundation and the OWASP DecodeBox contributors"));
            assertTrue(sdk.contains("Apache License"));
            assertTrue(sdk.contains("## @exodus/bytes"));
            assertTrue(sdk.contains("## whatwg-url"));
            String notice = new String(read(zip, "decodebox/SDK-NOTICE.txt"), UTF_8);
            assertTrue(notice.contains(SdkSecurityPolicy.SDK_SHA256));
            assertTrue(notice.contains("b02360a62e41c101887cc4a579a67800ee29d34d"));
            assertTrue(notice.contains("v0.3.5"));
            try (var bridge =
                    ExtensionDecodeBox.class.getResourceAsStream("/decodebox/zap-bridge.js")) {
                assertNotNull(bridge);
                assertArrayEquals(bridge.readAllBytes(), read(zip, "decodebox/zap-bridge.js"));
            }
        }
    }

    private static byte[] read(ZipFile zip, String name) throws IOException {
        var entry = zip.getEntry(name);
        assertNotNull(entry, name);
        try (var stream = zip.getInputStream(entry)) {
            return stream.readAllBytes();
        }
    }
}
