/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.zip.ZipFile;
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
import org.junit.jupiter.api.Test;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;
import org.owasp.decodebox.zap.runtime.GraalJsDecodeBoxEngine;

class BundledSdkSourceTest {

    @Test
    void loadsAndExecutesDefaultSdkOffline() {
        var config =
                new SdkSourceConfig(
                        null,
                        "unusable hosted URL",
                        "unusable self-hosted URL",
                        "a".repeat(64),
                        Map.of());
        try (var engine =
                new GraalJsDecodeBoxEngine(
                        BundledSdkSourceTest::newGraalEngine, () -> config, null)) {
            var result = engine.initialize().join();
            var metadata = result.metadata();
            assertEquals(ActiveSdkSourceKind.BUNDLED, metadata.getSourceKind());
            assertEquals(BundledSdkSource.LOCATION, metadata.getSourceLocation());
            assertEquals(BundledSdkSource.SHA256, metadata.getSha256());
            assertFalse(metadata.isLoadedFromCache());
            assertEquals("1.0.0", metadata.getApiVersion());
            assertEquals("0.3.4", metadata.getEngineVersion());
            assertEquals("graaljs-java", metadata.getRuntimeName());
            var decoded =
                    engine.executeOperation(
                                    "from-base64",
                                    "SGVsbG8=".getBytes(StandardCharsets.US_ASCII),
                                    Map.of())
                            .join();
            assertEquals("Hello", decoded.getPayload().getText());
        }
    }

    private static ScriptEngine newGraalEngine() {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("graal.js");
        assertNotNull(engine);
        // Reproduce the minimum ZAP GraalJS wrapper's Nashorn mode and Java host interop.
        engine.put("polyglot.js.nashorn-compat", true);
        engine.put("polyglot.js.allowAllAccess", true);
        return engine;
    }

    @Test
    void rejectsMissingEmptyAndModifiedResourcesBeforeEvaluation() {
        assertEquals(
                DecodeBoxSdkException.INVALID_JS_BUNDLE,
                assertThrows(DecodeBoxSdkException.class, () -> BundledSdkSource.readBundle(null))
                        .getErrorCode());
        assertEquals(
                DecodeBoxSdkException.INVALID_JS_BUNDLE,
                assertThrows(
                                DecodeBoxSdkException.class,
                                () ->
                                        BundledSdkSource.readBundle(
                                                new ByteArrayInputStream(new byte[0])))
                        .getErrorCode());
        assertEquals(
                DecodeBoxSdkException.CHECKSUM_MISMATCH,
                assertThrows(
                                DecodeBoxSdkException.class,
                                () ->
                                        BundledSdkSource.readBundle(
                                                new ByteArrayInputStream(
                                                        "globalThis.DecodeBox = {};"
                                                                .getBytes(StandardCharsets.UTF_8))))
                        .getErrorCode());
    }

    @Test
    void packagedAddOnContainsTheVerifiedSdk() throws Exception {
        try (var zip = new ZipFile(System.getProperty("decodebox.test.addOn"))) {
            var entry = zip.getEntry(BundledSdkSource.RESOURCE.substring(1));
            assertNotNull(entry, "SDK missing from .zap");
            assertEquals(
                    BundledSdkSource.SHA256,
                    BundledSdkSource.readBundle(zip.getInputStream(entry)).sha256());
        }
    }
}
