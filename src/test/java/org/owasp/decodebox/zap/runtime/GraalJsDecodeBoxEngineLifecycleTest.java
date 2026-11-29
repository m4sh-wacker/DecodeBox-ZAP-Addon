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
package org.owasp.decodebox.zap.runtime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.Reader;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.script.AbstractScriptEngine;
import javax.script.Bindings;
import javax.script.Invocable;
import javax.script.ScriptContext;
import javax.script.ScriptEngineFactory;
import javax.script.SimpleBindings;
import org.junit.jupiter.api.Test;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.JsonCodec;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.sdk.ActiveSdkSourceKind;
import org.owasp.decodebox.zap.sdk.SdkBundle;
import org.owasp.decodebox.zap.sdk.SdkSource;
import org.owasp.decodebox.zap.sdk.SdkSourceConfig;

class GraalJsDecodeBoxEngineLifecycleTest {

    @Test
    void shouldSerializeEngineAccessOnSingleThreadAndCloseEngineOnUnload() {
        FakeInvocableEngine fakeEngine = new FakeInvocableEngine();
        SdkSource stubSource = offlineStubSource();
        try (GraalJsDecodeBoxEngine engine =
                new GraalJsDecodeBoxEngine(
                        () -> fakeEngine, SdkSourceConfig::defaults, null, cfg -> stubSource)) {
            SdkInitResult init = engine.initialize().join();
            assertEquals("1.0.0", init.metadata().getApiVersion());
            assertEquals(1, init.catalogue().size());

            BakeResultInfo first =
                    engine.executeOperation("to-base64", new byte[] {'H', 'i'}, Map.of()).join();
            BakeResultInfo second =
                    engine.executeOperation("to-base64", new byte[] {'O', 'K'}, Map.of()).join();
            assertEquals("echo:to-base64", first.getPayload().getText());
            assertEquals("echo:to-base64", second.getPayload().getText());
        }

        assertTrue(fakeEngine.closed.get(), "Engine must be closed on dispose");
        assertEquals(
                1, fakeEngine.threadsUsed.size(), "All ScriptEngine calls must run on one thread");
    }

    @Test
    void shouldRejectCallsAfterClose() {
        FakeInvocableEngine fakeEngine = new FakeInvocableEngine();
        GraalJsDecodeBoxEngine engine = new GraalJsDecodeBoxEngine(() -> fakeEngine);
        engine.close();
        CompletionException ex =
                assertThrows(CompletionException.class, () -> engine.initialize().join());
        assertTrue(ex.getCause() instanceof DecodeBoxSdkException);
    }

    @Test
    void shouldRejectUnhealthyApiMetadataOrEmptyOperationCatalogue() {
        List<Map<String, Object>> unhealthyPayloads =
                List.of(
                        Map.of(
                                "apiVersion",
                                "2.0.0",
                                "engineVersion",
                                "0.2.0",
                                "capabilities",
                                Map.of("runtime", "fake"),
                                "operations",
                                List.of(
                                        Map.of(
                                                "id",
                                                "to-base64",
                                                "name",
                                                "To Base64",
                                                "category",
                                                "Data format",
                                                "description",
                                                "Encodes Base64.",
                                                "aliases",
                                                List.of(),
                                                "args",
                                                List.of()))),
                        Map.of(
                                "apiVersion",
                                "1.0.0",
                                "engineVersion",
                                "",
                                "capabilities",
                                Map.of("runtime", "fake"),
                                "operations",
                                List.of(
                                        Map.of(
                                                "id",
                                                "to-base64",
                                                "name",
                                                "To Base64",
                                                "category",
                                                "Data format",
                                                "description",
                                                "Encodes Base64.",
                                                "aliases",
                                                List.of(),
                                                "args",
                                                List.of()))),
                        Map.of(
                                "apiVersion",
                                "1.0.0",
                                "engineVersion",
                                "0.2.0",
                                "capabilities",
                                Map.of("runtime", "fake"),
                                "operations",
                                List.of()));

        SdkSource stubSource = offlineStubSource();
        for (int i = 0; i < unhealthyPayloads.size(); i++) {
            Map<String, Object> badData = unhealthyPayloads.get(i);
            FakeInvocableEngine fakeEngine = new FakeInvocableEngine();
            fakeEngine.customInitPayload = Map.of("ok", true, "data", badData);
            GraalJsDecodeBoxEngine engine =
                    new GraalJsDecodeBoxEngine(
                            () -> fakeEngine, SdkSourceConfig::defaults, null, cfg -> stubSource);
            try {
                CompletionException ex =
                        assertThrows(CompletionException.class, () -> engine.initialize().join());
                assertTrue(ex.getCause() instanceof DecodeBoxSdkException);
                DecodeBoxSdkException sdkEx = (DecodeBoxSdkException) ex.getCause();
                assertEquals(DecodeBoxSdkException.ErrorCategory.API, sdkEx.getErrorCategory());
                String expectedCode =
                        i == 0
                                ? DecodeBoxSdkException.INCOMPATIBLE_API_VERSION
                                : DecodeBoxSdkException.API_HEALTH_FAILED;
                assertEquals(expectedCode, sdkEx.getErrorCode());
            } finally {
                engine.close();
            }
        }
    }

    private static SdkSource offlineStubSource() {
        return new SdkSource() {
            @Override
            public ActiveSdkSourceKind getKind() {
                return ActiveSdkSourceKind.HOSTED;
            }

            @Override
            public String getLocationDisplay() {
                return "https://decodebox.owasp.org/api";
            }

            @Override
            public SdkBundle load(SdkLoadRequest request) {
                return new SdkBundle(
                        ActiveSdkSourceKind.HOSTED,
                        "https://decodebox.owasp.org/api",
                        "globalThis.DecodeBox = {};",
                        "0".repeat(64),
                        false,
                        "Test Stub");
            }
        };
    }

    private static final class FakeInvocableEngine extends AbstractScriptEngine
            implements Invocable, AutoCloseable {

        private final Set<String> threadsUsed = new HashSet<>();
        private final AtomicBoolean closed = new AtomicBoolean(false);
        private final Object bridgeMarker = new Object();
        private Map<String, Object> customInitPayload;

        @Override
        public Object eval(String script, ScriptContext context) {
            threadsUsed.add(Thread.currentThread().getName());
            return "globalThis.__decodeboxZapBridge".equals(script) ? bridgeMarker : null;
        }

        @Override
        public Object eval(Reader reader, ScriptContext context) {
            return null;
        }

        @Override
        public Bindings createBindings() {
            return new SimpleBindings();
        }

        @Override
        public ScriptEngineFactory getFactory() {
            return null;
        }

        @Override
        public Object invokeMethod(Object thiz, String name, Object... args) {
            threadsUsed.add(Thread.currentThread().getName());
            GraalJsDecodeBoxEngine.PromiseSettlement settlement =
                    (GraalJsDecodeBoxEngine.PromiseSettlement) args[args.length - 1];
            if ("initialize".equals(name)) {
                Map<String, Object> payload =
                        customInitPayload != null
                                ? customInitPayload
                                : Map.of(
                                        "ok",
                                        true,
                                        "data",
                                        Map.of(
                                                "apiVersion",
                                                "1.0.0",
                                                "engineVersion",
                                                "0.2.0",
                                                "capabilities",
                                                Map.of("runtime", "fake"),
                                                "operations",
                                                List.of(
                                                        Map.of(
                                                                "id",
                                                                "to-base64",
                                                                "name",
                                                                "To Base64",
                                                                "category",
                                                                "Data format",
                                                                "description",
                                                                "Encodes Base64.",
                                                                "aliases",
                                                                List.of(),
                                                                "args",
                                                                List.of()))));
                settlement.resolve(JsonCodec.stringify(payload));
            } else if ("executeOperation".equals(name)) {
                settlement.resolve(
                        JsonCodec.stringify(Map.of("ok", true, "data", "echo:" + args[0])));
            }
            return null;
        }

        @Override
        public Object invokeFunction(String name, Object... args) {
            return null;
        }

        @Override
        public <T> T getInterface(Class<T> clasz) {
            return null;
        }

        @Override
        public <T> T getInterface(Object thiz, Class<T> clasz) {
            return null;
        }

        @Override
        public void close() {
            threadsUsed.add(Thread.currentThread().getName());
            closed.set(true);
        }
    }
}
