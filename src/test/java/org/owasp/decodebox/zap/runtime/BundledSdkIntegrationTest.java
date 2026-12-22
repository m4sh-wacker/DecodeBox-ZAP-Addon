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
package org.owasp.decodebox.zap.runtime;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import javax.script.ScriptException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;
import org.owasp.decodebox.zap.model.ArgType;
import org.owasp.decodebox.zap.model.OutputViewMode;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.sdk.BundledSdk;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.sdk.SdkSecurityPolicy;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

@Isolated("Temporarily replaces the JVM proxy selector")
class BundledSdkIntegrationTest {
    @Test
    void classicBundleRegistersThePinnedApiInRestrictedGraalJs() throws Exception {
        var js = DecodeBoxGraalContext.createEngine();
        try {
            js.eval(BundledSdk.load());
            assertEquals("object", js.eval("typeof globalThis.DecodeBox"));
            assertEquals("44cd2128bccb", js.eval("globalThis.DecodeBox.buildId"));
            assertEquals("1.0.0", js.eval("globalThis.DecodeBox.apiVersion"));
            assertEquals("0.4.0", js.eval("globalThis.DecodeBox.engineVersion"));
            assertEquals(true, js.eval("Object.isFrozen(globalThis.DecodeBox)"));
            for (String method :
                    List.of(
                            "capabilities",
                            "getOperation",
                            "listOperations",
                            "bake",
                            "executeOperation",
                            "detect",
                            "autoDecode",
                            "analyse",
                            "inspect",
                            "identify",
                            "hints")) {
                assertEquals("function", js.eval("typeof globalThis.DecodeBox." + method), method);
            }
            assertEquals("undefined", js.eval("typeof fetch"));
            for (String type :
                    List.of(
                            "java.net.Socket",
                            "java.net.URL",
                            "java.io.File",
                            "java.lang.Runtime",
                            "java.lang.ProcessBuilder",
                            "java.lang.Class",
                            "java.lang.reflect.Method")) {
                assertThrows(
                        ScriptException.class, () -> js.eval("Java.type('" + type + "')"), type);
            }
            assertEquals("undefined", js.eval("typeof Java.type('java.lang.System').getenv"));
            assertEquals(
                    "undefined", js.eval("typeof Java.type('java.lang.Thread').currentThread"));
            assertEquals(
                    "undefined",
                    js.eval("typeof Java.type('java.security.SecureRandom').class.forName"));
        } finally {
            DecodeBoxGraalContext.close(js);
        }
    }

    @Test
    void initializesAndProcessesDataWithoutHttpEvenWithLegacySettings() {
        var requests = new ConcurrentLinkedQueue<URI>();
        ProxySelector previous = ProxySelector.getDefault();
        ProxySelector.setDefault(
                new ProxySelector() {
                    @Override
                    public List<Proxy> select(URI uri) {
                        requests.add(uri);
                        throw new AssertionError("Unexpected network access: " + uri);
                    }

                    @Override
                    public void connectFailed(URI uri, SocketAddress address, IOException failure) {
                        requests.add(uri);
                    }
                });
        try (var engine = new GraalJsDecodeBoxEngine()) {
            var profile = new ZapXmlConfiguration();
            profile.setProperty("decodebox[@version]", 3);
            profile.setProperty("decodebox.sdk.sourceMode", "SELF_HOSTED");
            profile.setProperty("decodebox.sdk.hostedUrl", "https://example.invalid/api");
            profile.setProperty("decodebox.sdk.selfHostedUrl", "http://127.0.0.1:3000/api");
            profile.setProperty("decodebox.sdk.pinnedChecksum", "0".repeat(64));
            profile.setProperty("decodebox.sdk.approvedChecksumsB64", "malformed!");
            DecodeBoxParam param = new DecodeBoxParam();
            param.load(profile);
            var controller = new DecodeBoxSdkController(param, engine);
            var startup = controller.initializeStartup();
            assertSame(startup, controller.initializeStartup());
            var init = startup.join();
            controller.onExternalOptionsChanged();
            assertSame(init, engine.initialize().join());
            assertEquals(
                    DecodeBoxSdkController.Status.READY, controller.getRuntimeSnapshot().status());
            assertEquals(SdkSecurityPolicy.SDK_SHA256, init.metadata().getSha256());
            assertEquals("graaljs-java", init.metadata().getRuntimeName());
            assertTrue(init.metadata().isCryptography());
            assertEquals(504, init.catalogue().size());
            for (String op : List.of("from-base64", "to-base64", "sha-256", "gzip", "gunzip")) {
                assertTrue(init.catalogue().findById(op).isPresent(), op);
            }

            byte[] encoded = "SGVsbG8gV29ybGQh".getBytes(UTF_8);
            assertEquals("Hello World!", execute(engine, "from-base64", encoded));
            assertEquals(
                    "SGVsbG8gV29ybGQh",
                    execute(engine, "to-base64", "Hello World!".getBytes(UTF_8)));
            assertEquals(
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                    execute(engine, "sha-256", "abc".getBytes(UTF_8)));
            assertFalse(engine.detect(encoded).join().isEmpty());
            assertTrue(
                    engine.autoDecode(encoded).join().flattenChain().stream()
                            .anyMatch(
                                    layer -> "Hello World!".equals(layer.getPayload().getText())));
            assertTrue(engine.submitLiveInspect(encoded, 8).join().hasDecodedLayers());
            assertNotNull(engine.hints(encoded, "").join());
            var baked =
                    engine.submitLiveBake(
                                    encoded,
                                    List.of(
                                            new RecipeStepInfo(
                                                    "1", "from-base64", List.of(), false),
                                            new RecipeStepInfo("2", "gzip", List.of(), false),
                                            new RecipeStepInfo("3", "gunzip", List.of(), false)))
                            .join();
            assertFalse(baked.hasError(), baked.getErrorMessage());
            assertEquals("Hello World!", baked.getPayload().getText());
        } finally {
            ProxySelector.setDefault(previous);
        }
        assertTrue(requests.isEmpty(), requests::toString);
    }

    @Test
    void firstOperationCanInitializeBundledSdkWithoutExplicitStartup() {
        try (var engine = new GraalJsDecodeBoxEngine()) {
            assertEquals("AP+A", execute(engine, "to-base64", new byte[] {0, -1, -128}));
        }
    }

    @Test
    void preservesAllByteValuesAndDistinguishesManualDecodeFromSdkLayerRanking() {
        try (var engine = new GraalJsDecodeBoxEngine()) {
            byte[] bytes = new byte[256];
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) i;
            }
            String encoded = execute(engine, "to-base64", bytes);
            var decoded =
                    engine.executeOperation("from-base64", encoded.getBytes(UTF_8), Map.of())
                            .join();
            org.junit.jupiter.api.Assertions.assertArrayEquals(
                    bytes, decoded.getPayload().getRawBytes());
            byte[] ambiguous = "dXNlcj00Mg==".getBytes(UTF_8);
            assertEquals("user=42", execute(engine, "from-base64", ambiguous));
            var chain = engine.inspect(ambiguous, 5).join().chain();
            assertEquals("user=42", chain.get(1).getPayload().getText());
            assertEquals("Quoted printable", chain.get(2).getFormat());
            assertEquals("userB", chain.get(2).getPayload().getText());
            assertEquals(
                    "user=42",
                    engine.inspect(ambiguous, 1).join().chain().get(1).getPayload().getText());
        }
    }

    @Test
    void supportsJavaProviderArgumentsAndByteConversions() {
        try (var engine = new GraalJsDecodeBoxEngine()) {
            var mac =
                    engine.executeOperation(
                                    "hmac",
                                    "The quick brown fox jumps over the lazy dog".getBytes(UTF_8),
                                    Map.of("Key", Map.of("format", "UTF-8", "value", "key")))
                            .join();
            assertEquals(
                    "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
                    mac.getPayload().getText());
            var derived =
                    engine.executeOperation(
                                    "pbkdf2",
                                    "password".getBytes(UTF_8),
                                    Map.of("Salt", "salt", "Iterations", 1))
                            .join();
            assertEquals(
                    "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
                    derived.getPayload().getText());
            var encrypted =
                    engine.executeOperation(
                                    "aes-encrypt",
                                    new byte[16],
                                    Map.of("Key", "00".repeat(16), "IV", "00".repeat(12)))
                            .join();
            assertEquals(
                    "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
                    encrypted.getPayload().getText());
        }
    }

    @Test
    void catalogueEntriesAreDiscoverableWithTheirArgumentDefinitions() {
        try (var engine = new GraalJsDecodeBoxEngine()) {
            var init = engine.initialize().join();
            assertEquals("0.4.0", init.metadata().getEngineVersion());
            assertEquals("1.0.0", init.metadata().getApiVersion());
            var catalogue = init.catalogue();
            assertEquals(504, catalogue.size());
            var types = java.util.EnumSet.noneOf(ArgType.class);
            for (var op : catalogue.getOperations()) {
                assertFalse(op.getId().isBlank());
                assertSame(op, catalogue.findById(op.getId()).orElseThrow());
                assertFalse(op.getName().isBlank(), op.getId());
                assertFalse(op.getCategory().isBlank(), op.getId());
                for (var arg : op.getArgs()) {
                    types.add(arg.getType());
                    assertFalse(arg.getName().isBlank(), op.getId());
                    switch (arg.getType()) {
                        case OPTION ->
                                assertTrue(arg.getOptions().contains(arg.getValue()), op.getId());
                        case NUMBER -> assertTrue(arg.getValue() instanceof Number, op.getId());
                        case BOOLEAN -> assertTrue(arg.getValue() instanceof Boolean, op.getId());
                        case TOGGLE_STRING ->
                                assertTrue(
                                        arg.getToggleValues().contains(arg.getToggleValue()),
                                        op.getId());
                        default -> assertTrue(arg.getValue() instanceof String, op.getId());
                    }
                }
            }
            assertEquals(6, types.size());
            assertTrue(catalogue.findById("fork").orElseThrow().isFlowControl());
        }
    }

    @Test
    void preservesBytesAcrossDataUriRecipesAndHexdump() {
        try (var engine = new GraalJsDecodeBoxEngine()) {
            var input = "data:,café%00%FF".getBytes(UTF_8);
            var expected = new byte[] {'c', 'a', 'f', (byte) 0xc3, (byte) 0xa9, 0, -1};
            var result =
                    engine.executeOperation("from-data-uri", input, Map.of()).join().getPayload();
            assertArrayEquals(expected, result.getRawBytes());
            assertTrue(result.render(OutputViewMode.HEXDUMP).contains("63 61 66 c3 a9 00 ff"));
            var baked =
                    engine.bake(
                                    input,
                                    List.of(
                                            new RecipeStepInfo(
                                                    "uri", "from-data-uri", List.of(), false)))
                            .join();
            assertFalse(baked.hasError(), baked.getErrorMessage());
            assertArrayEquals(expected, baked.getPayload().getRawBytes());
            assertEquals("café", execute(engine, "from-data-uri", "data:,café".getBytes(UTF_8)));
        }
    }

    @Test
    void handlesFourByteEncodingUnicodeAndCompleteCharcodeTokens() {
        try (var engine = new GraalJsDecodeBoxEngine()) {
            var encoding = Map.<String, Object>of("Encoding", "GB18030 (Simplified Chinese)");
            var bytes = new byte[] {(byte) 0x90, 0x30, (byte) 0x81, 0x30};
            String codePoint = Character.toString(0x10000);
            assertEquals(
                    codePoint,
                    engine.executeOperation("decode-text", bytes, encoding)
                            .join()
                            .getPayload()
                            .getText());
            assertArrayEquals(
                    bytes,
                    engine.executeOperation("encode-text", codePoint.getBytes(UTF_8), encoding)
                            .join()
                            .getPayload()
                            .getRawBytes());
            assertEquals(
                    "1",
                    execute(engine, "levenshtein-distance", (codePoint + "\na").getBytes(UTF_8)));
            var failure =
                    assertThrows(
                            java.util.concurrent.CompletionException.class,
                            () -> execute(engine, "from-charcode", "41zz".getBytes(UTF_8)));
            assertTrue(failure.getCause() instanceof DecodeBoxSdkException);
            assertEquals("A", execute(engine, "from-charcode", "41".getBytes(UTF_8)));
            assertEquals("5TP3P3v", execute(engine, "to-base62", "Hello".getBytes(UTF_8)));
            assertEquals("Hello", execute(engine, "from-base62", "5TP3P3v".getBytes(UTF_8)));
        }
    }

    @Test
    void preservesExtractionBoundariesAndReportsTruncatedDetection() {
        try (var engine = new GraalJsDecodeBoxEngine()) {
            assertEquals(
                    "192.0.2.1", execute(engine, "extract-ips", "peer=192.0.2.1".getBytes(UTF_8)));
            assertEquals(
                    "::1\n2001:db8::1",
                    execute(engine, "extract-ipv6", "[src]::1 dst:2001:db8::1".getBytes(UTF_8)));
            var input = "U0dWc2JHOD0=".getBytes(UTF_8);
            var limited = engine.inspect(input, 1).join();
            assertTrue(limited.analysis().truncated());
            assertEquals("depth", limited.chain().get(1).getTerminus().reason());
            assertEquals(
                    "Hello", engine.inspect(input, 8).join().chain().get(2).getPayload().getText());
        }
    }

    @Test
    void reportsFlowOverflowInsteadOfSilentlyDroppingData() {
        try (var engine = new GraalJsDecodeBoxEngine()) {
            var catalogue = engine.initialize().join().catalogue();
            for (var id : List.of("fork", "subsection")) {
                var args =
                        catalogue.findById(id).orElseThrow().getArgs().stream()
                                .map(a -> a.getName().equals("Pattern") ? a.withValue("a") : a)
                                .toList();
                var result =
                        engine.bake(
                                        "a\n".repeat(2001).getBytes(UTF_8),
                                        List.of(
                                                new RecipeStepInfo("1", id, args, false),
                                                new RecipeStepInfo(
                                                        "2", "to-base64", List.of(), false)))
                                .join();
                assertTrue(result.hasError(), id);
                assertEquals(0, result.getErrorStepIndex());
                assertTrue(result.getErrorMessage().contains("2000"), id);
            }
        }
    }

    private static String execute(GraalJsDecodeBoxEngine engine, String operation, byte[] input) {
        return engine.executeOperation(operation, input, Map.of()).join().getPayload().getText();
    }
}
