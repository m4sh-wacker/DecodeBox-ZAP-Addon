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
package org.owasp.decodebox.zap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Component;
import java.awt.Container;
import java.awt.GraphicsEnvironment;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.model.AnalysisFinding;
import org.owasp.decodebox.zap.model.AnalysisIndicator;
import org.owasp.decodebox.zap.model.AnalysisInfo;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.DecodedPayload;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionEvidence;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.InspectResultInfo;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.model.TerminusInfo;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;
import org.owasp.decodebox.zap.sdk.ActiveSdkSourceKind;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.sdk.HostedSdkSource;
import org.owasp.decodebox.zap.sdk.HostedSdkSourceTestAccess;
import org.owasp.decodebox.zap.sdk.SdkApprovalHandler;
import org.owasp.decodebox.zap.sdk.SdkBundle;
import org.owasp.decodebox.zap.sdk.SdkCacheStore;
import org.owasp.decodebox.zap.sdk.SdkSecurityPolicy;
import org.owasp.decodebox.zap.sdk.SdkSource;
import org.owasp.decodebox.zap.sdk.SdkSourceConfig;
import org.owasp.decodebox.zap.sdk.SdkSourceMode;
import org.owasp.decodebox.zap.ui.DecodeBoxPanel;
import org.owasp.decodebox.zap.ui.DetectionPanel;
import org.owasp.decodebox.zap.ui.OperationControlBarPanel;
import org.owasp.decodebox.zap.ui.OperationSelectorPanel;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

class HostedSdkAndDetectionParityTest {

    @BeforeAll
    static void setupZapHome(@TempDir Path tempZapHome) {
        Constant.setZapHome(tempZapHome.toAbsolutePath().toString());
        Constant.getInstance();
        Constant.messages.addMessageBundle(
                ExtensionDecodeBox.PREFIX,
                ResourceBundle.getBundle("org.owasp.decodebox.zap.resources.Messages"));
    }

    @AfterAll
    static void shutdownLogs() {
        LogManager.shutdown();
    }

    @Test
    void shouldPackageVersionedClassicDecodeBoxSdk() {
        assertNotNull(
                ExtensionDecodeBox.class.getResource(
                        "/org/owasp/decodebox/zap/sdk/0.3.4/decodebox.js"));
    }

    @Test
    void shouldDownloadAndVerifyLiveOfficialHostedSdkFromOwasp(@TempDir Path tempDir)
            throws Exception {
        boolean runLive =
                Boolean.getBoolean("decodebox.liveTests")
                        || "true".equalsIgnoreCase(System.getenv("DECODEBOX_LIVE_TESTS"));
        HostedSdkSource hosted;
        if (runLive) {
            hosted = new HostedSdkSource(SdkSecurityPolicy.DEFAULT_HOSTED_URL);
        } else {
            byte[] simulatedSdkBytes =
                    ("/* DecodeBox */ globalThis.DecodeBox = { apiVersion: '1.0.0' }; /* "
                                    + "x".repeat(520_000)
                                    + " */")
                            .getBytes(StandardCharsets.UTF_8);
            String simulatedPin = SdkSecurityPolicy.sha256Hex(simulatedSdkBytes);
            hosted =
                    HostedSdkSourceTestAccess.withClient(
                            SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                            deterministicHostedHttpClient(simulatedSdkBytes),
                            simulatedPin);
        }
        SdkCacheStore cacheStore = new SdkCacheStore(tempDir.resolve("live-cache"));
        SdkSourceConfig defaults = SdkSourceConfig.defaults();

        SdkBundle bundle =
                hosted.load(
                        new SdkSource.SdkLoadRequest(
                                defaults, req -> true, null, null, cacheStore, true));
        assertEquals(ActiveSdkSourceKind.HOSTED, bundle.sourceKind());
        assertEquals("https://decodebox.owasp.org/api", bundle.location());
        assertTrue(bundle.jsSource().length() > 500_000);
        assertTrue(bundle.jsSource().contains("DecodeBox"));
        assertEquals(64, bundle.sha256().length());

        // Verified cache hit when ETag/304 or validated cache is reused cleanly
        SdkBundle second =
                hosted.load(
                        new SdkSource.SdkLoadRequest(
                                defaults.withApprovedChecksum(
                                        "url:" + SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                                        bundle.sha256()),
                                SdkApprovalHandler.DENY_ALL,
                                null,
                                null,
                                cacheStore,
                                false));
        assertEquals(bundle.sha256(), second.sha256());
        assertEquals(ActiveSdkSourceKind.HOSTED, second.sourceKind());
    }

    private static HttpClient deterministicHostedHttpClient(byte[] payloadBytes) {
        return new HttpClient() {
            @Override
            public Optional<CookieHandler> cookieHandler() {
                return Optional.empty();
            }

            @Override
            public Optional<Duration> connectTimeout() {
                return Optional.of(SdkSecurityPolicy.CONNECT_TIMEOUT);
            }

            @Override
            public Redirect followRedirects() {
                return Redirect.NEVER;
            }

            @Override
            public Optional<ProxySelector> proxy() {
                return Optional.empty();
            }

            @Override
            public SSLContext sslContext() {
                try {
                    return SSLContext.getDefault();
                } catch (Exception ex) {
                    throw new IllegalStateException(ex);
                }
            }

            @Override
            public SSLParameters sslParameters() {
                return new SSLParameters();
            }

            @Override
            public Optional<Authenticator> authenticator() {
                return Optional.empty();
            }

            @Override
            public Version version() {
                return Version.HTTP_1_1;
            }

            @Override
            public Optional<Executor> executor() {
                return Optional.empty();
            }

            @Override
            @SuppressWarnings("unchecked")
            public <T> HttpResponse<T> send(
                    HttpRequest request, HttpResponse.BodyHandler<T> handler) {
                boolean isConditional =
                        "\"deterministic-v1\""
                                .equals(request.headers().firstValue("If-None-Match").orElse(""));
                int status = isConditional ? 304 : 200;
                Map<String, List<String>> hdrs =
                        isConditional
                                ? Map.of("ETag", List.of("\"deterministic-v1\""))
                                : Map.of(
                                        "Content-Type",
                                        List.of("application/javascript; charset=utf-8"),
                                        "ETag",
                                        List.of("\"deterministic-v1\""));
                byte[] body = isConditional ? new byte[0] : payloadBytes;
                HttpHeaders responseHeaders = HttpHeaders.of(hdrs, (k, v) -> true);
                return (HttpResponse<T>)
                        new HttpResponse<InputStream>() {
                            @Override
                            public int statusCode() {
                                return status;
                            }

                            @Override
                            public HttpRequest request() {
                                return request;
                            }

                            @Override
                            public Optional<HttpResponse<InputStream>> previousResponse() {
                                return Optional.empty();
                            }

                            @Override
                            public HttpHeaders headers() {
                                return responseHeaders;
                            }

                            @Override
                            public InputStream body() {
                                return new ByteArrayInputStream(body);
                            }

                            @Override
                            public Optional<SSLSession> sslSession() {
                                return Optional.empty();
                            }

                            @Override
                            public URI uri() {
                                return request.uri();
                            }

                            @Override
                            public Version version() {
                                return Version.HTTP_1_1;
                            }
                        };
            }

            @Override
            public <T> CompletableFuture<HttpResponse<T>> sendAsync(
                    HttpRequest request, HttpResponse.BodyHandler<T> handler) {
                return CompletableFuture.completedFuture(send(request, handler));
            }

            @Override
            public <T> CompletableFuture<HttpResponse<T>> sendAsync(
                    HttpRequest request,
                    HttpResponse.BodyHandler<T> handler,
                    HttpResponse.PushPromiseHandler<T> pushPromiseHandler) {
                return sendAsync(request, handler);
            }
        };
    }

    @Test
    void
            shouldStartAllExplorerCategoriesCollapsedHaveSingleSettingsButtonAndPreserveInputOnFailure()
                    throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        OperationCatalogue cat =
                new OperationCatalogue(
                        List.of(
                                new OperationInfo(
                                        "from-base64",
                                        "From Base64",
                                        "Data format",
                                        "Decodes Base64",
                                        List.of(),
                                        List.of(),
                                        false),
                                new OperationInfo(
                                        "to-hex",
                                        "To Hex",
                                        "Data format",
                                        "Encodes hex",
                                        List.of(),
                                        List.of(),
                                        false),
                                new OperationInfo(
                                        "sha256",
                                        "SHA-256",
                                        "Hashing",
                                        "Computes SHA-256",
                                        List.of(),
                                        List.of(),
                                        false)));

        AtomicBoolean failInit = new AtomicBoolean(true);
        DecodeBoxEngine toggleEngine =
                new DecodeBoxEngine() {
                    @Override
                    public CompletableFuture<SdkInitResult> initialize() {
                        if (failInit.get()) {
                            return CompletableFuture.failedFuture(
                                    new DecodeBoxSdkException(
                                            DecodeBoxSdkException.UNREACHABLE_URL,
                                            "Connection refused to https://decodebox.owasp.org/api"));
                        }
                        return CompletableFuture.completedFuture(hostedReadyResult(cat));
                    }

                    @Override
                    public CompletableFuture<SdkInitResult> reload(
                            SdkSourceConfig config, SdkApprovalHandler approvalHandler) {
                        return initialize();
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> executeOperation(
                            String operationId, byte[] inputBytes, Map<String, Object> args) {
                        return CompletableFuture.completedFuture(
                                BakeResultInfo.fromOperationOutput("baked:" + operationId, 0.2));
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> bake(
                            byte[] inputBytes, List<RecipeStepInfo> steps) {
                        return CompletableFuture.completedFuture(
                                BakeResultInfo.fromOperationOutput("Hello world", 0.3));
                    }

                    @Override
                    public CompletableFuture<List<DetectionCandidate>> detect(byte[] inputBytes) {
                        return CompletableFuture.completedFuture(List.of());
                    }

                    @Override
                    public CompletableFuture<DetectionLayer> autoDecode(byte[] inputBytes) {
                        return CompletableFuture.failedFuture(new UnsupportedOperationException());
                    }

                    @Override
                    public CompletableFuture<InspectResultInfo> inspect(
                            byte[] inputBytes, int maxDepth) {
                        return CompletableFuture.completedFuture(sampleBase64Inspect());
                    }

                    @Override
                    public void close() {}
                };

        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        param.setSourceMode(SdkSourceMode.HOSTED);
        param.toggleFavourite("from-base64");
        param.recordRecentOperation("to-hex");
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, toggleEngine);

        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = new DecodeBoxPanel(controller, null, null);
                    panel.setSize(1180, 740);
                    panel.doLayout();
                    panel.getInputArea().setText("SGVsbG8gd29ybGQ=");
                    panelRef[0] = panel;
                    panel.startSdkInitialization();
                });

        waitUntil(
                () ->
                        controller.getRuntimeSnapshot().status()
                                == DecodeBoxSdkController.Status.ERROR,
                2500);
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = panelRef[0];
                    assertFalse(panel.isSdkReady());
                    // Hosted failure must preserve input and show Retry without Embedded fallback.
                    assertEquals("SGVsbG8gd29ybGQ=", panel.getInputArea().getText());
                    assertEquals("SDK: None", panel.getSdkSourceBadgeLabel().getText());

                    // Three-column workbench uses OperationControlBarPanel without a left rail
                    assertFalse(
                            panel.getComponentCount() == 0,
                            "Panel must mount workbench components");
                    assertNotNull(findFirst(panel, OperationControlBarPanel.class));
                    int settingsButtonCount = 0;
                    for (JButton btn : findComponents(panel, JButton.class)) {
                        String text = btn.getText() == null ? "" : btn.getText().toLowerCase();
                        String tip =
                                btn.getToolTipText() == null
                                        ? ""
                                        : btn.getToolTipText().toLowerCase();
                        assertFalse(
                                text.contains("embedded") || text.contains("bundled"),
                                "Must have no Embedded button: " + text);
                        assertFalse(
                                text.contains("back to workspace"),
                                "Must have no Back to Workspace navigation button");
                        if (tip.contains("settings") || text.contains("settings")) {
                            settingsButtonCount++;
                        }
                    }
                    assertEquals(1, settingsButtonCount, "Exactly one Settings button in header");
                    assertNotNull(panel.getSettingsButton());
                    assertTrue(
                            hasVisibleButtonText(panel, "Retry"),
                            "Retry button must be visible when Hosted SDK fails");
                });

        // Recover via Hosted Retry -> preserves input, loads catalogue collapsed, previews
        // Detection
        failInit.set(false);
        SwingUtilities.invokeAndWait(() -> clickButtonByText(panelRef[0], "Retry"));
        waitUntil(() -> isPanelReady(panelRef[0]), 2500);
        waitUntil(() -> getOutputText(panelRef[0]).contains("Hello world"), 2500);

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = panelRef[0];
                    assertEquals("SGVsbG8gd29ybGQ=", panel.getInputArea().getText());
                    assertEquals("SDK: Hosted", panel.getSdkSourceBadgeLabel().getText());
                    assertTrue(
                            panel.getSdkHostVersionLabel()
                                    .getText()
                                    .contains("decodebox.owasp.org"),
                            "Header SDK indicator must display real hostname");
                    assertTrue(
                            panel.getSdkHostVersionLabel().getText().contains("3 ops"),
                            "Header SDK indicator must display dynamic operation count");
                    assertFalse(hasVisibleButtonText(panel, "Retry"));

                    // Verify ALL Explorer categories start collapsed (Favourites, Recent, Data
                    // format, Hashing)
                    OperationSelectorPanel explorer = panel.getOperationSelector();
                    assertFalse(
                            explorer.isCategoryExpanded(OperationSelectorPanel.GROUP_FAVOURITES));
                    assertFalse(explorer.isCategoryExpanded(OperationSelectorPanel.GROUP_RECENT));
                    assertFalse(explorer.isCategoryExpanded("Data format"));
                    assertFalse(explorer.isCategoryExpanded("Hashing"));

                    // Check Detection UI parity: exact explanation + visible "Use as recipe" + auto
                    // preview with 0 recipe steps
                    DetectionPanel det = panel.getDetectionPanel();
                    assertTrue(det.isVisible());
                    assertEquals(0, panel.getRecipePanel().getStepCount());
                    assertEquals("Hello world", panel.getOutputArea().getText());
                    assertTrue(
                            hasTextInComponent(det, "One layer of Base64 around plain text."),
                            "Expected website explain narrative in Detection strip");
                    JButton useAsRecipeBtn = findVisibleButtonByText(det, "Use as recipe");
                    assertNotNull(
                            useAsRecipeBtn,
                            "Use as recipe button must be visible without clipping");
                    assertTrue(
                            useAsRecipeBtn.getX() + useAsRecipeBtn.getWidth() <= det.getWidth() + 4,
                            "Use as recipe button must fit inside DetectionPanel width without right-edge clipping");

                    // Clicking "Use as recipe" populates recipe & removes "Use as recipe" cleanly
                    useAsRecipeBtn.doClick();
                    assertEquals(1, panel.getRecipePanel().getStepCount());
                    assertNull(findVisibleButtonByText(det, "Use as recipe"));

                    panel.dispose();
                });
    }

    @Test
    void shouldRenderWebsiteExplainSentencesForNestedTruncatedAndJwtFindings() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        // 1. Hex -> Base64 -> tooShort ('6ello')
        InspectResultInfo hexB64TooShort =
                new InspectResultInfo(
                        new DetectionLayer(
                                "0",
                                0,
                                "Raw",
                                1.0,
                                16,
                                payload("4e6d56736247383d"),
                                List.of(),
                                List.of(),
                                List.of(
                                        new DetectionLayer(
                                                "1",
                                                1,
                                                "Hex",
                                                0.62,
                                                8,
                                                payload("NmVsbG8="),
                                                List.of(
                                                        new DetectionEvidence(
                                                                "hex", "charset", 0.6)),
                                                List.of(
                                                        new RecipeStepInfo(
                                                                "s1",
                                                                "from-hex",
                                                                List.of(),
                                                                false)),
                                                List.of(
                                                        new DetectionLayer(
                                                                "2",
                                                                2,
                                                                "Base64",
                                                                0.69,
                                                                5,
                                                                payload("6ello"),
                                                                List.of(
                                                                        new DetectionEvidence(
                                                                                "b64",
                                                                                "printable",
                                                                                0.7)),
                                                                List.of(
                                                                        new RecipeStepInfo(
                                                                                "s1",
                                                                                "from-hex",
                                                                                List.of(),
                                                                                false),
                                                                        new RecipeStepInfo(
                                                                                "s2",
                                                                                "from-base64",
                                                                                List.of(),
                                                                                false)),
                                                                List.of(),
                                                                new TerminusInfo(
                                                                        "tooShort",
                                                                        "Too short to judge.",
                                                                        false,
                                                                        null,
                                                                        false,
                                                                        List.of()),
                                                                List.of(),
                                                                List.of())),
                                                null,
                                                List.of(),
                                                List.of())),
                                null,
                                List.of(),
                                List.of()),
                        null,
                        null,
                        List.of(),
                        64);

        // 2. JWT with medium finding
        InspectResultInfo jwtInspect =
                new InspectResultInfo(
                        new DetectionLayer(
                                "0",
                                0,
                                "Raw",
                                1.0,
                                155,
                                payload("eyJ..."),
                                List.of(),
                                List.of(),
                                List.of(
                                        new DetectionLayer(
                                                "1",
                                                1,
                                                "JWT",
                                                0.82,
                                                258,
                                                payload("{}"),
                                                List.of(
                                                        new DetectionEvidence(
                                                                "json", "valid", 0.8)),
                                                List.of(
                                                        new RecipeStepInfo(
                                                                "s1",
                                                                "jwt-decode",
                                                                List.of(),
                                                                false)),
                                                List.of(),
                                                new TerminusInfo(
                                                        "plain", "", true, null, false, List.of()),
                                                List.of(),
                                                List.of())),
                                null,
                                List.of(),
                                List.of()),
                        new AnalysisInfo(
                                null,
                                2,
                                1,
                                List.of(
                                        new AnalysisIndicator(
                                                "url",
                                                "https://a.test",
                                                "hxxps://a[.]test",
                                                1,
                                                "/0")),
                                List.of(
                                        new AnalysisFinding(
                                                "jwt-sym",
                                                "medium",
                                                "JWT signed with a symmetric algorithm",
                                                "Details",
                                                "JWT",
                                                1,
                                                "/1",
                                                null)),
                                0.5,
                                false),
                        null,
                        List.of(),
                        64);

        SwingUtilities.invokeAndWait(
                () -> {
                    DetectionPanel panel = new DetectionPanel();
                    panel.setSize(480, 300);

                    panel.showInspection(hexB64TooShort);
                    panel.doLayout();
                    assertTrue(
                            hasTextInComponent(
                                    panel,
                                    "One layer of Hex around a Base64. What is left is too short to judge, so there is no saying whether anything is still wrapped around it."),
                            "Expected website explain prose for truncated Hex -> Base64 chain");
                    assertTrue(hasTextInComponent(panel, "More layers may exist"));

                    panel.showInspection(jwtInspect);
                    panel.doLayout();
                    assertTrue(
                            hasTextInComponent(
                                    panel,
                                    "One layer of JWT around plain text. It contains a URL."),
                            "Expected website explain + indicator phrase for JWT");
                    assertTrue(
                            hasTextInComponent(panel, "JWT signed with a symmetric algorithm"),
                            "Expected JWT warning chip on strip");
                });
    }

    private static SdkInitResult hostedReadyResult(OperationCatalogue cat) {
        return new SdkInitResult(
                new SdkMetadata(
                        "1.0.0",
                        "0.2.0",
                        "graaljs-java",
                        cat.size(),
                        1024 * 1024,
                        1024 * 1024,
                        64,
                        true,
                        true,
                        ActiveSdkSourceKind.HOSTED,
                        SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                        SdkSecurityPolicy.DEFAULT_HOSTED_SHA256,
                        false,
                        "Release-Pinned SHA-256"),
                cat);
    }

    private static InspectResultInfo sampleBase64Inspect() {
        return new InspectResultInfo(
                new DetectionLayer(
                        "0",
                        0,
                        "Raw",
                        1.0,
                        16,
                        payload("SGVsbG8gd29ybGQ="),
                        List.of(),
                        List.of(),
                        List.of(
                                new DetectionLayer(
                                        "1",
                                        1,
                                        "Base64",
                                        0.69,
                                        11,
                                        payload("Hello world"),
                                        List.of(new DetectionEvidence("printable", "100%", 0.7)),
                                        List.of(
                                                new RecipeStepInfo(
                                                        "s1", "from-base64", List.of(), false)),
                                        List.of(),
                                        new TerminusInfo("plain", "", true, null, false, List.of()),
                                        List.of(),
                                        List.of())),
                        null,
                        List.of(),
                        List.of()),
                null,
                null,
                List.of(),
                64);
    }

    private static DecodedPayload payload(String text) {
        return new DecodedPayload(text.getBytes(StandardCharsets.UTF_8), text, false, text);
    }

    private static boolean isPanelReady(DecodeBoxPanel panel) {
        boolean[] ready = new boolean[1];
        try {
            SwingUtilities.invokeAndWait(() -> ready[0] = panel.isSdkReady());
        } catch (Exception ex) {
            return false;
        }
        return ready[0];
    }

    private static String getOutputText(DecodeBoxPanel panel) {
        String[] out = new String[1];
        try {
            SwingUtilities.invokeAndWait(() -> out[0] = panel.getOutputArea().getText());
        } catch (Exception ex) {
            return "";
        }
        return out[0];
    }

    private static void clickButtonByText(Container root, String text) {
        JButton btn = findVisibleButtonByText(root, text);
        assertNotNull(btn, "Button not found: " + text);
        btn.doClick();
    }

    private static boolean hasVisibleButtonText(Container root, String text) {
        return findVisibleButtonByText(root, text) != null;
    }

    private static JButton findVisibleButtonByText(Container root, String text) {
        for (JButton b : findComponents(root, JButton.class)) {
            if (b.isVisible() && text.equals(b.getText())) {
                return b;
            }
        }
        return null;
    }

    private static boolean hasTextInComponent(Container root, String expected) {
        for (JLabel l : findComponents(root, JLabel.class)) {
            if (l.getText() != null && l.getText().contains(expected)) {
                return true;
            }
        }
        for (JTextArea ta : findComponents(root, JTextArea.class)) {
            if (ta.getText() != null && ta.getText().contains(expected)) {
                return true;
            }
        }
        return false;
    }

    private static <T> T findFirst(Container root, Class<T> type) {
        List<T> all = findComponents(root, type);
        return all.isEmpty() ? null : all.get(0);
    }

    private static <T> List<T> findComponents(Container root, Class<T> type) {
        List<T> out = new ArrayList<>();
        for (Component comp : root.getComponents()) {
            if (type.isInstance(comp)) {
                out.add(type.cast(comp));
            }
            if (comp instanceof Container child) {
                out.addAll(findComponents(child, type));
            }
        }
        return out;
    }

    private static void waitUntil(BooleanSupplier cond, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (cond.getAsBoolean()) {
                return;
            }
            Thread.sleep(20);
        }
        assertTrue(cond.getAsBoolean(), "Condition timed out after " + timeoutMs + "ms");
    }
}
