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
package org.owasp.decodebox.zap.context;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.GraphicsEnvironment;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import javax.swing.JMenuItem;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.ExtensionDecodeBox;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.DecodedPayload;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionEvidence;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.InputEncoding;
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
import org.owasp.decodebox.zap.sdk.SdkApprovalHandler;
import org.owasp.decodebox.zap.sdk.SdkSourceConfig;
import org.owasp.decodebox.zap.ui.DecodeBoxPanel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.ExtensionHookMenu;
import org.parosproxy.paros.extension.ExtensionPopupMenuItem;
import org.parosproxy.paros.extension.ViewDelegate;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.ExtensionPopupMenu;
import org.zaproxy.zap.utils.ZapXmlConfiguration;
import org.zaproxy.zap.view.TabbedPanel2;
import org.zaproxy.zap.view.messagecontainer.http.DefaultSelectableHttpMessagesContainer;
import org.zaproxy.zap.view.messagecontainer.http.DefaultSingleHttpMessageContainer;

class DecodeBoxContextMenuIntegrationTest {

    @BeforeAll
    static void setupZapHome(@TempDir Path tempZapHome) {
        Constant.setZapHome(tempZapHome.toAbsolutePath().toString());
        Constant.getInstance();
        Model.getSingleton().getOptionsParam().load(new ZapXmlConfiguration());
        Constant.messages.addMessageBundle(
                ExtensionDecodeBox.PREFIX,
                ResourceBundle.getBundle("org.owasp.decodebox.zap.resources.Messages"));
    }

    @AfterAll
    static void shutdownLogs() {
        LogManager.shutdown();
    }

    @Test
    void shouldExtractExactTextTableAndBinaryMessagePartsWithoutMutation() throws Exception {
        // 1. Multiline, untrimmed, Unicode text selection inside RSyntaxTextArea & JTextArea
        String exactText = "  line1 café ☕\n\tsalam سلام 🚀 %3Cscript%3E  ";
        RSyntaxTextArea syntaxEditor =
                new RSyntaxTextArea("GET / HTTP/1.1\n\n" + exactText + "\nEND");
        int start = syntaxEditor.getText().indexOf(exactText);
        syntaxEditor.select(start, start + exactText.length());

        DecodeBoxSelectionData extractedText =
                DecodeBoxSelectionExtractor.extractFromComponent(syntaxEditor).orElseThrow();
        assertEquals(exactText, extractedText.displayTextForInput());
        assertEquals(InputEncoding.UTF8, extractedText.encoding());
        assertTrue(extractedText.exactBinaryPreserved());

        // 2. Empty selection in JTextComponent must NOT fall back to full component text
        syntaxEditor.select(0, 0);
        assertTrue(DecodeBoxSelectionExtractor.extractFromComponent(syntaxEditor).isEmpty());

        // 3. Replacement character limitation notice (without mutating exact selected string)
        JTextArea lossyEditor = new JTextArea("bin:\uFFFD:tail");
        lossyEditor.select(0, lossyEditor.getText().length());
        DecodeBoxSelectionData lossy =
                DecodeBoxSelectionExtractor.extractFromComponent(lossyEditor).orElseThrow();
        assertEquals("bin:\uFFFD:tail", lossy.displayTextForInput());
        assertFalse(lossy.exactBinaryPreserved());
        assertNotNull(lossy.noticeMessage());

        // 4. Table parameter selection (prefers focused cell, or Value column when full row picked)
        JTable paramTable =
                new JTable(
                        new Object[][] {{"URL", "token", "SGVsbG8="}},
                        new Object[] {"Type", "Name", "Value"});
        paramTable.setRowSelectionInterval(0, 0);
        DecodeBoxSelectionData tableVal =
                DecodeBoxSelectionExtractor.extractFromComponent(paramTable).orElseThrow();
        assertEquals("SGVsbG8=", tableVal.displayTextForInput());

        // 5. HttpMessage extraction (text vs binary) leaving original HttpMessage completely
        // unaltered
        byte[] reqBody = "{\"jwt\":\"a.b.c\",\"uni\":\"café\"}".getBytes(StandardCharsets.UTF_8);
        byte[] binaryBody = new byte[] {0x1F, (byte) 0x8B, 0x08, 0x00, (byte) 0x80, (byte) 0xFF};
        HttpMessage msg =
                new HttpMessage(
                        "POST /api/login HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\n\r\n",
                        reqBody,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n",
                        binaryBody);
        String origReqHdr = msg.getRequestHeader().toString();
        byte[] origReqBody = msg.getRequestBody().getBytes().clone();
        String origRespHdr = msg.getResponseHeader().toString();
        byte[] origRespBody = msg.getResponseBody().getBytes().clone();

        DecodeBoxSelectionData reqBodyData =
                DecodeBoxSelectionExtractor.extractFromHttpMessage(
                                msg, HttpMessagePart.REQUEST_BODY)
                        .orElseThrow();
        assertEquals(InputEncoding.UTF8, reqBodyData.encoding());
        assertTrue(reqBodyData.displayTextForInput().contains("café"));

        DecodeBoxSelectionData respBodyData =
                DecodeBoxSelectionExtractor.extractFromHttpMessage(
                                msg, HttpMessagePart.RESPONSE_BODY)
                        .orElseThrow();
        assertEquals(InputEncoding.HEX, respBodyData.encoding());
        assertEquals("1f 8b 08 00 80 ff", respBodyData.displayTextForInput());
        assertNotNull(respBodyData.noticeMessage());

        // Original HttpMessage must be 100% untouched
        assertEquals(origReqHdr, msg.getRequestHeader().toString());
        assertArrayEquals(origReqBody, msg.getRequestBody().getBytes());
        assertEquals(origRespHdr, msg.getResponseHeader().toString());
        assertArrayEquals(origRespBody, msg.getResponseBody().getBytes());
    }

    @Test
    void shouldActivateHiddenTabResetUnrelatedOpInspectOnceAndRespectMenuEnableRules()
            throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        StubInspectEngine engine = new StubInspectEngine();
        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, engine);

        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];
        TabbedPanel2[] tabsRef = new TabbedPanel2[1];
        AtomicInteger errorReports = new AtomicInteger();

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = new DecodeBoxPanel(controller, null, null);
                    panelRef[0] = panel;
                    JTextArea otherTab = new JTextArea("Other tab");
                    otherTab.setName("Request");
                    TabbedPanel2 tabs = new TabbedPanel2();
                    tabs.addTab("Request", null, otherTab);
                    tabs.addTab(panel);
                    tabs.setVisible(panel, false); // Simulate hidden DecodeBox tab!
                    tabs.setSelectedComponent(otherTab);
                    tabsRef[0] = tabs;
                    panel.startSdkInitialization();
                });
        waitUntil(() -> isPanelReady(panelRef[0]), 2500);

        // Pre-populate an unrelated operation step and execute it so Output is initially populated
        SwingUtilities.invokeAndWait(
                () -> {
                    panelRef[0]
                            .getRecipePanel()
                            .addOperationStep(engine.catalogue.findById("sha-256").orElseThrow());
                    panelRef[0].getInputArea().setText("old-data");
                });
        waitUntil(() -> "sha-256:old-data".equals(getOutputText(panelRef[0])), 2500);
        int inspectBefore = engine.inspectCount.get();

        // Build real context menus wired to transfer service
        DecodeBoxTransferService service =
                new DecodeBoxTransferService(
                        () -> panelRef[0],
                        p -> p.setTabFocus(),
                        msg -> errorReports.incrementAndGet());
        DecodeBoxContextMenu editorMenu = new DecodeBoxContextMenu(service, null);
        DecodeBoxMessageContainerMenu msgMenu = new DecodeBoxMessageContainerMenu(service, null);

        // Prepare HTTP message & syntax-highlighted Request editor container
        String b64Token = "SGVsbG8gWkFQ";
        HttpMessage httpMsg =
                new HttpMessage(
                        "GET /?q=" + b64Token + " HTTP/1.1\r\nHost: example.test\r\n\r\n",
                        new byte[0],
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
                        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
                                .getBytes(StandardCharsets.UTF_8));

        RSyntaxTextArea requestEditor = new RSyntaxTextArea(httpMsg.getRequestHeader().toString());
        int selStart = requestEditor.getText().indexOf(b64Token);
        requestEditor.select(selStart, selStart + b64Token.length());
        DefaultSingleHttpMessageContainer editorContainer =
                new DefaultSingleHttpMessageContainer("Request", requestEditor, httpMsg);

        // Editor menu enabled ONLY for editorMenu and hidden for msgMenu; disabled when empty
        SwingUtilities.invokeAndWait(
                () -> {
                    // Self-exclusion inside DecodeBox workbench
                    assertFalse(editorMenu.isEnableForComponent(panelRef[0].getInputArea()));

                    // Enable for Request editor selection & hide container submenu
                    assertFalse(msgMenu.isEnableForMessageContainer(editorContainer));
                    assertTrue(editorMenu.isEnableForMessageContainer(editorContainer));
                    assertTrue(editorMenu.isEnabled());

                    editorMenu.doClick();
                    editorMenu.dismissed(editorMenu);
                    assertNull(editorMenu.getPendingSelection());

                    // Empty selection disables menu item without falling back to whole request
                    requestEditor.select(0, 0);
                    assertTrue(editorMenu.isEnableForMessageContainer(editorContainer));
                    assertFalse(editorMenu.isEnabled());
                });

        // Wait for single debounced inspect() completion
        waitUntil(() -> engine.inspectCount.get() >= inspectBefore + 1, 2500);
        Thread.sleep(320); // Confirm NO duplicate inspect() fires

        SwingUtilities.invokeAndWait(
                () -> {
                    assertEquals(
                            inspectBefore + 1,
                            engine.inspectCount.get(),
                            "Transferring data must schedule exactly one debounced inspect");
                    assertTrue(tabsRef[0].isTabVisible(panelRef[0]), "Hidden tab must reopen");
                    assertEquals(
                            panelRef[0],
                            tabsRef[0].getSelectedComponent(),
                            "DecodeBox tab must be active");
                    assertEquals(b64Token, panelRef[0].getInputArea().getText());
                    assertNull(
                            panelRef[0].getOperationSelector().getSelectedOperation(),
                            "Unrelated previous operation must be reset on external import");
                    assertEquals(
                            0,
                            panelRef[0].getRecipePanel().getStepCount(),
                            "Unrelated previous recipe steps must be reset on external import");
                    assertFalse(
                            panelRef[0].getOutputArea().getText().contains("from-base64:"),
                            "Previous unrelated output must not linger");
                    assertEquals(
                            b64Token,
                            panelRef[0].getOutputArea().getText(),
                            "Live detection preview updates Output cleanly on external import");
                    assertTrue(
                            panelRef[0].getDetectionPanel().isVisible(),
                            "Live detection results must appear automatically");
                });

        // History / Sites style container gives explicit Request/RequestBody/Response/ResponseBody
        JTable historyTable = new JTable();
        DefaultSelectableHttpMessagesContainer historyContainer =
                new DefaultSelectableHttpMessagesContainer(
                        "History Table", historyTable, List.of(httpMsg), List.of(httpMsg));
        SwingUtilities.invokeAndWait(
                () -> {
                    assertFalse(
                            editorMenu.isEnableForMessageContainer(historyContainer),
                            "History list container must not show duplicate direct item");
                    assertTrue(msgMenu.isEnableForMessageContainer(historyContainer));
                    assertEquals(4, msgMenu.getMenuComponentCount());
                    JMenuItem fullReqItem = (JMenuItem) msgMenu.getMenuComponent(0);
                    JMenuItem reqBodyItem = (JMenuItem) msgMenu.getMenuComponent(1);
                    JMenuItem fullRespItem = (JMenuItem) msgMenu.getMenuComponent(2);
                    JMenuItem respBodyItem = (JMenuItem) msgMenu.getMenuComponent(3);
                    assertTrue(fullReqItem.isEnabled(), "Full Request has headers");
                    assertFalse(reqBodyItem.isEnabled(), "GET request has empty body");
                    assertTrue(fullRespItem.isEnabled());
                    assertTrue(respBodyItem.isEnabled());

                    respBodyItem.doClick();
                    msgMenu.dismissed(msgMenu);
                });

        waitUntil(
                () -> "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig".equals(getInputText(panelRef[0])),
                1500);

        // Graceful handling when SDK failed/unavailable: preserves transferred data in Input!
        engine.failSdk.set(true);
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxParam failedParam = new DecodeBoxParam();
                    DecodeBoxSdkController failedController =
                            new DecodeBoxSdkController(failedParam, engine);
                    DecodeBoxPanel brokenPanel = new DecodeBoxPanel(failedController, null, null);
                    failedController.initializeStartup().handle((r, e) -> null).join();
                    brokenPanel.importExternalData(
                            DecodeBoxSelectionData.fromExactText(
                                    "Selection", "preserved-on-error"));
                    assertEquals("preserved-on-error", brokenPanel.getInputArea().getText());
                    assertEquals(0, errorReports.get());
                    brokenPanel.dispose();
                });

        SwingUtilities.invokeAndWait(() -> panelRef[0].dispose());
    }

    @Test
    void shouldCleanlyRegisterUnloadAndReloadContextMenusWithoutDuplicates() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        ViewDelegate mockView =
                (ViewDelegate)
                        Proxy.newProxyInstance(
                                ViewDelegate.class.getClassLoader(),
                                new Class<?>[] {ViewDelegate.class},
                                (proxy, m, mArgs) -> {
                                    Class<?> ret = m.getReturnType();
                                    if (ret == boolean.class) return false;
                                    if (ret == int.class) return 0;
                                    return null;
                                });

        List<JMenuItem> registered = new ArrayList<>();
        ExtensionHookMenu recordingHookMenu =
                new ExtensionHookMenu() {
                    @Override
                    public void addPopupMenuItem(ExtensionPopupMenuItem item) {
                        registered.add(item);
                        super.addPopupMenuItem(item);
                    }

                    @Override
                    public void addPopupMenuItem(ExtensionPopupMenu menu) {
                        registered.add(menu);
                        super.addPopupMenuItem(menu);
                    }
                };
        ExtensionHook recordingHook =
                new ExtensionHook(new Model(), mockView) {
                    @Override
                    public ExtensionHookMenu getHookMenu() {
                        return recordingHookMenu;
                    }
                };

        ExtensionDecodeBox ext =
                new ExtensionDecodeBox() {
                    @Override
                    protected boolean hasView() {
                        return true;
                    }
                };
        ext.initModel(new Model());
        SwingUtilities.invokeAndWait(() -> ext.hook(recordingHook));

        assertEquals(2, registered.size());
        assertNotNull(ext.getContextMenu());
        assertNotNull(ext.getMessageContainerMenu());
        assertNotNull(ext.getContextMenu().getIcon());
        assertNotNull(ext.getMessageContainerMenu().getIcon());
        assertTrue(ext.canUnload());

        SwingUtilities.invokeAndWait(ext::unload);
        assertNull(ext.getContextMenu());
        assertNull(ext.getMessageContainerMenu());
        assertNull(ext.getDecodeBoxPanel());

        registered.clear();
        SwingUtilities.invokeAndWait(() -> ext.hook(recordingHook));
        assertEquals(2, registered.size());
        SwingUtilities.invokeAndWait(ext::unload);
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

    private static String getInputText(DecodeBoxPanel panel) {
        String[] out = new String[1];
        try {
            SwingUtilities.invokeAndWait(() -> out[0] = panel.getInputArea().getText());
        } catch (Exception ex) {
            return "";
        }
        return out[0];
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

    private static final class StubInspectEngine implements DecodeBoxEngine {

        final AtomicInteger inspectCount = new AtomicInteger();
        final AtomicBoolean failSdk = new AtomicBoolean(false);

        private final OperationCatalogue catalogue =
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
                                        "sha-256",
                                        "SHA-256",
                                        "Hashing",
                                        "Hashes bytes",
                                        List.of(),
                                        List.of(),
                                        false)));

        @Override
        public CompletableFuture<SdkInitResult> initialize() {
            if (failSdk.get()) {
                return CompletableFuture.failedFuture(
                        new DecodeBoxSdkException(
                                DecodeBoxSdkException.UNREACHABLE_URL, "Offline"));
            }
            return CompletableFuture.completedFuture(
                    new SdkInitResult(
                            new SdkMetadata(
                                    "1.0.0",
                                    "0.2.0",
                                    "stub",
                                    catalogue.size(),
                                    1024,
                                    1024,
                                    64,
                                    false,
                                    false,
                                    ActiveSdkSourceKind.HOSTED,
                                    "https://decodebox.owasp.org/api",
                                    "abc",
                                    false,
                                    "Release-Pinned SHA-256"),
                            catalogue));
        }

        @Override
        public CompletableFuture<SdkInitResult> reload(
                SdkSourceConfig config, SdkApprovalHandler handler) {
            return initialize();
        }

        @Override
        public CompletableFuture<BakeResultInfo> executeOperation(
                String operationId, byte[] inputBytes, Map<String, Object> args) {
            String text = operationId + ":" + new String(inputBytes, StandardCharsets.UTF_8);
            return CompletableFuture.completedFuture(BakeResultInfo.fromOperationOutput(text, 1.0));
        }

        @Override
        public CompletableFuture<BakeResultInfo> bake(
                byte[] inputBytes, List<RecipeStepInfo> steps) {
            return executeOperation(steps.get(0).getOpId(), inputBytes, Map.of());
        }

        @Override
        public CompletableFuture<List<DetectionCandidate>> detect(byte[] inputBytes) {
            return CompletableFuture.completedFuture(List.of());
        }

        @Override
        public CompletableFuture<DetectionLayer> autoDecode(byte[] inputBytes) {
            return new CompletableFuture<>();
        }

        @Override
        public CompletableFuture<InspectResultInfo> inspect(byte[] inputBytes, int maxDepth) {
            inspectCount.incrementAndGet();
            String text = new String(inputBytes, StandardCharsets.UTF_8);
            DetectionLayer child =
                    new DetectionLayer(
                            "l1",
                            1,
                            "Base64",
                            0.92,
                            text.length(),
                            new DecodedPayload(
                                    text.getBytes(StandardCharsets.UTF_8), text, false, text),
                            List.of(new DetectionEvidence("encoding", "Valid Base64", 0.9)),
                            List.of(new RecipeStepInfo("s1", "from-base64", List.of(), false)),
                            List.of(),
                            new TerminusInfo("plain_text", "", true, null, false, List.of()),
                            List.of(),
                            List.of());
            DetectionLayer root =
                    new DetectionLayer(
                            "l0",
                            0,
                            "Raw",
                            1.0,
                            text.length(),
                            new DecodedPayload(
                                    text.getBytes(StandardCharsets.UTF_8), text, false, text),
                            List.of(),
                            List.of(),
                            List.of(child),
                            null,
                            List.of(),
                            List.of());
            return CompletableFuture.completedFuture(
                    new InspectResultInfo(root, null, null, List.of(), maxDepth));
        }

        @Override
        public void close() {}
    }
}
