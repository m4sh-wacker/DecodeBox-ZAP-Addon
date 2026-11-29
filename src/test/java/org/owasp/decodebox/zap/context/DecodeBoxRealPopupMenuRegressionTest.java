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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.BorderLayout;
import java.awt.GraphicsEnvironment;
import java.awt.event.ActionEvent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.MenuElement;
import javax.swing.MenuSelectionManager;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.ExtensionDecodeBox;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.DecodedPayload;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionEvidence;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.InspectResultInfo;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.PayloadCodec;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.model.TerminusInfo;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.sdk.ActiveSdkSourceKind;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.ui.DecodeBoxPanel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.ExtensionPopupMenuItem;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.utils.ZapXmlConfiguration;
import org.zaproxy.zap.view.TabbedPanel2;
import org.zaproxy.zap.view.messagecontainer.http.DefaultSingleHttpMessageContainer;
import org.zaproxy.zap.view.popup.ExtensionPopupMenuComponent;

/**
 * Regression tests for the ZAP popup dismissal ordering bug where {@code
 * MainPopupMenu.setVisible(false)} invokes {@code dismissed(...)} before Swing dispatches {@code
 * ActionListener.actionPerformed}.
 */
class DecodeBoxRealPopupMenuRegressionTest {

    @BeforeAll
    static void setupZap(@TempDir Path tempZapHome) {
        Constant.setZapHome(tempZapHome.toAbsolutePath().toString());
        Constant.getInstance();
        Model.getSingleton().getOptionsParam().load(new ZapXmlConfiguration());
        Constant.messages.addMessageBundle(
                ExtensionDecodeBox.PREFIX,
                ResourceBundle.getBundle("org.owasp.decodebox.zap.resources.Messages"));
    }

    @AfterAll
    static void tearDownLogs() {
        LogManager.shutdown();
    }

    @Test
    void shouldTransferSelectionWhenDismissedRunsBeforeActionListenerInSwingPopupOrder()
            throws Exception {
        StubEngine engine = new StubEngine();
        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];
        TabbedPanel2[] tabsRef = new TabbedPanel2[1];
        JPanel[] otherTabRef = new JPanel[1];

        SwingUtilities.invokeAndWait(
                () -> {
                    panelRef[0] =
                            new DecodeBoxPanel(
                                    new DecodeBoxSdkController(new DecodeBoxParam(), engine),
                                    null,
                                    null);
                    panelRef[0].startSdkInitialization();
                    tabsRef[0] = new TabbedPanel2();
                    otherTabRef[0] = new JPanel();
                    otherTabRef[0].setName("History");
                    tabsRef[0].addTab("History", null, otherTabRef[0]);
                    tabsRef[0].addTab(panelRef[0]);
                    tabsRef[0].setVisible(panelRef[0], true);
                    tabsRef[0].setSelectedComponent(otherTabRef[0]);
                });

        waitUntil(() -> isPanelReady(panelRef[0]), 2500);

        DecodeBoxTransferService transferService =
                new DecodeBoxTransferService(
                        () -> panelRef[0],
                        panel -> {
                            tabsRef[0].setVisible(panel, true);
                            tabsRef[0].setSelectedComponent(panel);
                        },
                        err -> {});
        DecodeBoxContextMenu contextMenu = new DecodeBoxContextMenu(transferService, null);

        HttpMessage msg =
                httpMessage(
                        "POST /submit HTTP/1.1\r\nHost: example.org\r\n\r\n",
                        "token=SGVsbG8=",
                        null,
                        null);
        RSyntaxTextArea requestEditor =
                new RSyntaxTextArea(msg.getRequestHeader() + "token=SGVsbG8=");
        int tokenStart = requestEditor.getText().indexOf("SGVsbG8=");
        requestEditor.select(tokenStart, tokenStart + "SGVsbG8=".length());

        // 1. Real MainPopupMenu click sequence: dismissed(this) executes BEFORE ActionListener!
        SwingUtilities.invokeAndWait(
                () -> {
                    assertTrue(
                            contextMenu.isEnableForMessageContainer(
                                    new DefaultSingleHttpMessageContainer(
                                            "Http Request", requestEditor, msg)));
                    assertTrue(contextMenu.isEnabled());
                    // Replicate MainPopupMenu.setVisible(false) from clearSelectedPath() BEFORE
                    // actionPerformed:
                    contextMenu.dismissed(contextMenu);
                    // Now Swing fires ActionEvent on the clicked item inside the same EDT dispatch:
                    contextMenu.doClick();

                    assertEquals("SGVsbG8=", panelRef[0].getInputArea().getText());
                    assertEquals(panelRef[0], tabsRef[0].getSelectedComponent());
                    assertEquals(expectedMeta(8, 1), panelRef[0].getInputMetaLabel().getText());
                    assertEquals(expectedIo(8, 0), panelRef[0].getStatusIoLabel().getText());
                    assertNull(contextMenu.getPendingSelection());
                });
        // Flush queued cleanup EDT turn and ensure no regression occurs.
        SwingUtilities.invokeAndWait(() -> {});
        SwingUtilities.invokeAndWait(
                () -> assertEquals("SGVsbG8=", panelRef[0].getInputArea().getText()));

        // 2. Fallback order when Swing/L&F cleared pathSelectedMenu (dismissed(null) before
        // actionPerformed)
        SwingUtilities.invokeAndWait(
                () -> {
                    String expectedLine = "POST http://example.org/submit HTTP/1.1";
                    requestEditor.select(0, expectedLine.length());
                    assertTrue(
                            contextMenu.isEnableForMessageContainer(
                                    new DefaultSingleHttpMessageContainer(
                                            "Http Request", requestEditor, msg)));
                    contextMenu.dismissed(null);
                    contextMenu.doClick();
                    assertEquals(expectedLine, panelRef[0].getInputArea().getText());
                    assertNull(contextMenu.getPendingSelection());
                });

        // 3. Explicit selection of another menu item clears pendingSelection synchronously
        SwingUtilities.invokeAndWait(
                () -> {
                    requestEditor.select(tokenStart, tokenStart + "SGVsbG8=".length());
                    assertTrue(
                            contextMenu.isEnableForMessageContainer(
                                    new DefaultSingleHttpMessageContainer(
                                            "Http Request", requestEditor, msg)));
                    ExtensionPopupMenuItem otherItem = new ExtensionPopupMenuItem("Other");
                    contextMenu.dismissed(otherItem);
                    assertNull(contextMenu.getPendingSelection());
                });

        // 4. Popup cancellation (dismissed(null) with NO click) releases pending bytes cleanly
        // after EDT turn
        SwingUtilities.invokeAndWait(
                () -> {
                    requestEditor.select(tokenStart, tokenStart + "SGVsbG8=".length());
                    assertTrue(
                            contextMenu.isEnableForMessageContainer(
                                    new DefaultSingleHttpMessageContainer(
                                            "Http Request", requestEditor, msg)));
                    contextMenu.dismissed(null);
                });
        SwingUtilities.invokeAndWait(() -> assertNull(contextMenu.getPendingSelection()));

        SwingUtilities.invokeAndWait(panelRef[0]::dispose);
    }

    @Test
    void shouldHandleRealPopupMenuSelectionClearPathOrderInLiveWindowWhenAvailable()
            throws Exception {
        Assumptions.assumeFalse(
                GraphicsEnvironment.isHeadless(), "Requires display for JPopupMenu");

        StubEngine engine = new StubEngine();
        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];
        TabbedPanel2[] tabsRef = new TabbedPanel2[1];
        JPanel[] requestTabRef = new JPanel[1];
        JFrame[] frameRef = new JFrame[1];

        SwingUtilities.invokeAndWait(
                () -> {
                    panelRef[0] =
                            new DecodeBoxPanel(
                                    new DecodeBoxSdkController(new DecodeBoxParam(), engine),
                                    null,
                                    null);
                    panelRef[0].startSdkInitialization();
                    tabsRef[0] = new TabbedPanel2();
                    requestTabRef[0] = new JPanel();
                    requestTabRef[0].setName("Request");
                    tabsRef[0].addTab("Request", null, requestTabRef[0]);
                    tabsRef[0].addTab(panelRef[0]);
                    tabsRef[0].setVisible(panelRef[0], true);
                    tabsRef[0].setSelectedComponent(requestTabRef[0]);
                });

        waitUntil(() -> isPanelReady(panelRef[0]), 2500);

        DecodeBoxTransferService transferService =
                new DecodeBoxTransferService(
                        () -> panelRef[0],
                        panel -> {
                            tabsRef[0].setVisible(panel, true);
                            tabsRef[0].setSelectedComponent(panel);
                        },
                        err -> {});
        DecodeBoxContextMenu contextMenu = new DecodeBoxContextMenu(transferService, null);

        HttpMessage msg =
                httpMessage(
                        "GET /api?x=1 HTTP/1.1\r\nHost: example.org\r\n\r\n",
                        "",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
                        "U0dWc2JHOCEh");
        RSyntaxTextArea responseEditor =
                new RSyntaxTextArea("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nU0dWc2JHOCEh");
        int start = responseEditor.getText().indexOf("U0dWc2JHOCEh");
        responseEditor.select(start, start + "U0dWc2JHOCEh".length());

        // Mimic MainPopupMenu.setVisible(false): dismiss BEFORE ActionEvent when Swing clears path.
        JPopupMenu simulatedMainPopup =
                new JPopupMenu() {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public void setVisible(boolean b) {
                        super.setVisible(b);
                        if (!b) {
                            contextMenu.dismissed((ExtensionPopupMenuComponent) contextMenu);
                        }
                    }
                };
        simulatedMainPopup.add(contextMenu);

        try {
            SwingUtilities.invokeAndWait(
                    () -> {
                        JPanel root = new JPanel(new BorderLayout());
                        root.add(responseEditor, BorderLayout.NORTH);
                        root.add(tabsRef[0], BorderLayout.CENTER);

                        JFrame frame = new JFrame("Popup Regression");
                        frame.setContentPane(root);
                        frame.setSize(640, 480);
                        frame.setVisible(true);
                        frameRef[0] = frame;

                        assertTrue(
                                contextMenu.isEnableForMessageContainer(
                                        new DefaultSingleHttpMessageContainer(
                                                "Http Response", responseEditor, msg)));
                        simulatedMainPopup.show(responseEditor, 10, 10);
                        MenuSelectionManager.defaultManager()
                                .setSelectedPath(
                                        new MenuElement[] {simulatedMainPopup, contextMenu});

                        // Simulate BasicMenuItemUI.doClick: clearSelectedPath() ->
                        // setVisible(false) ->
                        // dismissed(contextMenu) FIRST, THEN fire ActionListener!
                        MenuSelectionManager.defaultManager().clearSelectedPath();
                        assertFalse(simulatedMainPopup.isVisible());
                        for (var al : contextMenu.getActionListeners()) {
                            al.actionPerformed(
                                    new ActionEvent(
                                            contextMenu,
                                            ActionEvent.ACTION_PERFORMED,
                                            contextMenu.getActionCommand()));
                        }

                        assertEquals("U0dWc2JHOCEh", panelRef[0].getInputArea().getText());
                        assertEquals(panelRef[0], tabsRef[0].getSelectedComponent());
                        assertNull(contextMenu.getPendingSelection());
                    });
        } finally {
            SwingUtilities.invokeAndWait(
                    () -> {
                        MenuSelectionManager.defaultManager().clearSelectedPath();
                        if (frameRef[0] != null) {
                            frameRef[0].dispose();
                        }
                        panelRef[0].dispose();
                    });
        }
    }

    @Test
    void shouldHandleRequestResponseMultilineUnicodeLargeRepeatedEmptyAndTabStates()
            throws Exception {
        StubEngine engine = new StubEngine();
        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];
        TabbedPanel2[] tabsRef = new TabbedPanel2[1];
        JPanel[] otherTabRef = new JPanel[1];

        SwingUtilities.invokeAndWait(
                () -> {
                    panelRef[0] =
                            new DecodeBoxPanel(
                                    new DecodeBoxSdkController(new DecodeBoxParam(), engine),
                                    null,
                                    null);
                    panelRef[0].startSdkInitialization();
                    tabsRef[0] = new TabbedPanel2();
                    otherTabRef[0] = new JPanel();
                    otherTabRef[0].setName("History");
                    tabsRef[0].addTab("History", null, otherTabRef[0]);
                    tabsRef[0].addTab(panelRef[0]);
                    // Start with DecodeBox hidden in TabbedPanel2.
                    tabsRef[0].setVisible(panelRef[0], false);
                    tabsRef[0].setSelectedComponent(otherTabRef[0]);
                });

        waitUntil(() -> isPanelReady(panelRef[0]), 2500);

        DecodeBoxTransferService transferService =
                new DecodeBoxTransferService(
                        () -> panelRef[0],
                        panel -> {
                            tabsRef[0].setVisible(panel, true);
                            tabsRef[0].setSelectedComponent(panel);
                        },
                        err -> {});
        DecodeBoxContextMenu contextMenu = new DecodeBoxContextMenu(transferService, null);

        // 1. Multiline + Unicode + special chars from HTTP Request while DecodeBox tab is hidden
        String unicodeMultiline =
                "  café ☕ line-1\n\tsalam سلام 🚀\n{\"q\":\"<script>&'\\\"\\\\\"}  ";
        HttpMessage reqMsg =
                httpMessage(
                        "POST /unicode HTTP/1.1\r\nHost: example.org\r\n\r\n",
                        unicodeMultiline,
                        null,
                        null);
        RSyntaxTextArea requestEditor =
                new RSyntaxTextArea("POST /unicode HTTP/1.1\n\n" + unicodeMultiline);
        int uStart = requestEditor.getText().indexOf(unicodeMultiline);
        requestEditor.select(uStart, uStart + unicodeMultiline.length());

        SwingUtilities.invokeAndWait(
                () -> {
                    contextMenu.isEnableForMessageContainer(
                            new DefaultSingleHttpMessageContainer(
                                    "Http Request", requestEditor, reqMsg));
                    contextMenu.dismissed(contextMenu);
                    contextMenu.doClick();

                    assertEquals(unicodeMultiline, panelRef[0].getInputArea().getText());
                    assertEquals(0, panelRef[0].getInputArea().getCaretPosition());
                    assertTrue(tabsRef[0].isTabVisible(panelRef[0]));
                    assertEquals(panelRef[0], tabsRef[0].getSelectedComponent());

                    int expectedBytes = unicodeMultiline.getBytes(StandardCharsets.UTF_8).length;
                    int expectedLines = PayloadCodec.countLines(unicodeMultiline);
                    assertEquals(3, expectedLines);
                    assertEquals(
                            expectedMeta(expectedBytes, expectedLines),
                            panelRef[0].getInputMetaLabel().getText());
                    assertEquals(
                            expectedIo(expectedBytes, 0), panelRef[0].getStatusIoLabel().getText());
                });

        // 2. Repeated transfer from HTTP Response while DecodeBox is ALREADY active -> replaces
        // (never appends)
        String responseToken = "lineA=one\nlineB=two";
        HttpMessage respMsg =
                httpMessage(
                        "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
                        "",
                        "HTTP/1.1 200 OK\r\n\r\n",
                        responseToken);
        RSyntaxTextArea responseEditor = new RSyntaxTextArea("HTTP/1.1 200 OK\n\n" + responseToken);
        int rStart = responseEditor.getText().indexOf(responseToken);
        responseEditor.select(rStart, rStart + responseToken.length());

        SwingUtilities.invokeAndWait(
                () -> {
                    assertEquals(panelRef[0], tabsRef[0].getSelectedComponent());
                    contextMenu.isEnableForMessageContainer(
                            new DefaultSingleHttpMessageContainer(
                                    "Http Response", responseEditor, respMsg));
                    contextMenu.dismissed(contextMenu);
                    contextMenu.doClick();

                    assertEquals(responseToken, panelRef[0].getInputArea().getText());
                    assertFalse(panelRef[0].getInputArea().getText().contains("café"));
                    assertEquals(panelRef[0], tabsRef[0].getSelectedComponent());
                    assertEquals(
                            expectedMeta(responseToken.getBytes(StandardCharsets.UTF_8).length, 2),
                            panelRef[0].getInputMetaLabel().getText());
                });

        // 3. Large selection (>120 KB across 2,500 lines) while switched to another tab ->
        // activates & replaces
        StringBuilder largeBuilder = new StringBuilder(130_000);
        for (int i = 0; i < 2500; i++) {
            if (i > 0) {
                largeBuilder.append('\n');
            }
            largeBuilder
                    .append("param_")
                    .append(i)
                    .append("=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefgh");
        }
        String largePayload = largeBuilder.toString();
        assertTrue(largePayload.length() > 120_000);

        SwingUtilities.invokeAndWait(
                () -> {
                    tabsRef[0].setSelectedComponent(otherTabRef[0]);
                    assertNotEquals(panelRef[0], tabsRef[0].getSelectedComponent());

                    RSyntaxTextArea largeEditor =
                            new RSyntaxTextArea("PREFIX\n" + largePayload + "\nSUFFIX");
                    int lStart = "PREFIX\n".length();
                    largeEditor.select(lStart, lStart + largePayload.length());

                    contextMenu.isEnableForMessageContainer(
                            new DefaultSingleHttpMessageContainer(
                                    "Http Response", largeEditor, respMsg));
                    contextMenu.dismissed(contextMenu);
                    contextMenu.doClick();

                    assertEquals(largePayload, panelRef[0].getInputArea().getText());
                    assertEquals(panelRef[0], tabsRef[0].getSelectedComponent());
                    assertEquals(
                            expectedMeta(
                                    largePayload.getBytes(StandardCharsets.UTF_8).length, 2500),
                            panelRef[0].getInputMetaLabel().getText());
                    assertEquals(
                            expectedIo(largePayload.getBytes(StandardCharsets.UTF_8).length, 0),
                            panelRef[0].getStatusIoLabel().getText());
                });

        // 4. Empty selection keeps menu disabled and leaves largePayload intact
        SwingUtilities.invokeAndWait(
                () -> {
                    requestEditor.select(5, 5);
                    assertTrue(
                            contextMenu.isEnableForMessageContainer(
                                    new DefaultSingleHttpMessageContainer(
                                            "Http Request", requestEditor, reqMsg)));
                    assertFalse(contextMenu.isEnabled());
                    assertNull(contextMenu.getPendingSelection());
                    contextMenu.dismissed(contextMenu);
                    assertEquals(largePayload, panelRef[0].getInputArea().getText());
                });

        SwingUtilities.invokeAndWait(panelRef[0]::dispose);
    }

    @Test
    void shouldPreserveAutoBakeAndLiveDetectionAfterSendToDecodeBox() throws Exception {
        StubEngine engine = new StubEngine();
        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];

        SwingUtilities.invokeAndWait(
                () -> {
                    panelRef[0] =
                            new DecodeBoxPanel(
                                    new DecodeBoxSdkController(new DecodeBoxParam(), engine),
                                    null,
                                    null);
                    panelRef[0].startSdkInitialization();
                });
        waitUntil(() -> isPanelReady(panelRef[0]), 2500);

        DecodeBoxTransferService transferService =
                new DecodeBoxTransferService(() -> panelRef[0], p -> {}, err -> {});
        DecodeBoxContextMenu contextMenu = new DecodeBoxContextMenu(transferService, null);

        HttpMessage msg =
                httpMessage(
                        "GET /?p=SGVsbG8gd29ybGQ= HTTP/1.1\r\nHost: example.org\r\n\r\n",
                        "",
                        null,
                        null);
        RSyntaxTextArea requestEditor =
                new RSyntaxTextArea("GET /?p=SGVsbG8gd29ybGQ= HTTP/1.1\nHost: example.org");
        int start = requestEditor.getText().indexOf("SGVsbG8gd29ybGQ=");
        requestEditor.select(start, start + "SGVsbG8gd29ybGQ=".length());

        int inspectBefore = engine.inspectCount.get();

        SwingUtilities.invokeAndWait(
                () -> {
                    assertTrue(panelRef[0].isAutoBakeEnabled());
                    contextMenu.isEnableForMessageContainer(
                            new DefaultSingleHttpMessageContainer(
                                    "Http Request", requestEditor, msg));
                    contextMenu.dismissed(contextMenu);
                    contextMenu.doClick();

                    assertEquals("SGVsbG8gd29ybGQ=", panelRef[0].getInputArea().getText());
                    assertTrue(panelRef[0].isAutoBakeEnabled());
                });

        // Live detection still triggers automatically after import debounce
        waitUntil(() -> engine.inspectCount.get() >= inspectBefore + 1, 2500);

        // Adding a recipe step while Auto Bake is enabled automatically bakes the transferred input
        SwingUtilities.invokeAndWait(
                () ->
                        panelRef[0]
                                .getRecipePanel()
                                .addOperationStep(
                                        new OperationInfo(
                                                "from-base64",
                                                "From Base64",
                                                "Data Format",
                                                "Decode Base64",
                                                List.of(),
                                                List.of(),
                                                false)));

        waitUntil(() -> "from-base64:SGVsbG8gd29ybGQ=".equals(getOutputText(panelRef[0])), 2500);
        SwingUtilities.invokeAndWait(panelRef[0]::dispose);
    }

    private static HttpMessage httpMessage(
            String reqHeader, String reqBody, String respHeader, String respBody) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(reqHeader);
        if (reqBody != null && !reqBody.isEmpty()) {
            msg.setRequestBody(reqBody.getBytes(StandardCharsets.UTF_8));
        }
        if (respHeader != null) {
            msg.setResponseHeader(respHeader);
        }
        if (respBody != null) {
            msg.setResponseBody(respBody.getBytes(StandardCharsets.UTF_8));
        }
        return msg;
    }

    private static String expectedMeta(long bytes, int lines) {
        return DecodeBoxMessages.get(
                "decodebox.input.meta", PayloadCodec.formatByteSize(bytes), lines);
    }

    private static String expectedIo(long inBytes, long outBytes) {
        return DecodeBoxMessages.get(
                "decodebox.status.io",
                PayloadCodec.formatByteSize(inBytes),
                PayloadCodec.formatByteSize(outBytes));
    }

    private static boolean isPanelReady(DecodeBoxPanel panel) {
        boolean[] ready = new boolean[1];
        try {
            SwingUtilities.invokeAndWait(() -> ready[0] = panel.isSdkReady());
        } catch (Exception e) {
            return false;
        }
        return ready[0];
    }

    private static String getOutputText(DecodeBoxPanel panel) {
        String[] out = new String[1];
        try {
            SwingUtilities.invokeAndWait(() -> out[0] = panel.getOutputArea().getText());
        } catch (Exception e) {
            return "";
        }
        return out[0];
    }

    private static void waitUntil(BooleanSupplier condition, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(25);
        }
        assertTrue(
                condition.getAsBoolean(),
                "Condition did not become true within " + timeoutMs + " ms");
    }

    private static final class StubEngine implements DecodeBoxEngine {

        final AtomicInteger inspectCount = new AtomicInteger();
        private final OperationCatalogue catalogue =
                new OperationCatalogue(
                        List.of(
                                new OperationInfo(
                                        "from-base64",
                                        "From Base64",
                                        "Data Format",
                                        "Decode Base64",
                                        List.of(),
                                        List.of(),
                                        false)));

        @Override
        public CompletableFuture<SdkInitResult> initialize() {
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
                            0.95,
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
