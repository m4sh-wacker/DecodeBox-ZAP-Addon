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
package org.owasp.decodebox.zap.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.GraphicsEnvironment;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.ExtensionDecodeBox;
import org.owasp.decodebox.zap.context.DecodeBoxSelectionData;
import org.owasp.decodebox.zap.model.AnalysisFinding;
import org.owasp.decodebox.zap.model.AnalysisIndicator;
import org.owasp.decodebox.zap.model.AnalysisInfo;
import org.owasp.decodebox.zap.model.ArgType;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.DecodedPayload;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionEvidence;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.HashIdentificationInfo;
import org.owasp.decodebox.zap.model.HashMatchInfo;
import org.owasp.decodebox.zap.model.InputEncoding;
import org.owasp.decodebox.zap.model.InspectResultInfo;
import org.owasp.decodebox.zap.model.OperationArgInfo;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.model.TerminusInfo;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.runtime.GraalJsDecodeBoxEngine;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

class LiveAnalysisAndAutoBakeUiTest {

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
    void startupRestoresOptionsLoadedAfterWorkbenchConstruction() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");
        DecodeBoxParam param = new DecodeBoxParam();
        DecodeBoxSdkController controller =
                new DecodeBoxSdkController(param, new InspectableStubEngine());
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(() -> ref[0] = new DecodeBoxPanel(controller, null, null));
        DecodeBoxPanel panel = ref[0];
        try {
            // ZAP creates the panel in hook(), then loads registered options before postInit().
            ZapXmlConfiguration config = new ZapXmlConfiguration();
            config.setProperty("decodebox.ui.inputWordWrap", true);
            config.setProperty("decodebox.ui.outputWordWrap", false);
            config.setProperty("decodebox.behavior.autoBake", false);
            config.setProperty("decodebox.workspace.sidebarOpen", false);
            config.setProperty("decodebox.workspace.recipeOpen", false);
            param.load(config);
            panel.startSdkInitialization();
            waitUntil(() -> isPanelReady(panel), 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertTrue(panel.getInputArea().getLineWrap());
                        assertFalse(panel.getOutputArea().getLineWrap());
                        assertFalse(panel.getRecipePanel().isAutoBakeSelected());
                        assertFalse(panel.isSidebarOpen());
                        assertFalse(panel.isRecipePanelOpen());
                    });
        } finally {
            SwingUtilities.invokeAndWait(panel::dispose);
        }
    }

    @Test
    void shouldTriggerLiveInspectAfter220MsDebounceDiscardStaleAndClearOnEmpty() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        InspectableStubEngine stub = new InspectableStubEngine();
        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, stub);

        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(controller, null, null);
                    assertEquals(220, ref[0].getDebounceTimerDelayMs());
                    ref[0].startSdkInitialization();
                });
        waitUntil(() -> isPanelReady(ref[0]), 2500);

        SwingUtilities.invokeAndWait(
                () ->
                        ref[0].getRecipePanel()
                                .addOperationStep(
                                        stub.catalogue.findById("from-base64").orElseThrow()));

        // 1. Out-of-order inspection futures: stale first input completes AFTER second input
        CompletableFuture<InspectResultInfo> slowFirstInspect = new CompletableFuture<>();
        CompletableFuture<InspectResultInfo> fastSecondInspect = new CompletableFuture<>();
        stub.queuedInspects.add(slowFirstInspect);
        stub.queuedInspects.add(fastSecondInspect);

        SwingUtilities.invokeAndWait(() -> ref[0].getInputArea().setText("first-payload"));
        waitUntil(() -> stub.inspectCount.get() >= 1, 2000);
        SwingUtilities.invokeAndWait(() -> assertEditorDirectlyBelowControls(ref[0]));

        SwingUtilities.invokeAndWait(() -> ref[0].getInputArea().setText("second-payload"));
        waitUntil(() -> stub.inspectCount.get() >= 2, 2000);

        fastSecondInspect.complete(
                sampleInspectResult("Hex", "decoded-second", "Second finding", 64));
        slowFirstInspect.complete(
                sampleInspectResult("Base64", "stale-first", "Stale finding", 64));

        waitUntil(() -> getShownInspection(ref[0]) != null, 2000);
        waitUntil(() -> "args[strict=false]:second-payload".equals(getOutputText(ref[0])), 2000);
        SwingUtilities.invokeAndWait(
                () -> {
                    InspectResultInfo shown = ref[0].getDetectionPanel().getCurrentInspection();
                    assertNotNull(shown);
                    assertEquals(
                            "Hex",
                            shown.chain().get(1).getFormat(),
                            "Older delayed future must NOT overwrite newer inspection");
                    assertEquals(
                            "args[strict=false]:second-payload", ref[0].getOutputArea().getText());
                });

        // 2. Clearing input stops pending work and resets detection strip cleanly
        SwingUtilities.invokeAndWait(() -> ref[0].getInputArea().setText("   "));
        SwingUtilities.invokeAndWait(
                () -> {
                    assertFalse(ref[0].getDetectionPanel().isVisible());
                    assertEquals("", ref[0].getOutputArea().getText());
                });

        // 3. Auto Bake OFF: shows STALE pill on edits until manual Run
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0].setAutoBakeEnabled(false);
                    ref[0].getInputArea().setText("third-manual");
                    ref[0].runRecipe();
                });
        waitUntil(() -> "args[strict=false]:third-manual".equals(getOutputText(ref[0])), 2000);

        SwingUtilities.invokeAndWait(() -> ref[0].getInputArea().setText("fourth-edited"));
        SwingUtilities.invokeAndWait(
                () -> {
                    assertTrue(ref[0].isOutputStale());
                    assertTrue(ref[0].getStaleBadgeLabel().isVisible());
                    assertEquals(
                            "args[strict=false]:third-manual",
                            ref[0].getOutputArea().getText(),
                            "Output must stay unchanged while Auto Bake is disabled");
                    ref[0].getExecuteButton().doClick();
                });
        waitUntil(() -> "args[strict=false]:fourth-edited".equals(getOutputText(ref[0])), 2000);
        SwingUtilities.invokeAndWait(
                () -> {
                    assertFalse(ref[0].isOutputStale());
                    assertFalse(ref[0].getStaleBadgeLabel().isVisible());
                    ref[0].dispose();
                });
    }

    @Test
    void shouldAutoBakeBothBase64OperationsWithoutAnIdentificationBanner() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> ref[0] = new DecodeBoxPanel(new GraalJsDecodeBoxEngine(), null));
        DecodeBoxPanel panel = ref[0];
        try {
            SwingUtilities.invokeAndWait(panel::startSdkInitialization);
            waitUntil(() -> isPanelReady(panel), 30000);
            SwingUtilities.invokeAndWait(
                    () -> {
                        for (char c : "Hello".toCharArray()) {
                            panel.getInputArea().append(String.valueOf(c));
                            assertEditorDirectlyBelowControls(panel);
                        }
                        assertTrue(panel.getOperationSelector().selectOperationById("to-base64"));
                        assertEditorDirectlyBelowControls(panel);
                    });
            waitUntil(() -> "SGVsbG8=".equals(getOutputText(panel)), 5000);
            SwingUtilities.invokeAndWait(
                    () -> {
                        panel.getInputArea().setText("SGVsbG8=");
                        assertTrue(panel.getOperationSelector().selectOperationById("from-base64"));
                        assertEditorDirectlyBelowControls(panel);
                    });
            waitUntil(() -> "Hello".equals(getOutputText(panel)), 5000);
            waitUntil(() -> getShownInspection(panel) != null, 5000);
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertTrue(
                                panel.getDetectionPanel()
                                        .getCurrentInspection()
                                        .hasDecodedLayers());
                        assertTrue(panel.getDetectionPanel().isVisible());
                        assertNoIdentificationLabel(panel);
                    });
        } finally {
            SwingUtilities.invokeAndWait(panel::dispose);
        }
    }

    @Test
    void shouldKeepPendingInspectionsSilentAndShowOnlyRequestedSuggestionsOrResults()
            throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");
        InspectableStubEngine stub = new InspectableStubEngine();
        var manual = new CompletableFuture<InspectResultInfo>();
        var empty = new InspectResultInfo(null, null, null, List.of(), 64);
        stub.queuedInspects.add(new CompletableFuture<>());
        stub.queuedInspects.add(manual);
        stub.queuedInspects.add(CompletableFuture.completedFuture(empty));
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(() -> ref[0] = new DecodeBoxPanel(stub, null));
        DecodeBoxPanel panel = ref[0];
        try {
            SwingUtilities.invokeAndWait(
                    () -> {
                        panel.importExternalData(
                                DecodeBoxSelectionData.fromExactText("HTTP Request", "SGVsbG8="));
                        assertEditorDirectlyBelowControls(panel);
                        panel.startSdkInitialization();
                    });
            waitUntil(() -> stub.inspectCount.get() == 1, 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertEditorDirectlyBelowControls(panel);
                        assertEquals("Ready", panel.getStatusStateLabel().getText());
                        panel.getOperationControlBar().getHintsToggleButton().doClick();
                        assertTrue(panel.getDetectionPanel().isVisible());
                        assertTrue(
                                SwingUtilities.isDescendingFrom(
                                        panel.getSearchHintsPanel(), panel.getDetectionPanel()));
                        assertNoIdentificationLabel(panel);
                    });
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertNotNull(panel.getSearchHintsPanel().getCurrentReport());
                        panel.getOperationControlBar().getHintsToggleButton().doClick();
                        assertEditorDirectlyBelowControls(panel);
                        panel.runAutoDecode();
                        assertEquals(2, stub.inspectCount.get());
                        assertEditorDirectlyBelowControls(panel);
                    });
            manual.complete(sampleInspectResult("Base64", "Hello", "Finding", 64));
            waitUntil(() -> "Hello".equals(getOutputText(panel)), 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertTrue(panel.getDetectionPanel().isVisible());
                        assertTrue(panel.getDetectionPanel().isLayersExpanded());
                        panel.importExternalData(
                                DecodeBoxSelectionData.fromExactText("HTTP Response", "plain"));
                        assertEditorDirectlyBelowControls(panel);
                        panel.setInputEncoding(InputEncoding.RAW_BYTES);
                        assertEditorDirectlyBelowControls(panel);
                    });
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertEquals(empty, panel.getDetectionPanel().getCurrentInspection());
                        assertEditorDirectlyBelowControls(panel);
                    });
        } finally {
            SwingUtilities.invokeAndWait(panel::dispose);
        }
    }

    @Test
    void largeAutoBakePublishesLatestDocumentWithoutDuplicatingTheOperation() throws Exception {
        var engine = new InspectableStubEngine();
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(engine, null);
                    ref[0].startSdkInitialization();
                });
        var panel = ref[0];
        String large = "abcd".repeat(65536);
        try {
            waitUntil(() -> isPanelReady(panel), 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        panel.getInputArea().setText(large);
                        assertTrue(panel.getOperationSelector().selectOperationById("from-base64"));
                    });
            waitUntil(() -> getOutputText(panel).endsWith(large), 5000);
            waitUntil(() -> getShownInspection(panel) != null, 5000);
            assertEquals(1, engine.operations.get());
            SwingUtilities.invokeAndWait(
                    () -> {
                        panel.setOutputViewMode(
                                org.owasp.decodebox.zap.model.OutputViewMode.HEXDUMP);
                        panel.getInputArea().setText("next");
                        panel.setOutputViewMode(org.owasp.decodebox.zap.model.OutputViewMode.TEXT);
                        panel.runSelectedOperation();
                    });
            waitUntil(() -> getOutputText(panel).endsWith("next"), 5000);
            waitUntil(() -> engine.inspectCount.get() == 2, 5000);
            assertEquals(2, engine.operations.get());
            assertEquals("args[strict=false]:next", getOutputText(panel));
        } finally {
            SwingUtilities.invokeAndWait(panel::dispose);
        }
    }

    @Test
    void statusAndToolbarsFitChangingWorkbenchWidths() throws Exception {
        var stub = new InspectableStubEngine();
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(stub, null);
                    ref[0].startSdkInitialization();
                });
        var p = ref[0];
        try {
            waitUntil(() -> isPanelReady(p), 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        p.setAutoBakeEnabled(false);
                        p.getOperationSelector().selectOperationById("from-base64");
                        var step = stub.catalogue.findById("from-base64").orElseThrow();
                        p.getRecipePanel().addOperationStep(step);
                        p.getRecipePanel().addOperationStep(step);
                        p.getInputArea().setText("U0dWc2JHOD0=");
                        var errors = p.getStatusErrorLabel();
                        assertEquals("Errors: 0", errors.getText());
                        assertFalse(errors.isOpaque());
                        assertEquals(p.getStatusOpLabel().getFont(), errors.getFont());
                        assertTrue(p.getInputMetaLabel().getText().endsWith("1 line"));
                        var status = (ResponsiveBar) errors.getParent();
                        var auto = findComponents(status, javax.swing.JButton.class).get(0);
                        assertTrue(auto.isFocusable());
                        auto.doClick();
                        assertTrue(p.isAutoBakeEnabled());
                        auto.doClick();
                        assertFalse(p.isAutoBakeEnabled());
                        var input = (ResponsiveBar) p.getInputMetaLabel().getParent();
                        for (int[] dim :
                                new int[][] {
                                    {926, 571},
                                    {1192, 655},
                                    {1280, 720},
                                    {1366, 768},
                                    {1536, 864},
                                    {1920, 1080},
                                    {620, 520},
                                    {926, 571}
                                }) {
                            p.setSize(dim[0], dim[1]);
                            // A second pass accounts for a changed wrap height without a native
                            // peer.
                            layoutTree(p);
                            layoutTree(p);
                            assertFits(status);
                            assertFits(input);
                            assertFits((ResponsiveBar) p.getSettingsButton().getParent());
                            if (dim[0] == 620) {
                                assertFalse(p.getRecipePanel().isVisible());
                                p.getRecipeToggleButton().doClick();
                                assertTrue(p.getRecipePanel().isVisible());
                                assertFalse(p.getLeftSidebarPanel().isVisible());
                                p.getExplorerToggleButton().doClick();
                                assertTrue(p.getLeftSidebarPanel().isVisible());
                                layoutTree(p);
                                layoutTree(p);
                            }
                            assertFits(
                                    (ResponsiveBar)
                                            p.getOperationControlBar().getRunButton().getParent());
                            int baseline = baseline(errors);
                            assertEquals(baseline, baseline(p.getStatusStateLabel()));
                            assertEquals(baseline, baseline(p.getStatusOpLabel()));
                            assertEquals(baseline, baseline(auto));
                            var actions =
                                    findComponents(input, javax.swing.JButton.class).stream()
                                            .filter(
                                                    b ->
                                                            b.getText() != null
                                                                    && !b.getText().isBlank())
                                            .toList();
                            assertEquals(4, actions.size());
                            for (var button : actions)
                                assertEquals(
                                        baseline(actions.get(0)),
                                        baseline(button),
                                        button.getText());
                        }
                        p.setInputEncoding(InputEncoding.HEX);
                        p.getInputArea().setText("gg");
                        p.runRecipe();
                        assertTrue(errors.isOpaque());
                        assertEquals("Errors: 1", errors.getText());
                        assertEquals("Error", p.getStatusStateLabel().getText());
                        p.getInputArea().setText("41");
                        p.runRecipe();
                    });
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertFalse(p.getStatusErrorLabel().isOpaque());
                        assertEquals("Errors: 0", p.getStatusErrorLabel().getText());
                        assertEquals("Ready", p.getStatusStateLabel().getText());
                        p.getStatusIoLabel().setText("In: 4096.0 MB · Out: 8192.0 MB");
                        layoutTree(p);
                        layoutTree(p);
                        assertFits((ResponsiveBar) p.getStatusErrorLabel().getParent());
                    });
        } finally {
            SwingUtilities.invokeAndWait(p::dispose);
        }
    }

    private static void layoutTree(java.awt.Container parent) {
        parent.doLayout();
        for (var component : parent.getComponents()) {
            if (component.isVisible() && component instanceof java.awt.Container child)
                layoutTree(child);
        }
    }

    private static int baseline(java.awt.Component component) {
        return component.getY()
                + component.getBaseline(component.getWidth(), component.getHeight());
    }

    private static void assertFits(ResponsiveBar bar) {
        assertTrue(bar.getWidth() > 0);
        for (var item : bar.getComponents()) {
            if (!item.isVisible() || item.getPreferredSize().width == 0) continue;
            assertTrue(bar.contains(item.getX(), item.getY()), item::toString);
            assertTrue(item.getX() + item.getWidth() <= bar.getWidth(), item::toString);
            assertTrue(item.getY() + item.getHeight() <= bar.getHeight(), item::toString);
            assertEquals(item.getPreferredSize().width, item.getWidth(), item::toString);
            for (var other : bar.getComponents()) {
                if (item != other && other.isVisible())
                    assertFalse(item.getBounds().intersects(other.getBounds()), item::toString);
            }
        }
    }

    @Test
    void manualAnalysisShowsProgressAndCancellationWithoutAnError() throws Exception {
        var stub = new InspectableStubEngine();
        var pending = new CompletableFuture<InspectResultInfo>();
        stub.queuedInspects.add(new CompletableFuture<>());
        stub.queuedInspects.add(pending);
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(stub, null);
                    ref[0].startSdkInitialization();
                });
        var p = ref[0];
        try {
            waitUntil(() -> isPanelReady(p), 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        p.getInputArea().setText("SGVsbG8=");
                        p.runDetect();
                        assertEquals("Detecting...", p.getStatusStateLabel().getText());
                        p.runAutoDecode();
                        assertTrue(stub.queuedInspects.get(0).isCancelled());
                        assertEquals("Auto-decoding...", p.getStatusStateLabel().getText());
                        pending.cancel(false);
                    });
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertEquals("Cancelled", p.getStatusStateLabel().getText());
                        assertFalse(p.getStatusErrorLabel().isOpaque());
                    });
        } finally {
            SwingUtilities.invokeAndWait(p::dispose);
        }
    }

    private static int editorY(DecodeBoxPanel panel) {
        var workspace = panel.getCenterWorkspacePanel();
        workspace.setSize(900, 600);
        workspace.doLayout();
        panel.getOperationControlBar().getParent().doLayout();
        return panel.getRightEditorSplit().getY();
    }

    @Test
    void keepsEditorStationaryAndDisablesPreviousResultsAcrossSlowAndCancelledEdits()
            throws Exception {
        var stub = new InspectableStubEngine();
        var slow = new CompletableFuture<InspectResultInfo>();
        var last = new CompletableFuture<InspectResultInfo>();
        stub.queuedInspects.add(
                CompletableFuture.completedFuture(
                        sampleInspectResult("Base64", "first", "Finding", 64)));
        stub.queuedInspects.add(slow);
        stub.queuedInspects.add(last);
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(stub, null);
                    ref[0].startSdkInitialization();
                });
        var panel = ref[0];
        int[] y = new int[1];
        try {
            waitUntil(() -> isPanelReady(panel), 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        panel.getInputArea().setText("Zmlyc3Q=");
                        assertEditorDirectlyBelowControls(panel);
                    });
            waitUntil(() -> getShownInspection(panel) != null, 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        y[0] = editorY(panel);
                        var icons =
                                findComponents(panel.getDetectionPanel(), JLabel.class).stream()
                                        .filter(l -> l.getIcon() != null)
                                        .toList();
                        assertFalse(icons.isEmpty());
                        var sizes = icons.stream().map(JLabel::getPreferredSize).toList();
                        for (String edit : List.of("a", "ab", "abc", "YWJj")) {
                            panel.getInputArea().setText(edit);
                            assertEquals(y[0], editorY(panel));
                            assertTrue(panel.getDetectionPanel().isStale());
                            assertEquals(
                                    sizes, icons.stream().map(JLabel::getPreferredSize).toList());
                            assertEquals(null, panel.getDetectionPanel().getCurrentInspection());
                            assertTrue(
                                    findComponents(panel.getDetectionPanel(), JLabel.class).stream()
                                            .anyMatch(l -> "STALE".equals(l.getText())));
                            assertTrue(
                                    findComponents(
                                                    panel.getDetectionPanel(),
                                                    javax.swing.JButton.class)
                                            .stream()
                                            .anyMatch(b -> !b.isEnabled()));
                            assertNoIdentificationLabel(panel);
                        }
                    });
            waitUntil(() -> stub.inspectCount.get() == 2, 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertEquals(y[0], editorY(panel));
                        panel.getInputArea().setText("bGFzdA==");
                        assertTrue(slow.isCancelled());
                        assertEquals(y[0], editorY(panel));
                    });
            waitUntil(() -> stub.inspectCount.get() == 3, 2500);
            last.complete(sampleInspectResult("Base64", "last", "Finding", 64));
            waitUntil(() -> "last".equals(getOutputText(panel)), 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertEquals(y[0], editorY(panel));
                        assertFalse(panel.getDetectionPanel().isStale());
                        assertNoIdentificationLabel(panel);
                        panel.getInputArea().setText("");
                    });
            SwingUtilities.invokeAndWait(() -> assertEditorDirectlyBelowControls(panel));
        } finally {
            SwingUtilities.invokeAndWait(panel::dispose);
        }
    }

    @Test
    void keepsSuggestionsOpenOnInspectionFailureAndRecoversWithoutReinspectingIdenticalBytes()
            throws Exception {
        var engine = new InspectableStubEngine();
        var failure = new CompletableFuture<InspectResultInfo>();
        engine.queuedInspects.add(
                CompletableFuture.completedFuture(
                        sampleInspectResult("Base64", "Hello", "Finding", 64)));
        engine.queuedInspects.add(failure);
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(engine, null);
                    ref[0].startSdkInitialization();
                });
        var panel = ref[0];
        try {
            waitUntil(() -> isPanelReady(panel), 2500);
            SwingUtilities.invokeAndWait(() -> panel.getInputArea().setText("SGVsbG8="));
            waitUntil(() -> getShownInspection(panel) != null, 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        panel.getDetectionPanel().setHintsExpanded(true);
                        panel.getInputArea().setText("SGVsbG8=");
                        assertTrue(panel.getDetectionPanel().isStale());
                    });
            waitUntil(() -> getShownInspection(panel) != null, 2500);
            assertEquals(1, engine.inspectCount.get());
            SwingUtilities.invokeAndWait(() -> panel.getInputArea().append("x"));
            waitUntil(() -> engine.inspectCount.get() == 2, 2500);
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertTrue(panel.getDetectionPanel().isStale());
                        assertTrue(
                                SwingUtilities.isDescendingFrom(
                                        panel.getSearchHintsPanel(), panel.getDetectionPanel()));
                    });
            failure.completeExceptionally(new IllegalArgumentException("fixture error"));
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertTrue(
                                findComponents(panel.getDetectionPanel(), JLabel.class).stream()
                                        .anyMatch(
                                                l ->
                                                        l.getText() != null
                                                                && l.getText()
                                                                        .contains(
                                                                                "fixture error")));
                        assertTrue(
                                SwingUtilities.isDescendingFrom(
                                        panel.getSearchHintsPanel(), panel.getDetectionPanel()));
                        assertFalse(panel.getDetectionPanel().isStale());
                        panel.runDetect();
                    });
            waitUntil(() -> getShownInspection(panel) != null, 2500);
            assertEquals(3, engine.inspectCount.get());
        } finally {
            SwingUtilities.invokeAndWait(panel::dispose);
        }
    }

    @Test
    void measuringEmptyRecipeHelpDoesNotResizeTheDisplayedComponent() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = new DecodeBoxPanel(new InspectableStubEngine(), null);
                    try {
                        var help =
                                findComponents(panel.getRecipePanel(), WrappedLabel.class).get(0);
                        help.getParent().setSize(285, 200);
                        help.setSize(247, 62);
                        var size = help.getSize();
                        for (int i = 0; i < 10; i++) {
                            assertTrue(help.getPreferredSize().height > 0);
                            help.getMaximumSize();
                            assertEquals(size, help.getSize());
                        }
                    } finally {
                        panel.dispose();
                    }
                });
    }

    @Test
    void largeReplacementsBoundUndoHistoryAndKeepUndoAndRedoAvailable() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var area = new CodeEditorPane(true, "").getTextArea();
                    var document = (javax.swing.text.AbstractDocument) area.getDocument();
                    var history =
                            java.util.Arrays.stream(document.getUndoableEditListeners())
                                    .filter(javax.swing.undo.UndoManager.class::isInstance)
                                    .map(javax.swing.undo.UndoManager.class::cast)
                                    .findFirst()
                                    .orElseThrow();
                    int limit = history.getLimit();
                    String large = "a".repeat(1024 * 1024);
                    for (int i = 0; i < 6; i++) {
                        area.setText(large + i);
                        area.setText("");
                    }
                    history.undo();
                    assertEquals(large + 5, area.getText());
                    history.redo();
                    assertEquals("", area.getText());
                    int count = 0;
                    while (history.canUndo()) {
                        history.undo();
                        count++;
                    }
                    assertTrue(count <= 4, "Old large documents retained in the undo stack");
                    assertEquals(limit, history.getLimit());
                    area.setText("");
                    for (int i = 0; i < 12; i++) {
                        area.append("x");
                    }
                    for (int i = 0; i < 12; i++) {
                        history.undo();
                    }
                    assertEquals("", area.getText());
                });
    }

    @Test
    void wrappedLongLinesBoundDocumentReadsAndRemainSelectableAfterEdits() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var pane = new CodeEditorPane(true, "");
                    var area = pane.getTextArea();
                    pane.setWordWrap(true);
                    int[] largest = new int[1];
                    area.setDocument(
                            new javax.swing.text.PlainDocument() {
                                @Override
                                public void getText(
                                        int offset, int length, javax.swing.text.Segment segment)
                                        throws javax.swing.text.BadLocationException {
                                    largest[0] = Math.max(largest[0], length);
                                    super.getText(offset, length, segment);
                                }
                            });
                    String text = "Ab12".repeat(65536);
                    area.setSize(640, 200);
                    area.setText(text);
                    largest[0] = 0;
                    area.setSize(620, 200);
                    assertTrue(area.getPreferredSize().height > 200);
                    assertTrue(
                            largest[0] > 0 && largest[0] <= 4096,
                            "Longest layout read: " + largest[0]);
                    area.replaceRange("cd", 1, 3);
                    area.select(0, 4);
                    assertEquals("Acd2", area.getSelectedText());
                    assertEquals(text.length(), area.getDocument().getLength());
                    pane.setShowLineNumbers(false);
                    pane.setWordWrap(false);
                    assertTrue(area.getPreferredSize().width > 620);
                    pane.setWordWrap(true);
                    pane.setShowLineNumbers(true);
                    assertTrue(area.getPreferredSize().height > 200);
                    assertNotNull(pane.getScrollPane().getRowHeader().getView());
                });
    }

    private static void assertNoIdentificationLabel(DecodeBoxPanel panel) {
        for (JLabel label : findComponents(panel, JLabel.class)) {
            assertFalse(
                    "Identifying...".equals(label.getText()), "Unexpected identification label");
        }
    }

    private static void assertEditorDirectlyBelowControls(DecodeBoxPanel panel) {
        assertNoIdentificationLabel(panel);
        assertFalse(panel.getDetectionPanel().isVisible());
        var workspace = panel.getCenterWorkspacePanel();
        var controls = panel.getOperationControlBar();
        workspace.setSize(900, 600);
        workspace.doLayout();
        controls.getParent().doLayout();
        assertTrue(controls.getHeight() > 0);
        assertEquals(
                SwingUtilities.convertPoint(controls, 0, controls.getHeight(), workspace).y,
                panel.getRightEditorSplit().getY(),
                "Pending analysis must not reserve space above the editor");
    }

    @Test
    void shouldReactToInlineRecipeArgumentEditsSearchExplorerAndRenderTabbedSettings()
            throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        InspectableStubEngine stub = new InspectableStubEngine();
        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, stub);

        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(controller, null, null);
                    ref[0].startSdkInitialization();
                });
        waitUntil(() -> isPanelReady(ref[0]), 2500);

        // Explorer search + add to recipe + live bake
        SwingUtilities.invokeAndWait(
                () -> {
                    OperationSelectorPanel ops = ref[0].getOperationSelector();
                    ops.focusSearch();
                    ops.getSearchField().setText("b64alias");
                    assertTrue(ops.getMatchedOperationCount() >= 1);
                    ops.getSearchField().setText("");
                    ref[0].getRecipePanel()
                            .addOperationStep(stub.catalogue.findById("from-base64").orElseThrow());
                    ref[0].getInputArea().setText("SGVsbG8=");
                });
        waitUntil(() -> "args[strict=false]:SGVsbG8=".equals(getOutputText(ref[0])), 2000);

        // Toggle inline boolean argument inside RecipePanel -> debounced auto-bake updates Output
        SwingUtilities.invokeAndWait(
                () -> {
                    List<ArgumentsPanel> stepArgs =
                            findComponents(ref[0].getRecipePanel(), ArgumentsPanel.class);
                    assertFalse(stepArgs.isEmpty());
                    List<JCheckBox> checkBoxes = findComponents(stepArgs.get(0), JCheckBox.class);
                    assertFalse(checkBoxes.isEmpty());
                    checkBoxes.get(0).doClick();
                });
        waitUntil(() -> "args[strict=true]:SGVsbG8=".equals(getOutputText(ref[0])), 2000);

        // Settings Dialog / Panel: 5 sections and zero horizontal overflow at 620x560
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxSettingsDialog dialog = new DecodeBoxSettingsDialog(null, controller);
                    DecodeBoxSettingsPanel settings = dialog.getSettingsPanel();
                    assertEquals(4, settings.getTabbedPane().getTabCount());
                    dialog.setSize(620, 560);
                    dialog.validate();
                    dialog.doLayout();
                    for (int i = 0; i < settings.getTabbedPane().getTabCount(); i++) {
                        settings.getTabbedPane().setSelectedIndex(i);
                        dialog.validate();
                        var c = settings.getTabbedPane().getComponentAt(i);
                        if (c instanceof JScrollPane sp) {
                            sp.setSize(580, 380);
                            sp.validate();
                            sp.doLayout();
                            JScrollBar hBar = sp.getHorizontalScrollBar();
                            assertTrue(
                                    hBar == null || !hBar.isVisible(),
                                    "Settings tab "
                                            + i
                                            + " should fit cleanly without horizontal overflow");
                            assertTrue(
                                    sp.getViewport().getView().getWidth()
                                            <= sp.getViewport().getWidth(),
                                    "Tab " + i + " viewport child must track viewport width");
                        }
                    }
                    dialog.dispose();
                    ref[0].dispose();
                });
    }

    @Test
    void shouldShowOfficialWatermarkWhenOutputEmptyToggleMaximiseAndRestoreOnImport()
            throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Swing UI test requires display");

        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());

        InspectableStubEngine engine = new InspectableStubEngine();
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, engine);
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        try {
            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxPanel panel = new DecodeBoxPanel(controller, null, null);
                        panel.setSize(1280, 760);
                        panel.doLayout();
                        ref[0] = panel;
                        panel.startSdkInitialization();
                    });
            waitUntil(() -> isPanelReady(ref[0]), 5000);

            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxPanel panel = ref[0];
                        assertTrue(
                                panel.getOutputWatermarkPanel().isVisible(),
                                "Empty output must display official OWASP DecodeBox watermark");
                        assertFalse(panel.isOutputMaximised());

                        panel.getRecipePanel()
                                .addOperationStep(
                                        engine.catalogue.findById("from-base64").orElseThrow());
                        panel.getInputArea().setText("decodebox");
                        panel.getExecuteButton().doClick();
                    });

            waitUntil(() -> !getOutputText(ref[0]).isEmpty(), 5000);

            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxPanel panel = ref[0];
                        assertFalse(
                                panel.getOutputWatermarkPanel().isVisible(),
                                "Watermark must hide once output contains data");

                        panel.getMaximiseOutputButton().doClick();
                        assertTrue(
                                panel.isOutputMaximised(),
                                "Maximise output toggle must enter maximised output mode");

                        panel.getRecipePanel().clearRecipe();
                        panel.importExternalData(
                                DecodeBoxSelectionData.fromExactText("HTTP Request", "imported"));
                        assertFalse(
                                panel.isOutputMaximised(),
                                "Send to DecodeBox import must restore split workbench view");
                        assertEquals("imported", panel.getInputArea().getText());
                        assertTrue(
                                panel.getOutputWatermarkPanel().isVisible(),
                                "Cleared output after import must show watermark again");
                    });
        } finally {
            if (ref[0] != null) {
                SwingUtilities.invokeAndWait(() -> ref[0].dispose());
            }
            engine.close();
        }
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

    private static InspectResultInfo getShownInspection(DecodeBoxPanel panel) {
        InspectResultInfo[] res = new InspectResultInfo[1];
        try {
            SwingUtilities.invokeAndWait(
                    () -> res[0] = panel.getDetectionPanel().getCurrentInspection());
        } catch (Exception ex) {
            return null;
        }
        return res[0];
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

    private static <T> List<T> findComponents(java.awt.Container root, Class<T> type) {
        List<T> found = new CopyOnWriteArrayList<>();
        for (java.awt.Component comp : root.getComponents()) {
            if (type.isInstance(comp)) {
                found.add(type.cast(comp));
            }
            if (comp instanceof java.awt.Container child) {
                found.addAll(findComponents(child, type));
            }
        }
        return found;
    }

    private static InspectResultInfo sampleInspectResult(
            String format, String decodedText, String findingTitle, int depth) {
        DetectionLayer child =
                new DetectionLayer(
                        "layer-1",
                        1,
                        format,
                        0.95,
                        decodedText.length(),
                        new DecodedPayload(
                                decodedText.getBytes(StandardCharsets.UTF_8),
                                decodedText,
                                false,
                                decodedText),
                        List.of(new DetectionEvidence("entropy", "Matched syntax", 0.9)),
                        List.of(new RecipeStepInfo("step-1", "from-base64", List.of(), false)),
                        List.of(),
                        new TerminusInfo(
                                "plain_text", "Decoded cleanly", true, null, false, List.of()),
                        List.of(),
                        List.of());
        DetectionLayer tree =
                new DetectionLayer(
                        "layer-0",
                        0,
                        "Raw",
                        1.0,
                        decodedText.length(),
                        new DecodedPayload(
                                decodedText.getBytes(StandardCharsets.UTF_8),
                                decodedText,
                                false,
                                decodedText),
                        List.of(),
                        List.of(),
                        List.of(child),
                        null,
                        List.of(),
                        List.of());
        AnalysisInfo analysis =
                new AnalysisInfo(
                        null,
                        1,
                        1,
                        List.of(
                                new AnalysisIndicator(
                                        "url",
                                        "https://example.test",
                                        "hxxps://example[.]test",
                                        1,
                                        "/0")),
                        List.of(
                                new AnalysisFinding(
                                        "f-1",
                                        "info",
                                        findingTitle,
                                        "Detail",
                                        format,
                                        1,
                                        "/0",
                                        null)),
                        1.0,
                        false);
        HashIdentificationInfo idInfo =
                new HashIdentificationInfo(
                        List.of(new HashMatchInfo("SHA-256", 0.5, "64 hex chars", null)),
                        "SHA-256",
                        true,
                        false);
        return new InspectResultInfo(tree, analysis, idInfo, List.of(), depth);
    }

    private static final class InspectableStubEngine implements DecodeBoxEngine {

        final AtomicInteger operations = new AtomicInteger();
        final AtomicInteger inspectCount = new AtomicInteger();
        final List<CompletableFuture<InspectResultInfo>> queuedInspects =
                new CopyOnWriteArrayList<>();

        private final OperationCatalogue catalogue =
                new OperationCatalogue(
                        List.of(
                                new OperationInfo(
                                        "from-base64",
                                        "From Base64",
                                        "Data format",
                                        "Decodes Base64",
                                        List.of("b64alias"),
                                        List.of(
                                                new OperationArgInfo(
                                                        "strict",
                                                        ArgType.BOOLEAN,
                                                        false,
                                                        List.of(),
                                                        Map.of(),
                                                        List.of(),
                                                        null,
                                                        "Strict alphabet",
                                                        null,
                                                        null)),
                                        false),
                                new OperationInfo(
                                        "fork",
                                        "Fork",
                                        "Flow control",
                                        "Splits input",
                                        List.of(),
                                        List.of(),
                                        true)));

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
                                    false),
                            catalogue));
        }

        @Override
        public CompletableFuture<BakeResultInfo> executeOperation(
                String operationId, byte[] inputBytes, Map<String, Object> args) {
            operations.incrementAndGet();
            String input = new String(inputBytes, StandardCharsets.UTF_8);
            Object strictVal =
                    args != null ? args.getOrDefault("strict", Boolean.FALSE) : Boolean.FALSE;
            String text = "args[strict=" + strictVal + "]:" + input;
            return CompletableFuture.completedFuture(BakeResultInfo.fromOperationOutput(text, 1.0));
        }

        @Override
        public CompletableFuture<BakeResultInfo> bake(
                byte[] inputBytes, List<RecipeStepInfo> steps) {
            if (steps == null || steps.isEmpty()) {
                return CompletableFuture.completedFuture(
                        BakeResultInfo.fromOperationOutput(
                                new String(inputBytes, StandardCharsets.UTF_8), 0.1));
            }
            RecipeStepInfo first = steps.get(0);
            Map<String, Object> args = new java.util.LinkedHashMap<>();
            for (OperationArgInfo arg : first.getArgs()) {
                args.put(arg.getName(), arg.getValue());
            }
            return executeOperation(first.getOpId(), inputBytes, args);
        }

        @Override
        public CompletableFuture<List<DetectionCandidate>> detect(byte[] inputBytes) {
            return CompletableFuture.completedFuture(List.of());
        }

        @Override
        public CompletableFuture<DetectionLayer> autoDecode(byte[] inputBytes) {
            return CompletableFuture.completedFuture(sampleInspectResult("Raw", "", "", 64).root());
        }

        @Override
        public CompletableFuture<InspectResultInfo> inspect(byte[] inputBytes, int maxDepth) {
            int idx = inspectCount.getAndIncrement();
            if (idx < queuedInspects.size()) {
                return queuedInspects.get(idx);
            }
            return CompletableFuture.completedFuture(
                    sampleInspectResult(
                            "Base64",
                            new String(inputBytes, StandardCharsets.UTF_8),
                            "Auto inspect",
                            maxDepth));
        }

        @Override
        public void close() {}
    }
}
