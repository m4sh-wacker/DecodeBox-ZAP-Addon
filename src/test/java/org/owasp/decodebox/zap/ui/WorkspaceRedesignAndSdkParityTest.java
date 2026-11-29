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
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import javax.swing.JButton;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.ExtensionDecodeBox;
import org.owasp.decodebox.zap.model.AnalysisFinding;
import org.owasp.decodebox.zap.model.AnalysisIndicator;
import org.owasp.decodebox.zap.model.AnalysisInfo;
import org.owasp.decodebox.zap.model.ArgType;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.CtfFlagInfo;
import org.owasp.decodebox.zap.model.CtfHintInfo;
import org.owasp.decodebox.zap.model.CtfReportInfo;
import org.owasp.decodebox.zap.model.DecodedPayload;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.InspectResultInfo;
import org.owasp.decodebox.zap.model.OperationArgInfo;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SavedRecipeInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.sdk.ActiveSdkSourceKind;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/**
 * Verifies the redesigned three-panel + Navigation Rail workspace, SDK single-source-of-truth
 * compliance, multi-step Recipe workspace, Search hints, Detection Tree, Saved Recipes, and
 * responsive pane behavior.
 */
class WorkspaceRedesignAndSdkParityTest {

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
    void shouldDriveUiEntirelyFromSyntheticSdkCatalogueAndVersionMetadata() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        OperationInfo customOp =
                new OperationInfo(
                        "x-rot17",
                        "Rotate 17",
                        "Alien Algebra",
                        "Synthetic SDK op not hardcoded anywhere in Java.",
                        List.of("alien17"),
                        List.of(
                                new OperationArgInfo(
                                        "Shift",
                                        ArgType.NUMBER,
                                        17,
                                        null,
                                        null,
                                        null,
                                        null,
                                        "Custom shift",
                                        1.0,
                                        99.0)),
                        false);
        OperationInfo secondCustomOp =
                new OperationInfo(
                        "x-wrap",
                        "Wrap Tag",
                        "Alien Algebra",
                        "Wraps bytes cleanly.",
                        List.of(),
                        List.of(),
                        true);
        OperationCatalogue customCatalogue =
                new OperationCatalogue(List.of(customOp, secondCustomOp));

        AtomicInteger bakeCallCount = new AtomicInteger();
        DecodeBoxEngine syntheticSdk =
                new DecodeBoxEngine() {
                    @Override
                    public CompletableFuture<SdkInitResult> initialize() {
                        return CompletableFuture.completedFuture(
                                new SdkInitResult(
                                        new SdkMetadata(
                                                "2.9.0",
                                                "9.8.7",
                                                "synthetic-js",
                                                customCatalogue.size(),
                                                1024,
                                                2048,
                                                128,
                                                true,
                                                true,
                                                ActiveSdkSourceKind.SELF_HOSTED,
                                                "http://127.0.0.1:9999/api",
                                                "0".repeat(64),
                                                false,
                                                "Approved Self-hosted"),
                                        customCatalogue));
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> executeOperation(
                            String opId, byte[] in, Map<String, Object> args) {
                        return bake(in, List.of(new RecipeStepInfo("s1", opId, List.of(), false)));
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> bake(
                            byte[] in, List<RecipeStepInfo> steps) {
                        bakeCallCount.incrementAndGet();
                        StringBuilder trace = new StringBuilder();
                        for (RecipeStepInfo s : steps) {
                            if (s.isDisabled()) {
                                continue;
                            }
                            Object shift =
                                    s.getArgs().isEmpty() ? "" : s.getArgs().get(0).getValue();
                            trace.append(s.getOpId()).append('(').append(shift).append(")->");
                        }
                        trace.append(new String(in, StandardCharsets.UTF_8));
                        return CompletableFuture.completedFuture(
                                BakeResultInfo.fromOperationOutput(trace.toString(), 2.5));
                    }

                    @Override
                    public CompletableFuture<List<DetectionCandidate>> detect(byte[] in) {
                        return CompletableFuture.completedFuture(List.of());
                    }

                    @Override
                    public CompletableFuture<DetectionLayer> autoDecode(byte[] in) {
                        return CompletableFuture.completedFuture(
                                new DetectionLayer(
                                        "root", 0, "Raw", 1.0, in.length, null, List.of(),
                                        List.of(), List.of(), null, List.of(), List.of()));
                    }

                    @Override
                    public void close() {}
                };

        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, syntheticSdk);

        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(controller, null, null);
                    ref[0].setSize(1280, 760);
                    ref[0].doLayout();
                    ref[0].startSdkInitialization();
                });
        waitUntil(() -> isPanelReady(ref[0]), 2500);

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = ref[0];
                    String sdkLabel = panel.getSdkStatusLabel().getText();
                    assertTrue(sdkLabel.contains("9.8.7"), "Must reflect SDK engine version");
                    assertTrue(sdkLabel.contains("2.9.0"), "Must reflect SDK API version");
                    assertTrue(sdkLabel.contains("2 ops"), "Must reflect dynamic op count");
                    assertEquals(
                            "2 ops", panel.getOperationSelector().getCountBadgeLabel().getText());
                    assertTrue(panel.getOperationSelector().getSelectedOperation() == null);

                    panel.getOperationSelector().getSearchField().setText("alien17");
                    assertEquals(1, panel.getOperationSelector().getMatchedOperationCount());
                    panel.getOperationSelector().getSearchField().setText("");

                    panel.getRecipePanel().addOperationStep(customOp);
                    panel.getInputArea().setText("payload");
                    panel.runRecipe();
                });
        waitUntil(() -> bakeCallCount.get() >= 1 && !getOutputText(ref[0]).isEmpty(), 2500);

        SwingUtilities.invokeAndWait(
                () -> {
                    assertEquals("x-rot17(17)->payload", getOutputTextSync(ref[0]));
                    ref[0].dispose();
                });
    }

    @Test
    void shouldSupportRecipeReorderDisableUndoRedoBreakpointsAndYamlValidation() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        SyntheticMultiOpEngine engine = new SyntheticMultiOpEngine();
        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, engine);

        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(controller, null, null);
                    ref[0].setSize(1320, 780);
                    ref[0].doLayout();
                    ref[0].startSdkInitialization();
                });
        waitUntil(() -> isPanelReady(ref[0]), 2500);

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = ref[0];
                    RecipePanel recipe = panel.getRecipePanel();
                    recipe.addOperationStep(engine.opA);
                    recipe.addOperationStep(engine.opB);
                    assertEquals(2, recipe.getStepCount());
                    assertEquals(2, recipe.getEnabledStepCount());

                    // Reorder B before A
                    recipe.moveStep(1, -1);
                    assertEquals("op-b", recipe.getSteps().get(0).getOpId());
                    assertEquals("op-a", recipe.getSteps().get(1).getOpId());

                    // Disable step 1
                    recipe.toggleStepDisabled(1);
                    assertEquals(1, recipe.getEnabledStepCount());
                    assertTrue(panel.getStatusOpLabel().getText().contains("1/2"));

                    // Undo re-enables step 1; Redo disables again
                    recipe.undo();
                    assertEquals(2, recipe.getEnabledStepCount());
                    recipe.redo();
                    assertEquals(1, recipe.getEnabledStepCount());

                    // Re-enable both, toggle breakpoint on step 2 -> Run pauses before step 2
                    recipe.toggleStepDisabled(1);
                    recipe.toggleStepBreakpoint(1);
                    panel.getInputArea().setText("hi");
                    panel.runRecipe();
                });

        waitUntil(() -> "B:hi".equals(getOutputText(ref[0])), 2500);
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = ref[0];
                    assertEquals(1, panel.getRecipePanel().getPausedBeforeStep());
                    assertEquals("Paused", panel.getStatusStateLabel().getText());

                    // Step Once executes through step 2
                    panel.stepRecipeOnce();
                });

        waitUntil(() -> "A:B:hi".equals(getOutputText(ref[0])), 2500);
        SwingUtilities.invokeAndWait(
                () -> {
                    RecipePanel recipe = ref[0].getRecipePanel();
                    // YAML editor sync + unknown operation validation check
                    String yaml = recipe.toYamlText();
                    assertTrue(yaml.contains("op: op-b"));
                    assertTrue(yaml.contains("op: op-a"));

                    recipe.setTextMode(true);
                    recipe.getYamlTextArea().setText("steps:\n  - op: nonexistent-op\n");
                    recipe.getApplyTextButton().doClick();
                    assertEquals(2, recipe.getStepCount(), "Invalid op must be rejected");

                    recipe.getYamlTextArea().setText("steps:\n  - op: op-a\n");
                    recipe.getApplyTextButton().doClick();
                    assertEquals(1, recipe.getStepCount());
                    assertEquals("op-a", recipe.getSteps().get(0).getOpId());
                    ref[0].dispose();
                });
    }

    @Test
    void
            shouldSupportThreeColumnAdaptiveWorkbenchControlBarHintsFavouritesSavedRecipesAndResponsiveLayout()
                    throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        SyntheticMultiOpEngine engine = new SyntheticMultiOpEngine();
        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, engine);

        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(controller, null, null);
                    ref[0].setSize(1280, 760);
                    ref[0].validate();
                    ref[0].doLayout();
                    ref[0].startSdkInitialization();
                });
        waitUntil(() -> isPanelReady(ref[0]), 2500);

        // 1. Live inspect populates DetectionPanel findings/indicators compactly
        SwingUtilities.invokeAndWait(() -> ref[0].getInputArea().setText("secret-input"));
        waitUntil(() -> ref[0].getDetectionPanel().getCurrentInspection() != null, 2500);

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = ref[0];
                    assertTrue(panel.isSidebarOpen());
                    assertTrue(panel.isRecipePanelOpen());

                    // Verify 3-column layout geometry: Operations Left | Center | Recipe Right
                    int leftX =
                            SwingUtilities.convertPoint(panel.getLeftSidebarPanel(), 0, 0, panel).x;
                    int centerX =
                            SwingUtilities.convertPoint(
                                            panel.getCenterWorkspacePanel(), 0, 0, panel)
                                    .x;
                    int rightX = SwingUtilities.convertPoint(panel.getRecipePanel(), 0, 0, panel).x;
                    assertTrue(
                            leftX < centerX && centerX < rightX,
                            "Must order columns Left (Operations) < Center < Right (Recipe)");
                    assertTrue(panel.getLeftSidebarPanel().isVisible());
                    assertTrue(panel.getCenterWorkspacePanel().isVisible());
                    assertTrue(panel.getRecipePanel().isVisible());
                    assertTrue(
                            panel.getCenterWorkspacePanel().getWidth()
                                    > panel.getLeftSidebarPanel().getWidth(),
                            "Center workspace must receive largest width share");

                    // Verify vertical Input ABOVE Output layout (~45% / 55% initial ratio)
                    panel.validate();
                    panel.doLayout();
                    int inputY =
                            SwingUtilities.convertPoint(panel.getInputEditorPane(), 0, 0, panel).y;
                    int outputY =
                            SwingUtilities.convertPoint(panel.getOutputEditorPane(), 0, 0, panel).y;
                    assertTrue(
                            inputY < outputY,
                            "Input editor ("
                                    + inputY
                                    + ") must sit ABOVE Output editor ("
                                    + outputY
                                    + ")");
                    assertEquals(
                            javax.swing.JSplitPane.VERTICAL_SPLIT,
                            panel.getRightEditorSplit().getOrientation());

                    // Expand Findings inside DetectionPanel inline strip
                    panel.getDetectionPanel().setInspectionExpanded(true);
                    String detectionText =
                            collectLabelAndTextAreaStrings(panel.getDetectionPanel());
                    assertTrue(detectionText.contains("Token Found"));
                    assertTrue(detectionText.contains("hxxps://c2[.]example"));

                    // Toggle inline CTF Hints inside center strip -> invokes engine.hints()
                    // without switching away from the 3-column workbench
                    panel.getOperationControlBar().getHintsToggleButton().doClick();
                    assertTrue(panel.getDetectionPanel().isHintsExpanded());
                });

        waitUntil(() -> ref[0].getSearchHintsPanel().getCurrentReport() != null, 2500);

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = ref[0];
                    // Select op-b via Explorer -> runs standalone via Operation Control Bar!
                    assertTrue(panel.getOperationSelector().selectOperationById("op-b"));
                    assertNotNull(panel.getOperationControlBar().getCurrentOperation());
                    assertEquals(
                            "Step B",
                            panel.getOperationControlBar().getOperationPickerButton().getText());

                    // Click Arguments toggle -> shows real SDK ArgumentsPanel drawer
                    panel.getOperationControlBar().getArgumentsButton().doClick();
                    assertTrue(panel.getOperationControlBar().isArgumentsExpanded());
                    panel.getOperationControlBar().getArgumentsButton().doClick();
                    assertFalse(panel.getOperationControlBar().isArgumentsExpanded());
                });

        waitUntil(() -> "B:secret-input".equals(getOutputText(ref[0])), 2500);

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = ref[0];
                    assertTrue(
                            panel.getExecuteButton().isEnabled(),
                            "Run button must re-enable once standalone SDK execution completes");
                    // Apply suggested Hint step into Right Recipe -> runs decode via engine.bake()
                    JButton applyBtn = findButtonWithText(panel.getSearchHintsPanel(), "Apply");
                    assertNotNull(applyBtn, "Search hints panel must expose Apply button");
                    applyBtn.doClick();
                });

        waitUntil(() -> "A:secret-input".equals(getOutputText(ref[0])), 2500);

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = ref[0];
                    // Favourites & Recent persisted cleanly in DecodeBoxParam
                    param.toggleFavourite("op-b");
                    param.saveImmediately();
                    panel.getOperationSelector()
                            .setPersonalLists(param.getFavourites(), param.getRecentOperations());
                    assertTrue(param.getFavourites().contains("op-b"));
                    assertTrue(param.getRecentOperations().contains("op-a"));

                    // Saved Recipes persistence round-trip
                    param.addSavedRecipe(
                            new SavedRecipeInfo(
                                    "r1",
                                    "My Pipeline",
                                    panel.getRecipePanel().getSteps(),
                                    System.currentTimeMillis()));
                    param.saveImmediately();
                    assertEquals(1, param.getSavedRecipes().size());
                    assertEquals("My Pipeline", param.getSavedRecipes().get(0).name());

                    // Responsive sizes: 1440x900, 1100x700, 840x620 keep all 3 columns usable
                    for (int[] dims : new int[][] {{1440, 900}, {1100, 700}, {840, 620}}) {
                        panel.setSize(dims[0], dims[1]);
                        panel.validate();
                        panel.doLayout();
                        panel.getOuterMainSplit().doLayout();
                        panel.getRecipeAndIoSplit().doLayout();
                        assertTrue(
                                panel.getLeftSidebarPanel().getWidth() >= 190,
                                "Operations Explorer width at "
                                        + dims[0]
                                        + " was "
                                        + panel.getLeftSidebarPanel().getWidth());
                        assertTrue(
                                panel.getCenterWorkspacePanel().getWidth() >= 340,
                                "Center workspace width at "
                                        + dims[0]
                                        + " was "
                                        + panel.getCenterWorkspacePanel().getWidth());
                        assertTrue(
                                panel.getRecipePanel().getWidth() >= 210,
                                "Recipe width at "
                                        + dims[0]
                                        + " was "
                                        + panel.getRecipePanel().getWidth());
                    }

                    // Narrow dock width (<780px): gracefully collapses Recipes so Center & Control
                    // Bar stay roomy without horizontal overflow
                    panel.setSize(700, 580);
                    panel.validate();
                    panel.doLayout();
                    assertTrue(
                            panel.getCenterWorkspacePanel().getWidth() >= 340,
                            "Narrow dock must keep Center workspace usable");

                    // Recipe & Explorer collapse/restore via header toggles at desktop width
                    panel.setSize(1280, 760);
                    panel.validate();
                    panel.doLayout();
                    panel.getRecipeToggleButton().doClick();
                    assertFalse(panel.isRecipePanelOpen());
                    assertFalse(panel.getRecipePanel().isVisible());
                    panel.getRecipeToggleButton().doClick();
                    assertTrue(panel.isRecipePanelOpen());
                    assertTrue(panel.getRecipePanel().isVisible());

                    panel.dispose();
                });
    }

    @Test
    void shouldResetBusyStateWhenPendingBakeIsSupersededAndWrapControlBarCleanly()
            throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        CompletableFuture<BakeResultInfo> pendingBake = new CompletableFuture<>();
        DecodeBoxEngine slowEngine =
                new SyntheticMultiOpEngine() {
                    @Override
                    public CompletableFuture<BakeResultInfo> bake(
                            byte[] in, List<RecipeStepInfo> steps) {
                        return pendingBake;
                    }
                };

        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, slowEngine);

        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    ref[0] = new DecodeBoxPanel(controller, null, null);
                    ref[0].setSize(1280, 760);
                    ref[0].validate();
                    ref[0].doLayout();
                    ref[0].startSdkInitialization();
                });

        waitUntil(() -> isPanelReady(ref[0]), 2500);

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = ref[0];
                    assertTrue(panel.getOperationSelector().selectOperationById("op-a"));
                    panel.getInputArea().setText("hello");
                    panel.getExecuteButton().doClick();

                    assertEquals("Running...", panel.getExecuteButton().getText());
                    assertTrue(
                            collectLabelAndTextAreaStrings(panel).contains("Working..."),
                            "Status bar must indicate Working... while async bake is in flight");

                    // Clearing recipe or replacing input while bake is pending must immediately
                    // clear busy flags rather than leaving Run/StatusBar stuck forever.
                    panel.getRecipePanel().clearRecipe();
                    panel.getInputArea().setText("");
                    assertEquals("Run", panel.getExecuteButton().getText());
                    assertFalse(
                            collectLabelAndTextAreaStrings(panel).contains("Working..."),
                            "Status bar must return to Ready after superseding pending bake");

                    // Narrow Control Bar layout should stack into 2 balanced rows cleanly.
                    panel.getOperationControlBar().setSize(420, 90);
                    panel.getOperationControlBar().validate();
                    panel.getOperationControlBar().doLayout();
                    assertTrue(
                            panel.getOperationControlBar().getPreferredSize().height >= 50,
                            "Narrow control bar must wrap onto 2 clean rows instead of clipping");

                    panel.dispose();
                });

        // Late completion of superseded future must complete safely with no errors.
        pendingBake.complete(BakeResultInfo.fromOperationOutput("stale-output", 1.0));
    }

    private static JButton findButtonWithText(java.awt.Container root, String text) {
        for (java.awt.Component c : root.getComponents()) {
            if (c instanceof JButton btn && text.equals(btn.getText())) {
                return btn;
            }
            if (c instanceof java.awt.Container child) {
                JButton hit = findButtonWithText(child, text);
                if (hit != null) {
                    return hit;
                }
            }
        }
        return null;
    }

    private static String collectLabelAndTextAreaStrings(java.awt.Container root) {
        StringBuilder sb = new StringBuilder();
        for (java.awt.Component c : root.getComponents()) {
            if (c instanceof javax.swing.JLabel lbl && lbl.getText() != null) {
                sb.append(lbl.getText()).append('\n');
            } else if (c instanceof javax.swing.AbstractButton btn && btn.getText() != null) {
                sb.append(btn.getText()).append('\n');
            } else if (c instanceof javax.swing.JTextArea ta && ta.getText() != null) {
                sb.append(ta.getText()).append('\n');
            }
            if (c instanceof java.awt.Container child) {
                sb.append(collectLabelAndTextAreaStrings(child));
            }
        }
        return sb.toString();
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

    private static String getOutputTextSync(DecodeBoxPanel panel) {
        return panel.getOutputArea().getText();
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

    private static class SyntheticMultiOpEngine implements DecodeBoxEngine {
        final OperationInfo opA =
                new OperationInfo(
                        "op-a", "Step A", "Transform", "Prefixes A:", List.of(), List.of(), false);
        final OperationInfo opB =
                new OperationInfo(
                        "op-b", "Step B", "Transform", "Prefixes B:", List.of(), List.of(), false);
        final OperationCatalogue catalogue = new OperationCatalogue(List.of(opA, opB));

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
                String opId, byte[] in, Map<String, Object> args) {
            return bake(in, List.of(new RecipeStepInfo("s", opId, List.of(), false)));
        }

        @Override
        public CompletableFuture<BakeResultInfo> bake(byte[] in, List<RecipeStepInfo> steps) {
            String cur = new String(in, StandardCharsets.UTF_8);
            for (RecipeStepInfo s : steps) {
                if (s.isDisabled()) {
                    continue;
                }
                if ("op-a".equals(s.getOpId())) {
                    cur = "A:" + cur;
                } else if ("op-b".equals(s.getOpId())) {
                    cur = "B:" + cur;
                }
            }
            return CompletableFuture.completedFuture(BakeResultInfo.fromOperationOutput(cur, 1.2));
        }

        @Override
        public CompletableFuture<List<DetectionCandidate>> detect(byte[] in) {
            return CompletableFuture.completedFuture(List.of());
        }

        @Override
        public CompletableFuture<DetectionLayer> autoDecode(byte[] in) {
            return CompletableFuture.completedFuture(
                    new DetectionLayer(
                            "root", 0, "Raw", 1.0, in.length, null, List.of(), List.of(), List.of(),
                            null, List.of(), List.of()));
        }

        @Override
        public CompletableFuture<InspectResultInfo> inspect(byte[] in, int depth) {
            DetectionLayer root =
                    new DetectionLayer(
                            "layer-0",
                            0,
                            "Raw",
                            1.0,
                            in.length,
                            new DecodedPayload(
                                    in, new String(in, StandardCharsets.UTF_8), false, "raw"),
                            List.of(),
                            List.of(),
                            List.of(),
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
                                            "https://c2.example",
                                            "hxxps://c2[.]example",
                                            1,
                                            "/0")),
                            List.of(
                                    new AnalysisFinding(
                                            "f1",
                                            "warn",
                                            "Token Found",
                                            "Matched bearer",
                                            "Raw",
                                            1,
                                            "/0",
                                            null)),
                            1.0,
                            false);
            return CompletableFuture.completedFuture(
                    new InspectResultInfo(root, analysis, null, List.of(), depth));
        }

        @Override
        public CompletableFuture<CtfReportInfo> hints(byte[] in, String formatPrefix) {
            CtfReportInfo report =
                    new CtfReportInfo(
                            List.of(new CtfFlagInfo("flag{ok}", 1, "/0", true)),
                            List.of(
                                    new CtfHintInfo(
                                            "hint-1",
                                            "decode",
                                            "Try Step A",
                                            "Apply op-a to decode.",
                                            0.95,
                                            1,
                                            "/0",
                                            "A:secret-input",
                                            List.of(
                                                    new RecipeStepInfo(
                                                            "h1", "op-a", List.of(), false)))),
                            1,
                            false,
                            1.0);
            return CompletableFuture.completedFuture(report);
        }

        @Override
        public void close() {}
    }
}
