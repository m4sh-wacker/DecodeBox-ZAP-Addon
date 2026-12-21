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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.JComponent;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.ExtensionDecodeBox;
import org.owasp.decodebox.zap.model.ArgType;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.OperationArgInfo;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.parosproxy.paros.Constant;

class DecodeBoxPanelTest {

    private static void assertBinding(JComponent panel, KeyStroke stroke, String action) {
        assertEquals(
                action,
                panel.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).get(stroke));
        assertTrue(panel.getActionMap().get(action) != null);
    }

    @BeforeAll
    static void isolateZapHome(@TempDir Path tempZapHome) {
        Constant.setZapHome(tempZapHome.toAbsolutePath().toString());
        Constant.getInstance();
        Constant.messages.addMessageBundle(
                ExtensionDecodeBox.PREFIX,
                ResourceBundle.getBundle("org.owasp.decodebox.zap.resources.Messages"));
    }

    @AfterAll
    static void releaseZapLogHandles() {
        LogManager.shutdown();
    }

    @Test
    void shouldCollectAllSixArgumentTypesWithCorrectSdkShapes() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        OperationInfo op =
                new OperationInfo(
                        "custom-op",
                        "Custom Op",
                        "Utils",
                        "Tests all argument types.",
                        List.of(),
                        List.of(
                                new OperationArgInfo(
                                        "Text",
                                        ArgType.STRING,
                                        "abc",
                                        null,
                                        null,
                                        null,
                                        null,
                                        "hint",
                                        null,
                                        null),
                                new OperationArgInfo(
                                        "Count",
                                        ArgType.NUMBER,
                                        10,
                                        null,
                                        null,
                                        null,
                                        null,
                                        null,
                                        1.0,
                                        100.0),
                                new OperationArgInfo(
                                        "Strict",
                                        ArgType.BOOLEAN,
                                        true,
                                        null,
                                        null,
                                        null,
                                        null,
                                        null,
                                        null,
                                        null),
                                new OperationArgInfo(
                                        "Alphabet",
                                        ArgType.OPTION,
                                        "A-Za-z0-9+/=",
                                        List.of("A-Za-z0-9+/=", "A-Za-z0-9-_"),
                                        Map.of("A-Za-z0-9+/=", "Standard"),
                                        null,
                                        null,
                                        null,
                                        null,
                                        null),
                                new OperationArgInfo(
                                        "Key",
                                        ArgType.TOGGLE_STRING,
                                        "deadbeef",
                                        null,
                                        null,
                                        List.of("Hex", "UTF-8"),
                                        "Hex",
                                        "Enter key",
                                        null,
                                        null),
                                new OperationArgInfo(
                                        "Template",
                                        ArgType.TEXTAREA,
                                        "line1\nline2",
                                        null,
                                        null,
                                        null,
                                        null,
                                        null,
                                        null,
                                        null)),
                        false);

        SwingUtilities.invokeAndWait(
                () -> {
                    ArgumentsPanel argsPanel = new ArgumentsPanel();
                    argsPanel.setOperation(op);
                    Map<String, Object> collected = argsPanel.collectArguments();
                    assertEquals("abc", collected.get("Text"));
                    assertEquals(10L, collected.get("Count"));
                    assertEquals(true, collected.get("Strict"));
                    assertEquals("A-Za-z0-9+/=", collected.get("Alphabet"));
                    assertEquals(
                            Map.of("value", "deadbeef", "format", "Hex"), collected.get("Key"));
                    assertEquals("line1\nline2", collected.get("Template"));
                });
    }

    @Test
    void shouldRequireRecipeStepsForRunAllowFlowControlInRecipeAndDisposeCleanly()
            throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        AtomicBoolean closed = new AtomicBoolean(false);
        OperationInfo flowOp =
                new OperationInfo(
                        "fork",
                        "Fork",
                        "Flow control",
                        "Splits input.",
                        List.of(),
                        List.of(),
                        true);
        OperationCatalogue cat =
                new OperationCatalogue(
                        List.of(
                                new OperationInfo(
                                        "from-base64",
                                        "From Base64",
                                        "Data format",
                                        "Decodes Base64.",
                                        List.of(),
                                        List.of(),
                                        false),
                                flowOp));

        DecodeBoxEngine stubEngine =
                new DecodeBoxEngine() {
                    @Override
                    public CompletableFuture<SdkInitResult> initialize() {
                        return CompletableFuture.completedFuture(
                                new SdkInitResult(
                                        new SdkMetadata(
                                                "1.0.0",
                                                "0.2.0",
                                                "test",
                                                cat.size(),
                                                100,
                                                100,
                                                10,
                                                true,
                                                true),
                                        cat));
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> executeOperation(
                            String opId, byte[] in, Map<String, Object> args) {
                        return CompletableFuture.completedFuture(
                                BakeResultInfo.fromOperationOutput("Hello", 1.0));
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> bake(
                            byte[] in, List<RecipeStepInfo> steps) {
                        return CompletableFuture.completedFuture(
                                BakeResultInfo.fromOperationOutput("Hello", 1.0));
                    }

                    @Override
                    public CompletableFuture<List<DetectionCandidate>> detect(byte[] in) {
                        return CompletableFuture.completedFuture(List.of());
                    }

                    @Override
                    public CompletableFuture<DetectionLayer> autoDecode(byte[] in) {
                        return new CompletableFuture<>();
                    }

                    @Override
                    public void close() {
                        closed.set(true);
                    }
                };

        final DecodeBoxPanel[] holder = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    holder[0] = new DecodeBoxPanel(stubEngine, null);
                    holder[0].startSdkInitialization();
                });
        SwingUtilities.invokeAndWait(() -> {});

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = holder[0];
                    assertTrue(panel.isSdkReady());
                    assertEquals(
                            "Input",
                            panel.getInputArea().getAccessibleContext().getAccessibleName());
                    assertEquals(
                            "Output",
                            panel.getOutputArea().getAccessibleContext().getAccessibleName());
                    assertBinding(panel, Shortcuts.FIND, "focusOpSearch");
                    assertBinding(panel, Shortcuts.RUN, "executeRecipeGlobal");
                    assertBinding(panel, Shortcuts.SIDEBAR, "toggleSidebar");
                    assertBinding(panel, Shortcuts.COPY, "copyOut");
                    assertBinding(panel, Shortcuts.HINTS, "actHints");
                    assertBinding(panel.getRecipePanel(), Shortcuts.UNDO, "recipeUndo");
                    assertBinding(panel.getRecipePanel(), Shortcuts.REDO, "recipeRedo");
                    assertTrue(
                            panel.getOperationSelector()
                                    .getSearchField()
                                    .getToolTipText()
                                    .contains(Shortcuts.text(Shortcuts.FIND)));
                    assertTrue(
                            panel.getExecuteButton()
                                    .getToolTipText()
                                    .contains(Shortcuts.text(Shortcuts.RUN)));
                    assertFalse(
                            panel.getExecuteButton().isEnabled(),
                            "Run must stay disabled while recipe.yaml is empty");

                    // Selecting only highlights without mutating recipe; adding to recipe enables
                    // Run even for SDK flow-control operations executed via DecodeBox.bake().
                    assertTrue(panel.getOperationSelector().selectOperationById("fork"));
                    assertFalse(panel.getExecuteButton().isEnabled());

                    panel.getRecipePanel().addOperationStep(flowOp);
                    assertEquals(1, panel.getRecipePanel().getStepCount());
                    assertTrue(
                            panel.getExecuteButton().isEnabled(),
                            "Flow control steps run inside DecodeBox.bake() inside recipe.yaml");

                    panel.dispose();
                });

        assertTrue(closed.get());
    }
}
