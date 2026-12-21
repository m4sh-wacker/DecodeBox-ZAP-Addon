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

import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JViewport;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.ExtensionDecodeBox;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.sdk.SdkSecurityPolicy;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.zaproxy.zap.utils.ZapTextField;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

class DecodeBoxSettingsAndPanelTest {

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
    void shouldReportReadyOnlyAfterLoadAndKeepRuntimeWhenPreferencesChange() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        OperationCatalogue bundledCat =
                new OperationCatalogue(
                        List.of(
                                new OperationInfo(
                                        "from-base64",
                                        "From Base64",
                                        "Data format",
                                        "Decodes Base64",
                                        List.of(),
                                        List.of(),
                                        false)));
        SdkInitResult bundledInit =
                new SdkInitResult(
                        new SdkMetadata(
                                "1.0.0",
                                "0.2.0",
                                "graaljs-java",
                                1,
                                100,
                                100,
                                10,
                                true,
                                true,
                                SdkSecurityPolicy.SDK_SHA256),
                        bundledCat);

        var starts = new AtomicInteger();
        DecodeBoxParam param = new DecodeBoxParam();
        DecodeBoxEngine stubEngine =
                new DecodeBoxEngine() {
                    @Override
                    public CompletableFuture<SdkInitResult> initialize() {
                        starts.incrementAndGet();
                        return CompletableFuture.completedFuture(bundledInit);
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> executeOperation(
                            String opId, byte[] in, Map<String, Object> args) {
                        return CompletableFuture.completedFuture(
                                BakeResultInfo.fromOperationOutput("ok", 1.0));
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> bake(
                            byte[] in, List<RecipeStepInfo> steps) {
                        return CompletableFuture.completedFuture(
                                BakeResultInfo.fromOperationOutput("ok", 1.0));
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
                    public void close() {}
                };

        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, stubEngine);
        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = new DecodeBoxPanel(controller, null, null);
                    panelRef[0] = panel;
                    assertEquals("SDK: Not Loaded", panel.getSdkSourceBadgeLabel().getText());
                    assertFalse(panel.isSdkReady());
                    assertNotNull(panel.getSettingsButton());
                    panel.startSdkInitialization();
                });
        SwingUtilities.invokeAndWait(() -> {});

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = panelRef[0];
                    assertTrue(panel.isSdkReady());
                    assertEquals("SDK: Bundled", panel.getSdkSourceBadgeLabel().getText());
                    assertEquals(
                            "1 ops", panel.getOperationSelector().getCountBadgeLabel().getText());
                    assertFalse(panel.getOperationSelector().isCategoryExpanded("Data format"));
                });

        OptionsParam optionsParam = new OptionsParam();
        optionsParam.addParamSet(param);
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxOptionsPanel options = new DecodeBoxOptionsPanel(controller);
                    try {
                        assertEquals("DecodeBox", options.getName());
                        assertEquals("addon.decodebox", options.getHelpIndex());
                        options.initParam(optionsParam);
                        DecodeBoxSettingsPanel settings = options.getSettingsPanel();
                        assertEquals("Ready", settings.getSdkStatusValue().getText());
                        assertEquals(
                                SdkSecurityPolicy.SDK_SHA256,
                                settings.getActiveChecksumField().getText());
                        assertFalse(settings.getActiveChecksumField().isEditable());
                        settings.getAutoBakeCheck().setSelected(false);
                        options.validateParam(optionsParam);
                        options.saveParam(optionsParam);
                        controller.onExternalOptionsChanged();
                        assertFalse(param.isAutoBakeEnabled());
                        options.reset();
                        assertTrue(settings.getAutoBakeCheck().isSelected());
                        assertEquals(1, starts.get());
                        assertTrue(panelRef[0].isSdkReady());
                    } catch (Exception ex) {
                        throw new AssertionError(ex);
                    } finally {
                        options.dispose();
                        panelRef[0].dispose();
                    }
                });
    }

    @Test
    void shouldThemeEntireSettingsDialogAndShowReadOnlyBundledStatus() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Swing UI test requires display");

        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        param.setThemeMode(DecodeBoxThemeMode.DARK);
        DecodeBoxEngine stubEngine =
                new DecodeBoxEngine() {
                    @Override
                    public CompletableFuture<SdkInitResult> initialize() {
                        SdkMetadata bundled =
                                new SdkMetadata(
                                        "1.0.0",
                                        "0.2.0",
                                        "graaljs-java",
                                        504,
                                        1_000_000,
                                        1_000_000,
                                        10,
                                        true,
                                        true,
                                        SdkSecurityPolicy.SDK_SHA256);
                        return CompletableFuture.completedFuture(
                                new SdkInitResult(bundled, new OperationCatalogue(List.of())));
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> executeOperation(
                            String operationId, byte[] inputBytes, Map<String, Object> args) {
                        return CompletableFuture.failedFuture(new UnsupportedOperationException());
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> bake(
                            byte[] inputBytes, List<RecipeStepInfo> steps) {
                        return CompletableFuture.failedFuture(new UnsupportedOperationException());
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
                    public void close() {}
                };

        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, stubEngine);
        controller.initializeStartup().join();

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxSettingsDialog dialog = new DecodeBoxSettingsDialog(null, controller);
                    try {
                        dialog.setSize(680, 620);
                        dialog.doLayout();

                        assertEquals(3, dialog.getIconImages().size());

                        DecodeBoxSettingsPanel settings = dialog.getSettingsPanel();

                        assertEquals("Ready", settings.getSdkStatusValue().getText());
                        assertEquals("Bundled SDK", settings.getTabbedPane().getTitleAt(1));
                        assertTrue(findComponentsOfType(settings, JRadioButton.class).isEmpty());
                        assertTrue(
                                findComponentsOfType(
                                                (Container)
                                                        settings.getTabbedPane().getComponentAt(1),
                                                JTextField.class)
                                        .stream()
                                        .noneMatch(JTextField::isEditable));
                        // Verify entire dialog (tabs + inner views) has ZERO white surface bleed in
                        // Dark mode
                        settings.getTabbedPane().setSelectedIndex(1);
                        dialog.refreshTheme();
                        assertUniformTheme(dialog.getContentPane(), DecodeBoxTheme.DARK);
                        for (int i = 0; i < settings.getTabbedPane().getTabCount(); i++) {
                            settings.getTabbedPane().setSelectedIndex(i);
                            dialog.doLayout();
                            assertUniformTheme(
                                    settings.getTabbedPane().getComponentAt(i),
                                    DecodeBoxTheme.DARK);
                        }

                        // Switch to Light mode and verify entire dialog updates uniformly
                        settings.getThemeModeCombo().setSelectedItem(DecodeBoxThemeMode.LIGHT);
                        dialog.refreshTheme();
                        assertEquals(
                                DecodeBoxTheme.LIGHT.surface(),
                                dialog.getContentPane().getBackground());
                        assertUniformTheme(dialog.getContentPane(), DecodeBoxTheme.LIGHT);
                    } finally {
                        dialog.dispose();
                    }
                });

        stubEngine.close();
    }

    @Test
    void sdkReferenceShowsLocalExecutionAndResolvedShortcutLabels() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");
        SwingUtilities.invokeAndWait(
                () -> {
                    var dialog = new DecodeBoxShortcutsDialog(null, DecodeBoxTheme.DARK);
                    try {
                        var labels =
                                findComponentsOfType(dialog, JLabel.class).stream()
                                        .map(JLabel::getText)
                                        .toList();
                        assertTrue(
                                labels.containsAll(
                                        List.of(
                                                "Find an operation",
                                                "Run operation",
                                                "Copy output",
                                                "Toggle sidebar",
                                                "Toggle Suggestions",
                                                Shortcuts.text(Shortcuts.FIND),
                                                Shortcuts.text(Shortcuts.RUN),
                                                Shortcuts.text(Shortcuts.COPY),
                                                Shortcuts.text(Shortcuts.SIDEBAR),
                                                Shortcuts.text(Shortcuts.HINTS),
                                                Shortcuts.text(Shortcuts.UNDO)
                                                        + " / "
                                                        + Shortcuts.text(Shortcuts.REDO))));
                        assertTrue(
                                labels.stream()
                                        .noneMatch(
                                                label ->
                                                        label != null
                                                                && (label.contains("Alt+1")
                                                                        || label.contains(
                                                                                "Alt+3"))));
                        dialog.validate();
                        for (var area : findComponentsOfType(dialog, JTextArea.class)) {
                            assertTrue(
                                    area.getHeight() >= area.getPreferredSize().height,
                                    "SDK note must fit in the shortcuts dialog");
                        }
                        assertTrue(
                                findComponentsOfType(dialog, JTextArea.class).stream()
                                        .anyMatch(
                                                area ->
                                                        area.getText()
                                                                        .contains(
                                                                                "bundled DecodeBox SDK")
                                                                && area.getText()
                                                                        .contains("offline")));
                    } finally {
                        dialog.dispose();
                    }
                });
    }

    @Test
    void shouldShowStartupIntegrityFailureAndSeparateSuggestions() throws Exception {
        CompletableFuture<SdkInitResult> pendingStartup = new CompletableFuture<>();
        DecodeBoxEngine controlledEngine =
                new DecodeBoxEngine() {
                    @Override
                    public CompletableFuture<SdkInitResult> initialize() {
                        return pendingStartup;
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> executeOperation(
                            String opId, byte[] in, Map<String, Object> args) {
                        return CompletableFuture.completedFuture(
                                BakeResultInfo.fromOperationOutput("", 0.0));
                    }

                    @Override
                    public CompletableFuture<BakeResultInfo> bake(
                            byte[] in, List<RecipeStepInfo> steps) {
                        return CompletableFuture.completedFuture(
                                BakeResultInfo.fromOperationOutput("", 0.0));
                    }

                    @Override
                    public CompletableFuture<List<DetectionCandidate>> detect(byte[] in) {
                        return CompletableFuture.completedFuture(List.of());
                    }

                    @Override
                    public CompletableFuture<DetectionLayer> autoDecode(byte[] in) {
                        return CompletableFuture.failedFuture(new UnsupportedOperationException());
                    }

                    @Override
                    public void close() {}
                };

        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, controlledEngine);
        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];
        try {
            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxPanel panel = new DecodeBoxPanel(controller, null, null);
                        panelRef[0] = panel;
                        panel.startSdkInitialization();
                    });
            SwingUtilities.invokeAndWait(() -> {});

            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxPanel panel = panelRef[0];
                        assertEquals("SDK: Bundled", panel.getSdkSourceBadgeLabel().getText());
                        assertTrue(panel.getSdkVersionLabel().getText().contains("Initializing"));
                        assertEquals("Initializing SDK...", panel.getStatusStateLabel().getText());
                        assertEquals(
                                "Suggestions",
                                panel.getOperationControlBar().getHintsToggleButton().getText());
                        List<ZapTextField> searchFields =
                                findComponentsOfType(
                                        panel.getOperationSelector(), ZapTextField.class);
                        assertFalse(searchFields.isEmpty());
                        assertTrue(
                                org.jdesktop.swingx.prompt.PromptSupport.getPrompt(
                                                searchFields.get(0))
                                        .contains("Search operations"));
                    });

            // Simulate a corrupt resource -> updates automatically without opening Settings
            pendingStartup.completeExceptionally(
                    new DecodeBoxSdkException(
                            DecodeBoxSdkException.CHECKSUM_MISMATCH,
                            "SDK integrity verification failed"));
            SwingUtilities.invokeAndWait(() -> {});

            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxPanel panel = panelRef[0];
                        assertEquals(
                                DecodeBoxSdkController.Status.ERROR,
                                controller.getRuntimeSnapshot().status());
                        assertEquals(
                                "Trust / Verification Error", panel.getSdkVersionLabel().getText());
                        assertEquals(
                                "Trust / Verification Error", panel.getSdkStatusLabel().getText());
                    });

            // Verify disabled SECONDARY button also preserves readable contrast in Dark & Light
            // Verify disabled SECONDARY button also preserves readable WCAG AA contrast in Dark &
            // Light
            SwingUtilities.invokeAndWait(
                    () -> {
                        JButton disabledSecondary = new JButton("Save Current");
                        disabledSecondary.setEnabled(false);
                        org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle.configureButton(
                                disabledSecondary,
                                org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle.ButtonVariant
                                        .SECONDARY,
                                new java.awt.Insets(4, 10, 4, 10),
                                () -> DecodeBoxTheme.DARK);
                        assertTrue(
                                contrastRatio(
                                                disabledSecondary.getForeground(),
                                                disabledSecondary.getBackground())
                                        >= 4.5,
                                "Disabled SECONDARY contrast in Dark theme too low");

                        org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle.configureButton(
                                disabledSecondary,
                                org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle.ButtonVariant
                                        .SECONDARY,
                                new java.awt.Insets(4, 10, 4, 10),
                                () -> DecodeBoxTheme.LIGHT);
                        assertTrue(
                                contrastRatio(
                                                disabledSecondary.getForeground(),
                                                disabledSecondary.getBackground())
                                        >= 4.5,
                                "Disabled SECONDARY contrast in Light theme too low");
                    });
        } finally {
            if (panelRef[0] != null) {
                SwingUtilities.invokeAndWait(panelRef[0]::dispose);
            }
        }
    }

    private static double contrastRatio(Color a, Color b) {
        double la = relativeLuminance(a);
        double lb = relativeLuminance(b);
        double lighter = Math.max(la, lb);
        double darker = Math.min(la, lb);
        return (lighter + 0.05) / (darker + 0.05);
    }

    private static double relativeLuminance(Color c) {
        double r = linChannel(c.getRed() / 255.0);
        double g = linChannel(c.getGreen() / 255.0);
        double b = linChannel(c.getBlue() / 255.0);
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }

    private static double linChannel(double v) {
        return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    }

    private static <T> List<T> findComponentsOfType(Container root, Class<T> type) {
        java.util.ArrayList<T> found = new java.util.ArrayList<>();
        for (Component comp : root.getComponents()) {
            if (type.isInstance(comp)) {
                found.add(type.cast(comp));
            }
            if (comp instanceof Container child) {
                found.addAll(findComponentsOfType(child, type));
            }
        }
        return found;
    }

    private static void assertUniformTheme(Component comp, DecodeBoxTheme expected) {
        if (comp instanceof JPanel && comp.isOpaque()) {
            Color bg = comp.getBackground();
            if (expected.isDark()) {
                int lum = bg.getRed() + bg.getGreen() + bg.getBlue();
                assertTrue(
                        lum < 220,
                        "Opaque JPanel must stay dark under Dark theme (got " + bg + ")");
            } else {
                int lum = bg.getRed() + bg.getGreen() + bg.getBlue();
                assertTrue(
                        lum > 520,
                        "Opaque JPanel must stay light under Light theme (got " + bg + ")");
            }
        }
        if (comp instanceof JTabbedPane tp) {
            assertEquals(expected.bg(), tp.getBackground());
        }
        if (comp instanceof JScrollPane sp) {
            assertEquals(expected.bg(), sp.getBackground());
        }
        if (comp instanceof JViewport vp) {
            assertEquals(expected.bg(), vp.getBackground());
        }
        if (comp instanceof JTextField tf) {
            assertEquals(
                    tf.isEnabled() ? expected.text() : expected.faintText(), tf.getForeground());
        }
        if (comp instanceof JCheckBox cb) {
            assertEquals(
                    cb.isEnabled() ? expected.text() : expected.faintText(), cb.getForeground());
        }
        if (comp instanceof JRadioButton rb) {
            assertEquals(
                    rb.isEnabled() ? expected.text() : expected.faintText(), rb.getForeground());
        }
        if (comp instanceof Container container) {
            for (Component child : container.getComponents()) {
                assertUniformTheme(child, expected);
            }
        }
    }
}
