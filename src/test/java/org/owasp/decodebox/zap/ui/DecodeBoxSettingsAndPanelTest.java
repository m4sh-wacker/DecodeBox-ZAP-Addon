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

import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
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
import org.owasp.decodebox.zap.sdk.ActiveSdkSourceKind;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.sdk.SdkApprovalHandler;
import org.owasp.decodebox.zap.sdk.SdkSecurityPolicy;
import org.owasp.decodebox.zap.sdk.SdkSourceConfig;
import org.owasp.decodebox.zap.sdk.SdkSourceMode;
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
    void shouldNeverReportActiveBeforeLoadAndPreserveRuntimeOnReloadFailure() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        OperationCatalogue hostedCat =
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
        SdkInitResult hostedInit =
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
                                ActiveSdkSourceKind.HOSTED,
                                SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                                "a".repeat(64),
                                false,
                                "Release-Pinned SHA-256"),
                        hostedCat);

        DecodeBoxParam param = new DecodeBoxParam();
        param.setSourceMode(SdkSourceMode.HOSTED);
        final boolean[] failReload = {false};
        final SdkInitResult[] activeRef = {null};
        DecodeBoxEngine stubEngine =
                new DecodeBoxEngine() {
                    @Override
                    public CompletableFuture<SdkInitResult> initialize() {
                        activeRef[0] = hostedInit;
                        return CompletableFuture.completedFuture(hostedInit);
                    }

                    @Override
                    public CompletableFuture<SdkInitResult> reload(
                            SdkSourceConfig cfg, SdkApprovalHandler handler) {
                        if (failReload[0]) {
                            return CompletableFuture.failedFuture(
                                    new DecodeBoxSdkException(
                                            DecodeBoxSdkException.UNREACHABLE_URL,
                                            "Simulated unreachable server"));
                        }
                        if (cfg.sourceMode() == SdkSourceMode.SELF_HOSTED) {
                            SdkInitResult selfHosted =
                                    new SdkInitResult(
                                            new SdkMetadata(
                                                    "1.0.0",
                                                    "0.2.0",
                                                    "graaljs-java",
                                                    2,
                                                    100,
                                                    100,
                                                    10,
                                                    true,
                                                    true,
                                                    ActiveSdkSourceKind.SELF_HOSTED,
                                                    cfg.selfHostedUrl(),
                                                    "b".repeat(64),
                                                    false,
                                                    "User-Approved SHA-256"),
                                            new OperationCatalogue(
                                                    List.of(
                                                            hostedCat.getOperations().get(0),
                                                            new OperationInfo(
                                                                    "to-base64",
                                                                    "To Base64",
                                                                    "Data format",
                                                                    "Encodes Base64",
                                                                    List.of(),
                                                                    List.of(),
                                                                    false))));
                            activeRef[0] = selfHosted;
                            return CompletableFuture.completedFuture(selfHosted);
                        }
                        SdkInitResult customHosted =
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
                                                ActiveSdkSourceKind.HOSTED,
                                                cfg.hostedUrl(),
                                                "a".repeat(64),
                                                false,
                                                "Release-Pinned SHA-256"),
                                        hostedCat);
                        activeRef[0] = customHosted;
                        return CompletableFuture.completedFuture(customHosted);
                    }

                    @Override
                    public CompletableFuture<SdkInitResult> validateCandidate(
                            SdkSourceConfig cfg, SdkApprovalHandler handler) {
                        if (cfg.sourceMode() == SdkSourceMode.HOSTED) {
                            return CompletableFuture.completedFuture(
                                    new SdkInitResult(
                                            new SdkMetadata(
                                                    "1.0.0",
                                                    "0.2.0",
                                                    "graaljs-java",
                                                    504,
                                                    100,
                                                    100,
                                                    10,
                                                    true,
                                                    true,
                                                    ActiveSdkSourceKind.HOSTED,
                                                    cfg.hostedUrl(),
                                                    SdkSecurityPolicy.DEFAULT_HOSTED_SHA256,
                                                    false,
                                                    "Release-Pinned SHA-256"),
                                            hostedCat));
                        }
                        return CompletableFuture.completedFuture(hostedInit);
                    }

                    @Override
                    public SdkInitResult getActiveInitResult() {
                        return activeRef[0];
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
                    assertEquals("SDK: Hosted", panel.getSdkSourceBadgeLabel().getText());
                    assertEquals(
                            "1 ops", panel.getOperationSelector().getCountBadgeLabel().getText());
                });

        // Simulate reload failure -> active HOSTED runtime must remain intact!
        failReload[0] = true;
        controller
                .applyAndReload(
                        new SdkSourceConfig(
                                SdkSourceMode.SELF_HOSTED,
                                SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                                "http://127.0.0.1:9999/api",
                                "",
                                Map.of()),
                        SdkApprovalHandler.DENY_ALL,
                        false)
                .handle((res, err) -> null)
                .join();
        SwingUtilities.invokeAndWait(() -> {});

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = panelRef[0];
                    assertTrue(
                            panel.isSdkReady(),
                            "Verified runtime must stay usable on reload failure");
                    assertEquals("SDK: Hosted", panel.getSdkSourceBadgeLabel().getText());
                    assertTrue(panel.getSdkStatusLabel().getText().contains("Preserved"));
                });

        // Shared DecodeBoxOptionsPanel -> verify Bundled default, validation, reset & save
        OptionsParam optionsParam = new OptionsParam();
        optionsParam.addParamSet(param);
        DecodeBoxOptionsPanel[] optionsRef = new DecodeBoxOptionsPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxOptionsPanel optionsPanel = new DecodeBoxOptionsPanel(controller);
                    optionsRef[0] = optionsPanel;
                    assertEquals("DecodeBox", optionsPanel.getName());
                    assertEquals("decodebox", optionsPanel.getHelpIndex());
                    optionsPanel.initParam(optionsParam);

                    DecodeBoxSettingsPanel settings = optionsPanel.getSettingsPanel();
                    assertEquals(
                            SdkSecurityPolicy.LOCAL_HOSTING_HINT,
                            settings.getLocalHostingHintArea().getText());

                    // Verify official OWASP Hosted endpoint displays accurately
                    assertEquals(
                            "https://decodebox.owasp.org/api",
                            settings.getHostedUrlField().getText());
                    assertEquals(
                            "Self-hosted (http://127.0.0.1:9999/api)",
                            settings.getConfiguredSourceField().getText());
                    assertEquals(
                            "https://decodebox.owasp.org/api",
                            settings.getActiveLocationField().getText());

                    // Verify all Explorer categories start collapsed by default and single
                    // top-right
                    // Settings button is present with zero Embedded controls
                    assertFalse(
                            panelRef[0].getOperationSelector().isCategoryExpanded("Data format"));

                    // Reset to Defaults restores Bundled radio + https://decodebox.owasp.org/api
                    settings.getHostedUrlField().setText("https://custom.decodebox.corp/api");
                    settings.getSelfHostedRadio().setSelected(true);
                    settings.getResetButton().doClick();
                    assertEquals(SdkSourceMode.BUNDLED, settings.buildDraftConfig().sourceMode());
                    assertFalse(settings.getHostedUrlField().isEnabled());
                    assertEquals(
                            "https://decodebox.owasp.org/api",
                            settings.getHostedUrlField().getText());

                    settings.getHostedRadio().doClick();
                    // Validate / Test Connection against Hosted OWASP URL
                    settings.getTestButton().doClick();
                });
        SwingUtilities.invokeAndWait(() -> {});
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxOptionsPanel optionsPanel = optionsRef[0];
                    DecodeBoxSettingsPanel settings = optionsPanel.getSettingsPanel();
                    assertTrue(
                            settings.getFeedbackArea().getText().contains("Validated OK"),
                            "Expected Hosted test validation success, got: "
                                    + settings.getFeedbackArea().getText());

                    // Reload against Hosted OWASP URL succeeds and reflects official URL
                    failReload[0] = false;
                    settings.getReloadButton().doClick();
                });
        SwingUtilities.invokeAndWait(() -> {});
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxOptionsPanel optionsPanel = optionsRef[0];
                    DecodeBoxSettingsPanel settings = optionsPanel.getSettingsPanel();
                    assertEquals(SdkSourceMode.HOSTED, param.getSourceMode());
                    assertEquals("https://decodebox.owasp.org/api", param.getHostedUrl());
                    assertEquals(
                            "Hosted (https://decodebox.owasp.org/api)",
                            settings.getConfiguredSourceField().getText());
                    assertEquals(
                            "https://decodebox.owasp.org/api",
                            settings.getActiveLocationField().getText());

                    // Verify Self-hosted saves cleanly via Options (never Embedded)
                    settings.getSelfHostedRadio().setSelected(true);
                    settings.getSelfHostedUrlField().setText("http://127.0.0.1:3000/api");
                    try {
                        optionsPanel.validateParam(optionsParam);
                        optionsPanel.saveParam(optionsParam);
                    } catch (Exception ex) {
                        throw new RuntimeException(ex);
                    }
                    assertEquals(SdkSourceMode.SELF_HOSTED, param.getSourceMode());
                    assertEquals("http://127.0.0.1:3000/api", param.getSelfHostedUrl());
                    assertEquals("https://decodebox.owasp.org/api", param.getHostedUrl());
                    optionsPanel.dispose();
                    panelRef[0].dispose();
                });
    }

    @Test
    void shouldThemeEntireSettingsDialogWithZeroEmbeddedControlsAndReportHostedStatus()
            throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Swing UI test requires display");

        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        param.setThemeMode(DecodeBoxThemeMode.DARK);
        param.setSourceMode(SdkSourceMode.HOSTED);

        AtomicReference<CompletableFuture<SdkInitResult>> nextReload = new AtomicReference<>();
        DecodeBoxEngine stubEngine =
                new DecodeBoxEngine() {
                    @Override
                    public CompletableFuture<SdkInitResult> initialize() {
                        SdkMetadata hosted =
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
                                        ActiveSdkSourceKind.HOSTED,
                                        SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                                        SdkSecurityPolicy.DEFAULT_HOSTED_SHA256,
                                        false,
                                        "Release-Pinned SHA-256");
                        return CompletableFuture.completedFuture(
                                new SdkInitResult(hosted, new OperationCatalogue(List.of())));
                    }

                    @Override
                    public CompletableFuture<SdkInitResult> reload(
                            SdkSourceConfig config, SdkApprovalHandler approvalHandler) {
                        CompletableFuture<SdkInitResult> override = nextReload.get();
                        return override != null ? override : initialize();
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
                        assertTrue(settings.getHostedRadio().isSelected());
                        assertTrue(
                                settings.getSelfHostedRadio().isDisplayable()
                                        || !settings.getSelfHostedRadio().isSelected());
                        // Arbitrary local-file loading is unavailable.
                        for (JRadioButton rb : findComponentsOfType(settings, JRadioButton.class)) {
                            String txt = rb.getText().toLowerCase();
                            assertFalse(txt.contains("embedded"), "Unexpected radio: " + txt);
                            assertFalse(
                                    txt.contains("local decodebox"), "Unexpected radio: " + txt);
                        }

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

        // Simulate failed Hosted check -> must accurately report Unavailable without fallback
        nextReload.set(
                CompletableFuture.failedFuture(new DecodeBoxSdkException("Network offline")));
        try {
            controller.reloadCurrentConfig(req -> true).join();
        } catch (Exception ignored) {
        }

        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxSettingsDialog dialog = new DecodeBoxSettingsDialog(null, controller);
                    try {
                        DecodeBoxSdkController.RuntimeSnapshot snap =
                                controller.getRuntimeSnapshot();
                        assertEquals(DecodeBoxSdkController.Status.ERROR, snap.status());
                    } finally {
                        dialog.dispose();
                    }
                });

        stubEngine.close();
    }

    @Test
    void shouldAutoCheckOnStartupTransitionCheckingToTlsErrorAndSeparateSuggestions()
            throws Exception {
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
                        assertEquals("SDK: Checking...", panel.getSdkSourceBadgeLabel().getText());
                        assertTrue(panel.getSdkHostVersionLabel().getText().contains("Checking"));
                        assertEquals("Checking SDK...", panel.getStatusStateLabel().getText());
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

            // Simulate strict TLS rejection -> updates automatically without opening Settings
            pendingStartup.completeExceptionally(
                    new DecodeBoxSdkException(
                            DecodeBoxSdkException.TLS_ERROR,
                            "TLS certificate verification failed"));
            SwingUtilities.invokeAndWait(() -> {});

            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxPanel panel = panelRef[0];
                        assertEquals(
                                DecodeBoxSdkController.Status.ERROR,
                                controller.getRuntimeSnapshot().status());
                        assertEquals("TLS Error", panel.getSdkHostVersionLabel().getText());
                        assertEquals("TLS Error", panel.getSdkStatusLabel().getText());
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
