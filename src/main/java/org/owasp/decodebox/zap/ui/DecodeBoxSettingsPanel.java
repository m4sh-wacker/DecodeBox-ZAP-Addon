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

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Rectangle;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.Scrollable;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;
import org.owasp.decodebox.zap.sdk.ActiveSdkSourceKind;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.sdk.DecodeBoxUiPreferences;
import org.owasp.decodebox.zap.sdk.SdkApprovalHandler;
import org.owasp.decodebox.zap.sdk.SdkSecurityPolicy;
import org.owasp.decodebox.zap.sdk.SdkSourceConfig;
import org.owasp.decodebox.zap.sdk.SdkSourceMode;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxScrollBarUI;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;
import org.zaproxy.zap.utils.ZapTextField;

/**
 * Tabbed, overflow-free DecodeBox Settings component shared between {@link DecodeBoxOptionsPanel}
 * ({@code Tools > Options > DecodeBox}) and {@link DecodeBoxSettingsDialog}.
 *
 * <p>Organized into five cohesive, uniformly themed tabs: General, SDK Source, Appearance, Editor,
 * and Advanced.
 */
public class DecodeBoxSettingsPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final String SECTION_CARD_PROP = "decodebox.sectionCard";
    private static final String MUTED_TEXT_PROP = "decodebox.mutedText";
    private static final String READONLY_FIELD_PROP = "decodebox.readOnlyField";

    private enum FeedbackState {
        NEUTRAL,
        BUSY,
        SUCCESS,
        ERROR
    }

    private final transient DecodeBoxSdkController controller;
    private final transient Consumer<DecodeBoxSdkController.RuntimeSnapshot> stateListener;
    private final transient Consumer<DecodeBoxUiPreferences> prefListener;

    private final JTabbedPane tabbedPane;
    private final transient List<JScrollPane> tabScrollPanes;

    // General section
    private final JCheckBox autoBakeCheck;
    private final JCheckBox liveDetectionCheck;
    private final JSpinner defaultDepthSpinner;
    private final JTextArea generalIntroArea;

    // SDK Source section
    private final JRadioButton bundledRadio;
    private final JRadioButton hostedRadio;
    private final JRadioButton selfHostedRadio;
    private final ZapTextField hostedUrlField;
    private final JTextArea localHostingHintArea;
    private final ZapTextField selfHostedUrlField;
    private final JTextArea selfHostedExamplesArea;

    // Active / Connectivity info card (SDK Source tab)
    private final JPanel infoCard;
    private final JLabel infoCardHeaderLabel;
    private final JTextField configuredSourceField;
    private final JLabel activeSourceValue;
    private final JLabel connectivityValue;
    private final JTextField activeLocationField;
    private final JLabel activeVersionValue;
    private final JLabel activeRuntimeValue;
    private final JTextField activeChecksumField;

    // Appearance section
    private final JComboBox<DecodeBoxThemeMode> themeModeCombo;
    private final JPanel themeSwatchBar;
    private final JTextArea appearanceNoteArea;

    // Editor section
    private final JSpinner fontSizeSpinner;
    private final JCheckBox showLineNumbersCheck;
    private final JCheckBox inputWrapCheck;
    private final JCheckBox outputWrapCheck;
    private final JTextArea fontInfoArea;

    // Advanced section
    private final ZapTextField pinnedChecksumField;
    private final JTextArea securityNoteArea;
    private final JLabel approvedCountLabel;
    private final JButton clearApprovalsButton;

    // Action bar & styled feedback banner
    private final JButton testButton;
    private final JButton reloadButton;
    private final JButton saveButton;
    private final JButton resetButton;
    private final JPanel feedbackBanner;
    private final JLabel feedbackIconLabel;
    private final JTextArea feedbackArea;

    private final transient Map<String, String> draftApprovals = new LinkedHashMap<>();
    private FeedbackState feedbackState = FeedbackState.NEUTRAL;
    private boolean asyncBusy;
    private boolean suppressUiSync;

    @SuppressWarnings("this-escape")
    public DecodeBoxSettingsPanel(DecodeBoxSdkController controller) {
        super(new BorderLayout(0, 10));
        this.controller = Objects.requireNonNull(controller, "controller");
        setOpaque(true);
        setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));

        // 1. General controls
        autoBakeCheck = new JCheckBox(DecodeBoxMessages.get("decodebox.settings.general.autoBake"));
        autoBakeCheck.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        liveDetectionCheck =
                new JCheckBox(DecodeBoxMessages.get("decodebox.settings.general.liveDetection"));
        liveDetectionCheck.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        defaultDepthSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                DecodeBoxUiPreferences.DEFAULT_DECODE_DEPTH,
                                DecodeBoxUiPreferences.MIN_DECODE_DEPTH,
                                DecodeBoxUiPreferences.MAX_DECODE_DEPTH,
                                8));
        defaultDepthSpinner.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
        generalIntroArea =
                createWrappedArea(DecodeBoxMessages.get("decodebox.settings.general.note"));
        markMuted(generalIntroArea);

        // 2. SDK Source controls
        bundledRadio = new JRadioButton(DecodeBoxMessages.get("decodebox.settings.mode.bundled"));
        bundledRadio.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
        hostedRadio = new JRadioButton(DecodeBoxMessages.get("decodebox.settings.mode.hosted"));
        hostedRadio.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
        selfHostedRadio =
                new JRadioButton(DecodeBoxMessages.get("decodebox.settings.mode.selfHosted"));
        selfHostedRadio.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
        ButtonGroup modeGroup = new ButtonGroup();
        modeGroup.add(bundledRadio);
        modeGroup.add(hostedRadio);
        modeGroup.add(selfHostedRadio);

        hostedUrlField = new ZapTextField(SdkSecurityPolicy.DEFAULT_HOSTED_URL);
        hostedUrlField.setColumns(24);
        hostedUrlField.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
        localHostingHintArea =
                createWrappedArea(DecodeBoxMessages.get("decodebox.settings.help.localHosting"));
        localHostingHintArea.setFont(DecodeBoxTypography.uiFont(Font.ITALIC, 11f));
        markMuted(localHostingHintArea);

        selfHostedUrlField = new ZapTextField(SdkSecurityPolicy.DEFAULT_SELF_HOSTED_URL);
        selfHostedUrlField.setColumns(24);
        selfHostedUrlField.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
        selfHostedExamplesArea =
                createWrappedArea(DecodeBoxMessages.get("decodebox.settings.selfHosted.examples"));
        selfHostedExamplesArea.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11f));
        markMuted(selfHostedExamplesArea);

        infoCard = new JPanel(new GridBagLayout());
        infoCard.putClientProperty(SECTION_CARD_PROP, Boolean.TRUE);
        infoCardHeaderLabel = new JLabel(DecodeBoxMessages.get("decodebox.settings.info.title"));
        infoCardHeaderLabel.setFont(DecodeBoxTypography.brandFont(Font.BOLD, 12f));

        configuredSourceField = createReadOnlyField("-");
        activeSourceValue = new JLabel("-");
        activeSourceValue.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
        connectivityValue = new JLabel("-");
        connectivityValue.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        activeLocationField = createReadOnlyField("-");
        activeVersionValue = new JLabel("-");
        activeVersionValue.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
        activeRuntimeValue = new JLabel("-");
        activeRuntimeValue.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
        activeChecksumField = createReadOnlyField("-");

        // 3. Appearance controls
        themeModeCombo = new JComboBox<>(DecodeBoxThemeMode.values());
        themeModeCombo.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        themeSwatchBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        appearanceNoteArea =
                createWrappedArea(DecodeBoxMessages.get("decodebox.settings.appearance.note"));
        markMuted(appearanceNoteArea);

        // 4. Editor controls
        fontSizeSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                DecodeBoxUiPreferences.DEFAULT_FONT_SIZE,
                                DecodeBoxUiPreferences.MIN_FONT_SIZE,
                                DecodeBoxUiPreferences.MAX_FONT_SIZE,
                                1));
        fontSizeSpinner.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
        showLineNumbersCheck =
                new JCheckBox(DecodeBoxMessages.get("decodebox.settings.editor.lineNumbers"));
        showLineNumbersCheck.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        inputWrapCheck =
                new JCheckBox(DecodeBoxMessages.get("decodebox.settings.editor.inputWrap"));
        inputWrapCheck.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        outputWrapCheck =
                new JCheckBox(DecodeBoxMessages.get("decodebox.settings.editor.outputWrap"));
        outputWrapCheck.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        fontInfoArea =
                createWrappedArea(
                        DecodeBoxMessages.get(
                                "decodebox.settings.editor.fontInfo",
                                DecodeBoxTypography.monoFamily(),
                                DecodeBoxTypography.brandFamily(),
                                DecodeBoxTypography.uiFamily()));
        markMuted(fontInfoArea);

        // 5. Advanced controls
        pinnedChecksumField = new ZapTextField();
        pinnedChecksumField.setColumns(24);
        pinnedChecksumField.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
        pinnedChecksumField.setToolTipText(DecodeBoxMessages.get("decodebox.settings.pin.tooltip"));
        securityNoteArea =
                createWrappedArea(DecodeBoxMessages.get("decodebox.settings.security.note"));
        markMuted(securityNoteArea);
        approvedCountLabel = new JLabel("-");
        approvedCountLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        clearApprovalsButton =
                new JButton(DecodeBoxMessages.get("decodebox.settings.advanced.clearApprovals"));
        clearApprovalsButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));

        JScrollPane generalSp = wrapTab(buildGeneralTab());
        JScrollPane sdkSp = wrapTab(buildSdkSourceTab());
        JScrollPane appearanceSp = wrapTab(buildAppearanceTab());
        JScrollPane editorSp = wrapTab(buildEditorTab());
        JScrollPane advancedSp = wrapTab(buildAdvancedTab());
        this.tabScrollPanes = List.of(generalSp, sdkSp, appearanceSp, editorSp, advancedSp);

        tabbedPane = new JTabbedPane();
        tabbedPane.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        tabbedPane.addTab(DecodeBoxMessages.get("decodebox.settings.tab.general"), generalSp);
        tabbedPane.addTab(DecodeBoxMessages.get("decodebox.settings.tab.sdk"), sdkSp);
        tabbedPane.addTab(DecodeBoxMessages.get("decodebox.settings.tab.appearance"), appearanceSp);
        tabbedPane.addTab(DecodeBoxMessages.get("decodebox.settings.tab.editor"), editorSp);
        tabbedPane.addTab(DecodeBoxMessages.get("decodebox.settings.tab.advanced"), advancedSp);
        DecodeBoxUiStyle.installTabbedPaneUI(tabbedPane, this::resolvePreviewTheme);

        // Action footer + clean feedback banner
        testButton = new JButton(DecodeBoxMessages.get("decodebox.settings.action.test"));
        testButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        reloadButton = new JButton(DecodeBoxMessages.get("decodebox.settings.action.reload"));
        reloadButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        saveButton = new JButton(DecodeBoxMessages.get("decodebox.settings.action.save"));
        saveButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        resetButton = new JButton(DecodeBoxMessages.get("decodebox.settings.action.reset"));
        resetButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));

        JPanel buttonsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        buttonsPanel.setOpaque(false);
        buttonsPanel.add(testButton);
        buttonsPanel.add(reloadButton);
        buttonsPanel.add(saveButton);
        buttonsPanel.add(resetButton);

        feedbackIconLabel = new JLabel();
        feedbackArea = createWrappedArea(" ");
        feedbackArea.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        feedbackArea.setBorder(null);

        feedbackBanner = new JPanel(new BorderLayout(8, 0));
        feedbackBanner.setOpaque(true);
        feedbackBanner.add(feedbackIconLabel, BorderLayout.WEST);
        feedbackBanner.add(feedbackArea, BorderLayout.CENTER);

        JPanel footerPanel = new JPanel(new BorderLayout(0, 6));
        footerPanel.setOpaque(false);
        footerPanel.add(buttonsPanel, BorderLayout.NORTH);
        footerPanel.add(feedbackBanner, BorderLayout.SOUTH);

        add(tabbedPane, BorderLayout.CENTER);
        add(footerPanel, BorderLayout.SOUTH);

        installListeners();
        refreshFromController();
        refreshTheme();

        this.stateListener = snap -> SwingUtilities.invokeLater(() -> applySnapshot(snap));
        this.prefListener =
                prefs -> SwingUtilities.invokeLater(() -> applyPreferencesSnapshot(prefs));
        controller.addStateListener(this.stateListener);
        controller.addPreferencesListener(this.prefListener);
    }

    public void dispose() {
        controller.removeStateListener(stateListener);
        controller.removePreferencesListener(prefListener);
    }

    public void selectSdkSourceTab() {
        tabbedPane.setSelectedIndex(1);
    }

    public void refreshFromController() {
        loadFromConfig(controller.getConfiguredConfig());
        applyPreferencesSnapshot(controller.getUiPreferences());
        applySnapshot(controller.getRuntimeSnapshot());
    }

    public void loadFromConfig(SdkSourceConfig config) {
        SdkSourceConfig effective = config == null ? SdkSourceConfig.defaults() : config;
        draftApprovals.clear();
        draftApprovals.putAll(effective.approvedChecksums());

        switch (effective.sourceMode()) {
            case BUNDLED -> bundledRadio.setSelected(true);
            case HOSTED -> hostedRadio.setSelected(true);
            case SELF_HOSTED -> selfHostedRadio.setSelected(true);
        }
        hostedUrlField.setText(effective.hostedUrl());
        selfHostedUrlField.setText(effective.selfHostedUrl());
        pinnedChecksumField.setText(effective.pinnedChecksum());
        approvedCountLabel.setText(
                DecodeBoxMessages.get(
                        "decodebox.settings.advanced.approvedCount", draftApprovals.size()));
        clearApprovalsButton.setEnabled(!draftApprovals.isEmpty() && !asyncBusy);
        updateEnabledStates();
    }

    public void applyPreferencesSnapshot(DecodeBoxUiPreferences prefs) {
        DecodeBoxUiPreferences effective =
                prefs == null ? DecodeBoxUiPreferences.defaults() : prefs;
        suppressUiSync = true;
        try {
            autoBakeCheck.setSelected(effective.autoBakeEnabled());
            liveDetectionCheck.setSelected(effective.liveDetectionEnabled());
            defaultDepthSpinner.setValue(effective.defaultDecodeDepth());
            themeModeCombo.setSelectedItem(effective.themeMode());
            fontSizeSpinner.setValue(effective.editorFontSize());
            showLineNumbersCheck.setSelected(effective.showLineNumbers());
            inputWrapCheck.setSelected(effective.inputWordWrap());
            outputWrapCheck.setSelected(effective.outputWordWrap());
        } finally {
            suppressUiSync = false;
        }
        refreshTheme();
    }

    public SdkSourceConfig buildDraftConfig() {
        SdkSourceMode mode = SdkSourceMode.BUNDLED;
        if (hostedRadio.isSelected()) {
            mode = SdkSourceMode.HOSTED;
        } else if (selfHostedRadio.isSelected()) {
            mode = SdkSourceMode.SELF_HOSTED;
        }
        return new SdkSourceConfig(
                mode,
                hostedUrlField.getText(),
                selfHostedUrlField.getText(),
                pinnedChecksumField.getText(),
                draftApprovals);
    }

    public DecodeBoxUiPreferences buildDraftPreferences() {
        DecodeBoxThemeMode themeMode = (DecodeBoxThemeMode) themeModeCombo.getSelectedItem();
        int fontSize = ((Number) fontSizeSpinner.getValue()).intValue();
        int depth = ((Number) defaultDepthSpinner.getValue()).intValue();
        return new DecodeBoxUiPreferences(
                themeMode == null ? DecodeBoxThemeMode.FOLLOW_ZAP : themeMode,
                autoBakeCheck.isSelected(),
                liveDetectionCheck.isSelected(),
                fontSize,
                showLineNumbersCheck.isSelected(),
                inputWrapCheck.isSelected(),
                outputWrapCheck.isSelected(),
                depth);
    }

    /** Validates static form syntax cleanly before saving or persisting ZAP Options. */
    public void validateDraftSyntaxOrThrow() throws DecodeBoxSdkException {
        SdkSourceConfig draft = buildDraftConfig();
        if (draft.sourceMode() == SdkSourceMode.BUNDLED) {
            return;
        }
        if (!draft.pinnedChecksum().isBlank()) {
            SdkSecurityPolicy.normalizeSha256(draft.pinnedChecksum());
        }
        switch (draft.sourceMode()) {
            case HOSTED -> SdkSecurityPolicy.validateRemoteUri(draft.hostedUrl(), true);
            case SELF_HOSTED -> SdkSecurityPolicy.validateRemoteUri(draft.selfHostedUrl(), false);
        }
    }

    public void saveDraftToParam(boolean reloadAfterSave) {
        try {
            validateDraftSyntaxOrThrow();
        } catch (DecodeBoxSdkException ex) {
            showFeedback(ex.getMessage(), true);
            return;
        }
        DecodeBoxUiPreferences uiPrefs = buildDraftPreferences();
        controller.updateUiPreferences(uiPrefs, true);

        SdkSourceConfig draft = buildDraftConfig();
        if (reloadAfterSave) {
            setAsyncBusy(true, DecodeBoxMessages.get("decodebox.settings.status.savingReload"));
            CompletableFuture<SdkInitResult> fut =
                    controller.applyAndReload(draft, createApprovalCollector(), true);
            fut.whenComplete(
                    (res, err) ->
                            SwingUtilities.invokeLater(
                                    () -> {
                                        setAsyncBusy(false, null);
                                        if (err != null) {
                                            Throwable cause = unwrap(err);
                                            String code =
                                                    cause instanceof DecodeBoxSdkException sdkEx
                                                            ? sdkEx.getErrorCode()
                                                            : null;
                                            showFeedback(
                                                    "Saved settings, but SDK reload failed ("
                                                            + DecodeBoxSdkException
                                                                    .describeCategory(code)
                                                            + "): "
                                                            + cause.getMessage(),
                                                    true);
                                        } else {
                                            showFeedback(
                                                    String.format(
                                                            "Saved & loaded %s (%d ops, %s).",
                                                            res.metadata()
                                                                    .getSourceKind()
                                                                    .getShortLabel(),
                                                            res.metadata().getOperationCount(),
                                                            describeLiveStatus(res.metadata())),
                                                    false);
                                        }
                                    }));
        } else {
            controller.getParam().applyFrom(draft);
            controller.getParam().saveImmediately();
            showFeedback(DecodeBoxMessages.get("decodebox.settings.status.saved"), false);
        }
    }

    public void runTestConnection() {
        try {
            validateDraftSyntaxOrThrow();
        } catch (DecodeBoxSdkException ex) {
            showFeedback(ex.getMessage(), true);
            return;
        }
        SdkSourceConfig draft = buildDraftConfig();
        setAsyncBusy(true, DecodeBoxMessages.get("decodebox.settings.status.validating"));
        CompletableFuture<SdkInitResult> fut =
                controller.validateCandidate(draft, createApprovalCollector());
        fut.whenComplete(
                (res, err) ->
                        SwingUtilities.invokeLater(
                                () -> {
                                    setAsyncBusy(false, null);
                                    if (err != null) {
                                        Throwable cause = unwrap(err);
                                        String code =
                                                cause instanceof DecodeBoxSdkException sdkEx
                                                        ? sdkEx.getErrorCode()
                                                        : null;
                                        showFeedback(
                                                DecodeBoxSdkException.describeCategory(code)
                                                        + " — Validation failed (Server/Source not loaded): "
                                                        + cause.getMessage(),
                                                true);
                                        return;
                                    }
                                    SdkMetadata m = res.metadata();
                                    activeChecksumField.setText(m.getSha256());
                                    activeChecksumField.setCaretPosition(0);
                                    approvedCountLabel.setText(
                                            DecodeBoxMessages.get(
                                                    "decodebox.settings.advanced.approvedCount",
                                                    draftApprovals.size()));
                                    clearApprovalsButton.setEnabled(!draftApprovals.isEmpty());
                                    showFeedback(
                                            String.format(
                                                    "Validated OK (%s · %s): API %s · Engine %s · %d ops.",
                                                    m.getSourceKind().getShortLabel(),
                                                    describeLiveStatus(m),
                                                    m.getApiVersion(),
                                                    m.getEngineVersion(),
                                                    m.getOperationCount()),
                                            false);
                                }));
    }

    public void runReload() {
        try {
            validateDraftSyntaxOrThrow();
        } catch (DecodeBoxSdkException ex) {
            showFeedback(ex.getMessage(), true);
            return;
        }
        SdkSourceConfig draft = buildDraftConfig();
        setAsyncBusy(true, DecodeBoxMessages.get("decodebox.settings.status.reloading"));
        controller
                .applyAndReload(draft, createApprovalCollector(), true)
                .whenComplete(
                        (res, err) ->
                                SwingUtilities.invokeLater(
                                        () -> {
                                            setAsyncBusy(false, null);
                                            if (err != null) {
                                                Throwable cause = unwrap(err);
                                                String code =
                                                        cause instanceof DecodeBoxSdkException sdkEx
                                                                ? sdkEx.getErrorCode()
                                                                : null;
                                                showFeedback(
                                                        DecodeBoxSdkException.describeCategory(code)
                                                                + " — Reload failed: "
                                                                + cause.getMessage(),
                                                        true);
                                            } else {
                                                SdkMetadata m = res.metadata();
                                                showFeedback(
                                                        String.format(
                                                                "Reloaded %s (%d operations · %s).",
                                                                m.getSourceKind().getBadgeText(),
                                                                m.getOperationCount(),
                                                                describeLiveStatus(m)),
                                                        false);
                                            }
                                        }));
    }

    public void resetToDefaults() {
        loadFromConfig(SdkSourceConfig.defaults());
        applyPreferencesSnapshot(DecodeBoxUiPreferences.defaults());
        showFeedback(DecodeBoxMessages.get("decodebox.settings.status.resetPending"), false);
    }

    public void applySnapshot(DecodeBoxSdkController.RuntimeSnapshot snap) {
        if (snap == null) {
            return;
        }
        DecodeBoxTheme t = resolvePreviewTheme();
        SdkSourceConfig cfg = snap.configuredConfig();
        configuredSourceField.setText(
                cfg.targetSourceKind().getShortLabel() + " (" + cfg.targetLocationDisplay() + ")");
        configuredSourceField.setCaretPosition(0);

        if (snap.hasActiveSdk()) {
            SdkMetadata m = snap.activeMetadata();
            activeSourceValue.setText(m.getSourceKind().getBadgeText());
            activeSourceValue.setForeground(
                    snap.status() == DecodeBoxSdkController.Status.ERROR
                            ? t.warning()
                            : t.success());

            String category = DecodeBoxSdkException.describeCategory(snap.errorCode());
            String connText =
                    switch (snap.status()) {
                        case LOADING ->
                                "Checking / Reloading " + cfg.targetLocationDisplay() + "...";
                        case ERROR ->
                                category + " (Preserved active runtime) — " + snap.errorMessage();
                        case READY, UNINITIALIZED -> describeLiveStatus(m);
                    };
            connectivityValue.setText(connText);
            connectivityValue.setForeground(
                    snap.status() == DecodeBoxSdkController.Status.ERROR
                            ? t.warning()
                            : (m.isLoadedFromCache() ? t.mutedText() : t.success()));

            activeLocationField.setText(m.getSourceLocation());
            activeLocationField.setCaretPosition(0);
            activeVersionValue.setText(
                    String.format(
                            "API %s · Engine %s · %d operations",
                            m.getApiVersion(), m.getEngineVersion(), m.getOperationCount()));
            activeRuntimeValue.setText(m.getRuntimeName());
            activeChecksumField.setText(m.getSha256());
            activeChecksumField.setCaretPosition(0);
        } else {
            activeSourceValue.setText(
                    snap.status() == DecodeBoxSdkController.Status.LOADING
                            ? DecodeBoxMessages.get("decodebox.header.sdk.source.checking")
                            : ActiveSdkSourceKind.NONE.getBadgeText());
            activeSourceValue.setForeground(
                    snap.status() == DecodeBoxSdkController.Status.ERROR ? t.error() : t.warning());
            String errorLabel =
                    snap.errorMessage() != null
                            ? DecodeBoxSdkException.describeCategory(snap.errorCode())
                                    + " — "
                                    + snap.errorMessage()
                            : "Not initialized";
            connectivityValue.setText(
                    snap.status() == DecodeBoxSdkController.Status.LOADING
                            ? "Checking " + cfg.targetLocationDisplay() + "..."
                            : errorLabel);
            connectivityValue.setForeground(
                    snap.status() == DecodeBoxSdkController.Status.ERROR
                            ? t.error()
                            : t.faintText());
            activeLocationField.setText("-");
            activeVersionValue.setText("-");
            activeRuntimeValue.setText("-");
            activeChecksumField.setText("-");
        }
    }

    public void refreshTheme() {
        DecodeBoxTheme t = resolvePreviewTheme();
        setBackground(t.surface());

        if (tabbedPane != null) {
            tabbedPane.setBackground(t.bg());
            tabbedPane.setForeground(t.text());
            for (JScrollPane sp : tabScrollPanes) {
                sp.setBackground(t.bg());
                sp.setBorder(BorderFactory.createEmptyBorder());
                if (sp.getViewport() != null) {
                    sp.getViewport().setBackground(t.bg());
                    if (sp.getViewport().getView() instanceof JComponent viewComp) {
                        viewComp.setOpaque(true);
                        viewComp.setBackground(t.bg());
                        applyThemeRecursively(viewComp, t);
                    }
                }
            }
        }

        if (infoCard != null && infoCardHeaderLabel != null) {
            infoCard.setOpaque(true);
            infoCard.setBackground(t.surface());
            infoCard.setBorder(
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(t.border(), 1),
                            BorderFactory.createEmptyBorder(8, 10, 8, 10)));
            infoCardHeaderLabel.setForeground(t.accentText());
        }

        DecodeBoxUiStyle.configureButton(
                testButton,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(5, 11, 5, 11),
                this::resolvePreviewTheme);
        DecodeBoxUiStyle.configureButton(
                reloadButton,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(5, 11, 5, 11),
                this::resolvePreviewTheme);
        DecodeBoxUiStyle.configureButton(
                saveButton,
                DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOLID,
                new Insets(5, 14, 5, 14),
                this::resolvePreviewTheme);
        DecodeBoxUiStyle.configureButton(
                resetButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(5, 11, 5, 11),
                this::resolvePreviewTheme);

        if (controller != null) {
            applySnapshot(controller.getRuntimeSnapshot());
        }
        rebuildThemeSwatches();
        refreshFeedbackAppearance();
        repaint();
    }

    @Override
    public void updateUI() {
        super.updateUI();
        if (controller != null) {
            refreshTheme();
        }
    }

    // Accessors
    public JTabbedPane getTabbedPane() {
        return tabbedPane;
    }

    public JRadioButton getHostedRadio() {
        return hostedRadio;
    }

    public JRadioButton getSelfHostedRadio() {
        return selfHostedRadio;
    }

    public ZapTextField getHostedUrlField() {
        return hostedUrlField;
    }

    public ZapTextField getSelfHostedUrlField() {
        return selfHostedUrlField;
    }

    public ZapTextField getPinnedChecksumField() {
        return pinnedChecksumField;
    }

    public JButton getTestButton() {
        return testButton;
    }

    public JButton getReloadButton() {
        return reloadButton;
    }

    public JButton getSaveButton() {
        return saveButton;
    }

    public JButton getResetButton() {
        return resetButton;
    }

    public JTextArea getLocalHostingHintArea() {
        return localHostingHintArea;
    }

    public JLabel getActiveSourceValue() {
        return activeSourceValue;
    }

    public JLabel getConnectivityValue() {
        return connectivityValue;
    }

    public JTextField getConfiguredSourceField() {
        return configuredSourceField;
    }

    public JTextField getActiveLocationField() {
        return activeLocationField;
    }

    public JTextField getActiveChecksumField() {
        return activeChecksumField;
    }

    public JTextArea getFeedbackArea() {
        return feedbackArea;
    }

    public JComboBox<DecodeBoxThemeMode> getThemeModeCombo() {
        return themeModeCombo;
    }

    public JSpinner getFontSizeSpinner() {
        return fontSizeSpinner;
    }

    public JCheckBox getAutoBakeCheck() {
        return autoBakeCheck;
    }

    public JCheckBox getLiveDetectionCheck() {
        return liveDetectionCheck;
    }

    public JCheckBox getShowLineNumbersCheck() {
        return showLineNumbersCheck;
    }

    private DecodeBoxTheme resolvePreviewTheme() {
        DecodeBoxThemeMode sel =
                themeModeCombo != null
                        ? (DecodeBoxThemeMode) themeModeCombo.getSelectedItem()
                        : controller.getUiPreferences().themeMode();
        return DecodeBoxTheme.resolve(sel);
    }

    private void applyThemeRecursively(Container root, DecodeBoxTheme t) {
        if (root == infoCard) {
            infoCard.setOpaque(true);
            infoCard.setBackground(t.surface());
            infoCard.setBorder(
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(t.border(), 1),
                            BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        } else if (root instanceof JComponent jc
                && Boolean.TRUE.equals(jc.getClientProperty(SECTION_CARD_PROP))) {
            jc.setOpaque(true);
            jc.setBackground(t.surface());
            jc.setBorder(
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(t.border(), 1),
                            BorderFactory.createEmptyBorder(10, 12, 10, 12)));
        }

        for (Component comp : root.getComponents()) {
            if (comp == infoCardHeaderLabel) {
                infoCardHeaderLabel.setForeground(t.accentText());
            } else if (comp == activeSourceValue || comp == connectivityValue) {
                // Status colors managed dynamically by applySnapshot
            } else if (comp instanceof JCheckBox cb) {
                DecodeBoxUiStyle.styleCheckBox(cb, this::resolvePreviewTheme);
            } else if (comp instanceof JRadioButton rb) {
                DecodeBoxUiStyle.styleRadioButton(rb, this::resolvePreviewTheme);
            } else if (comp instanceof JComboBox<?> combo) {
                DecodeBoxUiStyle.styleComboBox(combo, this::resolvePreviewTheme);
            } else if (comp instanceof JSpinner spinner) {
                DecodeBoxUiStyle.styleSpinner(spinner, this::resolvePreviewTheme);
            } else if (comp instanceof JButton btn) {
                DecodeBoxUiStyle.configureButton(
                        btn,
                        DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                        new Insets(4, 10, 4, 10),
                        this::resolvePreviewTheme);
            } else if (comp instanceof JTextField tf
                    && Boolean.TRUE.equals(tf.getClientProperty(READONLY_FIELD_PROP))) {
                DecodeBoxUiStyle.styleReadOnlyField(tf, t);
            } else if (comp instanceof JTextComponent textComp) {
                if (textComp instanceof JTextArea ta && !ta.isEditable()) {
                    boolean muted = Boolean.TRUE.equals(ta.getClientProperty(MUTED_TEXT_PROP));
                    ta.setForeground(muted ? t.faintText() : t.mutedText());
                } else {
                    DecodeBoxUiStyle.styleTextInput(
                            textComp, new Insets(5, 8, 5, 8), this::resolvePreviewTheme);
                }
            } else if (comp instanceof JLabel lbl) {
                boolean muted = Boolean.TRUE.equals(lbl.getClientProperty(MUTED_TEXT_PROP));
                lbl.setForeground(muted ? t.faintText() : t.text());
            } else if (comp instanceof Container child && comp != themeSwatchBar) {
                if (child instanceof JPanel jp
                        && jp.isOpaque()
                        && !Boolean.TRUE.equals(jp.getClientProperty(SECTION_CARD_PROP))
                        && jp != infoCard
                        && jp != feedbackBanner) {
                    jp.setBackground(t.bg());
                }
                applyThemeRecursively(child, t);
            }
        }
    }

    private void refreshFeedbackAppearance() {
        if (feedbackBanner == null || feedbackArea == null) {
            return;
        }
        DecodeBoxTheme t = resolvePreviewTheme();
        switch (feedbackState) {
            case SUCCESS -> {
                feedbackBanner.setBackground(t.successWash());
                feedbackBanner.setBorder(
                        BorderFactory.createCompoundBorder(
                                BorderFactory.createLineBorder(t.success(), 1),
                                BorderFactory.createEmptyBorder(5, 8, 5, 8)));
                feedbackIconLabel.setIcon(DecodeBoxIcons.checkCircle(13, () -> t.success()));
                feedbackIconLabel.setVisible(true);
                feedbackArea.setForeground(t.success());
            }
            case ERROR -> {
                feedbackBanner.setBackground(t.errorWash());
                feedbackBanner.setBorder(
                        BorderFactory.createCompoundBorder(
                                BorderFactory.createLineBorder(t.error(), 1),
                                BorderFactory.createEmptyBorder(5, 8, 5, 8)));
                feedbackIconLabel.setIcon(DecodeBoxIcons.alertCircle(13, () -> t.error()));
                feedbackIconLabel.setVisible(true);
                feedbackArea.setForeground(t.error());
            }
            case BUSY -> {
                feedbackBanner.setBackground(t.accentWash());
                feedbackBanner.setBorder(
                        BorderFactory.createCompoundBorder(
                                BorderFactory.createLineBorder(t.accentLine(), 1),
                                BorderFactory.createEmptyBorder(5, 8, 5, 8)));
                feedbackIconLabel.setIcon(DecodeBoxIcons.refresh(13, () -> t.accentText()));
                feedbackIconLabel.setVisible(true);
                feedbackArea.setForeground(t.mutedText());
            }
            case NEUTRAL -> {
                feedbackBanner.setBackground(t.secondarySurface());
                feedbackBanner.setBorder(
                        BorderFactory.createCompoundBorder(
                                BorderFactory.createLineBorder(t.border(), 1),
                                BorderFactory.createEmptyBorder(5, 8, 5, 8)));
                feedbackIconLabel.setIcon(null);
                feedbackIconLabel.setVisible(false);
                feedbackArea.setForeground(t.faintText());
            }
        }
    }

    private static String describeLiveStatus(SdkMetadata m) {
        if (m.getSourceKind() == ActiveSdkSourceKind.BUNDLED) {
            return DecodeBoxMessages.get("decodebox.settings.info.bundled");
        }
        if (m.isLoadedFromCache()) {
            return "HTTP 304 Not Modified — Served Verified Cache (" + m.getIntegrityMethod() + ")";
        }
        return "Live Server Connection (HTTP 200 · " + m.getIntegrityMethod() + ")";
    }

    private SdkApprovalHandler createApprovalCollector() {
        SdkApprovalHandler uiHandler = new SwingSdkApprovalHandler(this);
        return request -> {
            boolean approved = uiHandler.requestApproval(request);
            if (approved) {
                draftApprovals.put(request.approvalKey(), request.actualSha256());
            }
            return approved;
        };
    }

    private JPanel buildGeneralTab() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setOpaque(false);
        p.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));

        JPanel behaviorCard = createSectionCard();
        int row = 0;
        addFullRow(behaviorCard, row++, autoBakeCheck);
        addFullRow(behaviorCard, row++, liveDetectionCheck);
        addIndentedLabeledField(
                behaviorCard,
                row++,
                DecodeBoxMessages.get("decodebox.settings.general.decodeDepth"),
                defaultDepthSpinner);
        addFullRow(behaviorCard, row, generalIntroArea);

        addFullRow(p, 0, behaviorCard);
        addVerticalFiller(p, 1);
        return p;
    }

    private JPanel buildSdkSourceTab() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setOpaque(false);
        p.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));

        // 1. Source Modes Card
        JPanel sourceCard = createSectionCard();
        int row = 0;
        addFullRow(sourceCard, row++, bundledRadio);
        addFullRow(sourceCard, row++, hostedRadio);
        addIndentedLabeledField(
                sourceCard,
                row++,
                DecodeBoxMessages.get("decodebox.settings.url.label"),
                hostedUrlField);
        addIndentedComponent(sourceCard, row++, localHostingHintArea);

        addFullRow(sourceCard, row++, selfHostedRadio);
        addIndentedLabeledField(
                sourceCard,
                row++,
                DecodeBoxMessages.get("decodebox.settings.url.label"),
                selfHostedUrlField);
        addIndentedComponent(sourceCard, row, selfHostedExamplesArea);

        // 2. Status & Provenance Card
        int ir = 0;
        GridBagConstraints hdrGbc = new GridBagConstraints();
        hdrGbc.gridx = 0;
        hdrGbc.gridy = ir++;
        hdrGbc.gridwidth = 2;
        hdrGbc.anchor = GridBagConstraints.WEST;
        hdrGbc.insets = new Insets(0, 4, 6, 4);
        infoCard.add(infoCardHeaderLabel, hdrGbc);

        addInfoRow(infoCard, ir++, "decodebox.settings.info.configured", configuredSourceField);
        addInfoRow(infoCard, ir++, "decodebox.settings.info.active", activeSourceValue);
        addInfoRow(infoCard, ir++, "decodebox.settings.info.connectivity", connectivityValue);
        addInfoRow(infoCard, ir++, "decodebox.settings.info.location", activeLocationField);
        addInfoRow(infoCard, ir++, "decodebox.settings.info.versionSummary", activeVersionValue);
        addInfoRow(infoCard, ir++, "decodebox.settings.info.runtime", activeRuntimeValue);
        addInfoRow(infoCard, ir, "decodebox.settings.info.checksum", activeChecksumField);

        addFullRow(p, 0, sourceCard);
        addFullRow(p, 1, infoCard);
        addVerticalFiller(p, 2);
        return p;
    }

    private JPanel buildAppearanceTab() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setOpaque(false);
        p.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));

        JPanel appearanceCard = createSectionCard();
        int row = 0;
        addIndentedLabeledField(
                appearanceCard,
                row++,
                DecodeBoxMessages.get("decodebox.settings.appearance.theme"),
                themeModeCombo);
        addFullRow(appearanceCard, row++, themeSwatchBar);
        addFullRow(appearanceCard, row, appearanceNoteArea);

        addFullRow(p, 0, appearanceCard);
        addVerticalFiller(p, 1);
        return p;
    }

    private JPanel buildEditorTab() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setOpaque(false);
        p.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));

        JPanel editorCard = createSectionCard();
        int row = 0;
        addIndentedLabeledField(
                editorCard,
                row++,
                DecodeBoxMessages.get("decodebox.settings.editor.fontSize"),
                fontSizeSpinner);
        addFullRow(editorCard, row++, showLineNumbersCheck);
        addFullRow(editorCard, row++, inputWrapCheck);
        addFullRow(editorCard, row++, outputWrapCheck);
        addFullRow(editorCard, row, fontInfoArea);

        addFullRow(p, 0, editorCard);
        addVerticalFiller(p, 1);
        return p;
    }

    private JPanel buildAdvancedTab() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setOpaque(false);
        p.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));

        JPanel advCard = createSectionCard();
        int row = 0;
        addIndentedLabeledField(
                advCard,
                row++,
                DecodeBoxMessages.get("decodebox.settings.pin.label"),
                pinnedChecksumField);

        JPanel approvalsRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        approvalsRow.setOpaque(false);
        approvalsRow.add(approvedCountLabel);
        approvalsRow.add(clearApprovalsButton);
        addFullRow(advCard, row++, approvalsRow);
        addFullRow(advCard, row, securityNoteArea);

        addFullRow(p, 0, advCard);
        addVerticalFiller(p, 1);
        return p;
    }

    private void rebuildThemeSwatches() {
        if (themeSwatchBar == null) {
            return;
        }
        DecodeBoxTheme t = resolvePreviewTheme();
        themeSwatchBar.removeAll();
        themeSwatchBar.setOpaque(true);
        themeSwatchBar.setBackground(t.bg());
        themeSwatchBar.setBorder(BorderFactory.createLineBorder(t.border(), 1));

        addSwatch(themeSwatchBar, "Background", t.bg(), t.text());
        addSwatch(themeSwatchBar, "Surface", t.surface(), t.text());
        addSwatch(themeSwatchBar, "Accent", t.accent(), t.statusFg());
        addSwatch(themeSwatchBar, "Success", t.success(), t.bg());
        addSwatch(themeSwatchBar, "Warning", t.warning(), t.bg());
        addSwatch(themeSwatchBar, "Error", t.error(), t.statusFg());
        themeSwatchBar.revalidate();
        themeSwatchBar.repaint();
    }

    private static void addSwatch(JPanel parent, String name, Color bg, Color fg) {
        JLabel chip = new JLabel(name);
        chip.setOpaque(true);
        chip.setBackground(bg);
        chip.setForeground(fg);
        chip.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10.5f));
        chip.setBorder(BorderFactory.createEmptyBorder(3, 8, 3, 8));
        parent.add(chip);
    }

    private JScrollPane wrapTab(JPanel content) {
        JPanel viewportTracked = new ViewportTrackingPanel(content);
        JScrollPane sp =
                new JScrollPane(
                        viewportTracked,
                        JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                        JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        sp.setBorder(BorderFactory.createEmptyBorder());
        sp.getVerticalScrollBar().setUnitIncrement(14);
        DecodeBoxScrollBarUI.apply(sp, this::resolvePreviewTheme);
        return sp;
    }

    /** Constrains tab form panels to the viewport width so wrapped text never overflows. */
    private static final class ViewportTrackingPanel extends JPanel implements Scrollable {

        private static final long serialVersionUID = 1L;

        ViewportTrackingPanel(JPanel inner) {
            super(new BorderLayout());
            setOpaque(true);
            add(inner, BorderLayout.CENTER);
        }

        @Override
        public Dimension getPreferredScrollableViewportSize() {
            return getPreferredSize();
        }

        @Override
        public int getScrollableUnitIncrement(
                Rectangle visibleRect, int orientation, int direction) {
            return 16;
        }

        @Override
        public int getScrollableBlockIncrement(
                Rectangle visibleRect, int orientation, int direction) {
            return Math.max(visibleRect.height - 16, 32);
        }

        @Override
        public boolean getScrollableTracksViewportWidth() {
            return true;
        }

        @Override
        public boolean getScrollableTracksViewportHeight() {
            return false;
        }
    }

    private void installListeners() {
        bundledRadio.addActionListener(e -> updateEnabledStates());
        hostedRadio.addActionListener(e -> updateEnabledStates());
        selfHostedRadio.addActionListener(e -> updateEnabledStates());
        testButton.addActionListener(e -> runTestConnection());
        reloadButton.addActionListener(e -> runReload());
        saveButton.addActionListener(e -> saveDraftToParam(true));
        resetButton.addActionListener(e -> resetToDefaults());

        clearApprovalsButton.addActionListener(
                e -> {
                    draftApprovals.clear();
                    approvedCountLabel.setText(
                            DecodeBoxMessages.get("decodebox.settings.advanced.approvedCount", 0));
                    clearApprovalsButton.setEnabled(false);
                    showFeedback(
                            DecodeBoxMessages.get("decodebox.settings.advanced.cleared"), false);
                });

        themeModeCombo.addActionListener(
                e -> {
                    if (suppressUiSync) {
                        return;
                    }
                    // Apply appearance mode immediately without restarting ZAP or reloading SDK.
                    controller.updateUiPreferences(buildDraftPreferences(), true);
                    refreshTheme();
                });

        fontSizeSpinner.addChangeListener(
                e -> {
                    if (!suppressUiSync) {
                        controller.updateUiPreferences(buildDraftPreferences(), true);
                    }
                });
        showLineNumbersCheck.addActionListener(
                e -> {
                    if (!suppressUiSync) {
                        controller.updateUiPreferences(buildDraftPreferences(), true);
                    }
                });
        inputWrapCheck.addActionListener(
                e -> {
                    if (!suppressUiSync) {
                        controller.updateUiPreferences(buildDraftPreferences(), true);
                    }
                });
        outputWrapCheck.addActionListener(
                e -> {
                    if (!suppressUiSync) {
                        controller.updateUiPreferences(buildDraftPreferences(), true);
                    }
                });
        autoBakeCheck.addActionListener(
                e -> {
                    if (!suppressUiSync) {
                        controller.updateUiPreferences(buildDraftPreferences(), true);
                    }
                });
        liveDetectionCheck.addActionListener(
                e -> {
                    if (!suppressUiSync) {
                        controller.updateUiPreferences(buildDraftPreferences(), true);
                    }
                });
    }

    private void updateEnabledStates() {
        boolean isHosted = hostedRadio.isSelected();
        boolean isSelf = selfHostedRadio.isSelected();

        hostedUrlField.setEnabled(isHosted && !asyncBusy);
        selfHostedUrlField.setEnabled(isSelf && !asyncBusy);
        pinnedChecksumField.setEnabled((isHosted || isSelf) && !asyncBusy);

        bundledRadio.setEnabled(!asyncBusy);
        hostedRadio.setEnabled(!asyncBusy);
        selfHostedRadio.setEnabled(!asyncBusy);
        testButton.setEnabled(!asyncBusy);
        reloadButton.setEnabled(!asyncBusy);
        saveButton.setEnabled(!asyncBusy);
        resetButton.setEnabled(!asyncBusy);

        DecodeBoxUiStyle.applyTextInputTheme(hostedUrlField);
        DecodeBoxUiStyle.applyTextInputTheme(selfHostedUrlField);
        DecodeBoxUiStyle.applyTextInputTheme(pinnedChecksumField);
    }

    private void setAsyncBusy(boolean busy, String statusMsg) {
        this.asyncBusy = busy;
        updateEnabledStates();
        if (statusMsg != null) {
            this.feedbackState = FeedbackState.BUSY;
            feedbackArea.setText(statusMsg);
            refreshFeedbackAppearance();
        }
    }

    private void showFeedback(String msg, boolean error) {
        this.feedbackState = error ? FeedbackState.ERROR : FeedbackState.SUCCESS;
        feedbackArea.setText(msg);
        refreshFeedbackAppearance();
    }

    private static JPanel createSectionCard() {
        JPanel card = new JPanel(new GridBagLayout());
        card.setOpaque(true);
        card.putClientProperty(SECTION_CARD_PROP, Boolean.TRUE);
        return card;
    }

    private static void markMuted(JComponent comp) {
        comp.putClientProperty(MUTED_TEXT_PROP, Boolean.TRUE);
    }

    private static JTextField createReadOnlyField(String initial) {
        JTextField f = new JTextField(initial, 24);
        f.setEditable(false);
        f.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
        f.setBorder(null);
        f.setOpaque(false);
        f.putClientProperty(READONLY_FIELD_PROP, Boolean.TRUE);
        return f;
    }

    private static JTextArea createWrappedArea(String initial) {
        JTextArea area = new JTextArea(initial == null ? "" : initial);
        area.setEditable(false);
        area.setOpaque(false);
        area.setColumns(34);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        area.setBorder(null);
        return area;
    }

    private static void addFullRow(JPanel panel, int row, JComponent comp) {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.WEST;
        gbc.insets = new Insets(4, 4, 4, 4);
        panel.add(comp, gbc);
    }

    private static void addIndentedComponent(JPanel panel, int row, JComponent comp) {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.WEST;
        gbc.insets = new Insets(2, 24, 4, 4);
        panel.add(comp, gbc);
    }

    private static void addIndentedLabeledField(
            JPanel panel, int row, String label, JComponent field) {
        JPanel wrapper = new JPanel(new BorderLayout(8, 0));
        wrapper.setOpaque(false);
        JLabel lbl = new JLabel(label);
        lbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        wrapper.add(lbl, BorderLayout.WEST);
        wrapper.add(field, BorderLayout.CENTER);
        addIndentedComponent(panel, row, wrapper);
    }

    private static void addInfoRow(JPanel panel, int row, String labelKey, JComponent valueComp) {
        GridBagConstraints lg = new GridBagConstraints();
        lg.gridx = 0;
        lg.gridy = row;
        lg.anchor = GridBagConstraints.WEST;
        lg.insets = new Insets(3, 4, 3, 10);
        JLabel lbl = new JLabel(DecodeBoxMessages.get(labelKey));
        lbl.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        markMuted(lbl);
        panel.add(lbl, lg);

        GridBagConstraints vg = new GridBagConstraints();
        vg.gridx = 1;
        vg.gridy = row;
        vg.weightx = 1.0;
        vg.fill = GridBagConstraints.HORIZONTAL;
        vg.anchor = GridBagConstraints.WEST;
        vg.insets = new Insets(3, 0, 3, 4);
        panel.add(valueComp, vg);
    }

    private static void addVerticalFiller(JPanel panel, int row) {
        GridBagConstraints filler = new GridBagConstraints();
        filler.gridx = 0;
        filler.gridy = row;
        filler.weighty = 1.0;
        JPanel sp = new JPanel();
        sp.setOpaque(false);
        panel.add(sp, filler);
    }

    private static String abbreviate(String s, int max) {
        if (s == null || s.length() <= max) {
            return s == null ? "" : s;
        }
        return s.substring(0, Math.max(0, max - 1)) + "\u2026";
    }

    private static Throwable unwrap(Throwable t) {
        Throwable cur = t;
        while (cur instanceof CompletionException && cur.getCause() != null) {
            cur = cur.getCause();
        }
        return cur;
    }
}
