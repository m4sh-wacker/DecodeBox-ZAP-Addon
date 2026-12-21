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
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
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
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.sdk.DecodeBoxUiPreferences;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxScrollBarUI;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;

/**
 * Tabbed, overflow-free DecodeBox Settings component shared between {@link DecodeBoxOptionsPanel}
 * ({@code Tools > Options > DecodeBox}) and {@link DecodeBoxSettingsDialog}.
 */
public class DecodeBoxSettingsPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final String SECTION_CARD_PROP = "decodebox.sectionCard";
    private static final String MUTED_TEXT_PROP = "decodebox.mutedText";
    private static final String READONLY_FIELD_PROP = "decodebox.readOnlyField";

    private enum FeedbackState {
        NEUTRAL,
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

    private final JPanel infoCard;
    private final JLabel infoCardHeaderLabel;
    private final JLabel sdkStatusValue;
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

    // Action bar & styled feedback banner
    private final JButton saveButton;
    private final JButton resetButton;
    private final JPanel feedbackBanner;
    private final JLabel feedbackIconLabel;
    private final JTextArea feedbackArea;

    private FeedbackState feedbackState = FeedbackState.NEUTRAL;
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

        // 2. Bundled SDK status
        infoCard = new JPanel(new GridBagLayout());
        infoCard.putClientProperty(SECTION_CARD_PROP, Boolean.TRUE);
        infoCardHeaderLabel = new JLabel(DecodeBoxMessages.get("decodebox.settings.info.title"));
        infoCardHeaderLabel.setFont(DecodeBoxTypography.brandFont(Font.BOLD, 12f));

        sdkStatusValue = new JLabel("-");
        sdkStatusValue.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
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

        JScrollPane generalSp = wrapTab(buildGeneralTab());
        JScrollPane sdkSp = wrapTab(buildSdkTab());
        JScrollPane appearanceSp = wrapTab(buildAppearanceTab());
        JScrollPane editorSp = wrapTab(buildEditorTab());
        this.tabScrollPanes = List.of(generalSp, sdkSp, appearanceSp, editorSp);

        tabbedPane = new JTabbedPane();
        tabbedPane.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        tabbedPane.addTab(DecodeBoxMessages.get("decodebox.settings.tab.general"), generalSp);
        tabbedPane.addTab(DecodeBoxMessages.get("decodebox.settings.tab.sdk"), sdkSp);
        tabbedPane.addTab(DecodeBoxMessages.get("decodebox.settings.tab.appearance"), appearanceSp);
        tabbedPane.addTab(DecodeBoxMessages.get("decodebox.settings.tab.editor"), editorSp);
        DecodeBoxUiStyle.installTabbedPaneUI(tabbedPane, this::resolvePreviewTheme);

        // Action footer + clean feedback banner
        saveButton = new JButton(DecodeBoxMessages.get("decodebox.settings.action.save"));
        saveButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        resetButton = new JButton(DecodeBoxMessages.get("decodebox.settings.action.reset"));
        resetButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));

        JPanel buttonsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        buttonsPanel.setOpaque(false);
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

    public void selectSdkTab() {
        tabbedPane.setSelectedIndex(1);
    }

    public void refreshFromController() {
        applyPreferencesSnapshot(controller.getUiPreferences());
        applySnapshot(controller.getRuntimeSnapshot());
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

    private void saveDraftToParam() {
        boolean saved = controller.updateUiPreferences(buildDraftPreferences(), true);
        showFeedback(
                DecodeBoxMessages.get(
                        saved
                                ? "decodebox.settings.status.saved"
                                : "decodebox.settings.status.saveFailed"),
                !saved);
    }

    public void resetToDefaults() {
        applyPreferencesSnapshot(DecodeBoxUiPreferences.defaults());
        showFeedback(DecodeBoxMessages.get("decodebox.settings.status.resetPending"), false);
    }

    public void applySnapshot(DecodeBoxSdkController.RuntimeSnapshot snap) {
        if (snap == null) {
            return;
        }
        DecodeBoxTheme t = resolvePreviewTheme();
        sdkStatusValue.setToolTipText(snap.errorMessage());
        if (snap.hasActiveSdk()) {
            SdkMetadata m = snap.activeMetadata();
            sdkStatusValue.setText(DecodeBoxMessages.get("decodebox.status.ready"));
            sdkStatusValue.setForeground(t.success());
            activeVersionValue.setText(
                    DecodeBoxMessages.get(
                            "decodebox.settings.info.versions",
                            m.getApiVersion(),
                            m.getEngineVersion(),
                            m.getOperationCount()));
            activeRuntimeValue.setText(m.getRuntimeName());
            activeChecksumField.setText(m.getSha256());
            activeChecksumField.setCaretPosition(0);
        } else {
            boolean error = snap.status() == DecodeBoxSdkController.Status.ERROR;
            sdkStatusValue.setText(
                    switch (snap.status()) {
                        case ERROR -> DecodeBoxSdkException.describeCategory(snap.errorCode());
                        case LOADING -> DecodeBoxMessages.get("decodebox.status.initializing");
                        default -> DecodeBoxMessages.get("decodebox.header.sdk.source.none");
                    });
            sdkStatusValue.setForeground(error ? t.error() : t.warning());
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

    public JButton getSaveButton() {
        return saveButton;
    }

    public JButton getResetButton() {
        return resetButton;
    }

    public JLabel getSdkStatusValue() {
        return sdkStatusValue;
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
            } else if (comp == sdkStatusValue) {
                // Status colors managed dynamically by applySnapshot
            } else if (comp instanceof JCheckBox cb) {
                DecodeBoxUiStyle.styleCheckBox(cb, this::resolvePreviewTheme);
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

    private JPanel buildSdkTab() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setOpaque(false);
        p.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));

        int ir = 0;
        GridBagConstraints hdrGbc = new GridBagConstraints();
        hdrGbc.gridx = 0;
        hdrGbc.gridy = ir++;
        hdrGbc.gridwidth = 2;
        hdrGbc.anchor = GridBagConstraints.WEST;
        hdrGbc.insets = new Insets(0, 4, 6, 4);
        infoCard.add(infoCardHeaderLabel, hdrGbc);

        addInfoRow(infoCard, ir++, "decodebox.settings.info.status", sdkStatusValue);
        addInfoRow(infoCard, ir++, "decodebox.settings.info.versionSummary", activeVersionValue);
        addInfoRow(infoCard, ir++, "decodebox.settings.info.runtime", activeRuntimeValue);
        addInfoRow(infoCard, ir, "decodebox.settings.info.checksum", activeChecksumField);

        addFullRow(p, 0, infoCard);
        JTextArea note = createWrappedArea(DecodeBoxMessages.get("decodebox.settings.sdk.note"));
        markMuted(note);
        addFullRow(p, 1, note);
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

    private void rebuildThemeSwatches() {
        if (themeSwatchBar == null) {
            return;
        }
        DecodeBoxTheme t = resolvePreviewTheme();
        themeSwatchBar.removeAll();
        themeSwatchBar.setOpaque(true);
        themeSwatchBar.setBackground(t.bg());
        themeSwatchBar.setBorder(BorderFactory.createLineBorder(t.border(), 1));

        addSwatch(
                themeSwatchBar,
                DecodeBoxMessages.get("decodebox.settings.swatch.background"),
                t.bg(),
                t.text());
        addSwatch(
                themeSwatchBar,
                DecodeBoxMessages.get("decodebox.settings.swatch.surface"),
                t.surface(),
                t.text());
        addSwatch(
                themeSwatchBar,
                DecodeBoxMessages.get("decodebox.settings.swatch.accent"),
                t.accent(),
                t.statusFg());
        addSwatch(
                themeSwatchBar,
                DecodeBoxMessages.get("decodebox.settings.swatch.success"),
                t.success(),
                t.bg());
        addSwatch(
                themeSwatchBar,
                DecodeBoxMessages.get("decodebox.settings.swatch.warning"),
                t.warning(),
                t.bg());
        addSwatch(
                themeSwatchBar,
                DecodeBoxMessages.get("decodebox.status.error"),
                t.error(),
                t.statusFg());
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
        saveButton.addActionListener(e -> saveDraftToParam());
        resetButton.addActionListener(e -> resetToDefaults());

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
}
