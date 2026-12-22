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
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingConstants;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.CtfFlagInfo;
import org.owasp.decodebox.zap.model.CtfHintInfo;
import org.owasp.decodebox.zap.model.CtfReportInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxScrollBarUI;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;
import org.zaproxy.zap.utils.ZapTextField;

/**
 * Full-pane Search / Hints view recreating OWASP DecodeBox's {@code CtfView}, backed strictly by
 * {@code DecodeBox.hints()} from the active SDK.
 */
public class SearchHintsPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private final JPanel headerPanel;
    private final JLabel titleLabel;
    private final JLabel subtitleLabel;
    private final JLabel formatLabel;
    private final ZapTextField formatField;
    private final JButton runButton;
    private final JButton backButton;
    private final JPanel resultsPanel;
    private final JScrollPane scrollPane;

    private transient Supplier<DecodeBoxTheme> themeSupplier = ThemeSupport::activeTheme;
    private transient CtfReportInfo currentReport;
    private transient String errorMessage;
    private boolean searching;
    private boolean hasInput;

    private transient Runnable onSearchRequested;
    private transient Runnable onBackToWorkspace;
    private transient Consumer<List<RecipeStepInfo>> onApplyHintSteps;

    @SuppressWarnings("this-escape")
    public SearchHintsPanel() {
        super(new BorderLayout(0, 0));
        setOpaque(true);

        titleLabel = new JLabel(DecodeBoxMessages.get("decodebox.search.title"));
        titleLabel.setFont(DecodeBoxTypography.brandFont(Font.BOLD, 14f));
        subtitleLabel = new JLabel(DecodeBoxMessages.get("decodebox.search.subtitle"));
        subtitleLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));

        JPanel titleCol = new JPanel();
        titleCol.setOpaque(false);
        titleCol.setLayout(new BoxLayout(titleCol, BoxLayout.Y_AXIS));
        titleCol.add(titleLabel);
        titleCol.add(Box.createVerticalStrut(2));
        titleCol.add(subtitleLabel);

        formatLabel = new JLabel(DecodeBoxMessages.get("decodebox.search.formatLabel"));
        formatLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        formatField = new ZapTextField();
        formatField.setColumns(22);
        formatField.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
        formatField.setPrompt(DecodeBoxMessages.get("decodebox.search.formatHint"));
        formatField.addActionListener(
                e -> {
                    if (onSearchRequested != null) {
                        onSearchRequested.run();
                    }
                });

        runButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.search.run"),
                        DecodeBoxIcons.sparkles(12, () -> themeSupplier.get().primaryFg()));
        runButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        runButton.addActionListener(
                e -> {
                    if (onSearchRequested != null) {
                        onSearchRequested.run();
                    }
                });

        backButton = new JButton(DecodeBoxMessages.get("decodebox.search.back"));
        backButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        backButton.setVisible(false);
        backButton.addActionListener(
                e -> {
                    if (onBackToWorkspace != null) {
                        onBackToWorkspace.run();
                    }
                });

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        controls.setOpaque(false);
        controls.add(formatLabel);
        controls.add(formatField);
        controls.add(runButton);

        headerPanel = new JPanel(new BorderLayout(10, 4));
        headerPanel.setOpaque(true);
        headerPanel.add(titleCol, BorderLayout.WEST);
        headerPanel.add(controls, BorderLayout.EAST);

        resultsPanel = new JPanel();
        resultsPanel.setLayout(new BoxLayout(resultsPanel, BoxLayout.Y_AXIS));
        resultsPanel.setOpaque(true);
        resultsPanel.setBorder(BorderFactory.createEmptyBorder(8, 10, 10, 10));

        scrollPane =
                new JScrollPane(
                        resultsPanel,
                        JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                        JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        scrollPane.setBorder(BorderFactory.createEmptyBorder());
        DecodeBoxScrollBarUI.apply(scrollPane, () -> themeSupplier.get());

        add(headerPanel, BorderLayout.NORTH);
        add(scrollPane, BorderLayout.CENTER);
        refreshTheme();
    }

    public void setThemeSupplier(Supplier<DecodeBoxTheme> themeSupplier) {
        if (themeSupplier != null) {
            this.themeSupplier = themeSupplier;
            refreshTheme();
        }
    }

    public String getFormatPrefix() {
        return formatField.getText() == null ? "" : formatField.getText().trim();
    }

    public JButton getRunButton() {
        return runButton;
    }

    public CtfReportInfo getCurrentReport() {
        return currentReport;
    }

    public void setOnSearchRequested(Runnable onSearchRequested) {
        this.onSearchRequested = onSearchRequested;
    }

    public void setOnBackToWorkspace(Runnable onBackToWorkspace) {
        this.onBackToWorkspace = onBackToWorkspace;
    }

    public void setOnApplyHintSteps(Consumer<List<RecipeStepInfo>> onApplyHintSteps) {
        this.onApplyHintSteps = onApplyHintSteps;
    }

    public void showEmpty() {
        this.hasInput = false;
        this.searching = false;
        this.errorMessage = null;
        this.currentReport = null;
        rebuildResults();
    }

    public void showWorking() {
        this.hasInput = true;
        this.searching = true;
        this.errorMessage = null;
        rebuildResults();
    }

    public void showError(String error) {
        this.hasInput = true;
        this.searching = false;
        this.errorMessage = error;
        this.currentReport = null;
        rebuildResults();
    }

    public void showReport(CtfReportInfo report) {
        this.hasInput = true;
        this.searching = false;
        this.errorMessage = null;
        this.currentReport = report;
        rebuildResults();
    }

    public void refreshTheme() {
        DecodeBoxTheme t = themeSupplier.get();
        setBackground(t.bg());
        headerPanel.setBackground(t.surface());
        headerPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(6, 10, 6, 10)));
        titleLabel.setForeground(t.text());
        subtitleLabel.setForeground(t.faintText());
        formatLabel.setForeground(t.mutedText());
        DecodeBoxUiStyle.styleTextInput(formatField, new Insets(4, 7, 4, 7), themeSupplier);
        DecodeBoxUiStyle.configureButton(
                runButton,
                DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOLID,
                new Insets(5, 11, 5, 11),
                themeSupplier);
        DecodeBoxUiStyle.configureButton(
                backButton,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(5, 10, 5, 10),
                themeSupplier);
        scrollPane.setBackground(t.bg());
        if (scrollPane.getViewport() != null) {
            scrollPane.getViewport().setBackground(t.bg());
        }
        rebuildResults();
    }

    private void rebuildResults() {
        DecodeBoxTheme t = themeSupplier.get();
        resultsPanel.removeAll();
        resultsPanel.setBackground(t.bg());

        if (!hasInput) {
            resultsPanel.add(
                    createNoticePanel(
                            DecodeBoxMessages.get("decodebox.search.empty"), t.faintText(), t));
        } else if (searching) {
            resultsPanel.add(
                    createNoticePanel(
                            DecodeBoxMessages.get("decodebox.search.working"), t.accentText(), t));
        } else if (errorMessage != null) {
            resultsPanel.add(createNoticePanel(errorMessage, t.error(), t));
        } else if (currentReport != null) {
            JLabel flagsHdr =
                    new JLabel(
                            DecodeBoxMessages.get(
                                    "decodebox.search.flags", currentReport.flags().size()));
            flagsHdr.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
            flagsHdr.setForeground(t.text());
            flagsHdr.setAlignmentX(Component.LEFT_ALIGNMENT);
            resultsPanel.add(flagsHdr);
            resultsPanel.add(Box.createVerticalStrut(6));

            if (currentReport.flags().isEmpty()) {
                resultsPanel.add(
                        createNoticePanel(
                                DecodeBoxMessages.get("decodebox.search.noFlags"),
                                t.faintText(),
                                t));
            } else {
                for (CtfFlagInfo f : currentReport.flags()) {
                    resultsPanel.add(createFlagCard(f, t));
                    resultsPanel.add(Box.createVerticalStrut(6));
                }
            }

            resultsPanel.add(Box.createVerticalStrut(12));
            JLabel hintsHdr =
                    new JLabel(
                            DecodeBoxMessages.get(
                                    "decodebox.search.hints", currentReport.hints().size()));
            hintsHdr.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
            hintsHdr.setForeground(t.text());
            hintsHdr.setAlignmentX(Component.LEFT_ALIGNMENT);
            resultsPanel.add(hintsHdr);
            resultsPanel.add(Box.createVerticalStrut(6));

            if (currentReport.hints().isEmpty()) {
                resultsPanel.add(
                        createNoticePanel(
                                DecodeBoxMessages.get("decodebox.search.noHints"),
                                t.faintText(),
                                t));
            } else {
                for (CtfHintInfo h : currentReport.hints()) {
                    resultsPanel.add(createHintCard(h, t));
                    resultsPanel.add(Box.createVerticalStrut(8));
                }
            }
        }

        resultsPanel.add(Box.createVerticalGlue());
        revalidate();
        repaint();
    }

    private JPanel createNoticePanel(String msg, Color fg, DecodeBoxTheme t) {
        JPanel box = new JPanel(new BorderLayout());
        box.setOpaque(true);
        box.setBackground(t.surface());
        box.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(t.border(), 1),
                        BorderFactory.createEmptyBorder(10, 12, 10, 12)));
        JTextArea area = new JTextArea(msg);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setEditable(false);
        area.setOpaque(false);
        area.setForeground(fg);
        area.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        box.add(area, BorderLayout.CENTER);
        box.setAlignmentX(Component.LEFT_ALIGNMENT);
        box.setMaximumSize(new Dimension(Integer.MAX_VALUE, 74));
        return box;
    }

    private JPanel createFlagCard(CtfFlagInfo flag, DecodeBoxTheme t) {
        JPanel card = new JPanel(new BorderLayout(8, 2));
        card.setOpaque(true);
        card.setBackground(t.surface());
        card.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 3, 1, 1, t.success()),
                        BorderFactory.createEmptyBorder(7, 10, 7, 10)));

        JLabel icon = new JLabel(DecodeBoxIcons.flag(13, t::success));
        JLabel textLbl = new JLabel(flag.text());
        textLbl.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 12f));
        textLbl.setForeground(t.text());

        JLabel loc =
                new JLabel(
                        DecodeBoxMessages.get("decodebox.search.depth", flag.depth())
                                + (flag.path().isEmpty() ? "" : " · " + flag.path()));
        loc.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10f));
        loc.setForeground(t.faintText());

        JPanel center = new JPanel();
        center.setOpaque(false);
        center.setLayout(new BoxLayout(center, BoxLayout.Y_AXIS));
        center.add(textLbl);
        center.add(loc);

        JButton copyBtn =
                new JButton(
                        DecodeBoxMessages.get("decodebox.search.copy"),
                        DecodeBoxIcons.copy(11, () -> t.mutedText()));
        copyBtn.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        DecodeBoxUiStyle.configureButton(
                copyBtn,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(3, 8, 3, 8),
                themeSupplier);
        copyBtn.addActionListener(
                e -> {
                    try {
                        Toolkit.getDefaultToolkit()
                                .getSystemClipboard()
                                .setContents(new StringSelection(flag.text()), null);
                    } catch (Exception ignored) {
                    }
                });

        card.add(icon, BorderLayout.WEST);
        card.add(center, BorderLayout.CENTER);
        card.add(copyBtn, BorderLayout.EAST);
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 52));
        return card;
    }

    private JPanel createHintCard(CtfHintInfo hint, DecodeBoxTheme t) {
        Color kindColor = kindColor(hint.kind(), t);
        JPanel card = new JPanel(new BorderLayout(8, 4));
        card.setOpaque(true);
        card.setBackground(t.surface());
        card.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(t.border(), 1),
                        BorderFactory.createCompoundBorder(
                                BorderFactory.createMatteBorder(0, 3, 0, 0, kindColor),
                                BorderFactory.createEmptyBorder(8, 10, 8, 10))));

        JPanel top = new JPanel(new BorderLayout(6, 0));
        top.setOpaque(false);

        JPanel leftHdr = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        leftHdr.setOpaque(false);
        JLabel kindBadge = new JLabel(hint.kind().toUpperCase(Locale.ROOT));
        kindBadge.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10f));
        kindBadge.setForeground(kindColor);

        JLabel title = new JLabel(hint.title());
        title.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12.5f));
        title.setForeground(t.text());

        int pct = (int) Math.round(hint.confidence() * 100);
        JLabel conf = new JLabel(pct + "%");
        conf.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 11f));
        conf.setForeground(t.confidenceColor(hint.confidence()));

        leftHdr.add(kindBadge);
        leftHdr.add(title);
        leftHdr.add(conf);
        top.add(leftHdr, BorderLayout.CENTER);

        if (hint.isActionable()) {
            JButton applyBtn =
                    new JButton(
                            DecodeBoxMessages.get("decodebox.search.apply"),
                            DecodeBoxIcons.play(10, () -> themeSupplier.get().primaryFg()));
            applyBtn.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
            DecodeBoxUiStyle.configureButton(
                    applyBtn,
                    DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOLID,
                    new Insets(3, 10, 3, 10),
                    themeSupplier);
            applyBtn.addActionListener(
                    e -> {
                        if (onApplyHintSteps != null) {
                            onApplyHintSteps.accept(hint.steps());
                        }
                    });
            top.add(applyBtn, BorderLayout.EAST);
        }

        JTextArea reasonArea = new JTextArea(hint.reason());
        reasonArea.setLineWrap(true);
        reasonArea.setWrapStyleWord(true);
        reasonArea.setEditable(false);
        reasonArea.setOpaque(false);
        reasonArea.setForeground(t.mutedText());
        reasonArea.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));

        JPanel metaRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        metaRow.setOpaque(false);
        String safePreview = sanitizePreview(hint.preview());
        String preview =
                safePreview.isEmpty()
                        ? ""
                        : "   \u2192   "
                                + org.owasp.decodebox.zap.model.PayloadCodec.abbreviateSingleLine(
                                        safePreview, 70);
        JLabel pathLbl =
                new JLabel(
                        DecodeBoxMessages.get("decodebox.search.depth", hint.depth())
                                + (hint.path().isEmpty() ? "" : " · " + hint.path())
                                + preview);
        pathLbl.setHorizontalAlignment(SwingConstants.LEFT);
        pathLbl.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));
        pathLbl.setForeground(t.faintText());
        metaRow.add(pathLbl);

        card.add(top, BorderLayout.NORTH);
        card.add(reasonArea, BorderLayout.CENTER);
        card.add(metaRow, BorderLayout.SOUTH);
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        return card;
    }

    private static Color kindColor(String kind, DecodeBoxTheme t) {
        if ("flag".equalsIgnoreCase(kind)) {
            return t.success();
        }
        if ("decode".equalsIgnoreCase(kind) || "crack".equalsIgnoreCase(kind)) {
            return t.accentText();
        }
        return t.mutedText();
    }

    private static String sanitizePreview(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if ((c < 0x20 && c != '\t') || (c >= 0x7F && c <= 0x9F) || c == '\uFFFD') {
                sb.append('\u00B7');
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
