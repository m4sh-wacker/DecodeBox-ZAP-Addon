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
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.Scrollable;
import javax.swing.SwingUtilities;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.AnalysisFinding;
import org.owasp.decodebox.zap.model.AnalysisIndicator;
import org.owasp.decodebox.zap.model.AnalysisInfo;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionEvidence;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.EmbeddedFindInfo;
import org.owasp.decodebox.zap.model.HashIdentificationInfo;
import org.owasp.decodebox.zap.model.HashMatchInfo;
import org.owasp.decodebox.zap.model.InspectResultInfo;
import org.owasp.decodebox.zap.model.PayloadCodec;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.TerminusInfo;
import org.owasp.decodebox.zap.sdk.DecodeBoxUiPreferences;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxScrollBarUI;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;

/**
 * Unified native live-detection and multilayer inspection banner recreating OWASP DecodeBox's
 * {@code DetectionStrip}, {@code HashBand}, {@code LayerChain}, {@code WhyPanel}, and inspection
 * findings/indicators without automatically overwriting user input.
 */
public class DetectionPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final int DEPTH_INCREMENT = 64;

    private record ChainRun(String format, int count) {}

    private record Explanation(
            String headline, String details, String warningSeverity, String warningTitle) {}

    private final ScrollableStripContainer container;
    private final JScrollPane scrollPane;

    private transient Supplier<DecodeBoxTheme> themeSupplier = ThemeSupport::activeTheme;
    private transient InspectResultInfo currentInspection;
    private transient DetectionLayer selectedChainLayer;
    private transient String errorMessage;
    private boolean analysing;
    private boolean dismissed;
    private boolean recipeHasSteps;
    private boolean layersExpanded;
    private boolean whyExpanded;
    private boolean inspectionExpanded;
    private boolean stripCollapsed;
    private boolean hintsExpanded;
    private SearchHintsPanel attachedHintsPanel;

    private transient Consumer<List<RecipeStepInfo>> onApplyStepsRequested;
    private transient Runnable onManualRefreshRequested;
    private transient Runnable onAnalyseDeeperRequested;
    private transient Runnable onDismissed;
    private transient Consumer<DetectionLayer> onLayerSelected;
    private transient Runnable onHintsToggled;
    private int sectionRow;

    @SuppressWarnings("this-escape")
    public DetectionPanel() {
        super(new BorderLayout(0, 0));

        this.container = new ScrollableStripContainer();
        this.container.setLayout(new GridBagLayout());

        this.scrollPane =
                new JScrollPane(
                        container,
                        JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                        JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        this.scrollPane.setBorder(BorderFactory.createEmptyBorder());
        this.scrollPane
                .getViewport()
                .addComponentListener(
                        new java.awt.event.ComponentAdapter() {
                            @Override
                            public void componentResized(java.awt.event.ComponentEvent e) {
                                if (isVisible() && container.getComponentCount() > 0) {
                                    adjustViewportHeight();
                                }
                            }
                        });
        DecodeBoxScrollBarUI.apply(scrollPane, () -> themeSupplier.get());

        add(scrollPane, BorderLayout.CENTER);
        setVisible(false);
        applyTheme(themeSupplier.get());
    }

    public void setThemeSupplier(Supplier<DecodeBoxTheme> themeSupplier) {
        if (themeSupplier != null) {
            this.themeSupplier = themeSupplier;
            applyTheme(themeSupplier.get());
            renderAll();
        }
    }

    public void setOnApplyStepsRequested(Consumer<List<RecipeStepInfo>> callback) {
        this.onApplyStepsRequested = callback;
    }

    public void setOnManualRefreshRequested(Runnable callback) {
        this.onManualRefreshRequested = callback;
    }

    public void setOnAnalyseDeeperRequested(Runnable callback) {
        this.onAnalyseDeeperRequested = callback;
    }

    public void setOnDismissed(Runnable callback) {
        this.onDismissed = callback;
    }

    public void setOnLayerSelected(Consumer<DetectionLayer> callback) {
        this.onLayerSelected = callback;
    }

    public void attachHintsPanel(SearchHintsPanel hintsPanel) {
        this.attachedHintsPanel = hintsPanel;
    }

    public void setOnHintsToggled(Runnable callback) {
        this.onHintsToggled = callback;
    }

    public boolean isHintsExpanded() {
        return hintsExpanded;
    }

    public void setHintsExpanded(boolean expanded) {
        if (this.hintsExpanded == expanded && isVisible() == expanded) {
            return;
        }
        this.hintsExpanded = expanded;
        if (expanded) {
            this.dismissed = false;
            this.stripCollapsed = false;
        }
        renderAll();
        boolean hasInspection =
                currentInspection != null && currentInspection.hasAnythingToDisplay();
        setVisible(
                !dismissed
                        && (hasInspection || hintsExpanded || errorMessage != null || analysing));
        revalidate();
        repaint();
        if (expanded && onHintsToggled != null) {
            onHintsToggled.run();
        }
    }

    public boolean isStripCollapsed() {
        return stripCollapsed;
    }

    public void setStripCollapsed(boolean collapsed) {
        this.stripCollapsed = collapsed;
        renderAll();
        revalidate();
        repaint();
    }

    public void setRecipeHasSteps(boolean recipeHasSteps) {
        if (this.recipeHasSteps != recipeHasSteps) {
            this.recipeHasSteps = recipeHasSteps;
            if (isVisible()) {
                renderAll();
            }
        }
    }

    public boolean isDismissed() {
        return dismissed;
    }

    public void clear() {
        this.currentInspection = null;
        this.selectedChainLayer = null;
        this.errorMessage = null;
        this.analysing = false;
        this.dismissed = false;
        this.layersExpanded = false;
        this.whyExpanded = false;
        this.inspectionExpanded = false;
        this.stripCollapsed = false;
        if (!hintsExpanded) {
            container.removeAll();
            setVisible(false);
        } else {
            renderAll();
            setVisible(true);
        }
        revalidate();
        repaint();
    }

    public void showAnalysing() {
        this.analysing = true;
        this.errorMessage = null;
        this.dismissed = false;
        renderAll();
        setVisible(true);
        revalidate();
        repaint();
    }

    public void showInspection(InspectResultInfo inspection) {
        this.analysing = false;
        this.errorMessage = null;
        this.dismissed = false;
        this.currentInspection = inspection;
        if (inspection != null) {
            List<DetectionLayer> chain = inspection.chain();
            this.selectedChainLayer = chain.isEmpty() ? null : chain.get(chain.size() - 1);
            this.inspectionExpanded = false;
        } else {
            this.selectedChainLayer = null;
        }
        if ((inspection == null || !inspection.hasAnythingToDisplay()) && !hintsExpanded) {
            container.removeAll();
            setVisible(false);
        } else {
            renderAll();
            setVisible(true);
        }
        revalidate();
        repaint();
    }

    public void showError(String message) {
        this.analysing = false;
        this.errorMessage = message;
        this.dismissed = false;
        renderAll();
        setVisible(true);
        revalidate();
        repaint();
    }

    public InspectResultInfo getCurrentInspection() {
        return currentInspection;
    }

    public boolean isAnalysing() {
        return analysing;
    }

    public boolean isLayersExpanded() {
        return layersExpanded;
    }

    public boolean isWhyExpanded() {
        return whyExpanded;
    }

    public boolean isInspectionExpanded() {
        return inspectionExpanded;
    }

    public void setLayersExpanded(boolean expanded) {
        this.layersExpanded = expanded;
        renderAll();
    }

    public void setWhyExpanded(boolean expanded) {
        this.whyExpanded = expanded;
        renderAll();
    }

    public void setInspectionExpanded(boolean expanded) {
        this.inspectionExpanded = expanded;
        renderAll();
    }

    public void refreshTheme() {
        applyTheme(themeSupplier.get());
        if (isVisible()) {
            renderAll();
        }
    }

    public void applyTheme(DecodeBoxTheme t) {
        if (t == null) {
            return;
        }
        setBackground(t.surface());
        if (container != null) {
            container.setBackground(t.surface());
        }
        if (scrollPane != null) {
            scrollPane.setBackground(t.surface());
            scrollPane.getViewport().setBackground(t.surface());
        }
        setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 3, 1, 0, t.accent()),
                        BorderFactory.createEmptyBorder(0, 0, 0, 0)));
    }

    @Override
    public void updateUI() {
        super.updateUI();
        if (themeSupplier != null) {
            applyTheme(themeSupplier.get());
        }
    }

    private void renderAll() {
        DecodeBoxTheme t = themeSupplier.get();
        applyTheme(t);
        container.removeAll();
        sectionRow = 0;

        if (dismissed) {
            setVisible(false);
            return;
        }

        if (errorMessage != null && !errorMessage.isBlank()) {
            JPanel errRow = new JPanel(new BorderLayout(8, 0));
            errRow.setOpaque(true);
            errRow.setBackground(t.errorWash());
            errRow.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 10));
            JLabel lbl =
                    new JLabel(
                            DecodeBoxMessages.get("decodebox.detect.error.prefix")
                                    + " "
                                    + errorMessage);
            lbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
            lbl.setForeground(t.error());
            errRow.add(lbl, BorderLayout.CENTER);
            errRow.add(createCloseButton(t), BorderLayout.EAST);
            addSection(errRow);
            addBottomSpacer();
            adjustViewportHeight();
            return;
        }

        InspectResultInfo insp = currentInspection;
        if (analysing && (insp == null || !insp.hasAnythingToDisplay())) {
            JPanel loadingRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
            loadingRow.setOpaque(true);
            loadingRow.setBackground(t.surface());
            JLabel lbl =
                    new JLabel(
                            DecodeBoxMessages.get("decodebox.detect.analysing"),
                            DecodeBoxIcons.scanSearch(13, t::faintText),
                            JLabel.LEFT);
            lbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
            lbl.setForeground(t.mutedText());
            loadingRow.add(lbl);
            addSection(loadingRow);
            addBottomSpacer();
            adjustViewportHeight();
            return;
        }

        if (insp == null || !insp.hasAnythingToDisplay()) {
            if (hintsExpanded && attachedHintsPanel != null) {
                addSection(buildHintsDrawerSection(t));
                addBottomSpacer();
                adjustViewportHeight();
                return;
            }
            setVisible(false);
            return;
        }

        List<DetectionLayer> chain = insp.chain();
        List<DetectionLayer> decoded =
                chain.size() > 1 ? chain.subList(1, chain.size()) : List.of();
        DetectionLayer deepestDecoded = decoded.isEmpty() ? null : decoded.get(decoded.size() - 1);
        DetectionLayer lastLayer = chain.isEmpty() ? null : chain.get(chain.size() - 1);
        TerminusInfo terminus = lastLayer != null ? lastLayer.getTerminus() : null;

        // 1. Hash identification band (when not already unwrapped into a multi-layer chain)
        if (!stripCollapsed && decoded.isEmpty() && insp.identification() != null) {
            addSection(buildHashBand(insp.identification(), t));
        }

        // 2. Main Detection Strip (narrative + chain headline + confidence + Apply + toggles)
        Explanation explanation = explain(insp.root(), terminus, insp.analysis());
        if (explanation != null && !stripCollapsed) {
            addSection(buildExplanationBanner(explanation, t));
        }

        if (!decoded.isEmpty()) {
            addSection(buildStripHeaderRow(decoded, deepestDecoded, terminus, insp.analysis(), t));

            // Expandable LayerChain strip
            if (!stripCollapsed && layersExpanded) {
                addSection(buildLayerChainPanel(chain, terminus, t));
            }

            // Expandable Evidence WhyPanel
            DetectionLayer evidenceTarget =
                    selectedChainLayer != null && selectedChainLayer.getDepth() > 0
                            ? selectedChainLayer
                            : deepestDecoded;
            if (!stripCollapsed
                    && whyExpanded
                    && evidenceTarget != null
                    && !evidenceTarget.getEvidence().isEmpty()) {
                addSection(
                        buildWhyPanel(evidenceTarget.getFormat(), evidenceTarget.getEvidence(), t));
            }
        }

        // 3. Analysis Findings & Indicators (when present & expanded OR unlayered findings)
        AnalysisInfo analysis = insp.analysis();
        if (!stripCollapsed
                && analysis != null
                && (!analysis.findings().isEmpty() || !analysis.indicators().isEmpty())
                && (inspectionExpanded || decoded.isEmpty())) {
            addSection(buildAnalysisDetailsPanel(analysis, t));
        }

        // 4. Embedded finds
        DetectionLayer root = insp.root();
        if (!stripCollapsed && root != null && !root.getEmbedded().isEmpty()) {
            addSection(buildEmbeddedPanel(root.getEmbedded(), t));
        }

        // 5. Alternatives
        List<DetectionLayer> layersWithAlts = new ArrayList<>();
        for (DetectionLayer layer : chain) {
            if (!layer.getAlternatives().isEmpty()) {
                layersWithAlts.add(layer);
            }
        }
        if (!stripCollapsed && !layersWithAlts.isEmpty()) {
            addSection(buildAlternativesPanel(layersWithAlts, t));
        }

        // 6. Incomplete / Analyse Deeper banner
        if (!stripCollapsed && terminus != null && !terminus.complete()) {
            addSection(buildIncompleteBanner(terminus, insp.decodeDepthUsed(), t));
        }

        // 7. Inline expandable CTF Hints panel when toggled
        if (hintsExpanded && attachedHintsPanel != null) {
            addSection(buildHintsDrawerSection(t));
        }

        addBottomSpacer();
        adjustViewportHeight();
    }

    private JPanel buildHintsDrawerSection(DecodeBoxTheme t) {
        JPanel wrapper = new JPanel(new BorderLayout(0, 0));
        wrapper.setOpaque(true);
        wrapper.setBackground(t.surface());
        wrapper.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()));

        JPanel bar = new JPanel(new BorderLayout(6, 0));
        bar.setOpaque(true);
        bar.setBackground(t.secondarySurface());
        bar.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(3, 10, 3, 8)));
        JLabel hdr =
                new JLabel(
                        DecodeBoxMessages.get("decodebox.search.title"),
                        DecodeBoxIcons.sparkles(12, t::accentText),
                        JLabel.LEFT);
        hdr.setIconTextGap(6);
        hdr.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
        hdr.setForeground(t.text());
        bar.add(hdr, BorderLayout.WEST);

        JButton hideBtn =
                createGhostButton(DecodeBoxMessages.get("decodebox.detect.close"), false, t);
        hideBtn.addActionListener(e -> setHintsExpanded(false));
        bar.add(hideBtn, BorderLayout.EAST);

        attachedHintsPanel.setPreferredSize(new Dimension(200, 155));
        attachedHintsPanel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 175));
        wrapper.add(bar, BorderLayout.NORTH);
        wrapper.add(attachedHintsPanel, BorderLayout.CENTER);
        return wrapper;
    }

    private void addSection(JPanel section) {
        if (section != null) {
            addFullWidthRow(container, section, sectionRow++);
        }
    }

    private void addBottomSpacer() {
        JPanel spacer = new JPanel();
        spacer.setOpaque(false);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.gridy = sectionRow++;
        gbc.weightx = 1.0;
        gbc.weighty = 1.0;
        gbc.fill = GridBagConstraints.BOTH;
        container.add(spacer, gbc);
    }

    private static void addFullWidthRow(JPanel parent, Component child, int row) {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.NORTHWEST;
        parent.add(child, gbc);
    }

    private JPanel buildExplanationBanner(Explanation exp, DecodeBoxTheme t) {
        JPanel summaryRow = new JPanel(new BorderLayout(0, 4));
        summaryRow.setOpaque(true);
        summaryRow.setBackground(t.surface());
        summaryRow.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        String bodyText =
                exp.details().isEmpty() ? exp.headline() : exp.headline() + " " + exp.details();
        JTextArea sumText =
                createWrappedText(
                        bodyText,
                        DecodeBoxTypography.uiFont(Font.PLAIN, 12f),
                        analysing ? t.faintText() : t.text());
        summaryRow.add(sumText, BorderLayout.CENTER);

        if (exp.warningSeverity() != null && exp.warningTitle() != null) {
            JPanel warnRow = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 2));
            warnRow.setOpaque(false);
            Color sevColor = t.severityColor(exp.warningSeverity());
            warnRow.add(
                    createChip(
                            exp.warningSeverity().toUpperCase(Locale.ROOT),
                            t.warningWash(),
                            sevColor));
            JLabel warnLbl = new JLabel(exp.warningTitle());
            warnLbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
            warnLbl.setForeground(t.mutedText());
            warnRow.add(warnLbl);
            summaryRow.add(warnRow, BorderLayout.SOUTH);
        }
        return summaryRow;
    }

    private JPanel buildStripHeaderRow(
            List<DetectionLayer> decoded,
            DetectionLayer deepestDecoded,
            TerminusInfo terminus,
            AnalysisInfo analysis,
            DecodeBoxTheme t) {
        JPanel row = new JPanel(new WrapLayout(FlowLayout.LEFT, 8, 4));
        row.setOpaque(true);
        row.setBackground(t.surface());
        row.setBorder(BorderFactory.createEmptyBorder(4, 10, 4, 10));

        // 1. Scan icon + Detected run chain
        JPanel chainGroup = new JPanel(new WrapLayout(FlowLayout.LEFT, 5, 2));
        chainGroup.setOpaque(false);
        chainGroup.add(new JLabel(DecodeBoxIcons.scanSearch(14, t::accentText)));

        JLabel detTag = new JLabel(DecodeBoxMessages.get("decodebox.detect.detectedTag"));
        detTag.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10f));
        detTag.setForeground(t.faintText());
        chainGroup.add(detTag);

        List<ChainRun> runs = summariseRuns(decoded);
        for (int i = 0; i < runs.size(); i++) {
            if (i > 0) {
                JLabel arrow = new JLabel("\u2192");
                arrow.setForeground(t.faintText());
                chainGroup.add(arrow);
            }
            ChainRun run = runs.get(i);
            JLabel fmtLbl = new JLabel(run.format());
            fmtLbl.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 11.5f));
            fmtLbl.setForeground(t.text());
            chainGroup.add(fmtLbl);
            if (run.count() > 1) {
                chainGroup.add(createChip("\u00D7" + run.count(), t.accentSoft(), t.accentText()));
            }
        }
        if (terminus != null && !terminus.hashMatches().isEmpty()) {
            JLabel arrow = new JLabel("\u2192");
            arrow.setForeground(t.faintText());
            chainGroup.add(arrow);
            JLabel hashLbl = new JLabel(terminus.hashMatches().get(0).name());
            hashLbl.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 11.5f));
            hashLbl.setForeground(t.accentText());
            chainGroup.add(hashLbl);
        }

        if (analysing) {
            chainGroup.add(
                    createChip(
                            DecodeBoxMessages.get("decodebox.detect.recomputing"),
                            t.warningWash(),
                            t.warning()));
        }
        row.add(chainGroup);

        // 2. Confidence meter matching ConfidenceMeter.tsx
        double confidence = computeChainConfidence(decoded);
        row.add(new ConfidenceMeter(confidence, t));

        // 3. Actions: Use as recipe (when recipe is empty), Layers (n), Evidence, Insights,
        // Refresh,
        // Close
        JPanel actions = new JPanel(new WrapLayout(FlowLayout.LEFT, 4, 2));
        actions.setOpaque(false);

        if (!recipeHasSteps && deepestDecoded != null && !deepestDecoded.getSteps().isEmpty()) {
            JButton applyBtn =
                    createAccentButton(DecodeBoxMessages.get("decodebox.detect.apply"), t);
            applyBtn.setToolTipText(DecodeBoxMessages.get("decodebox.detect.apply.tooltip"));
            applyBtn.addActionListener(
                    e -> {
                        if (onApplyStepsRequested != null) {
                            onApplyStepsRequested.accept(deepestDecoded.getSteps());
                        }
                    });
            actions.add(applyBtn);
        }

        JButton layersBtn =
                createGhostButton(
                        DecodeBoxMessages.get("decodebox.detect.layersCount", decoded.size()),
                        layersExpanded,
                        t);
        layersBtn.setIcon(
                DecodeBoxIcons.layers(11, () -> layersExpanded ? t.accentText() : t.mutedText()));
        layersBtn.addActionListener(
                e -> {
                    layersExpanded = !layersExpanded;
                    renderAll();
                });
        actions.add(layersBtn);

        if (deepestDecoded != null && !deepestDecoded.getEvidence().isEmpty()) {
            JButton whyBtn =
                    createGhostButton(
                            DecodeBoxMessages.get("decodebox.detect.why"), whyExpanded, t);
            whyBtn.setIcon(
                    DecodeBoxIcons.chevron(
                            11, () -> whyExpanded ? t.accentText() : t.mutedText(), whyExpanded));
            whyBtn.addActionListener(
                    e -> {
                        whyExpanded = !whyExpanded;
                        renderAll();
                    });
            actions.add(whyBtn);
        }

        int insightCount =
                analysis == null ? 0 : analysis.findings().size() + analysis.indicators().size();
        if (insightCount > 0) {
            JButton insightsBtn =
                    createGhostButton(
                            DecodeBoxMessages.get("decodebox.detect.insights", insightCount),
                            inspectionExpanded,
                            t);
            if (!analysis.findings().isEmpty()) {
                insightsBtn.setForeground(t.severityColor(analysis.findings().get(0).severity()));
            }
            insightsBtn.addActionListener(
                    e -> {
                        inspectionExpanded = !inspectionExpanded;
                        renderAll();
                    });
            actions.add(insightsBtn);
        }

        if (attachedHintsPanel != null) {
            JButton hintsBtn =
                    createGhostButton(
                            DecodeBoxMessages.get("decodebox.detect.hintsToggle"),
                            hintsExpanded,
                            t);
            hintsBtn.setIcon(
                    DecodeBoxIcons.sparkles(
                            11, () -> hintsExpanded ? t.accentText() : t.mutedText()));
            hintsBtn.setToolTipText(DecodeBoxMessages.get("decodebox.detect.hintsTooltip"));
            hintsBtn.addActionListener(e -> setHintsExpanded(!hintsExpanded));
            actions.add(hintsBtn);
        }

        JButton collapseBtn = createGhostButton("", false, t);
        collapseBtn.setIcon(DecodeBoxIcons.chevron(11, () -> t.mutedText(), stripCollapsed));
        collapseBtn.setToolTipText(
                DecodeBoxMessages.get(
                        stripCollapsed ? "decodebox.detect.expand" : "decodebox.detect.collapse"));
        collapseBtn.addActionListener(e -> setStripCollapsed(!stripCollapsed));
        actions.add(collapseBtn);

        actions.add(createRefreshButton(t));
        actions.add(createCloseButton(t));
        row.add(actions);
        return row;
    }

    private JPanel buildHashBand(HashIdentificationInfo id, DecodeBoxTheme t) {
        List<HashMatchInfo> matches = id.matches();
        HashMatchInfo best = matches.get(0);

        JPanel panel = new JPanel(new BorderLayout(0, 4));
        panel.setOpaque(true);
        panel.setBackground(t.surface());
        panel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        JPanel top = new JPanel(new BorderLayout(6, 0));
        top.setOpaque(false);

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        left.setOpaque(false);
        left.add(new JLabel(DecodeBoxIcons.fingerprint(13, t::accentText)));
        JLabel prefix = new JLabel(DecodeBoxMessages.get("decodebox.detect.hash.prefix"));
        prefix.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        prefix.setForeground(t.faintText());
        left.add(prefix);

        JLabel name = new JLabel(best.name());
        name.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 12f));
        name.setForeground(t.text());
        left.add(name);

        JLabel pct = new JLabel(Math.round(best.confidence() * 100) + "%");
        pct.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11f));
        pct.setForeground(t.confidenceColor(best.confidence()));
        left.add(pct);

        if (best.hasSaltInfo()) {
            left.add(
                    createChip(
                            best.saltPresent() ? "salted" : "no salt",
                            best.saltPresent() ? t.accentSoft() : t.warningWash(),
                            best.saltPresent() ? t.accentText() : t.warning()));
        }
        if (id.summary() != null && !id.summary().isBlank()) {
            JLabel sum = new JLabel(id.summary());
            sum.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));
            sum.setForeground(t.faintText());
            left.add(sum);
        }

        top.add(left, BorderLayout.CENTER);
        top.add(createCloseButton(t), BorderLayout.EAST);

        JPanel details = new JPanel(new GridBagLayout());
        details.setOpaque(false);
        int detailRow = 0;
        if (best.reason() != null && !best.reason().isBlank()) {
            JLabel reasonLbl = new JLabel(best.reason() + ".");
            reasonLbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
            reasonLbl.setForeground(t.faintText());
            addFullWidthRow(details, reasonLbl, detailRow++);
        }
        if (matches.size() > 1) {
            StringBuilder alt = new StringBuilder("Could also be: ");
            for (int i = 1; i < Math.min(matches.size(), 5); i++) {
                if (i > 1) {
                    alt.append(" \u00B7 ");
                }
                alt.append(matches.get(i).name())
                        .append(" ")
                        .append(Math.round(matches.get(i).confidence() * 100))
                        .append("%");
            }
            JLabel altLbl = new JLabel(alt.toString());
            altLbl.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));
            altLbl.setForeground(t.mutedText());
            addFullWidthRow(details, altLbl, detailRow++);
        }
        if (id.oneWay()) {
            JLabel oneWay = new JLabel(DecodeBoxMessages.get("decodebox.detect.hash.oneWay"));
            oneWay.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
            oneWay.setForeground(t.warning());
            addFullWidthRow(details, oneWay, detailRow++);
        }

        panel.add(top, BorderLayout.NORTH);
        panel.add(details, BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildLayerChainPanel(
            List<DetectionLayer> chain, TerminusInfo terminus, DecodeBoxTheme t) {
        JPanel wrapper = new JPanel(new BorderLayout(0, 6));
        wrapper.setOpaque(true);
        wrapper.setBackground(t.secondarySurface());
        wrapper.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()),
                        BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        JPanel pills = new JPanel(new WrapLayout(FlowLayout.LEFT, 4, 2));
        pills.setOpaque(false);
        for (int i = 0; i < chain.size(); i++) {
            if (i > 0) {
                JLabel link = new JLabel("\u2014");
                link.setForeground(t.borderStrong());
                pills.add(link);
            }
            DetectionLayer layer = chain.get(i);
            boolean active =
                    selectedChainLayer != null && selectedChainLayer.getId().equals(layer.getId());
            String text =
                    layer.getDepth() == 0
                            ? "Input"
                            : layer.getFormat()
                                    + " "
                                    + Math.round(layer.getConfidence() * 100)
                                    + "%";
            JButton pill = new JButton(text);
            pill.setFont(DecodeBoxTypography.monoFont(active ? Font.BOLD : Font.PLAIN, 11f));
            pill.setMargin(new Insets(2, 8, 2, 8));
            pill.setFocusPainted(false);
            pill.setBackground(active ? t.accentSoft() : t.surface());
            pill.setForeground(active ? t.text() : t.mutedText());
            pill.setBorder(
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(active ? t.accentLine() : t.border(), 1),
                            BorderFactory.createEmptyBorder(2, 6, 2, 6)));
            pill.addActionListener(
                    e -> {
                        selectedChainLayer = layer;
                        if (onLayerSelected != null && layer.getDepth() > 0) {
                            onLayerSelected.accept(layer);
                        }
                        renderAll();
                    });
            pills.add(pill);
        }
        if (terminus != null && !terminus.complete()) {
            pills.add(createChip("more below", t.warningWash(), t.warning()));
        }

        wrapper.add(pills, BorderLayout.NORTH);

        if (selectedChainLayer != null && selectedChainLayer.getDepth() > 0) {
            JPanel layerDetail = new JPanel(new BorderLayout(8, 0));
            layerDetail.setOpaque(false);
            String snippet =
                    PayloadCodec.abbreviateSingleLine(
                            selectedChainLayer.getPayload().getPreviewText(), 140);
            JLabel prevLbl =
                    new JLabel(
                            selectedChainLayer.getFormat()
                                    + " ("
                                    + PayloadCodec.formatByteSize(
                                            selectedChainLayer.getByteLength())
                                    + "): "
                                    + snippet);
            prevLbl.setFont(DecodeBoxTypography.monoFontFor(snippet, Font.PLAIN, 11f));
            prevLbl.setForeground(t.text());
            layerDetail.add(prevLbl, BorderLayout.CENTER);

            if (!selectedChainLayer.getSteps().isEmpty()) {
                JButton applyLayerBtn = createAccentButton("Apply Layer", t);
                applyLayerBtn.addActionListener(
                        e -> {
                            if (onApplyStepsRequested != null) {
                                onApplyStepsRequested.accept(selectedChainLayer.getSteps());
                            }
                        });
                layerDetail.add(applyLayerBtn, BorderLayout.EAST);
            }
            wrapper.add(layerDetail, BorderLayout.CENTER);
        }

        if (terminus != null
                && terminus.complete()
                && terminus.note() != null
                && !terminus.note().isBlank()) {
            JLabel termNote = new JLabel(terminus.note());
            termNote.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
            termNote.setForeground(t.faintText());
            wrapper.add(termNote, BorderLayout.SOUTH);
        }
        return wrapper;
    }

    private JPanel buildWhyPanel(
            String format, List<DetectionEvidence> evidence, DecodeBoxTheme t) {
        JPanel panel = new JPanel(new BorderLayout(0, 6));
        panel.setOpaque(true);
        panel.setBackground(t.secondarySurface());
        panel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()),
                        BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        JLabel title = new JLabel("Why we think this is " + format);
        title.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        title.setForeground(t.text());

        JPanel chips = new JPanel(new WrapLayout(FlowLayout.LEFT, 4, 3));
        chips.setOpaque(false);
        DetectionEvidence strongest = evidence.get(0);
        for (DetectionEvidence ev : evidence) {
            if (ev.weight() > strongest.weight()) {
                strongest = ev;
            }
            JLabel chip = createChip(ev.label(), t.surface(), t.mutedText());
            chip.setBorder(
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(t.border(), 1),
                            BorderFactory.createEmptyBorder(2, 6, 2, 6)));
            chip.setToolTipText(ev.detail());
            chips.add(chip);
        }

        JTextArea detail =
                createWrappedText(
                        strongest.detail(),
                        DecodeBoxTypography.uiFont(Font.PLAIN, 11f),
                        t.mutedText());

        panel.add(title, BorderLayout.NORTH);
        panel.add(chips, BorderLayout.CENTER);
        if (strongest.detail() != null && !strongest.detail().isBlank()) {
            panel.add(detail, BorderLayout.SOUTH);
        }
        return panel;
    }

    private JPanel buildAnalysisDetailsPanel(AnalysisInfo analysis, DecodeBoxTheme t) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setOpaque(true);
        panel.setBackground(t.secondarySurface());
        panel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()),
                        BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        int row = 0;
        if (!analysis.findings().isEmpty()) {
            JLabel hdr =
                    new JLabel(
                            DecodeBoxMessages.get(
                                    "decodebox.detect.findingsTitle", analysis.findings().size()));
            hdr.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
            hdr.setForeground(t.mutedText());
            addFullWidthRow(panel, hdr, row++);

            for (AnalysisFinding f : analysis.findings()) {
                JPanel fRow = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 1));
                fRow.setOpaque(false);
                fRow.add(
                        createChip(
                                f.severity().toUpperCase(),
                                t.surface(),
                                t.severityColor(f.severity())));
                JLabel titleLbl = new JLabel(f.title() + " (" + f.path() + ")");
                titleLbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
                titleLbl.setForeground(t.text());
                titleLbl.setToolTipText(f.detail());
                fRow.add(titleLbl);
                addFullWidthRow(panel, fRow, row++);
            }
        }

        if (!analysis.indicators().isEmpty()) {
            JLabel hdr =
                    new JLabel(
                            DecodeBoxMessages.get(
                                    "decodebox.detect.indicatorsTitle",
                                    analysis.indicators().size()));
            hdr.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
            hdr.setForeground(t.mutedText());
            addFullWidthRow(panel, hdr, row++);

            int maxShown = Math.min(8, analysis.indicators().size());
            for (int i = 0; i < maxShown; i++) {
                AnalysisIndicator ind = analysis.indicators().get(i);
                JPanel iRow = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 1));
                iRow.setOpaque(false);
                iRow.add(createChip(ind.kind().toUpperCase(), t.surface(), t.faintText()));
                JLabel val = new JLabel(ind.defanged());
                val.setFont(DecodeBoxTypography.monoFontFor(ind.defanged(), Font.PLAIN, 11f));
                val.setForeground(t.mutedText());
                iRow.add(val);
                addFullWidthRow(panel, iRow, row++);
            }
        }
        return panel;
    }

    private JPanel buildEmbeddedPanel(List<EmbeddedFindInfo> finds, DecodeBoxTheme t) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setOpaque(true);
        panel.setBackground(t.accentWash());
        panel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()),
                        BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        int row = 0;
        JLabel title = new JLabel(DecodeBoxMessages.get("decodebox.detect.embedded.title"));
        title.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        title.setForeground(t.text());
        addFullWidthRow(panel, title, row++);

        for (EmbeddedFindInfo find : finds) {
            JPanel r = new JPanel(new BorderLayout(8, 0));
            r.setOpaque(false);
            r.setBorder(BorderFactory.createEmptyBorder(3, 0, 0, 0));
            JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
            left.setOpaque(false);
            left.add(
                    createChip(
                            find.format() + " @ offset " + find.offset(),
                            t.accentSoft(),
                            t.accentText()));
            String snippet = PayloadCodec.abbreviateSingleLine(find.preview(), 70);
            JLabel p = new JLabel("\u2192 " + snippet);
            p.setFont(DecodeBoxTypography.monoFontFor(snippet, Font.PLAIN, 11f));
            p.setForeground(t.text());
            left.add(p);
            r.add(left, BorderLayout.CENTER);
            if (!find.steps().isEmpty()) {
                JButton btn =
                        createAccentButton(DecodeBoxMessages.get("decodebox.detect.apply"), t);
                btn.addActionListener(
                        e -> {
                            if (onApplyStepsRequested != null) {
                                onApplyStepsRequested.accept(find.steps());
                            }
                        });
                r.add(btn, BorderLayout.EAST);
            }
            addFullWidthRow(panel, r, row++);
        }
        return panel;
    }

    private JPanel buildAlternativesPanel(List<DetectionLayer> layers, DecodeBoxTheme t) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setOpaque(true);
        panel.setBackground(t.surface());
        panel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()),
                        BorderFactory.createEmptyBorder(6, 10, 6, 10)));

        int row = 0;
        JLabel title =
                new JLabel(DecodeBoxMessages.get("decodebox.detect.multilayer.alternatives"));
        title.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
        title.setForeground(t.mutedText());
        addFullWidthRow(panel, title, row++);

        for (DetectionLayer layer : layers) {
            for (DetectionCandidate cand : layer.getAlternatives()) {
                JPanel r = new JPanel(new BorderLayout(8, 0));
                r.setOpaque(false);
                r.setBorder(BorderFactory.createEmptyBorder(3, 0, 0, 0));
                JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
                left.setOpaque(false);
                JLabel fmt = new JLabel(cand.getFormat());
                fmt.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 11f));
                fmt.setForeground(t.text());
                left.add(fmt);
                JLabel pct = new JLabel(Math.round(cand.getConfidence() * 100) + "%");
                pct.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));
                pct.setForeground(t.confidenceColor(cand.getConfidence()));
                left.add(pct);
                String snip = PayloadCodec.abbreviateSingleLine(cand.getPreview(), 64);
                JLabel p = new JLabel("\u2192 " + snip);
                p.setFont(DecodeBoxTypography.monoFontFor(snip, Font.PLAIN, 11f));
                p.setForeground(t.mutedText());
                left.add(p);
                r.add(left, BorderLayout.CENTER);
                if (!cand.getSteps().isEmpty()) {
                    JButton btn =
                            createAccentButton(DecodeBoxMessages.get("decodebox.detect.apply"), t);
                    btn.addActionListener(
                            e -> {
                                if (onApplyStepsRequested != null) {
                                    onApplyStepsRequested.accept(cand.getSteps());
                                }
                            });
                    r.add(btn, BorderLayout.EAST);
                }
                addFullWidthRow(panel, r, row++);
            }
        }
        return panel;
    }

    private JPanel buildIncompleteBanner(
            TerminusInfo terminus, int currentDepth, DecodeBoxTheme t) {
        JPanel banner = new JPanel(new BorderLayout(8, 0));
        banner.setOpaque(true);
        banner.setBackground(t.warningWash());
        banner.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()),
                        BorderFactory.createEmptyBorder(5, 10, 5, 10)));

        String msg =
                DecodeBoxMessages.get("decodebox.detect.incompleteTitle")
                        + (terminus.note() != null && !terminus.note().isBlank()
                                ? " \u2014 " + terminus.note()
                                : "");
        JLabel noteLbl = new JLabel(msg, DecodeBoxIcons.triangleAlert(13, t::warning), JLabel.LEFT);
        noteLbl.setIconTextGap(7);
        noteLbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        noteLbl.setForeground(t.warning());
        banner.add(noteLbl, BorderLayout.CENTER);

        boolean canDeeper =
                ("depth".equalsIgnoreCase(terminus.reason())
                                || "budget".equalsIgnoreCase(terminus.reason()))
                        && currentDepth < DecodeBoxUiPreferences.MAX_DECODE_DEPTH;
        if (canDeeper) {
            JButton deeperBtn =
                    new JButton(DecodeBoxMessages.get("decodebox.detect.deeper", currentDepth));
            deeperBtn.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
            deeperBtn.setMargin(new Insets(2, 8, 2, 8));
            deeperBtn.setBackground(t.surface());
            deeperBtn.setForeground(t.warning());
            deeperBtn.setBorder(
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(t.warning(), 1),
                            BorderFactory.createEmptyBorder(2, 6, 2, 6)));
            deeperBtn.addActionListener(
                    e -> {
                        if (onAnalyseDeeperRequested != null) {
                            onAnalyseDeeperRequested.run();
                        }
                    });
            banner.add(deeperBtn, BorderLayout.EAST);
        }
        return banner;
    }

    private JButton createAccentButton(String text, DecodeBoxTheme t) {
        JButton btn = new JButton(text);
        btn.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
        DecodeBoxUiStyle.configureButton(
                btn,
                DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOFT,
                new Insets(3, 9, 3, 9),
                themeSupplier);
        return btn;
    }

    private JButton createGhostButton(String text, boolean active, DecodeBoxTheme t) {
        JButton btn = new JButton(text);
        btn.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        DecodeBoxUiStyle.configureButton(
                btn,
                active
                        ? DecodeBoxUiStyle.ButtonVariant.SECONDARY
                        : DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(3, 8, 3, 8),
                themeSupplier);
        return btn;
    }

    private JButton createRefreshButton(DecodeBoxTheme t) {
        JButton btn = new JButton(DecodeBoxIcons.refresh(12, t::faintText));
        btn.setToolTipText(DecodeBoxMessages.get("decodebox.action.detect"));
        DecodeBoxUiStyle.configureButton(
                btn, DecodeBoxUiStyle.ButtonVariant.GHOST, new Insets(3, 5, 3, 5), themeSupplier);
        btn.addActionListener(
                e -> {
                    if (onManualRefreshRequested != null) {
                        onManualRefreshRequested.run();
                    }
                });
        return btn;
    }

    private JButton createCloseButton(DecodeBoxTheme t) {
        JButton close = new JButton(DecodeBoxIcons.close(12, t::faintText));
        close.setToolTipText(DecodeBoxMessages.get("decodebox.detect.close"));
        DecodeBoxUiStyle.configureButton(
                close, DecodeBoxUiStyle.ButtonVariant.GHOST, new Insets(3, 5, 3, 5), themeSupplier);
        close.addActionListener(
                e -> {
                    dismissed = true;
                    setVisible(false);
                    if (onDismissed != null) {
                        onDismissed.run();
                    }
                });
        return close;
    }

    private static JLabel createChip(String text, Color bg, Color fg) {
        JLabel lbl = new JLabel(text);
        lbl.setOpaque(true);
        lbl.setBackground(bg);
        lbl.setForeground(fg);
        lbl.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10f));
        lbl.setBorder(BorderFactory.createEmptyBorder(1, 5, 1, 5));
        return lbl;
    }

    private static JTextArea createWrappedText(String text, Font font, Color fg) {
        JTextArea ta =
                new JTextArea(text == null ? "" : text) {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public Dimension getPreferredSize() {
                        Container parent = getParent();
                        if (parent != null && parent.getWidth() > 40) {
                            Insets insets = parent.getInsets();
                            int availW = parent.getWidth() - insets.left - insets.right;
                            if (availW > 40 && getWidth() != availW) {
                                setSize(availW, Short.MAX_VALUE);
                            }
                        }
                        return super.getPreferredSize();
                    }
                };
        ta.setEditable(false);
        ta.setOpaque(false);
        ta.setLineWrap(true);
        ta.setWrapStyleWord(true);
        ta.setFont(font);
        ta.setForeground(fg);
        ta.setBorder(null);
        return ta;
    }

    private void adjustViewportHeight() {
        int viewportW = scrollPane.getViewport().getWidth();
        if (viewportW <= 0) {
            viewportW =
                    getWidth() > 0
                            ? getWidth()
                            : (getParent() != null ? getParent().getWidth() : 0);
        }
        if (viewportW > 0) {
            container.setSize(viewportW, Short.MAX_VALUE);
            container.doLayout();
        }
        Dimension pref = container.getPreferredSize();
        int maxH = hintsExpanded ? 235 : 195;
        int boundedH = Math.min(maxH, Math.max(30, pref.height + 4));
        Dimension prev = scrollPane.getPreferredSize();
        boolean changed = prev == null || prev.height != boundedH;
        scrollPane.setPreferredSize(new Dimension(100, boundedH));
        setMaximumSize(new Dimension(Integer.MAX_VALUE, maxH + 6));
        if (changed) {
            scrollPane.revalidate();
            revalidate();
            if (getParent() != null) {
                getParent().revalidate();
            }
        }
    }

    private static List<ChainRun> summariseRuns(List<DetectionLayer> decoded) {
        List<ChainRun> runs = new ArrayList<>();
        String prev = null;
        int count = 0;
        for (DetectionLayer l : decoded) {
            String fmt = l.getFormat();
            if (fmt.equals(prev)) {
                count++;
            } else {
                if (prev != null) {
                    runs.add(new ChainRun(prev, count));
                }
                prev = fmt;
                count = 1;
            }
        }
        if (prev != null) {
            runs.add(new ChainRun(prev, count));
        }
        return runs;
    }

    private static double computeChainConfidence(List<DetectionLayer> decoded) {
        double min = 1.0;
        for (DetectionLayer l : decoded) {
            min = Math.min(min, l.getConfidence());
        }
        return decoded.isEmpty() ? 0.0 : min;
    }

    private static final String[] NUMBERS = {
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "eleven", "twelve"
    };

    private static final Map<String, String> ARTICLES =
            Map.ofEntries(
                    Map.entry("MD2", "an"),
                    Map.entry("MD4", "an"),
                    Map.entry("MD5", "an"),
                    Map.entry("NTLM", "an"),
                    Map.entry("LM", "an"),
                    Map.entry("HMAC", "an"),
                    Map.entry("RSA", "an"),
                    Map.entry("XML", "an"),
                    Map.entry("HTML", "an"),
                    Map.entry("SHA", "a"),
                    Map.entry("UUID", "a"),
                    Map.entry("URL", "a"),
                    Map.entry("URI", "a"));

    private static final Map<String, String> NOUNS =
            Map.of(
                    "JSON", "a JSON object",
                    "XML", "an XML document",
                    "YAML", "a YAML document",
                    "CSV", "a CSV table",
                    "HTML", "an HTML fragment",
                    "Plain text", "plain text");

    private static final Map<String, String> UNFINISHED =
            Map.of(
                    "depth", "It stopped at the layer limit, so there may be more underneath.",
                    "budget", "It ran out of time, so there may be more underneath.",
                    "cycle", "Decoding began repeating itself, so it stopped there.",
                    "failed", "The next layer looked decodable but would not decode.",
                    "tooShort",
                            "What is left is too short to judge, so there is no saying whether anything is still wrapped around it.");

    private static final List<String> NOTABLE_INDICATORS =
            List.of(
                    "url",
                    "ipv4",
                    "ipv6",
                    "domain",
                    "command",
                    "crypto-key",
                    "wallet",
                    "cve",
                    "email");

    private static final Map<String, String[]> INDICATOR_WORDS =
            Map.ofEntries(
                    Map.entry("url", new String[] {"a URL", "URLs"}),
                    Map.entry("domain", new String[] {"a hostname", "hostnames"}),
                    Map.entry("ipv4", new String[] {"an IP address", "IP addresses"}),
                    Map.entry("ipv6", new String[] {"an IPv6 address", "IPv6 addresses"}),
                    Map.entry("email", new String[] {"an email address", "email addresses"}),
                    Map.entry("hash", new String[] {"a hash", "hashes"}),
                    Map.entry("path", new String[] {"a file path", "file paths"}),
                    Map.entry("registry", new String[] {"a registry key", "registry keys"}),
                    Map.entry("command", new String[] {"a shell command", "shell commands"}),
                    Map.entry("crypto-key", new String[] {"a key", "keys"}),
                    Map.entry("mac", new String[] {"a MAC address", "MAC addresses"}),
                    Map.entry("cve", new String[] {"a CVE reference", "CVE references"}),
                    Map.entry("wallet", new String[] {"a wallet address", "wallet addresses"}));

    private static String countWord(int n) {
        return n >= 0 && n < NUMBERS.length ? NUMBERS[n] : String.valueOf(n);
    }

    private static String articleFor(String word) {
        String head = word.split("[\\s-]", 2)[0];
        String known = ARTICLES.get(head.toUpperCase(Locale.ROOT));
        if (known != null) {
            return known;
        }
        return !word.isEmpty() && "aeiouAEIOU".indexOf(word.charAt(0)) >= 0 ? "an" : "a";
    }

    private static String asNoun(String format) {
        String mapped = NOUNS.get(format);
        return mapped != null ? mapped : articleFor(format) + " " + format;
    }

    private static String capitalise(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        return Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    private static Explanation explain(
            DetectionLayer root, TerminusInfo terminus, AnalysisInfo analysis) {
        List<DetectionLayer> chain = root == null ? List.of() : root.flattenChain();
        List<DetectionLayer> decoded =
                chain.size() > 1 ? chain.subList(1, chain.size()) : List.of();
        List<ChainRun> runs = summariseRuns(decoded);

        String identified =
                terminus != null && !terminus.hashMatches().isEmpty()
                        ? terminus.hashMatches().get(0).name()
                        : null;

        String wrapping;
        if (runs.isEmpty()) {
            wrapping = identified != null ? capitalise(asNoun(identified)) : null;
        } else {
            List<ChainRun> wrappers = runs.size() > 1 ? runs.subList(0, runs.size() - 1) : runs;
            ChainRun innermost = runs.size() > 1 ? runs.get(runs.size() - 1) : null;

            StringBuilder wb = new StringBuilder();
            for (int i = 0; i < wrappers.size(); i++) {
                if (i > 0) {
                    wb.append(", then ");
                }
                ChainRun r = wrappers.get(i);
                if (r.count() > 1) {
                    wb.append(countWord(r.count())).append(" layers of ").append(r.format());
                } else {
                    wb.append("one layer of ").append(r.format());
                }
            }

            String content;
            if (innermost != null) {
                content =
                        innermost.count() > 1
                                ? countWord(innermost.count()) + " layers of " + innermost.format()
                                : asNoun(innermost.format());
            } else if (identified != null) {
                content = asNoun(identified);
            } else if (terminus != null && terminus.complete()) {
                content = "plain text";
            } else {
                content = null;
            }
            wrapping = content != null ? wb + " around " + content : wb.toString();
        }

        String indicatorsSentence = describeIndicators(analysis);
        String closing = describeEnding(terminus);
        AnalysisFinding worst =
                analysis != null && !analysis.findings().isEmpty()
                        ? analysis.findings().get(0)
                        : null;

        if (wrapping == null && indicatorsSentence == null && worst == null) {
            return null;
        }

        String headline =
                wrapping != null
                        ? capitalise(wrapping) + "."
                        : "Plain content, with nothing wrapped around it.";

        List<String> details = new ArrayList<>(2);
        if (indicatorsSentence != null) {
            details.add(indicatorsSentence);
        }
        if (closing != null) {
            details.add(closing);
        }

        return new Explanation(
                headline,
                String.join(" ", details),
                worst != null ? worst.severity() : null,
                worst != null ? worst.title() : null);
    }

    private static String describeIndicators(AnalysisInfo analysis) {
        if (analysis == null || analysis.indicators().isEmpty()) {
            return null;
        }
        List<String> seen = new ArrayList<>(3);
        for (String kind : NOTABLE_INDICATORS) {
            for (AnalysisIndicator ind : analysis.indicators()) {
                if (kind.equals(ind.kind())) {
                    seen.add(kind);
                    break;
                }
            }
            if (seen.size() >= 3) {
                break;
            }
        }
        if (seen.isEmpty()) {
            return null;
        }
        List<String> phrases = new ArrayList<>(seen.size());
        for (String kind : seen) {
            int n = 0;
            for (AnalysisIndicator ind : analysis.indicators()) {
                if (kind.equals(ind.kind())) {
                    n++;
                }
            }
            String[] words = INDICATOR_WORDS.get(kind);
            if (words != null) {
                phrases.add(n > 1 ? countWord(n) + " " + words[1] : words[0]);
            }
        }
        if (phrases.isEmpty()) {
            return null;
        }
        String joined;
        if (phrases.size() == 1) {
            joined = phrases.get(0);
        } else if (phrases.size() == 2) {
            joined = phrases.get(0) + " and " + phrases.get(1);
        } else {
            joined =
                    String.join(", ", phrases.subList(0, phrases.size() - 1))
                            + " and "
                            + phrases.get(phrases.size() - 1);
        }
        return "It contains " + joined + ".";
    }

    private static String describeEnding(TerminusInfo terminus) {
        if (terminus == null) {
            return null;
        }
        if (!terminus.complete()) {
            String mapped = UNFINISHED.get(terminus.reason());
            return mapped != null
                    ? mapped
                    : "Decoding stopped before it ran out, so there may be more underneath.";
        }
        if (terminus.oneWay()) {
            return "That is one-way \u2014 there is nothing under it to decode.";
        }
        return null;
    }

    private static final class ScrollableStripContainer extends JPanel implements Scrollable {

        private static final long serialVersionUID = 1L;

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
            return 48;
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

    private static final class WrapLayout extends FlowLayout {

        private static final long serialVersionUID = 1L;

        WrapLayout(int align, int hgap, int vgap) {
            super(align, hgap, vgap);
        }

        @Override
        public Dimension preferredLayoutSize(Container target) {
            return layoutSize(target, true);
        }

        @Override
        public Dimension minimumLayoutSize(Container target) {
            Dimension minimum = layoutSize(target, false);
            minimum.width -= (getHgap() + 1);
            return minimum;
        }

        private Dimension layoutSize(Container target, boolean preferred) {
            synchronized (target.getTreeLock()) {
                Container strip =
                        SwingUtilities.getAncestorOfClass(ScrollableStripContainer.class, target);
                int targetWidth;
                if (strip != null && strip.getWidth() > 0) {
                    if (target.getParent() == strip) {
                        targetWidth = strip.getWidth();
                    } else {
                        Insets pIn =
                                target.getParent() != null
                                        ? target.getParent().getInsets()
                                        : new Insets(0, 0, 0, 0);
                        targetWidth = Math.max(120, strip.getWidth() - pIn.left - pIn.right);
                    }
                } else {
                    targetWidth = target.getWidth();
                    Container p = target;
                    while (targetWidth <= 0 && p.getParent() != null) {
                        p = p.getParent();
                        targetWidth = p.getWidth();
                    }
                    if (targetWidth <= 0) {
                        targetWidth = 620;
                    }
                }
                int hgap = getHgap();
                int vgap = getVgap();
                Insets insets = target.getInsets();
                int horizontalInsetsAndGap = insets.left + insets.right + (hgap * 2);
                int maxWidth = Math.max(120, targetWidth - horizontalInsetsAndGap);

                Dimension dim = new Dimension(0, 0);
                int rowWidth = 0;
                int rowHeight = 0;

                int nmembers = target.getComponentCount();
                for (int i = 0; i < nmembers; i++) {
                    Component m = target.getComponent(i);
                    if (m.isVisible()) {
                        Dimension d = preferred ? m.getPreferredSize() : m.getMinimumSize();
                        int neededWidth = rowWidth > 0 ? rowWidth + hgap + d.width : d.width;
                        if (neededWidth > maxWidth && rowWidth > 0) {
                            dim.width = Math.max(dim.width, rowWidth);
                            if (dim.height > 0) {
                                dim.height += vgap;
                            }
                            dim.height += rowHeight;
                            rowWidth = 0;
                            rowHeight = 0;
                        }
                        if (rowWidth != 0) {
                            rowWidth += hgap;
                        }
                        rowWidth += d.width;
                        rowHeight = Math.max(rowHeight, d.height);
                    }
                }
                dim.width = Math.max(dim.width, rowWidth);
                if (dim.height > 0) {
                    dim.height += vgap;
                }
                dim.height += rowHeight;
                dim.width += horizontalInsetsAndGap;
                dim.height += insets.top + insets.bottom + vgap * 2;
                return dim;
            }
        }
    }

    /** Custom 5-bar rising confidence indicator matching {@code ConfidenceMeter.tsx}. */
    private static final class ConfidenceMeter extends JPanel {

        private static final long serialVersionUID = 1L;
        private static final int CELLS = 5;

        private final double confidence;

        ConfidenceMeter(double confidence, DecodeBoxTheme theme) {
            super(new FlowLayout(FlowLayout.LEFT, 4, 0));
            this.confidence = Math.max(0.0, Math.min(1.0, confidence));
            setOpaque(false);

            int percent = (int) Math.round(this.confidence * 100);
            int filledCells = cellsFor(this.confidence);
            String band = bandFor(this.confidence);
            Color barColor = theme.confidenceColor(this.confidence);
            Color trackColor = theme.borderStrong();

            JPanel bars =
                    new JPanel() {
                        private static final long serialVersionUID = 1L;

                        @Override
                        public Dimension getPreferredSize() {
                            return new Dimension(CELLS * 5, 14);
                        }

                        @Override
                        protected void paintComponent(Graphics g) {
                            super.paintComponent(g);
                            Graphics2D g2 = (Graphics2D) g.create();
                            try {
                                g2.setRenderingHint(
                                        RenderingHints.KEY_ANTIALIASING,
                                        RenderingHints.VALUE_ANTIALIAS_ON);
                                for (int i = 0; i < CELLS; i++) {
                                    int h = 5 + i * 2;
                                    int x = i * 5;
                                    int y = getHeight() - h;
                                    g2.setColor(i < filledCells ? barColor : trackColor);
                                    g2.fillRoundRect(x, y, 3, h, 1, 1);
                                }
                            } finally {
                                g2.dispose();
                            }
                        }
                    };
            bars.setOpaque(false);
            add(bars);

            JLabel pctLbl = new JLabel(percent + "%");
            pctLbl.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11f));
            pctLbl.setForeground(barColor);
            add(pctLbl);

            JLabel bandLbl = new JLabel(band);
            bandLbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
            bandLbl.setForeground(theme.faintText());
            add(bandLbl);
        }

        private static int cellsFor(double v) {
            if (v >= 0.90) return 5;
            if (v >= 0.75) return 4;
            if (v >= 0.60) return 3;
            if (v >= 0.40) return 2;
            return 1;
        }

        private static String bandFor(double v) {
            if (v >= 0.90) return DecodeBoxMessages.get("decodebox.confidence.high");
            if (v >= 0.75) return DecodeBoxMessages.get("decodebox.confidence.good");
            if (v >= 0.60) return DecodeBoxMessages.get("decodebox.confidence.medium");
            if (v >= 0.40) return DecodeBoxMessages.get("decodebox.confidence.low");
            return DecodeBoxMessages.get("decodebox.confidence.weak");
        }
    }
}
