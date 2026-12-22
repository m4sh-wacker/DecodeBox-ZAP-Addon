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
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.event.ActionEvent;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.Scrollable;
import javax.swing.SwingConstants;
import javax.swing.Timer;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.JsonCodec;
import org.owasp.decodebox.zap.model.OperationArgInfo;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxScrollBarUI;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;

/**
 * Dedicated middle Recipe Workspace recreating OWASP DecodeBox's {@code recipe.yaml} / {@code
 * Pipeline} pane.
 *
 * <p>Manages ordered multi-step {@link RecipeStepInfo} sequences validated strictly against the
 * active SDK {@link OperationCatalogue}, inline SDK argument controls reused via {@link
 * ArgumentsPanel}, enable/disable toggles, breakpoints with step-once execution, Undo/Redo history,
 * synchronized YAML/JSON text editing, Auto Bake toggle, and direct execution via {@code
 * DecodeBox.bake()}.
 */
public class RecipePanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final String CARD_VISUAL = "visual";
    private static final String CARD_TEXT = "text";

    private static final class MutableStep {
        final String uid;
        final String opId;
        List<OperationArgInfo> args;
        boolean disabled;
        boolean expanded;
        boolean breakpoint;

        MutableStep(
                String uid,
                String opId,
                List<OperationArgInfo> args,
                boolean disabled,
                boolean expanded,
                boolean breakpoint) {
            this.uid = uid;
            this.opId = opId;
            this.args = new ArrayList<>(args);
            this.disabled = disabled;
            this.expanded = expanded;
            this.breakpoint = breakpoint;
        }

        RecipeStepInfo toImmutable() {
            return new RecipeStepInfo(uid, opId, args, disabled);
        }

        MutableStep copy() {
            return new MutableStep(uid, opId, args, disabled, expanded, breakpoint);
        }
    }

    private final JPanel tabStrip;
    private final JPanel tabItem;
    private final JPanel tabTopLine;
    private final JLabel tabGlyphLabel;
    private final JLabel tabNameLabel;
    private final JLabel tabDirtyDot;
    private final JButton textModeToggleButton;
    private final JButton collapseButton;

    private final JPanel subHeader;
    private final JLabel subTitleLabel;
    private final JLabel pausedBadgeLabel;
    private final JButton stepOnceButton;
    private final JButton undoButton;
    private final JButton redoButton;
    private final JButton saveButton;
    private final JButton clearButton;

    private final JPanel errorBannerPanel;
    private final JTextArea errorBannerArea;

    private final CardLayout viewCards = new CardLayout();
    private final JPanel viewDeck = new JPanel(viewCards);

    private final JPanel stepsContainer;
    private final JScrollPane stepsScroll;
    private final JButton addOperationButton;

    private final JPanel textModePanel;
    private final JTextArea yamlTextArea;
    private final JButton applyTextButton;
    private final JLabel textValidationLabel;

    private final JPanel footerPanel;
    private final JCheckBox autoBakeCheck;
    private final JLabel durationLabel;
    private final JButton runButton;

    private final transient List<MutableStep> steps = new ArrayList<>();
    private final transient Deque<List<MutableStep>> undoStack = new ArrayDeque<>();
    private final transient Deque<List<MutableStep>> redoStack = new ArrayDeque<>();
    private final transient Timer argDebounceTimer;

    private transient Supplier<DecodeBoxTheme> themeSupplier = ThemeSupport::activeTheme;
    private transient OperationCatalogue catalogue;

    private boolean sdkReady;
    private boolean baking;
    private boolean textMode;
    private Integer pausedBeforeIndex;
    private Integer errorStepIndex;
    private String errorStepMessage;
    private double lastDurationMs = -1.0;

    private transient Runnable onRunRequested;
    private transient Runnable onStepOnceRequested;
    private transient Runnable onRecipeChanged;
    private transient Consumer<Boolean> onAutoBakeToggled;
    private transient Runnable onAddOperationRequested;
    private transient Runnable onSaveRecipesRequested;
    private transient Runnable onCollapseRequested;

    @SuppressWarnings("this-escape")
    public RecipePanel() {
        super(new BorderLayout(0, 0));
        setOpaque(true);
        setMinimumSize(new Dimension(220, 120));

        // 1. recipe.yaml IDE tab strip matching Workspace.tsx / EditorTabs.tsx
        tabTopLine = new JPanel();
        tabTopLine.setPreferredSize(new Dimension(10, 1));
        tabTopLine.setOpaque(true);

        tabGlyphLabel = new JLabel("Y");
        tabGlyphLabel.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10f));
        tabNameLabel = new JLabel(DecodeBoxMessages.get("decodebox.recipe.tab"));
        tabNameLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
        tabDirtyDot = new JLabel("\u25CF");
        tabDirtyDot.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 9f));
        tabDirtyDot.setVisible(false);

        JPanel tabContent = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        tabContent.setOpaque(false);
        tabContent.setBorder(BorderFactory.createEmptyBorder(0, 4, 0, 6));
        tabContent.add(tabGlyphLabel);
        tabContent.add(tabNameLabel);
        tabContent.add(tabDirtyDot);

        tabItem = new JPanel(new BorderLayout(0, 0));
        tabItem.setOpaque(true);
        tabItem.add(tabTopLine, BorderLayout.NORTH);
        tabItem.add(tabContent, BorderLayout.CENTER);

        textModeToggleButton =
                new JButton(DecodeBoxIcons.codeBraces(12, () -> themeSupplier.get().mutedText()));
        textModeToggleButton.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.textView"));
        textModeToggleButton.addActionListener(e -> setTextMode(!textMode));

        collapseButton =
                new JButton(DecodeBoxIcons.panelRight(12, () -> themeSupplier.get().faintText()));
        collapseButton.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.collapse"));
        collapseButton.addActionListener(
                e -> {
                    if (onCollapseRequested != null) {
                        onCollapseRequested.run();
                    }
                });

        JPanel tabActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 2, 2));
        tabActions.setOpaque(false);
        tabActions.add(textModeToggleButton);
        tabActions.add(collapseButton);

        tabStrip = new JPanel(new BorderLayout(0, 0));
        tabStrip.setOpaque(true);
        tabStrip.setPreferredSize(new Dimension(100, 28));
        tabStrip.add(tabItem, BorderLayout.WEST);
        tabStrip.add(tabActions, BorderLayout.EAST);

        // 2. Sub-header ("RECIPES  0" + breakpoint step / undo / redo / saved / new-clear)
        subTitleLabel =
                new JLabel(DecodeBoxMessages.get("decodebox.recipe.title").toUpperCase() + "  0");
        subTitleLabel.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 10.5f));

        pausedBadgeLabel = new JLabel("");
        pausedBadgeLabel.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10f));
        pausedBadgeLabel.setOpaque(true);
        pausedBadgeLabel.setBorder(BorderFactory.createEmptyBorder(1, 5, 1, 5));
        pausedBadgeLabel.setVisible(false);

        JPanel subLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        subLeft.setOpaque(false);
        subLeft.add(subTitleLabel);
        subLeft.add(pausedBadgeLabel);

        stepOnceButton =
                new JButton(DecodeBoxIcons.skipForward(11, () -> themeSupplier.get().mutedText()));
        stepOnceButton.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.step"));
        stepOnceButton.setEnabled(false);
        stepOnceButton.addActionListener(
                e -> {
                    if (onStepOnceRequested != null) {
                        onStepOnceRequested.run();
                    }
                });

        undoButton = new JButton(DecodeBoxIcons.undo(11, () -> themeSupplier.get().mutedText()));
        undoButton.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.undo"));
        undoButton.setEnabled(false);
        undoButton.addActionListener(e -> undo());

        redoButton = new JButton(DecodeBoxIcons.redo(11, () -> themeSupplier.get().mutedText()));
        redoButton.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.redo"));
        redoButton.setEnabled(false);
        redoButton.addActionListener(e -> redo());

        saveButton =
                new JButton(DecodeBoxIcons.bookmark(11, () -> themeSupplier.get().mutedText()));
        saveButton.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.save"));
        saveButton.addActionListener(
                e -> {
                    if (onSaveRecipesRequested != null) {
                        onSaveRecipesRequested.run();
                    }
                });

        clearButton = new JButton(DecodeBoxIcons.trash(11, () -> themeSupplier.get().mutedText()));
        clearButton.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.clear"));
        clearButton.setEnabled(false);
        clearButton.addActionListener(e -> clearRecipe());

        JPanel subRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 2, 1));
        subRight.setOpaque(false);
        subRight.add(stepOnceButton);
        subRight.add(undoButton);
        subRight.add(redoButton);
        subRight.add(saveButton);
        subRight.add(clearButton);

        subHeader = new ResponsiveBar(4, List.of(subLeft), List.of(subRight));

        // Error banner when SDK reports step error
        errorBannerArea = new JTextArea();
        errorBannerArea.setLineWrap(true);
        errorBannerArea.setWrapStyleWord(true);
        errorBannerArea.setEditable(false);
        errorBannerArea.setOpaque(false);
        errorBannerArea.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));

        errorBannerPanel = new JPanel(new BorderLayout(6, 0));
        errorBannerPanel.setOpaque(true);
        errorBannerPanel.setBorder(BorderFactory.createEmptyBorder(5, 10, 5, 10));
        errorBannerPanel.add(errorBannerArea, BorderLayout.CENTER);
        errorBannerPanel.setVisible(false);

        JPanel topStack = new JPanel(new BorderLayout(0, 0));
        topStack.setOpaque(false);
        topStack.add(tabStrip, BorderLayout.NORTH);
        JPanel subAndError = new JPanel(new BorderLayout(0, 0));
        subAndError.setOpaque(false);
        subAndError.add(subHeader, BorderLayout.NORTH);
        subAndError.add(errorBannerPanel, BorderLayout.SOUTH);
        topStack.add(subAndError, BorderLayout.CENTER);

        // 3. Visual Step List card (tracks viewport width so right-edge card buttons never clip)
        stepsContainer = new ScrollableStepsPanel();
        stepsContainer.setLayout(new BoxLayout(stepsContainer, BoxLayout.Y_AXIS));
        stepsContainer.setOpaque(true);
        stepsContainer.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        addOperationButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.recipe.addFirst"),
                        DecodeBoxIcons.plus(11, () -> themeSupplier.get().faintText()));
        addOperationButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        addOperationButton.setAlignmentX(Component.LEFT_ALIGNMENT);
        addOperationButton.setMaximumSize(new Dimension(Integer.MAX_VALUE, 32));
        addOperationButton.addActionListener(
                e -> {
                    if (onAddOperationRequested != null) {
                        onAddOperationRequested.run();
                    }
                });

        stepsScroll =
                new JScrollPane(
                        stepsContainer,
                        JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                        JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        stepsScroll.setBorder(BorderFactory.createEmptyBorder());
        stepsScroll.getVerticalScrollBar().setUnitIncrement(14);
        DecodeBoxScrollBarUI.apply(stepsScroll, () -> themeSupplier.get());

        // 4. YAML / JSON text editor card
        yamlTextArea = new JTextArea();
        yamlTextArea.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
        yamlTextArea.setMargin(new Insets(8, 10, 8, 10));
        yamlTextArea.setTabSize(2);
        JScrollPane textScroll = new JScrollPane(yamlTextArea);
        textScroll.setBorder(BorderFactory.createEmptyBorder());
        DecodeBoxScrollBarUI.apply(textScroll, () -> themeSupplier.get());

        applyTextButton = new JButton(DecodeBoxMessages.get("decodebox.recipe.applyText"));
        applyTextButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        applyTextButton.addActionListener(e -> applyEditedYamlOrJson());

        textValidationLabel = new JLabel(" ");
        textValidationLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));

        JPanel textBottom = new JPanel(new BorderLayout(8, 0));
        textBottom.setOpaque(false);
        textBottom.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        textBottom.add(textValidationLabel, BorderLayout.CENTER);
        textBottom.add(applyTextButton, BorderLayout.EAST);

        textModePanel = new JPanel(new BorderLayout(0, 0));
        textModePanel.setOpaque(true);
        textModePanel.add(textScroll, BorderLayout.CENTER);
        textModePanel.add(textBottom, BorderLayout.SOUTH);

        viewDeck.add(stepsScroll, CARD_VISUAL);
        viewDeck.add(textModePanel, CARD_TEXT);

        // 5. Footer bar ("Runs automatically" checkbox + ms duration + Run CTA)
        autoBakeCheck = new JCheckBox(DecodeBoxMessages.get("decodebox.recipe.autoBake"), true);
        autoBakeCheck.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        autoBakeCheck.addActionListener(
                e -> {
                    if (onAutoBakeToggled != null) {
                        onAutoBakeToggled.accept(autoBakeCheck.isSelected());
                    }
                });

        durationLabel = new JLabel("");
        durationLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));

        JPanel footerLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        footerLeft.setOpaque(false);
        footerLeft.add(autoBakeCheck);
        footerLeft.add(durationLabel);

        runButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.recipe.run"),
                        DecodeBoxIcons.play(11, () -> themeSupplier.get().primaryFg()));
        runButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        runButton.addActionListener(
                e -> {
                    if (onRunRequested != null) {
                        onRunRequested.run();
                    }
                });

        JPanel footerRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 4));
        footerRight.setOpaque(false);
        footerRight.add(runButton);

        footerPanel = new ResponsiveBar(4, List.of(footerLeft), List.of(footerRight));

        add(topStack, BorderLayout.NORTH);
        add(viewDeck, BorderLayout.CENTER);
        add(footerPanel, BorderLayout.SOUTH);

        this.argDebounceTimer =
                new Timer(
                        120,
                        e -> {
                            syncYamlEditorFromSteps();
                            if (onRecipeChanged != null) {
                                onRecipeChanged.run();
                            }
                        });
        this.argDebounceTimer.setRepeats(false);

        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(Shortcuts.UNDO, "recipeUndo");
        getActionMap()
                .put(
                        "recipeUndo",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                undo();
                            }
                        });
        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(Shortcuts.REDO, "recipeRedo");
        getActionMap()
                .put(
                        "recipeRedo",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                redo();
                            }
                        });

        refreshTheme();
        rebuildStepCards();
    }

    public void setThemeSupplier(Supplier<DecodeBoxTheme> themeSupplier) {
        if (themeSupplier != null) {
            this.themeSupplier = themeSupplier;
            refreshTheme();
        }
    }

    public void setCatalogue(OperationCatalogue catalogue) {
        this.catalogue = catalogue;
        rebuildStepCards();
    }

    public void setSdkReady(boolean sdkReady) {
        this.sdkReady = sdkReady;
        updateActionButtons();
    }

    public void setRunning(boolean baking) {
        this.baking = baking;
        updateActionButtons();
    }

    public void setAutoBakeSelected(boolean autoBake) {
        autoBakeCheck.setSelected(autoBake);
    }

    public boolean isAutoBakeSelected() {
        return autoBakeCheck.isSelected();
    }

    public void setLastDurationMs(double durationMs) {
        this.lastDurationMs = durationMs;
        if (durationMs >= 0.0) {
            durationLabel.setText(
                    DecodeBoxMessages.get(
                            "decodebox.status.duration", String.format("%.1f", durationMs)));
        } else {
            durationLabel.setText("");
        }
    }

    public void setPausedBeforeStep(Integer stepIndex) {
        if (Objects.equals(pausedBeforeIndex, stepIndex)
                && pausedBadgeLabel.isVisible() == (stepIndex != null)) {
            return;
        }
        this.pausedBeforeIndex = stepIndex;
        if (stepIndex != null) {
            pausedBadgeLabel.setText(
                    DecodeBoxMessages.get("decodebox.recipe.pausedAt", stepIndex + 1));
            pausedBadgeLabel.setVisible(true);
        } else {
            pausedBadgeLabel.setVisible(false);
        }
        updateActionButtons();
        rebuildStepCards();
    }

    public Integer getPausedBeforeStep() {
        return pausedBeforeIndex;
    }

    public void setStepError(Integer stepIndex, String message) {
        if (Objects.equals(errorStepIndex, stepIndex)
                && Objects.equals(errorStepMessage, message)) {
            return;
        }
        this.errorStepIndex = stepIndex;
        this.errorStepMessage = message;
        if (message != null && !message.isBlank()) {
            String display =
                    stepIndex != null
                            ? DecodeBoxMessages.get(
                                    "decodebox.recipe.stepFailed", stepIndex + 1, message)
                            : message;
            errorBannerArea.setText(display);
            errorBannerPanel.setVisible(true);
        } else {
            errorBannerPanel.setVisible(false);
        }
        rebuildStepCards();
    }

    public void addOperationStep(OperationInfo op) {
        if (op == null) {
            return;
        }
        pushUndoSnapshot();
        steps.add(
                new MutableStep(
                        generateUid(op.getId()),
                        op.getId(),
                        op.getArgs(),
                        false,
                        !op.getArgs().isEmpty(),
                        false));
        pausedBeforeIndex = null;
        clearStepErrorState();
        onStepsMutated();
    }

    public void setSteps(List<RecipeStepInfo> incomingSteps) {
        pushUndoSnapshot();
        steps.clear();
        if (incomingSteps != null) {
            for (RecipeStepInfo s : incomingSteps) {
                List<OperationArgInfo> resolvedArgs = resolveArgsWithCatalogue(s);
                String uid =
                        (s.getUid() == null || s.getUid().isBlank())
                                ? generateUid(s.getOpId())
                                : s.getUid();
                steps.add(
                        new MutableStep(
                                uid,
                                s.getOpId(),
                                resolvedArgs,
                                s.isDisabled(),
                                !resolvedArgs.isEmpty(),
                                false));
            }
        }
        pausedBeforeIndex = null;
        clearStepErrorState();
        onStepsMutated();
    }

    public void clearRecipe() {
        if (steps.isEmpty()) {
            return;
        }
        pushUndoSnapshot();
        steps.clear();
        pausedBeforeIndex = null;
        lastDurationMs = -1.0;
        durationLabel.setText("");
        clearStepErrorState();
        onStepsMutated();
    }

    public List<RecipeStepInfo> getSteps() {
        List<RecipeStepInfo> out = new ArrayList<>(steps.size());
        for (MutableStep s : steps) {
            out.add(s.toImmutable());
        }
        return Collections.unmodifiableList(out);
    }

    public int getStepCount() {
        return steps.size();
    }

    public int getEnabledStepCount() {
        int count = 0;
        for (MutableStep s : steps) {
            if (!s.disabled) {
                count++;
            }
        }
        return count;
    }

    /**
     * Returns the exact step prefix up to the first active enabled breakpoint, or all steps when no
     * breakpoint is hit. Matches {@code useStore.ts} {@code runRecipe()} semantics cleanly.
     */
    public StepExecutionPlan computeExecutionPlan(Integer explicitStepLimit) {
        if (steps.isEmpty()) {
            return new StepExecutionPlan(List.of(), null);
        }
        if (explicitStepLimit != null) {
            int bounded = Math.max(1, Math.min(steps.size(), explicitStepLimit));
            Integer nextPause = bounded < steps.size() ? bounded : null;
            List<RecipeStepInfo> slice = new ArrayList<>(bounded);
            for (int i = 0; i < bounded; i++) {
                slice.add(steps.get(i).toImmutable());
            }
            return new StepExecutionPlan(slice, nextPause);
        }
        for (int i = 0; i < steps.size(); i++) {
            MutableStep s = steps.get(i);
            if (!s.disabled && s.breakpoint) {
                List<RecipeStepInfo> prefix = new ArrayList<>(i);
                for (int j = 0; j < i; j++) {
                    prefix.add(steps.get(j).toImmutable());
                }
                return new StepExecutionPlan(prefix, i);
            }
        }
        return new StepExecutionPlan(getSteps(), null);
    }

    public record StepExecutionPlan(List<RecipeStepInfo> stepsToRun, Integer pausedBeforeIndex) {}

    public boolean canUndo() {
        return !undoStack.isEmpty();
    }

    public boolean canRedo() {
        return !redoStack.isEmpty();
    }

    public void undo() {
        if (undoStack.isEmpty()) {
            return;
        }
        redoStack.push(cloneSteps(steps));
        steps.clear();
        steps.addAll(cloneSteps(undoStack.pop()));
        pausedBeforeIndex = null;
        clearStepErrorState();
        rebuildAndNotifyWithoutPush();
    }

    public void redo() {
        if (redoStack.isEmpty()) {
            return;
        }
        undoStack.push(cloneSteps(steps));
        steps.clear();
        steps.addAll(cloneSteps(redoStack.pop()));
        pausedBeforeIndex = null;
        clearStepErrorState();
        rebuildAndNotifyWithoutPush();
    }

    public void moveStep(int index, int delta) {
        int target = index + delta;
        if (index < 0 || index >= steps.size() || target < 0 || target >= steps.size()) {
            return;
        }
        pushUndoSnapshot();
        MutableStep moved = steps.remove(index);
        steps.add(target, moved);
        pausedBeforeIndex = null;
        clearStepErrorState();
        onStepsMutated();
    }

    public void toggleStepDisabled(int index) {
        if (index < 0 || index >= steps.size()) {
            return;
        }
        pushUndoSnapshot();
        steps.get(index).disabled = !steps.get(index).disabled;
        pausedBeforeIndex = null;
        clearStepErrorState();
        onStepsMutated();
    }

    public void toggleStepBreakpoint(int index) {
        if (index < 0 || index >= steps.size()) {
            return;
        }
        pushUndoSnapshot();
        steps.get(index).breakpoint = !steps.get(index).breakpoint;
        pausedBeforeIndex = null;
        onStepsMutated();
    }

    public void removeStep(int index) {
        if (index < 0 || index >= steps.size()) {
            return;
        }
        pushUndoSnapshot();
        steps.remove(index);
        pausedBeforeIndex = null;
        clearStepErrorState();
        onStepsMutated();
    }

    public void setTextMode(boolean textMode) {
        this.textMode = textMode;
        if (textMode) {
            syncYamlEditorFromSteps();
            textValidationLabel.setText(" ");
        }
        viewCards.show(viewDeck, textMode ? CARD_TEXT : CARD_VISUAL);
        textModeToggleButton.setToolTipText(
                DecodeBoxMessages.get(
                        textMode ? "decodebox.recipe.visualView" : "decodebox.recipe.textView"));
        refreshTheme();
    }

    public boolean isTextMode() {
        return textMode;
    }

    public JButton getRunButton() {
        return runButton;
    }

    public JButton getClearButton() {
        return clearButton;
    }

    public JButton getUndoButton() {
        return undoButton;
    }

    public JButton getRedoButton() {
        return redoButton;
    }

    public JButton getStepOnceButton() {
        return stepOnceButton;
    }

    public JCheckBox getAutoBakeCheck() {
        return autoBakeCheck;
    }

    public JTextArea getYamlTextArea() {
        return yamlTextArea;
    }

    public JButton getApplyTextButton() {
        return applyTextButton;
    }

    public void setOnRunRequested(Runnable onRunRequested) {
        this.onRunRequested = onRunRequested;
    }

    public void setOnStepOnceRequested(Runnable onStepOnceRequested) {
        this.onStepOnceRequested = onStepOnceRequested;
    }

    public void setOnRecipeChanged(Runnable onRecipeChanged) {
        this.onRecipeChanged = onRecipeChanged;
    }

    public void setOnAutoBakeToggled(Consumer<Boolean> onAutoBakeToggled) {
        this.onAutoBakeToggled = onAutoBakeToggled;
    }

    public void setOnAddOperationRequested(Runnable onAddOperationRequested) {
        this.onAddOperationRequested = onAddOperationRequested;
    }

    public void setOnSaveRecipesRequested(Runnable onSaveRecipesRequested) {
        this.onSaveRecipesRequested = onSaveRecipesRequested;
    }

    public void setOnCollapseRequested(Runnable onCollapseRequested) {
        this.onCollapseRequested = onCollapseRequested;
    }

    /**
     * Serializes current recipe steps into clean human-readable YAML matching {@code recipe.yaml}.
     */
    public String toYamlText() {
        if (steps.isEmpty()) {
            return "steps: []\n";
        }
        StringBuilder sb = new StringBuilder("steps:\n");
        for (MutableStep s : steps) {
            sb.append("  - op: ").append(s.opId).append('\n');
            if (s.disabled) {
                sb.append("    disabled: true\n");
            }
            OperationInfo def = catalogue != null ? catalogue.findById(s.opId).orElse(null) : null;
            List<OperationArgInfo> nonDefaults = new ArrayList<>();
            for (OperationArgInfo arg : s.args) {
                OperationArgInfo defArg =
                        def == null
                                ? null
                                : def.getArgs().stream()
                                        .filter(a -> a.getName().equals(arg.getName()))
                                        .findFirst()
                                        .orElse(null);
                if (defArg == null
                        || !Objects.equals(
                                String.valueOf(defArg.getValue()), String.valueOf(arg.getValue()))
                        || !Objects.equals(defArg.getToggleValue(), arg.getToggleValue())) {
                    nonDefaults.add(arg);
                }
            }
            if (!nonDefaults.isEmpty()) {
                sb.append("    args:\n");
                for (OperationArgInfo arg : nonDefaults) {
                    sb.append("      ").append(arg.getName()).append(": ");
                    Object value =
                            arg.getToggleValue() == null
                                    ? arg.getValue()
                                    : Map.of(
                                            "value",
                                            arg.getValue(),
                                            "format",
                                            arg.getToggleValue());
                    sb.append(JsonCodec.stringify(value)).append('\n');
                }
            }
        }
        return sb.toString();
    }

    /**
     * Parses edited YAML or JSON recipe text strictly against the active SDK {@link
     * OperationCatalogue}, rejecting unknown operations or unknown arguments.
     */
    public static List<RecipeStepInfo> parseRecipeText(String rawText, OperationCatalogue cat) {
        if (cat == null) {
            throw new IllegalArgumentException(
                    DecodeBoxMessages.get("decodebox.recipe.noCatalogue"));
        }
        String trimmed = rawText == null ? "" : rawText.trim();
        if (trimmed.isEmpty() || "steps: []".equals(trimmed) || "[]".equals(trimmed)) {
            return List.of();
        }
        if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
            return parseJsonRecipe(trimmed, cat);
        }
        return parseYamlRecipe(trimmed, cat);
    }

    public void refreshTheme() {
        DecodeBoxTheme t = themeSupplier.get();
        setBackground(t.bg());
        setBorder(BorderFactory.createMatteBorder(0, 1, 0, 0, t.border()));

        tabStrip.setBackground(t.surface());
        tabStrip.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()));
        tabItem.setBackground(t.tabActiveBg());
        tabItem.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, t.border()));
        tabTopLine.setBackground(t.tabActiveLine());
        tabGlyphLabel.setForeground(t.error());
        tabNameLabel.setForeground(t.tabActiveFg());
        tabDirtyDot.setForeground(t.accentText());
        DecodeBoxUiStyle.configureButton(
                textModeToggleButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(2, 4, 2, 4),
                themeSupplier);
        DecodeBoxUiStyle.configureButton(
                collapseButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(2, 4, 2, 4),
                themeSupplier);

        subHeader.setBackground(t.bg());
        subHeader.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()));
        subTitleLabel.setForeground(t.faintText());
        pausedBadgeLabel.setBackground(t.warningWash());
        pausedBadgeLabel.setForeground(t.warning());
        DecodeBoxUiStyle.configureButton(
                stepOnceButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(3, 5, 3, 5),
                themeSupplier);
        DecodeBoxUiStyle.configureButton(
                undoButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(3, 5, 3, 5),
                themeSupplier);
        DecodeBoxUiStyle.configureButton(
                redoButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(3, 5, 3, 5),
                themeSupplier);
        DecodeBoxUiStyle.configureButton(
                saveButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(3, 5, 3, 5),
                themeSupplier);
        DecodeBoxUiStyle.configureButton(
                clearButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(3, 5, 3, 5),
                themeSupplier);

        errorBannerPanel.setBackground(t.errorWash());
        errorBannerPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.error()),
                        BorderFactory.createEmptyBorder(5, 10, 5, 10)));
        errorBannerArea.setForeground(t.error());

        stepsContainer.setBackground(t.bg());
        stepsScroll.setBackground(t.bg());
        if (stepsScroll.getViewport() != null) {
            stepsScroll.getViewport().setBackground(t.bg());
        }

        DecodeBoxUiStyle.configureButton(
                addOperationButton,
                DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOFT,
                new Insets(6, 12, 6, 12),
                themeSupplier);

        textModePanel.setBackground(t.bg());
        yamlTextArea.setBackground(t.secondarySurface());
        yamlTextArea.setForeground(t.text());
        yamlTextArea.setCaretColor(t.accentText());
        yamlTextArea.setSelectionColor(t.selectionBg());
        yamlTextArea.setSelectedTextColor(t.selectionFg());
        DecodeBoxUiStyle.configureButton(
                applyTextButton,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(4, 10, 4, 10),
                themeSupplier);
        textValidationLabel.setForeground(t.error());

        footerPanel.setBackground(t.surface());
        footerPanel.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()));
        DecodeBoxUiStyle.styleCheckBox(autoBakeCheck, themeSupplier);
        autoBakeCheck.setForeground(t.mutedText());
        durationLabel.setForeground(t.faintText());
        updateActionButtons();
        rebuildStepCards();
    }

    private void onStepsMutated() {
        syncYamlEditorFromSteps();
        rebuildStepCards();
        updateActionButtons();
        if (onRecipeChanged != null) {
            onRecipeChanged.run();
        }
    }

    private void rebuildAndNotifyWithoutPush() {
        syncYamlEditorFromSteps();
        rebuildStepCards();
        updateActionButtons();
        if (onRecipeChanged != null) {
            onRecipeChanged.run();
        }
    }

    private void syncYamlEditorFromSteps() {
        if (yamlTextArea != null) {
            String nextYaml = toYamlText();
            if (!nextYaml.equals(yamlTextArea.getText())) {
                yamlTextArea.setText(nextYaml);
                yamlTextArea.setCaretPosition(0);
            }
        }
    }

    private void applyEditedYamlOrJson() {
        try {
            List<RecipeStepInfo> parsed = parseRecipeText(yamlTextArea.getText(), catalogue);
            textValidationLabel.setText(" ");
            setSteps(parsed);
        } catch (IllegalArgumentException ex) {
            textValidationLabel.setText(ex.getMessage());
        }
    }

    private void clearStepErrorState() {
        errorStepIndex = null;
        errorStepMessage = null;
        if (errorBannerPanel != null) {
            errorBannerPanel.setVisible(false);
        }
    }

    private void pushUndoSnapshot() {
        undoStack.push(cloneSteps(steps));
        while (undoStack.size() > 50) {
            undoStack.removeLast();
        }
        redoStack.clear();
    }

    private static List<MutableStep> cloneSteps(List<MutableStep> src) {
        List<MutableStep> copy = new ArrayList<>(src.size());
        for (MutableStep s : src) {
            copy.add(s.copy());
        }
        return copy;
    }

    private void updateActionButtons() {
        if (tabDirtyDot == null) {
            return;
        }
        DecodeBoxTheme t = themeSupplier.get();
        boolean empty = steps.isEmpty();
        tabDirtyDot.setVisible(!empty);
        subTitleLabel.setText(
                DecodeBoxMessages.get("decodebox.recipe.title").toUpperCase()
                        + "  \u00B7  "
                        + steps.size());
        undoButton.setEnabled(!undoStack.isEmpty());
        redoButton.setEnabled(!redoStack.isEmpty());
        clearButton.setEnabled(!empty);
        stepOnceButton.setEnabled(sdkReady && !baking && pausedBeforeIndex != null);

        runButton.setEnabled(sdkReady && !baking && !empty);
        String runText;
        if (baking) {
            runText = DecodeBoxMessages.get("decodebox.recipe.running");
        } else if (autoBakeCheck.isSelected() && !empty) {
            runText = DecodeBoxMessages.get("decodebox.recipe.rerun");
        } else {
            runText = DecodeBoxMessages.get("decodebox.recipe.run");
        }
        runButton.setText(runText);
        DecodeBoxUiStyle.ButtonVariant variant =
                empty
                        ? DecodeBoxUiStyle.ButtonVariant.SECONDARY
                        : (autoBakeCheck.isSelected()
                                ? DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOFT
                                : DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOLID);
        DecodeBoxUiStyle.configureButton(
                runButton, variant, new Insets(5, 12, 5, 12), themeSupplier);
        if (variant == DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOLID) {
            runButton.setIcon(DecodeBoxIcons.play(11, () -> themeSupplier.get().primaryFg()));
        } else {
            runButton.setIcon(DecodeBoxIcons.play(11, t::accentText));
        }
    }

    private void rebuildStepCards() {
        DecodeBoxTheme t = themeSupplier.get();
        stepsContainer.removeAll();
        if (steps.isEmpty()) {
            JPanel emptyCard = new JPanel();
            emptyCard.setLayout(new BoxLayout(emptyCard, BoxLayout.Y_AXIS));
            emptyCard.setOpaque(true);
            emptyCard.setBackground(t.surface());
            emptyCard.setBorder(
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(t.border(), 1),
                            BorderFactory.createEmptyBorder(18, 14, 18, 14)));
            emptyCard.setAlignmentX(Component.LEFT_ALIGNMENT);

            JLabel emptyIcon = new JLabel(DecodeBoxIcons.layers(22, () -> t.accentText()));
            emptyIcon.setAlignmentX(Component.CENTER_ALIGNMENT);

            JLabel emptyTitle = new JLabel(DecodeBoxMessages.get("decodebox.recipe.emptyTitle"));
            emptyTitle.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12.5f));
            emptyTitle.setForeground(t.text());
            emptyTitle.setAlignmentX(Component.CENTER_ALIGNMENT);

            JTextArea emptyHint = new WrappedLabel(DecodeBoxMessages.get("decodebox.recipe.empty"));
            emptyHint.setLineWrap(true);
            emptyHint.setWrapStyleWord(true);
            emptyHint.setEditable(false);
            emptyHint.setOpaque(false);
            emptyHint.setForeground(t.faintText());
            emptyHint.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
            emptyHint.setBorder(BorderFactory.createEmptyBorder(2, 4, 8, 4));
            emptyHint.setAlignmentX(Component.CENTER_ALIGNMENT);

            addOperationButton.setText(DecodeBoxMessages.get("decodebox.recipe.addFirst"));
            addOperationButton.setAlignmentX(Component.CENTER_ALIGNMENT);
            addOperationButton.setMaximumSize(new Dimension(200, 30));

            emptyCard.add(emptyIcon);
            emptyCard.add(Box.createVerticalStrut(8));
            emptyCard.add(emptyTitle);
            emptyCard.add(Box.createVerticalStrut(4));
            emptyCard.add(emptyHint);
            emptyCard.add(Box.createVerticalStrut(6));
            emptyCard.add(addOperationButton);
            emptyCard.setMaximumSize(
                    new Dimension(Integer.MAX_VALUE, emptyCard.getPreferredSize().height + 24));

            stepsContainer.add(emptyCard);
        } else {
            for (int i = 0; i < steps.size(); i++) {
                stepsContainer.add(buildStepCard(i, steps.get(i), t));
                stepsContainer.add(Box.createVerticalStrut(6));
            }
            addOperationButton.setText(DecodeBoxMessages.get("decodebox.recipe.add"));
            addOperationButton.setAlignmentX(Component.LEFT_ALIGNMENT);
            addOperationButton.setMaximumSize(new Dimension(Integer.MAX_VALUE, 30));
            stepsContainer.add(addOperationButton);
        }
        stepsContainer.add(Box.createVerticalGlue());
        stepsContainer.revalidate();
        stepsContainer.repaint();
    }

    private JPanel buildStepCard(int index, MutableStep step, DecodeBoxTheme t) {
        OperationInfo op = catalogue != null ? catalogue.findById(step.opId).orElse(null) : null;
        String displayName = op != null ? op.getName() : step.opId;
        boolean failed = errorStepIndex != null && errorStepIndex == index;
        boolean paused = pausedBeforeIndex != null && pausedBeforeIndex == index;

        Color borderColor = failed ? t.error() : (paused ? t.accentLine() : t.border());
        JPanel card = new JPanel(new BorderLayout(0, 0));
        card.setOpaque(true);
        card.setBackground(t.surface());
        card.setBorder(BorderFactory.createLineBorder(borderColor, 1));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);

        // Card header
        JPanel header = new JPanel(new BorderLayout(2, 0));
        header.setOpaque(false);
        header.setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 2));

        JButton bpBtn =
                new JButton(
                        DecodeBoxIcons.breakpointDot(
                                10,
                                () ->
                                        step.breakpoint
                                                ? t.warning()
                                                : (paused ? t.accent() : t.faintText()),
                                step.breakpoint || paused));
        bpBtn.setToolTipText(
                DecodeBoxMessages.get(
                        step.breakpoint
                                ? "decodebox.recipe.breakpoint.clear"
                                : "decodebox.recipe.breakpoint.set"));
        DecodeBoxUiStyle.configureButton(
                bpBtn, DecodeBoxUiStyle.ButtonVariant.GHOST, new Insets(2, 3, 2, 3), themeSupplier);
        bpBtn.addActionListener(e -> toggleStepBreakpoint(index));

        JLabel idxLbl = new JLabel(String.valueOf(index + 1));
        idxLbl.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10f));
        idxLbl.setForeground(t.faintText());

        boolean hasArgs = !step.args.isEmpty();
        boolean isFlow = op != null && op.isFlowControl();
        JButton nameBtn =
                new JButton(
                        step.disabled
                                ? "<html><s>" + escapeHtml(displayName) + "</s></html>"
                                : displayName);
        if (hasArgs) {
            nameBtn.setIcon(DecodeBoxIcons.chevron(10, () -> t.faintText(), step.expanded));
            nameBtn.setHorizontalTextPosition(SwingConstants.LEFT);
        }
        nameBtn.setHorizontalAlignment(SwingConstants.LEFT);
        nameBtn.setFont(DecodeBoxTypography.monoFont(isFlow ? Font.ITALIC : Font.PLAIN, 11.5f));
        nameBtn.setForeground(step.disabled ? t.faintText() : (isFlow ? t.warning() : t.text()));
        if (op != null && !op.getDescription().isBlank()) {
            nameBtn.setToolTipText(op.getName() + " — " + op.getDescription());
        }
        nameBtn.setBorderPainted(false);
        nameBtn.setContentAreaFilled(false);
        nameBtn.setFocusPainted(false);
        nameBtn.setMargin(new Insets(1, 3, 1, 3));
        nameBtn.addActionListener(
                e -> {
                    if (hasArgs) {
                        step.expanded = !step.expanded;
                        rebuildStepCards();
                    }
                });

        JPanel leftGroup = new JPanel(new BorderLayout(3, 0));
        leftGroup.setOpaque(false);
        JPanel bpIdx = new JPanel(new FlowLayout(FlowLayout.LEFT, 2, 0));
        bpIdx.setOpaque(false);
        bpIdx.add(bpBtn);
        bpIdx.add(idxLbl);
        leftGroup.add(bpIdx, BorderLayout.WEST);
        leftGroup.add(nameBtn, BorderLayout.CENTER);

        JButton upBtn = new JButton(DecodeBoxIcons.arrowUp(10, () -> t.faintText()));
        upBtn.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.moveUp"));
        upBtn.setEnabled(index > 0);
        DecodeBoxUiStyle.configureButton(
                upBtn, DecodeBoxUiStyle.ButtonVariant.GHOST, new Insets(2, 3, 2, 3), themeSupplier);
        upBtn.addActionListener(e -> moveStep(index, -1));

        JButton downBtn = new JButton(DecodeBoxIcons.arrowDown(10, () -> t.faintText()));
        downBtn.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.moveDown"));
        downBtn.setEnabled(index < steps.size() - 1);
        DecodeBoxUiStyle.configureButton(
                downBtn,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(2, 3, 2, 3),
                themeSupplier);
        downBtn.addActionListener(e -> moveStep(index, 1));

        JButton eyeBtn =
                new JButton(
                        DecodeBoxIcons.eye(
                                11,
                                () -> step.disabled ? t.warning() : t.faintText(),
                                !step.disabled));
        eyeBtn.setToolTipText(
                DecodeBoxMessages.get(
                        step.disabled ? "decodebox.recipe.enable" : "decodebox.recipe.disable"));
        DecodeBoxUiStyle.configureButton(
                eyeBtn,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(2, 3, 2, 3),
                themeSupplier);
        eyeBtn.addActionListener(e -> toggleStepDisabled(index));

        JButton removeBtn = new JButton(DecodeBoxIcons.close(10, () -> t.error()));
        removeBtn.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.remove"));
        DecodeBoxUiStyle.configureButton(
                removeBtn,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(2, 3, 2, 3),
                themeSupplier);
        removeBtn.addActionListener(e -> removeStep(index));

        JPanel rightControls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        rightControls.setOpaque(false);
        rightControls.add(upBtn);
        rightControls.add(downBtn);
        rightControls.add(eyeBtn);
        rightControls.add(removeBtn);

        header.add(leftGroup, BorderLayout.CENTER);
        header.add(rightControls, BorderLayout.EAST);
        card.add(header, BorderLayout.NORTH);

        if (hasArgs && step.expanded) {
            OperationInfo stepFormOp =
                    new OperationInfo(
                            step.opId,
                            displayName,
                            op != null ? op.getCategory() : "",
                            op != null ? op.getDescription() : "",
                            op != null ? op.getAliases() : List.of(),
                            step.args,
                            isFlow);
            ArgumentsPanel inlineArgs = new ArgumentsPanel(true);
            inlineArgs.setThemeSupplier(themeSupplier);
            inlineArgs.setOperation(stepFormOp);
            inlineArgs.addChangeListener(
                    () -> {
                        step.args = new ArrayList<>(inlineArgs.collectUpdatedArgs());
                        argDebounceTimer.restart();
                    });
            inlineArgs.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()));
            card.add(inlineArgs, BorderLayout.CENTER);
        }

        if (failed && errorStepMessage != null) {
            JTextArea err = new JTextArea(errorStepMessage);
            err.setLineWrap(true);
            err.setWrapStyleWord(true);
            err.setEditable(false);
            err.setOpaque(true);
            err.setBackground(t.errorWash());
            err.setForeground(t.error());
            err.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
            err.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
            card.add(err, BorderLayout.SOUTH);
        }

        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, card.getPreferredSize().height));
        return card;
    }

    private static final class ScrollableStepsPanel extends JPanel implements Scrollable {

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
            return 64;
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

    private List<OperationArgInfo> resolveArgsWithCatalogue(RecipeStepInfo step) {
        OperationInfo op =
                catalogue != null ? catalogue.findById(step.getOpId()).orElse(null) : null;
        if (op == null) {
            return step.getArgs();
        }
        Map<String, OperationArgInfo> supplied = new LinkedHashMap<>();
        for (OperationArgInfo a : step.getArgs()) {
            supplied.put(a.getName(), a);
        }
        List<OperationArgInfo> merged = new ArrayList<>(op.getArgs().size());
        for (OperationArgInfo def : op.getArgs()) {
            OperationArgInfo override = supplied.get(def.getName());
            if (override != null) {
                merged.add(
                        def.withToggle(
                                override.getToggleValue() != null
                                        ? override.getToggleValue()
                                        : def.getToggleValue(),
                                override.getValue()));
            } else {
                merged.add(def);
            }
        }
        return merged;
    }

    private static List<RecipeStepInfo> parseJsonRecipe(String text, OperationCatalogue cat) {
        Object parsedValue = JsonCodec.parse(text);
        List<Object> rawList;
        if (parsedValue instanceof List<?> list) {
            rawList = new ArrayList<>(list);
        } else if (parsedValue instanceof Map<?, ?> map && map.get("steps") instanceof List<?>) {
            rawList = JsonCodec.asList(map.get("steps"));
        } else {
            throw new IllegalArgumentException(
                    DecodeBoxMessages.get("decodebox.recipe.expectedSteps"));
        }
        List<RecipeStepInfo> out = new ArrayList<>(rawList.size());
        for (int i = 0; i < rawList.size(); i++) {
            Map<String, Object> m = JsonCodec.asMap(rawList.get(i));
            String opId = JsonCodec.asString(m, "op", JsonCodec.asString(m, "opId", ""));
            boolean disabled = JsonCodec.asBoolean(m, "disabled", false);
            Map<String, Object> argsObj = readArguments(m.getOrDefault("args", Map.of()), i);
            out.add(buildValidatedStep(i, opId, disabled, argsObj, cat));
        }
        return out;
    }

    private static Map<String, Object> readArguments(Object args, int idx) {
        if (args instanceof Map<?, ?>) {
            return JsonCodec.asMap(args);
        }
        if (args instanceof List<?> list) {
            Map<String, Object> values = new LinkedHashMap<>();
            for (Object entry : list) {
                Map<String, Object> arg = JsonCodec.asMap(entry);
                if (!(arg.get("name") instanceof String name)
                        || values.containsKey(name)
                        || !arg.containsKey("value")
                        || arg.get("value") == null) {
                    throw new IllegalArgumentException(
                            DecodeBoxMessages.get("decodebox.recipe.invalidArgs", idx + 1));
                }
                Object value = arg.get("value");
                if (arg.get("toggleValue") != null) {
                    value = Map.of("value", value, "format", arg.get("toggleValue"));
                }
                values.put(name, value);
            }
            return values;
        }
        throw new IllegalArgumentException(
                DecodeBoxMessages.get("decodebox.recipe.invalidArgs", idx + 1));
    }

    private static List<RecipeStepInfo> parseYamlRecipe(String text, OperationCatalogue cat) {
        String[] lines = text.split("\\r?\\n");
        List<RecipeStepInfo> out = new ArrayList<>();
        String curOp = null;
        boolean curDisabled = false;
        Map<String, Object> curArgs = new LinkedHashMap<>();
        boolean inArgs = false;

        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#") || "steps:".equals(line)) {
                continue;
            }
            if (line.startsWith("- op:") || line.startsWith("-op:") || line.startsWith("- opId:")) {
                if (curOp != null) {
                    out.add(buildValidatedStep(out.size(), curOp, curDisabled, curArgs, cat));
                }
                int colon = line.indexOf(':');
                curOp = unquoteYaml(line.substring(colon + 1).trim());
                curDisabled = false;
                curArgs = new LinkedHashMap<>();
                inArgs = false;
            } else if ("disabled: true".equals(line)) {
                curDisabled = true;
                inArgs = false;
            } else if ("args:".equals(line)) {
                inArgs = true;
            } else if (inArgs && line.contains(":")) {
                int colon = line.indexOf(':');
                String k = unquoteYaml(line.substring(0, colon).trim());
                String v = line.substring(colon + 1).trim();
                if (curArgs.containsKey(k)) {
                    throw new IllegalArgumentException(
                            DecodeBoxMessages.get("decodebox.recipe.invalidArgs", out.size() + 1));
                }
                curArgs.put(k, parseYamlScalar(v));
            } else if (line.contains(":")) {
                inArgs = false;
                int colon = line.indexOf(':');
                String k = line.substring(0, colon).trim();
                String v = unquoteYaml(line.substring(colon + 1).trim());
                if ("disabled".equals(k)) {
                    curDisabled = Boolean.parseBoolean(v);
                } else if ("op".equals(k) || "opId".equals(k)) {
                    curOp = v;
                }
            } else {
                throw new IllegalArgumentException(
                        DecodeBoxMessages.get("decodebox.recipe.unknownLine", line));
            }
        }
        if (curOp != null) {
            out.add(buildValidatedStep(out.size(), curOp, curDisabled, curArgs, cat));
        }
        return out;
    }

    private static RecipeStepInfo buildValidatedStep(
            int idx,
            String opId,
            boolean disabled,
            Map<String, Object> argOverrides,
            OperationCatalogue cat) {
        if (opId == null || opId.isBlank()) {
            throw new IllegalArgumentException(
                    DecodeBoxMessages.get("decodebox.recipe.missingOp", idx + 1));
        }
        OperationInfo def =
                cat.findById(opId)
                        .orElseThrow(
                                () ->
                                        new IllegalArgumentException(
                                                DecodeBoxMessages.get(
                                                        "decodebox.recipe.unknownOp",
                                                        idx + 1,
                                                        opId)));
        if (argOverrides != null) {
            for (String key : argOverrides.keySet()) {
                boolean known = def.getArgs().stream().anyMatch(a -> a.getName().equals(key));
                if (!known) {
                    throw new IllegalArgumentException(
                            DecodeBoxMessages.get(
                                    "decodebox.recipe.unknownArg", idx + 1, def.getName(), key));
                }
            }
        }
        List<OperationArgInfo> resolved = new ArrayList<>(def.getArgs().size());
        for (OperationArgInfo base : def.getArgs()) {
            if (argOverrides != null && argOverrides.containsKey(base.getName())) {
                Object value = argOverrides.get(base.getName());
                String format = base.getToggleValue();
                if (value instanceof Map<?, ?> toggle) {
                    format = toggle.get("format") instanceof String s ? s : null;
                    if (format == null || !base.getToggleValues().contains(format)) {
                        throw invalidArgument(idx, base);
                    }
                    value = toggle.get("value");
                }
                if (!base.acceptsValue(value)) {
                    throw invalidArgument(idx, base);
                }
                resolved.add(base.withToggle(format, value));
            } else {
                resolved.add(base);
            }
        }
        return new RecipeStepInfo(generateUid(def.getId()), def.getId(), resolved, disabled);
    }

    private static IllegalArgumentException invalidArgument(int idx, OperationArgInfo arg) {
        return new IllegalArgumentException(
                DecodeBoxMessages.get("decodebox.recipe.invalidArg", idx + 1, arg.getName()));
    }

    private static String unquoteYaml(String s) {
        if (s.length() >= 2
                && ((s.startsWith("\"") && s.endsWith("\""))
                        || (s.startsWith("'") && s.endsWith("'")))) {
            return s.substring(1, s.length() - 1)
                    .replace("\\n", "\n")
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\");
        }
        return s;
    }

    private static Object parseYamlScalar(String s) {
        if (s.startsWith("\"") || s.startsWith("{")) {
            return JsonCodec.parse(s);
        }
        if (s.startsWith("'")) {
            return unquoteYaml(s);
        }
        if ("true".equalsIgnoreCase(s) || "false".equalsIgnoreCase(s)) {
            return Boolean.parseBoolean(s);
        }
        try {
            if (!s.isEmpty() && !s.contains(".") && s.matches("-?\\d+")) {
                return Long.parseLong(s);
            }
            if (s.matches("-?\\d+\\.\\d+")) {
                return Double.parseDouble(s);
            }
        } catch (NumberFormatException ignored) {
        }
        return s;
    }

    private static String generateUid(String opId) {
        return opId + "-" + UUID.randomUUID().toString().substring(0, 6);
    }

    private static String escapeHtml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
