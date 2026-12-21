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
import java.awt.Insets;
import java.awt.LayoutManager;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.OperationArgInfo;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;

/**
 * Compact horizontal Operation Control Toolbar positioned above the center workspace editors.
 *
 * <p>Displays the currently selected SDK operation, provides a toggleable expandable drawer hosting
 * {@link ArgumentsPanel} populated strictly from real SDK {@link OperationArgInfo} metadata, a
 * prominent primary Run action, synchronized Auto Bake toggle, quick add-to-recipe button, and
 * contextual Hints toggle.
 */
public class OperationControlBarPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private final JPanel toolbarRow;
    private final JPanel leftControls;
    private final JPanel rightControls;
    private final JLabel selectedPrefixLabel;
    private final JButton operationPickerButton;
    private final JLabel flowControlTag;
    private final JButton argumentsButton;
    private final JButton addToRecipeButton;
    private final JButton hintsToggleButton;
    private final JCheckBox autoBakeCheckBox;
    private final JButton runButton;

    private final JPanel argsDrawerPanel;
    private final ArgumentsPanel argumentsPanel;

    private transient Supplier<DecodeBoxTheme> themeSupplier = ThemeSupport::activeTheme;
    private transient OperationInfo currentOperation;
    private boolean sdkReady;
    private boolean running;
    private boolean recipeFallbackAvailable;
    private boolean argumentsExpanded;
    private boolean hintsActive;
    private boolean suppressEvents;

    private transient Runnable onSelectOperationRequested;
    private transient Runnable onRunRequested;
    private transient Runnable onArgumentsChanged;
    private transient Runnable onAddToRecipeRequested;
    private transient Runnable onHintsToggleRequested;
    private transient Consumer<Boolean> onAutoBakeToggled;

    @SuppressWarnings("this-escape")
    public OperationControlBarPanel() {
        super(new BorderLayout(0, 0));
        setOpaque(true);

        selectedPrefixLabel = new JLabel(DecodeBoxMessages.get("decodebox.control.selectedPrefix"));
        selectedPrefixLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));

        operationPickerButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.control.noOp"),
                        DecodeBoxIcons.fileCode(12, () -> themeSupplier.get().faintText()));
        operationPickerButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        operationPickerButton.setToolTipText(DecodeBoxMessages.get("decodebox.control.noOp.hint"));
        operationPickerButton.addActionListener(
                e -> {
                    if (onSelectOperationRequested != null) {
                        onSelectOperationRequested.run();
                    }
                });

        flowControlTag = new JLabel(DecodeBoxMessages.get("decodebox.ops.flowcontrol.badge"));
        flowControlTag.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10f));
        flowControlTag.setBorder(BorderFactory.createEmptyBorder(1, 5, 1, 5));
        flowControlTag.setOpaque(true);
        flowControlTag.setVisible(false);

        argumentsButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.control.args"),
                        DecodeBoxIcons.sliders(11, () -> themeSupplier.get().mutedText()));
        argumentsButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        argumentsButton.setToolTipText(DecodeBoxMessages.get("decodebox.control.argsTooltip"));
        argumentsButton.setEnabled(false);
        argumentsButton.addActionListener(e -> setArgumentsExpanded(!argumentsExpanded));

        addToRecipeButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.control.addToRecipe"),
                        DecodeBoxIcons.plus(11, () -> themeSupplier.get().mutedText()));
        addToRecipeButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        addToRecipeButton.setToolTipText(
                DecodeBoxMessages.get("decodebox.control.addToRecipe.tooltip"));
        addToRecipeButton.setEnabled(false);
        addToRecipeButton.addActionListener(
                e -> {
                    if (onAddToRecipeRequested != null) {
                        onAddToRecipeRequested.run();
                    }
                });

        leftControls = new JPanel(new ControlWrapLayout(FlowLayout.LEFT, 5, 3));
        leftControls.setOpaque(false);
        leftControls.add(selectedPrefixLabel);
        leftControls.add(operationPickerButton);
        leftControls.add(flowControlTag);
        leftControls.add(argumentsButton);
        leftControls.add(addToRecipeButton);

        hintsToggleButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.detect.hintsToggle"),
                        DecodeBoxIcons.sparkles(11, () -> themeSupplier.get().mutedText()));
        hintsToggleButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        hintsToggleButton.setToolTipText(DecodeBoxMessages.get("decodebox.detect.hintsTooltip"));
        hintsToggleButton.addActionListener(
                e -> {
                    if (onHintsToggleRequested != null) {
                        onHintsToggleRequested.run();
                    }
                });

        autoBakeCheckBox = new JCheckBox(DecodeBoxMessages.get("decodebox.action.autoBake"), true);
        autoBakeCheckBox.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        autoBakeCheckBox.setToolTipText(DecodeBoxMessages.get("decodebox.action.autoBake.tooltip"));
        autoBakeCheckBox.addActionListener(
                e -> {
                    if (!suppressEvents && onAutoBakeToggled != null) {
                        onAutoBakeToggled.accept(autoBakeCheckBox.isSelected());
                    }
                });

        runButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.action.execute"),
                        DecodeBoxIcons.play(11, () -> Color.WHITE));
        runButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        runButton.setToolTipText(
                DecodeBoxMessages.get(
                        "decodebox.action.execute.tooltip", Shortcuts.text(Shortcuts.RUN)));
        runButton.setEnabled(false);
        runButton.addActionListener(
                e -> {
                    if (onRunRequested != null) {
                        onRunRequested.run();
                    }
                });

        rightControls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 3));
        rightControls.setOpaque(false);
        rightControls.add(hintsToggleButton);
        rightControls.add(autoBakeCheckBox);
        rightControls.add(runButton);

        toolbarRow = new JPanel(new ResponsiveToolbarLayout());
        toolbarRow.setOpaque(true);
        toolbarRow.add(leftControls);
        toolbarRow.add(rightControls);

        argumentsPanel = new ArgumentsPanel(false);
        argumentsPanel.addChangeListener(
                () -> {
                    if (!suppressEvents && onArgumentsChanged != null) {
                        onArgumentsChanged.run();
                    }
                });

        argsDrawerPanel = new JPanel(new BorderLayout(0, 0));
        argsDrawerPanel.setOpaque(true);
        argsDrawerPanel.add(argumentsPanel, BorderLayout.CENTER);
        argsDrawerPanel.setVisible(false);

        add(toolbarRow, BorderLayout.NORTH);
        add(argsDrawerPanel, BorderLayout.CENTER);

        applyTheme(themeSupplier.get());
    }

    public void setThemeSupplier(Supplier<DecodeBoxTheme> themeSupplier) {
        if (themeSupplier != null) {
            this.themeSupplier = themeSupplier;
            argumentsPanel.setThemeSupplier(themeSupplier);
            applyTheme(themeSupplier.get());
        }
    }

    public void setOperation(OperationInfo operation) {
        this.currentOperation = operation;
        suppressEvents = true;
        try {
            argumentsPanel.setOperation(operation);
        } finally {
            suppressEvents = false;
        }
        if (operation == null) {
            operationPickerButton.setText(DecodeBoxMessages.get("decodebox.control.noOp"));
            operationPickerButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
            operationPickerButton.setToolTipText(
                    DecodeBoxMessages.get("decodebox.control.noOp.hint"));
            flowControlTag.setVisible(false);
            argumentsButton.setText(DecodeBoxMessages.get("decodebox.control.args"));
            setArgumentsExpanded(false);
        } else {
            operationPickerButton.setText(operation.getName());
            operationPickerButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
            String desc =
                    operation.getDescription().isBlank()
                            ? operation.getCategory()
                            : operation.getDescription();
            operationPickerButton.setToolTipText(operation.getCategory() + " — " + desc);
            flowControlTag.setVisible(operation.isFlowControl());
            int count = operation.getArgs().size();
            argumentsButton.setText(
                    count > 0
                            ? DecodeBoxMessages.get("decodebox.control.argsCount", count)
                            : DecodeBoxMessages.get("decodebox.control.args"));
            if (count == 0) {
                setArgumentsExpanded(false);
            }
        }
        updateActionStates();
        applyTheme(themeSupplier.get());
    }

    public OperationInfo getCurrentOperation() {
        return currentOperation;
    }

    public void setSdkReady(boolean sdkReady) {
        this.sdkReady = sdkReady;
        updateActionStates();
        applyTheme(themeSupplier.get());
    }

    public void setRunning(boolean running) {
        this.running = running;
        updateActionStates();
        applyTheme(themeSupplier.get());
    }

    public void setRecipeFallbackAvailable(boolean available) {
        if (this.recipeFallbackAvailable != available) {
            this.recipeFallbackAvailable = available;
            updateActionStates();
            applyTheme(themeSupplier.get());
        }
    }

    public void setAutoBakeSelected(boolean selected) {
        suppressEvents = true;
        try {
            if (autoBakeCheckBox.isSelected() != selected) {
                autoBakeCheckBox.setSelected(selected);
            }
        } finally {
            suppressEvents = false;
        }
    }

    public boolean isAutoBakeSelected() {
        return autoBakeCheckBox.isSelected();
    }

    public void setArgumentsExpanded(boolean expanded) {
        boolean next = expanded && currentOperation != null;
        this.argumentsExpanded = next;
        argumentsPanel.setCollapsed(false);
        argsDrawerPanel.setVisible(next);
        applyTheme(themeSupplier.get());
        revalidate();
        repaint();
    }

    public boolean isArgumentsExpanded() {
        return argumentsExpanded;
    }

    public void setHintsActive(boolean hintsActive) {
        if (this.hintsActive != hintsActive) {
            this.hintsActive = hintsActive;
            applyTheme(themeSupplier.get());
        }
    }

    public Map<String, Object> collectArguments() {
        return argumentsPanel.collectArguments();
    }

    public List<OperationArgInfo> collectUpdatedArgs() {
        return argumentsPanel.collectUpdatedArgs();
    }

    public ArgumentsPanel getArgumentsPanel() {
        return argumentsPanel;
    }

    public JButton getOperationPickerButton() {
        return operationPickerButton;
    }

    public JButton getArgumentsButton() {
        return argumentsButton;
    }

    public JButton getAddToRecipeButton() {
        return addToRecipeButton;
    }

    public JButton getHintsToggleButton() {
        return hintsToggleButton;
    }

    public JCheckBox getAutoBakeCheckBox() {
        return autoBakeCheckBox;
    }

    public JButton getRunButton() {
        return runButton;
    }

    public void setOnSelectOperationRequested(Runnable callback) {
        this.onSelectOperationRequested = callback;
    }

    public void setOnRunRequested(Runnable callback) {
        this.onRunRequested = callback;
    }

    public void setOnArgumentsChanged(Runnable callback) {
        this.onArgumentsChanged = callback;
    }

    public void setOnAddToRecipeRequested(Runnable callback) {
        this.onAddToRecipeRequested = callback;
    }

    public void setOnHintsToggleRequested(Runnable callback) {
        this.onHintsToggleRequested = callback;
    }

    public void setOnAutoBakeToggled(Consumer<Boolean> callback) {
        this.onAutoBakeToggled = callback;
    }

    public void refreshTheme() {
        applyTheme(themeSupplier.get());
    }

    public void applyTheme(DecodeBoxTheme t) {
        if (t == null) {
            return;
        }
        setBackground(t.surface());
        toolbarRow.setBackground(t.surface());
        toolbarRow.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(3, 8, 3, 8)));

        selectedPrefixLabel.setForeground(t.faintText());
        operationPickerButton.setIcon(
                DecodeBoxIcons.fileCode(
                        12,
                        () ->
                                currentOperation == null
                                        ? t.faintText()
                                        : (currentOperation.isFlowControl()
                                                ? t.warning()
                                                : t.accentText())));
        DecodeBoxUiStyle.configureButton(
                operationPickerButton,
                DecodeBoxUiStyle.ButtonVariant.SURFACE,
                new Insets(3, 8, 3, 8),
                themeSupplier);

        flowControlTag.setBackground(t.warningWash());
        flowControlTag.setForeground(t.warning());

        argumentsButton.setIcon(
                DecodeBoxIcons.sliders(
                        11, () -> argumentsExpanded ? t.accentText() : t.mutedText()));
        DecodeBoxUiStyle.configureButton(
                argumentsButton,
                argumentsExpanded
                        ? DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOFT
                        : DecodeBoxUiStyle.ButtonVariant.SURFACE,
                new Insets(3, 8, 3, 8),
                themeSupplier);

        DecodeBoxUiStyle.configureButton(
                addToRecipeButton,
                DecodeBoxUiStyle.ButtonVariant.SURFACE,
                new Insets(3, 8, 3, 8),
                themeSupplier);

        hintsToggleButton.setIcon(
                DecodeBoxIcons.sparkles(11, () -> hintsActive ? t.accentText() : t.mutedText()));
        DecodeBoxUiStyle.configureButton(
                hintsToggleButton,
                hintsActive
                        ? DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOFT
                        : DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(3, 8, 3, 8),
                themeSupplier);

        DecodeBoxUiStyle.styleCheckBox(autoBakeCheckBox, themeSupplier);
        autoBakeCheckBox.setForeground(t.mutedText());

        boolean runEnabled = runButton.isEnabled();
        DecodeBoxUiStyle.ButtonVariant runVariant =
                runEnabled
                        ? DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOLID
                        : DecodeBoxUiStyle.ButtonVariant.SECONDARY;
        DecodeBoxUiStyle.configureButton(
                runButton, runVariant, new Insets(4, 14, 4, 14), themeSupplier);
        runButton.setIcon(
                DecodeBoxIcons.play(
                        11,
                        () ->
                                runVariant == DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOLID
                                        ? Color.WHITE
                                        : t.faintText()));

        argsDrawerPanel.setBackground(t.secondarySurface());
        argsDrawerPanel.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()));
        argumentsPanel.refreshTheme();
    }

    private void updateActionStates() {
        boolean hasOp = currentOperation != null;
        boolean standaloneRunnable = hasOp && !currentOperation.isFlowControl();
        boolean canRun = sdkReady && !running && (standaloneRunnable || recipeFallbackAvailable);

        argumentsButton.setEnabled(hasOp && sdkReady);
        addToRecipeButton.setEnabled(hasOp && sdkReady);
        runButton.setEnabled(canRun);
        runButton.setText(
                running
                        ? DecodeBoxMessages.get("decodebox.recipe.running")
                        : DecodeBoxMessages.get("decodebox.action.execute"));
        if (hasOp && currentOperation.isFlowControl() && !recipeFallbackAvailable) {
            runButton.setToolTipText(DecodeBoxMessages.get("decodebox.ops.flowcontrol.notice"));
        } else if (recipeFallbackAvailable && !standaloneRunnable) {
            runButton.setToolTipText(
                    DecodeBoxMessages.get(
                            "decodebox.control.runRecipeTooltip", Shortcuts.text(Shortcuts.RUN)));
        } else {
            runButton.setToolTipText(
                    DecodeBoxMessages.get(
                            "decodebox.action.execute.tooltip", Shortcuts.text(Shortcuts.RUN)));
        }
    }

    /**
     * Responsive toolbar layout placing left operation controls and right execution actions on a
     * single row on wide viewports, or giving left controls the full width on row 1 with right
     * actions right-aligned beneath on row 2 when narrow (zero button truncation).
     */
    private final class ResponsiveToolbarLayout implements LayoutManager {

        private static final int GROUP_GAP = 8;

        @Override
        public void addLayoutComponent(String name, Component comp) {}

        @Override
        public void removeLayoutComponent(Component comp) {}

        private int resolveWidth(Container target) {
            int w = target.getWidth();
            Container p = target;
            while (w <= 0 && p.getParent() != null) {
                p = p.getParent();
                w = p.getWidth();
            }
            return w > 0 ? w : 680;
        }

        private int singleRowWidth(Container group) {
            int w = 0;
            Insets in = group.getInsets();
            int gap = group.getLayout() instanceof FlowLayout fl ? fl.getHgap() : 5;
            boolean first = true;
            for (Component c : group.getComponents()) {
                if (!c.isVisible()) {
                    continue;
                }
                if (!first) {
                    w += gap;
                }
                w += c.getPreferredSize().width;
                first = false;
            }
            return w + in.left + in.right + gap * 2;
        }

        @Override
        public Dimension preferredLayoutSize(Container target) {
            synchronized (target.getTreeLock()) {
                Insets in = target.getInsets();
                int availW = Math.max(200, resolveWidth(target) - in.left - in.right);
                Dimension rightPref = rightControls.getPreferredSize();
                int leftNatW = singleRowWidth(leftControls);
                ControlWrapLayout wrapLayout = (ControlWrapLayout) leftControls.getLayout();
                if (leftNatW + GROUP_GAP + rightPref.width <= availW) {
                    Dimension leftOneRow = wrapLayout.preferredSizeForWidth(leftControls, leftNatW);
                    int h = Math.max(leftOneRow.height, rightPref.height) + in.top + in.bottom;
                    return new Dimension(
                            leftNatW + GROUP_GAP + rightPref.width + in.left + in.right, h);
                }
                Dimension leftWrapped = wrapLayout.preferredSizeForWidth(leftControls, availW);
                int h = leftWrapped.height + rightPref.height + in.top + in.bottom;
                return new Dimension(
                        Math.max(leftWrapped.width, rightPref.width) + in.left + in.right, h);
            }
        }

        @Override
        public Dimension minimumLayoutSize(Container target) {
            Insets in = target.getInsets();
            Dimension r = rightControls.getMinimumSize();
            return new Dimension(
                    Math.max(220, r.width) + in.left + in.right, r.height + in.top + in.bottom);
        }

        @Override
        public void layoutContainer(Container target) {
            synchronized (target.getTreeLock()) {
                Insets in = target.getInsets();
                int availW = Math.max(180, target.getWidth() - in.left - in.right);
                Dimension rightPref = rightControls.getPreferredSize();
                int leftNatW = singleRowWidth(leftControls);
                ControlWrapLayout wrapLayout = (ControlWrapLayout) leftControls.getLayout();
                if (leftNatW + GROUP_GAP + rightPref.width <= availW) {
                    int leftW = Math.max(120, availW - GROUP_GAP - rightPref.width);
                    int rowH =
                            Math.max(
                                    wrapLayout.preferredSizeForWidth(leftControls, leftW).height,
                                    rightPref.height);
                    leftControls.setBounds(in.left, in.top, leftW, rowH);
                    rightControls.setBounds(
                            in.left + availW - rightPref.width, in.top, rightPref.width, rowH);
                } else {
                    Dimension leftWrapped = wrapLayout.preferredSizeForWidth(leftControls, availW);
                    leftControls.setBounds(in.left, in.top, availW, leftWrapped.height);
                    rightControls.setBounds(
                            in.left, in.top + leftWrapped.height, availW, rightPref.height);
                }
                leftControls.doLayout();
                rightControls.doLayout();
            }
        }
    }

    /** Flowing horizontal layout that wraps onto secondary lines smoothly on narrow panels. */
    private static final class ControlWrapLayout extends FlowLayout {

        private static final long serialVersionUID = 1L;

        ControlWrapLayout(int align, int hgap, int vgap) {
            super(align, hgap, vgap);
        }

        @Override
        public Dimension preferredLayoutSize(Container target) {
            int targetWidth = target.getWidth();
            Container p = target;
            while (targetWidth <= 0 && p.getParent() != null) {
                p = p.getParent();
                targetWidth = p.getWidth();
            }
            if (targetWidth <= 0) {
                targetWidth = 580;
            }
            return preferredSizeForWidth(target, targetWidth);
        }

        Dimension preferredSizeForWidth(Container target, int targetWidth) {
            synchronized (target.getTreeLock()) {
                Insets insets = target.getInsets();
                int maxWidth =
                        Math.max(140, targetWidth - insets.left - insets.right - getHgap() * 2);
                int rowW = 0;
                int rowH = 0;
                int totalW = 0;
                int totalH = insets.top + insets.bottom + getVgap() * 2;
                for (int i = 0; i < target.getComponentCount(); i++) {
                    Component m = target.getComponent(i);
                    if (!m.isVisible()) {
                        continue;
                    }
                    Dimension d = m.getPreferredSize();
                    int neededW = rowW > 0 ? rowW + getHgap() + d.width : d.width;
                    if (rowW > 0 && neededW > maxWidth) {
                        totalW = Math.max(totalW, rowW);
                        totalH += rowH + getVgap();
                        rowW = 0;
                        rowH = 0;
                    }
                    rowW = rowW == 0 ? d.width : rowW + getHgap() + d.width;
                    rowH = Math.max(rowH, d.height);
                }
                totalW = Math.max(totalW, rowW);
                totalH += rowH;
                return new Dimension(totalW + insets.left + insets.right + getHgap() * 2, totalH);
            }
        }
    }
}
