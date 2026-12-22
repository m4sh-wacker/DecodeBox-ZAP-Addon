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
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.SpinnerNumberModel;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.OperationArgInfo;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxScrollBarUI;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;
import org.zaproxy.zap.utils.ZapTextField;

/**
 * Compact, collapsible dynamic operation argument form generated from SDK {@link OperationArgInfo}
 * metadata and styled with {@link DecodeBoxTheme} tokens.
 *
 * <p>Supports all SDK argument types ({@code string}, {@code number}, {@code boolean}, {@code
 * option}, {@code toggleString}, {@code textarea}), preserves integer vs decimal return semantics,
 * and notifies listeners immediately when any value changes so Auto Bake stays reactive.
 */
public class ArgumentsPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private record OptionChoice(String value, String displayText) {
        @Override
        public String toString() {
            return displayText;
        }
    }

    private interface ArgAccessor {
        String name();

        Object readValue();

        void applyStepValue(OperationArgInfo stepArg);
    }

    private final JPanel headerBar;
    private final JButton collapseToggleButton;
    private final JLabel argCountChip;
    private final JButton resetButton;
    private final JLabel flowControlBanner;
    private final JPanel formPanel;
    private final JScrollPane scrollPane;
    private final JPanel collapsibleBody;

    private final transient List<ArgAccessor> accessors = new ArrayList<>();
    private final transient List<Runnable> changeListeners = new ArrayList<>();

    private transient Supplier<DecodeBoxTheme> themeSupplier = ThemeSupport::activeTheme;
    private transient OperationInfo currentOperation;
    private final boolean compactInline;
    private boolean collapsed = false;
    private boolean suppressChangeNotifications = false;

    @SuppressWarnings("this-escape")
    public ArgumentsPanel() {
        this(false);
    }

    @SuppressWarnings("this-escape")
    public ArgumentsPanel(boolean compactInline) {
        super(new BorderLayout(0, 0));
        this.compactInline = compactInline;

        collapseToggleButton = new JButton(DecodeBoxMessages.get("decodebox.args.title"));
        collapseToggleButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
        collapseToggleButton.setBorderPainted(false);
        collapseToggleButton.setContentAreaFilled(false);
        collapseToggleButton.setFocusPainted(false);
        collapseToggleButton.setMargin(new Insets(2, 2, 2, 6));
        collapseToggleButton.addActionListener(e -> setCollapsed(!collapsed));

        argCountChip = new JLabel("");
        argCountChip.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10f));

        resetButton = new JButton(DecodeBoxMessages.get("decodebox.action.resetArgs"));
        resetButton.setMargin(new Insets(1, 8, 1, 8));
        resetButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        resetButton.setVisible(false);
        resetButton.addActionListener(e -> resetToDefaults());

        JPanel leftHdr = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        leftHdr.setOpaque(false);
        leftHdr.add(collapseToggleButton);
        leftHdr.add(argCountChip);

        JPanel rightHdr = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        rightHdr.setOpaque(false);
        rightHdr.add(resetButton);

        headerBar = new JPanel(new BorderLayout());
        headerBar.setBorder(BorderFactory.createEmptyBorder(3, 6, 3, 6));
        headerBar.add(leftHdr, BorderLayout.WEST);
        headerBar.add(rightHdr, BorderLayout.EAST);

        flowControlBanner = new JLabel(DecodeBoxMessages.get("decodebox.ops.flowcontrol.notice"));
        flowControlBanner.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
        flowControlBanner.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        flowControlBanner.setVisible(false);

        formPanel = new JPanel(new GridBagLayout());
        formPanel.setBorder(BorderFactory.createEmptyBorder(4, 8, 6, 8));
        scrollPane = new JScrollPane(formPanel);
        scrollPane.setBorder(BorderFactory.createEmptyBorder());
        DecodeBoxScrollBarUI.apply(scrollPane, () -> themeSupplier.get());

        collapsibleBody = new JPanel(new BorderLayout());
        if (!compactInline) {
            collapsibleBody.add(flowControlBanner, BorderLayout.NORTH);
            collapsibleBody.add(scrollPane, BorderLayout.CENTER);
            add(headerBar, BorderLayout.NORTH);
            add(collapsibleBody, BorderLayout.CENTER);
        } else {
            add(formPanel, BorderLayout.CENTER);
        }

        applyTheme(themeSupplier.get());
    }

    public void setThemeSupplier(Supplier<DecodeBoxTheme> themeSupplier) {
        if (themeSupplier != null) {
            this.themeSupplier = themeSupplier;
            applyTheme(themeSupplier.get());
        }
    }

    public void addChangeListener(Runnable listener) {
        if (listener != null) {
            changeListeners.add(listener);
        }
    }

    public boolean isCollapsed() {
        return collapsed;
    }

    public void setCollapsed(boolean collapsed) {
        this.collapsed = collapsed;
        collapsibleBody.setVisible(!collapsed);
        updateCollapseIcon();
        revalidate();
        repaint();
    }

    public void setOperation(OperationInfo operation) {
        this.currentOperation = operation;
        rebuildForm();
    }

    public void applyStepArguments(List<OperationArgInfo> stepArgs) {
        if (stepArgs == null || stepArgs.isEmpty()) {
            return;
        }
        suppressChangeNotifications = true;
        try {
            Map<String, OperationArgInfo> byName = new LinkedHashMap<>();
            for (OperationArgInfo arg : stepArgs) {
                byName.put(arg.getName(), arg);
            }
            for (ArgAccessor accessor : accessors) {
                OperationArgInfo override = byName.get(accessor.name());
                if (override != null) {
                    accessor.applyStepValue(override);
                }
            }
        } finally {
            suppressChangeNotifications = false;
        }
    }

    public void resetToDefaults() {
        rebuildForm();
        notifyArgumentsChanged();
    }

    /**
     * Collects current argument values in the exact SDK {@code Arguments} map shape.
     *
     * @throws IllegalArgumentException if any numeric input cannot be parsed within bounds.
     */
    public Map<String, Object> collectArguments() {
        Map<String, Object> result = new LinkedHashMap<>();
        for (ArgAccessor accessor : accessors) {
            result.put(accessor.name(), accessor.readValue());
        }
        return result;
    }

    /**
     * Returns updated {@link OperationArgInfo} snapshots preserving full SDK arg metadata while
     * reflecting current form control edits for {@code DecodeBox.bake()}.
     */
    public List<OperationArgInfo> collectUpdatedArgs() {
        if (currentOperation == null) {
            return List.of();
        }
        Map<String, OperationArgInfo> byName = new LinkedHashMap<>();
        for (OperationArgInfo base : currentOperation.getArgs()) {
            byName.put(base.getName(), base);
        }
        for (ArgAccessor accessor : accessors) {
            OperationArgInfo base = byName.get(accessor.name());
            if (base == null) {
                continue;
            }
            Object raw = accessor.readValue();
            if (base.getType() == org.owasp.decodebox.zap.model.ArgType.TOGGLE_STRING
                    && raw instanceof Map<?, ?> m) {
                Object fmt = m.get("format");
                Object val = m.get("value");
                byName.put(
                        base.getName(),
                        base.withToggle(
                                fmt == null ? base.getToggleValue() : String.valueOf(fmt), val));
            } else {
                byName.put(base.getName(), base.withValue(raw));
            }
        }
        return List.copyOf(byName.values());
    }

    public void refreshTheme() {
        applyTheme(themeSupplier.get());
    }

    public void applyTheme(DecodeBoxTheme t) {
        if (t == null || headerBar == null) {
            return;
        }
        setBackground(t.surface());
        headerBar.setVisible(!compactInline);
        headerBar.setBackground(t.secondarySurface());
        headerBar.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(3, 6, 3, 6)));
        collapseToggleButton.setForeground(t.mutedText());
        updateCollapseIcon();
        argCountChip.setForeground(t.faintText());
        DecodeBoxUiStyle.configureButton(
                resetButton,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(2, 8, 2, 8),
                themeSupplier);
        flowControlBanner.setBackground(t.warningWash());
        flowControlBanner.setOpaque(true);
        flowControlBanner.setForeground(t.warning());
        formPanel.setBackground(t.surface());
        scrollPane.setBackground(t.surface());
        scrollPane.getViewport().setBackground(t.surface());
        styleChildrenRecursively(formPanel, t);
        repaint();
    }

    @Override
    public void updateUI() {
        super.updateUI();
        if (themeSupplier != null) {
            applyTheme(themeSupplier.get());
        }
    }

    private void updateCollapseIcon() {
        if (collapseToggleButton != null) {
            collapseToggleButton.setIcon(
                    DecodeBoxIcons.chevron(11, () -> themeSupplier.get().mutedText(), !collapsed));
        }
    }

    private void notifyArgumentsChanged() {
        if (suppressChangeNotifications) {
            return;
        }
        for (Runnable listener : changeListeners) {
            listener.run();
        }
    }

    private void rebuildForm() {
        suppressChangeNotifications = true;
        try {
            formPanel.removeAll();
            accessors.clear();

            if (currentOperation == null) {
                flowControlBanner.setVisible(false);
                resetButton.setVisible(false);
                argCountChip.setText("");
                scrollPane.setPreferredSize(new Dimension(100, 28));
                revalidate();
                repaint();
                return;
            }

            flowControlBanner.setVisible(currentOperation.isFlowControl());
            List<OperationArgInfo> args = currentOperation.getArgs();
            resetButton.setVisible(!args.isEmpty());
            argCountChip.setText(args.isEmpty() ? "" : "(" + args.size() + ")");

            if (args.isEmpty()) {
                JLabel empty = new JLabel(DecodeBoxMessages.get("decodebox.args.none"));
                empty.setForeground(themeSupplier.get().faintText());
                empty.setFont(DecodeBoxTypography.uiFont(Font.ITALIC, 11.5f));
                GridBagConstraints gbc = new GridBagConstraints();
                gbc.gridx = 0;
                gbc.gridy = 0;
                gbc.anchor = GridBagConstraints.WEST;
                gbc.weightx = 1.0;
                gbc.insets = new Insets(2, 2, 2, 2);
                formPanel.add(empty, gbc);
                scrollPane.setPreferredSize(
                        new Dimension(100, currentOperation.isFlowControl() ? 32 : 28));
                styleChildrenRecursively(formPanel, themeSupplier.get());
                revalidate();
                repaint();
                return;
            }

            int row = 0;
            for (OperationArgInfo arg : args) {
                row = addArgRow(arg, row);
            }

            GridBagConstraints filler = new GridBagConstraints();
            filler.gridx = 0;
            filler.gridy = row;
            filler.weighty = 1.0;
            JPanel spacer = new JPanel();
            spacer.setOpaque(false);
            formPanel.add(spacer, filler);

            int estimatedHeight = Math.min(180, Math.max(48, args.size() * 44 + 10));
            scrollPane.setPreferredSize(new Dimension(100, estimatedHeight));
            styleChildrenRecursively(formPanel, themeSupplier.get());
            revalidate();
            repaint();
        } finally {
            suppressChangeNotifications = false;
        }
    }

    private int addArgRow(OperationArgInfo arg, int row) {
        switch (arg.getType()) {
            case BOOLEAN -> {
                JCheckBox checkBox =
                        new JCheckBox(arg.getName(), arg.getValue() instanceof Boolean b && b);
                checkBox.setOpaque(false);
                checkBox.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
                if (arg.getHint() != null && !arg.getHint().isBlank()) {
                    checkBox.setToolTipText(arg.getHint());
                }
                checkBox.addActionListener(e -> notifyArgumentsChanged());

                GridBagConstraints gbc = new GridBagConstraints();
                gbc.gridx = 0;
                gbc.gridy = row;
                gbc.gridwidth = 2;
                gbc.anchor = GridBagConstraints.WEST;
                gbc.fill = GridBagConstraints.HORIZONTAL;
                gbc.weightx = 1.0;
                gbc.insets = new Insets(3, 2, 3, 2);
                formPanel.add(checkBox, gbc);

                accessors.add(
                        new ArgAccessor() {
                            @Override
                            public String name() {
                                return arg.getName();
                            }

                            @Override
                            public Object readValue() {
                                return checkBox.isSelected();
                            }

                            @Override
                            public void applyStepValue(OperationArgInfo stepArg) {
                                checkBox.setSelected(stepArg.getValue() instanceof Boolean b && b);
                            }
                        });
                return row + 1;
            }
            case TEXTAREA -> {
                JTextArea textArea =
                        new JTextArea(
                                arg.getValue() == null ? "" : String.valueOf(arg.getValue()),
                                3,
                                20);
                textArea.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
                textArea.setMargin(new Insets(4, 6, 4, 6));
                if (arg.getHint() != null && !arg.getHint().isBlank()) {
                    textArea.setToolTipText(arg.getHint());
                }
                textArea.getDocument().addDocumentListener(simpleDocListener());
                JScrollPane areaScroll = new JScrollPane(textArea);
                areaScroll.setPreferredSize(new Dimension(200, 62));
                DecodeBoxScrollBarUI.apply(areaScroll, () -> themeSupplier.get());
                addLabeledControl(arg, areaScroll, row);

                accessors.add(
                        new ArgAccessor() {
                            @Override
                            public String name() {
                                return arg.getName();
                            }

                            @Override
                            public Object readValue() {
                                return textArea.getText();
                            }

                            @Override
                            public void applyStepValue(OperationArgInfo stepArg) {
                                textArea.setText(
                                        stepArg.getValue() == null
                                                ? ""
                                                : String.valueOf(stepArg.getValue()));
                            }
                        });
                return row + 2;
            }
            case OPTION -> {
                JComboBox<OptionChoice> combo = new JComboBox<>();
                combo.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
                OptionChoice initialChoice = null;
                String defaultVal = arg.getValue() == null ? "" : String.valueOf(arg.getValue());
                for (String opt : arg.getOptions()) {
                    OptionChoice item = new OptionChoice(opt, arg.formatOptionDisplay(opt));
                    combo.addItem(item);
                    if (opt.equals(defaultVal)) {
                        initialChoice = item;
                    }
                }
                if (initialChoice != null) {
                    combo.setSelectedItem(initialChoice);
                }
                Runnable updateTooltip =
                        () -> {
                            String selected = Objects.toString(combo.getSelectedItem(), "");
                            combo.setToolTipText(
                                    arg.getHint() == null || arg.getHint().isBlank()
                                            ? selected
                                            : selected + " — " + arg.getHint());
                        };
                updateTooltip.run();
                if (compactInline) {
                    combo.setPrototypeDisplayValue(new OptionChoice("", "Standard (RFC 4648)"));
                    combo.setMinimumSize(new Dimension(60, 24));
                }
                combo.addActionListener(
                        e -> {
                            updateTooltip.run();
                            notifyArgumentsChanged();
                        });
                addLabeledControl(arg, combo, row);

                accessors.add(
                        new ArgAccessor() {
                            @Override
                            public String name() {
                                return arg.getName();
                            }

                            @Override
                            public Object readValue() {
                                OptionChoice sel = (OptionChoice) combo.getSelectedItem();
                                return sel == null ? defaultVal : sel.value();
                            }

                            @Override
                            public void applyStepValue(OperationArgInfo stepArg) {
                                String target =
                                        stepArg.getValue() == null
                                                ? ""
                                                : String.valueOf(stepArg.getValue());
                                for (int i = 0; i < combo.getItemCount(); i++) {
                                    if (combo.getItemAt(i).value().equals(target)) {
                                        combo.setSelectedIndex(i);
                                        return;
                                    }
                                }
                            }
                        });
                return row + 2;
            }
            case NUMBER -> {
                boolean decimal = isDecimal(arg.getValue(), arg.getMin(), arg.getMax());
                SpinnerNumberModel model = createNumberModel(arg, decimal);
                JSpinner spinner = new JSpinner(model);
                spinner.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
                if (!decimal) {
                    spinner.setEditor(new JSpinner.NumberEditor(spinner, "#"));
                }
                StringBuilder tip = new StringBuilder();
                if (arg.getHint() != null && !arg.getHint().isBlank()) {
                    tip.append(arg.getHint());
                }
                if (arg.getMin() != null || arg.getMax() != null) {
                    if (!tip.isEmpty()) {
                        tip.append(" ");
                    }
                    tip.append("[");
                    tip.append(arg.getMin() != null ? formatBound(arg.getMin(), decimal) : "-∞");
                    tip.append(" .. ");
                    tip.append(arg.getMax() != null ? formatBound(arg.getMax(), decimal) : "+∞");
                    tip.append("]");
                }
                if (!tip.isEmpty()) {
                    spinner.setToolTipText(tip.toString());
                }
                spinner.addChangeListener(e -> notifyArgumentsChanged());
                addLabeledControl(arg, spinner, row);

                accessors.add(
                        new ArgAccessor() {
                            @Override
                            public String name() {
                                return arg.getName();
                            }

                            @Override
                            public Object readValue() {
                                try {
                                    spinner.commitEdit();
                                } catch (ParseException ex) {
                                    throw new IllegalArgumentException(
                                            DecodeBoxMessages.get(
                                                    "decodebox.args.invalidNumber",
                                                    arg.getName(),
                                                    ex.getMessage()),
                                            ex);
                                }
                                Object val = spinner.getValue();
                                if (val instanceof Number n) {
                                    if (decimal) {
                                        return n.doubleValue();
                                    }
                                    return n.longValue();
                                }
                                return val;
                            }

                            @Override
                            public void applyStepValue(OperationArgInfo stepArg) {
                                if (stepArg.getValue() instanceof Number n) {
                                    if (decimal) {
                                        spinner.setValue(Double.valueOf(n.doubleValue()));
                                    } else {
                                        spinner.setValue(Long.valueOf(Math.round(n.doubleValue())));
                                    }
                                }
                            }
                        });
                return row + 2;
            }
            case TOGGLE_STRING -> {
                JComboBox<String> fmtCombo = new JComboBox<>();
                fmtCombo.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
                List<String> formats = arg.getToggleValues();
                String defaultFmt =
                        arg.getToggleValue() != null
                                ? arg.getToggleValue()
                                : (formats.isEmpty() ? "UTF-8" : formats.get(0));
                for (String fmt : formats) {
                    fmtCombo.addItem(fmt);
                }
                fmtCombo.setSelectedItem(defaultFmt);
                fmtCombo.addActionListener(e -> notifyArgumentsChanged());

                ZapTextField textField =
                        new ZapTextField(
                                arg.getValue() == null ? "" : String.valueOf(arg.getValue()));
                textField.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
                if (arg.getHint() != null && !arg.getHint().isBlank()) {
                    textField.setPrompt(arg.getHint());
                    textField.setToolTipText(arg.getHint());
                }
                textField.getDocument().addDocumentListener(simpleDocListener());

                JPanel comboPanel = new JPanel(new BorderLayout(4, 0));
                comboPanel.setOpaque(false);
                comboPanel.add(fmtCombo, BorderLayout.WEST);
                comboPanel.add(textField, BorderLayout.CENTER);
                addLabeledControl(arg, comboPanel, row);

                accessors.add(
                        new ArgAccessor() {
                            @Override
                            public String name() {
                                return arg.getName();
                            }

                            @Override
                            public Object readValue() {
                                Map<String, Object> obj = new LinkedHashMap<>();
                                obj.put("value", textField.getText());
                                Object fmt = fmtCombo.getSelectedItem();
                                obj.put("format", fmt == null ? defaultFmt : String.valueOf(fmt));
                                return obj;
                            }

                            @Override
                            public void applyStepValue(OperationArgInfo stepArg) {
                                textField.setText(
                                        stepArg.getValue() == null
                                                ? ""
                                                : String.valueOf(stepArg.getValue()));
                                if (stepArg.getToggleValue() != null) {
                                    fmtCombo.setSelectedItem(stepArg.getToggleValue());
                                }
                            }
                        });
                return row + 2;
            }
            case STRING -> {
                ZapTextField textField =
                        new ZapTextField(
                                arg.getValue() == null ? "" : String.valueOf(arg.getValue()));
                textField.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 12f));
                if (arg.getHint() != null && !arg.getHint().isBlank()) {
                    textField.setPrompt(arg.getHint());
                    textField.setToolTipText(arg.getHint());
                }
                textField.getDocument().addDocumentListener(simpleDocListener());
                addLabeledControl(arg, textField, row);

                accessors.add(
                        new ArgAccessor() {
                            @Override
                            public String name() {
                                return arg.getName();
                            }

                            @Override
                            public Object readValue() {
                                return textField.getText();
                            }

                            @Override
                            public void applyStepValue(OperationArgInfo stepArg) {
                                textField.setText(
                                        stepArg.getValue() == null
                                                ? ""
                                                : String.valueOf(stepArg.getValue()));
                            }
                        });
                return row + 2;
            }
        }
        return row + 1;
    }

    private DocumentListener simpleDocListener() {
        return new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                notifyArgumentsChanged();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                notifyArgumentsChanged();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                notifyArgumentsChanged();
            }
        };
    }

    /** Stacks label neatly above control just like {@code ArgControls.tsx} to prevent clipping. */
    private void addLabeledControl(OperationArgInfo arg, JComponent control, int row) {
        JLabel label = new JLabel(arg.getName());
        label.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        if (arg.getHint() != null && !arg.getHint().isBlank()) {
            label.setToolTipText(arg.getHint());
        }

        GridBagConstraints labelGbc = new GridBagConstraints();
        labelGbc.gridx = 0;
        labelGbc.gridy = row;
        labelGbc.gridwidth = 2;
        labelGbc.anchor = GridBagConstraints.WEST;
        labelGbc.fill = GridBagConstraints.HORIZONTAL;
        labelGbc.insets = new Insets(4, 2, 1, 2);
        formPanel.add(label, labelGbc);

        GridBagConstraints ctrlGbc = new GridBagConstraints();
        ctrlGbc.gridx = 0;
        ctrlGbc.gridy = row + 1;
        ctrlGbc.gridwidth = 2;
        ctrlGbc.fill = GridBagConstraints.HORIZONTAL;
        ctrlGbc.weightx = 1.0;
        ctrlGbc.insets = new Insets(0, 2, 3, 2);
        formPanel.add(control, ctrlGbc);
    }

    private void styleChildrenRecursively(JComponent root, DecodeBoxTheme t) {
        for (var comp : root.getComponents()) {
            if (comp instanceof JLabel lbl) {
                lbl.setForeground(t.faintText());
            } else if (comp instanceof JCheckBox cb) {
                DecodeBoxUiStyle.styleCheckBox(cb, themeSupplier);
            } else if (comp instanceof ZapTextField tf) {
                DecodeBoxUiStyle.styleTextInput(tf, new Insets(4, 6, 4, 6), themeSupplier);
            } else if (comp instanceof JTextArea ta) {
                ta.setOpaque(true);
                ta.setBackground(t.secondarySurface());
                ta.setForeground(t.text());
                ta.setCaretColor(t.accentText());
                ta.setSelectionColor(t.selectionBg());
                ta.setSelectedTextColor(t.selectionFg());
            } else if (comp instanceof JComboBox<?> combo) {
                DecodeBoxUiStyle.styleComboBox(combo, themeSupplier);
            } else if (comp instanceof JSpinner sp) {
                DecodeBoxUiStyle.styleSpinner(sp, themeSupplier);
            }
            if (comp instanceof JComponent child) {
                styleChildrenRecursively(child, t);
            }
        }
    }

    private static boolean isDecimal(Object value, Double min, Double max) {
        if (value instanceof Double d && d != Math.rint(d)) {
            return true;
        }
        if (min != null && min != Math.rint(min)) {
            return true;
        }
        return max != null && max != Math.rint(max);
    }

    private static SpinnerNumberModel createNumberModel(OperationArgInfo arg, boolean decimal) {
        double rawDefault = arg.getValue() instanceof Number n ? n.doubleValue() : 0.0;
        if (decimal) {
            Double min = arg.getMin();
            Double max = arg.getMax();
            return new SpinnerNumberModel(
                    Double.valueOf(rawDefault), min, max, Double.valueOf(0.1));
        }
        long def = Math.round(rawDefault);
        Long min = arg.getMin() != null ? Long.valueOf(Math.round(arg.getMin())) : null;
        Long max = arg.getMax() != null ? Long.valueOf(Math.round(arg.getMax())) : null;
        return new SpinnerNumberModel(Long.valueOf(def), min, max, Long.valueOf(1L));
    }

    private static String formatBound(double value, boolean decimal) {
        return decimal ? String.valueOf(value) : String.valueOf(Math.round(value));
    }
}
