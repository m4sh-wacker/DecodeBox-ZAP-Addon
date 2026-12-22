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
package org.owasp.decodebox.zap.ui.theme;

import java.awt.AlphaComposite;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.GeneralPath;
import java.util.function.Supplier;
import javax.swing.AbstractButton;
import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JRadioButton;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.border.Border;
import javax.swing.plaf.basic.BasicButtonUI;
import javax.swing.plaf.basic.BasicComboBoxUI;
import javax.swing.plaf.basic.BasicSpinnerUI;
import javax.swing.plaf.basic.BasicTabbedPaneUI;
import javax.swing.text.JTextComponent;

/**
 * Shared Swing styling primitives translating OWASP DecodeBox's {@code theme.css} and {@code
 * primitives.tsx} components cleanly across Workbench and Settings windows without FlatLaf/Metal
 * light/dark color bleed-through.
 */
public final class DecodeBoxUiStyle {

    public enum ButtonVariant {
        PRIMARY_SOLID,
        PRIMARY_SOFT,
        SECONDARY,
        SURFACE,
        GHOST
    }

    private static final String VARIANT_PROP = "decodebox.buttonVariant";
    private static final String PADDING_PROP = "decodebox.buttonPadding";
    private static final String SUPPLIER_PROP = "decodebox.themeSupplier";
    private static final String HOVER_INSTALLED = "decodebox.hoverInstalled";
    private static final String ENABLED_INSTALLED = "decodebox.enabledInstalled";
    private static final String HOVERED_PROP = "decodebox.hovered";

    private DecodeBoxUiStyle() {}

    public static void configureButton(
            AbstractButton button,
            ButtonVariant variant,
            Insets padding,
            Supplier<DecodeBoxTheme> themeSupplier) {
        button.putClientProperty(VARIANT_PROP, variant);
        button.putClientProperty(PADDING_PROP, padding);
        button.putClientProperty(SUPPLIER_PROP, themeSupplier);
        boolean follow = themeSupplier.get().followsZap();
        button.setFocusPainted(follow);
        button.setRolloverEnabled(true);
        if (follow) {
            if (button.getUI() instanceof FlatCleanButtonUI) button.updateUI();
        } else if (!(button.getUI() instanceof FlatCleanButtonUI)) {
            button.setUI(new FlatCleanButtonUI());
        }
        if (!Boolean.TRUE.equals(button.getClientProperty(HOVER_INSTALLED))) {
            button.putClientProperty(HOVER_INSTALLED, Boolean.TRUE);
            button.addMouseListener(
                    new MouseAdapter() {
                        @Override
                        public void mouseEntered(MouseEvent e) {
                            button.putClientProperty(HOVERED_PROP, Boolean.TRUE);
                            applyButtonTheme(button);
                        }

                        @Override
                        public void mouseExited(MouseEvent e) {
                            button.putClientProperty(HOVERED_PROP, Boolean.FALSE);
                            applyButtonTheme(button);
                        }
                    });
        }
        if (!Boolean.TRUE.equals(button.getClientProperty(ENABLED_INSTALLED))) {
            button.putClientProperty(ENABLED_INSTALLED, Boolean.TRUE);
            button.addPropertyChangeListener("enabled", evt -> applyButtonTheme(button));
        }
        applyButtonTheme(button);
    }

    public static void applyButtonTheme(AbstractButton button) {
        Object supObj = button.getClientProperty(SUPPLIER_PROP);
        Object varObj = button.getClientProperty(VARIANT_PROP);
        Object padObj = button.getClientProperty(PADDING_PROP);
        if (!(supObj instanceof Supplier<?> rawSup) || !(varObj instanceof ButtonVariant variant)) {
            return;
        }
        @SuppressWarnings("unchecked")
        DecodeBoxTheme t = ((Supplier<DecodeBoxTheme>) rawSup).get();
        if (t == null) {
            return;
        }
        Insets pad = padObj instanceof Insets i ? i : new Insets(4, 10, 4, 10);
        boolean enabled = button.isEnabled();
        boolean hovered = enabled && Boolean.TRUE.equals(button.getClientProperty(HOVERED_PROP));
        boolean selected = button instanceof JToggleButton && button.isSelected();

        Color bg;
        Color fg;
        Color borderColor;
        if (!enabled) {
            switch (variant) {
                case PRIMARY_SOLID -> {
                    if (t.isDark()) {
                        bg = blendColor(t.accent(), t.surface(), 0.38);
                        fg = blendColor(t.primaryFg(), t.mutedText(), 0.85);
                    } else {
                        bg = blendColor(t.accent(), t.secondarySurface(), 0.16);
                        fg = blendColor(t.text(), t.mutedText(), 0.80);
                    }
                    borderColor = blendColor(t.accentLine(), t.border(), 0.40);
                }
                case PRIMARY_SOFT, SECONDARY, SURFACE -> {
                    bg = t.secondarySurface();
                    fg = blendColor(t.mutedText(), t.faintText(), 0.65);
                    borderColor = t.border();
                }
                case GHOST -> {
                    bg = t.secondarySurface();
                    fg = t.faintText();
                    borderColor = null;
                }
                default -> {
                    bg = t.secondarySurface();
                    fg = t.faintText();
                    borderColor = t.border();
                }
            }
        } else {
            switch (variant) {
                case PRIMARY_SOLID -> {
                    bg =
                            t.followsZap()
                                    ? t.primaryBg()
                                    : hovered
                                            ? blendColor(t.accent(), t.statusFg(), 0.14)
                                            : t.accent();
                    fg = t.primaryFg();
                    borderColor = t.accent();
                }
                case PRIMARY_SOFT -> {
                    bg =
                            (hovered || selected)
                                    ? blendColor(t.accent(), t.surface(), 0.30)
                                    : t.accentSoft();
                    fg = t.text();
                    borderColor = hovered ? t.accent() : t.accentLine();
                }
                case SECONDARY -> {
                    bg = hovered ? t.elevatedSurface() : t.secondarySurface();
                    fg = t.text();
                    borderColor = hovered ? t.borderStrong() : t.border();
                }
                case SURFACE -> {
                    bg = (hovered || selected) ? t.elevatedSurface() : t.surface();
                    fg = hovered ? t.text() : t.mutedText();
                    borderColor = hovered ? t.borderStrong() : t.border();
                }
                case GHOST -> {
                    bg = (hovered || selected) ? t.elevatedSurface() : t.secondarySurface();
                    fg = (hovered || selected) ? t.text() : t.mutedText();
                    borderColor = (hovered || selected) ? t.border() : null;
                }
                default -> {
                    bg = t.surface();
                    fg = t.text();
                    borderColor = t.border();
                }
            }
        }
        button.setOpaque(variant != ButtonVariant.GHOST || (enabled && (hovered || selected)));
        button.setBackground(bg);
        button.setForeground(fg);
        Border inner = BorderFactory.createEmptyBorder(pad.top, pad.left, pad.bottom, pad.right);
        Border outer =
                borderColor != null
                        ? BorderFactory.createLineBorder(borderColor, 1)
                        : BorderFactory.createEmptyBorder(1, 1, 1, 1);
        button.setBorder(BorderFactory.createCompoundBorder(outer, inner));
        button.repaint();
    }

    public static void styleTextInput(
            JTextComponent field, Insets padding, Supplier<DecodeBoxTheme> themeSupplier) {
        field.putClientProperty(SUPPLIER_PROP, themeSupplier);
        field.putClientProperty(PADDING_PROP, padding);
        if (!Boolean.TRUE.equals(field.getClientProperty(HOVER_INSTALLED))) {
            field.putClientProperty(HOVER_INSTALLED, Boolean.TRUE);
            field.addFocusListener(
                    new FocusAdapter() {
                        @Override
                        public void focusGained(FocusEvent e) {
                            applyTextInputTheme(field);
                        }

                        @Override
                        public void focusLost(FocusEvent e) {
                            applyTextInputTheme(field);
                        }
                    });
        }
        applyTextInputTheme(field);
    }

    public static void applyTextInputTheme(JTextComponent field) {
        Object supObj = field.getClientProperty(SUPPLIER_PROP);
        Object padObj = field.getClientProperty(PADDING_PROP);
        if (!(supObj instanceof Supplier<?> rawSup)) {
            return;
        }
        @SuppressWarnings("unchecked")
        DecodeBoxTheme t = ((Supplier<DecodeBoxTheme>) rawSup).get();
        if (t == null) {
            return;
        }
        Insets pad = padObj instanceof Insets i ? i : new Insets(4, 7, 4, 7);
        boolean focused = field.isFocusOwner() && field.isEditable() && field.isEnabled();
        field.setOpaque(true);
        field.setBackground(field.isEditable() ? t.secondarySurface() : t.surface());
        field.setForeground(field.isEnabled() ? t.text() : t.faintText());
        field.setDisabledTextColor(t.faintText());
        field.setCaretColor(t.accentText());
        field.setSelectionColor(t.selectionBg());
        field.setSelectedTextColor(t.selectionFg());
        Color borderColor = focused ? t.accentLine() : t.borderStrong();
        field.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(borderColor, 1),
                        BorderFactory.createEmptyBorder(pad.top, pad.left, pad.bottom, pad.right)));
    }

    public static void styleReadOnlyField(JTextField field, DecodeBoxTheme t) {
        field.setEditable(false);
        field.setOpaque(false);
        field.setForeground(t.text());
        field.setSelectionColor(t.selectionBg());
        field.setSelectedTextColor(t.selectionFg());
        field.setBorder(BorderFactory.createEmptyBorder(1, 0, 1, 0));
    }

    private static boolean useHostToggle(AbstractButton button, DecodeBoxTheme theme) {
        if (!theme.followsZap()) return false;
        button.setIcon(null);
        button.setSelectedIcon(null);
        button.setDisabledIcon(null);
        button.setDisabledSelectedIcon(null);
        button.setFocusPainted(true);
        button.setForeground(button.isEnabled() ? theme.text() : theme.faintText());
        return true;
    }

    public static void styleCheckBox(JCheckBox cb, Supplier<DecodeBoxTheme> themeSupplier) {
        cb.setOpaque(false);
        if (useHostToggle(cb, themeSupplier.get())) return;
        cb.setFocusPainted(false);
        cb.setIcon(new ThemeToggleIcon(false, false, themeSupplier));
        cb.setSelectedIcon(new ThemeToggleIcon(false, true, themeSupplier));
        cb.setDisabledIcon(new ThemeToggleIcon(false, false, themeSupplier));
        cb.setDisabledSelectedIcon(new ThemeToggleIcon(false, true, themeSupplier));
        DecodeBoxTheme t = themeSupplier.get();
        cb.setForeground(cb.isEnabled() ? t.text() : t.faintText());
    }

    public static void styleRadioButton(JRadioButton rb, Supplier<DecodeBoxTheme> themeSupplier) {
        rb.setOpaque(false);
        if (useHostToggle(rb, themeSupplier.get())) return;
        rb.setFocusPainted(false);
        rb.setIcon(new ThemeToggleIcon(true, false, themeSupplier));
        rb.setSelectedIcon(new ThemeToggleIcon(true, true, themeSupplier));
        rb.setDisabledIcon(new ThemeToggleIcon(true, false, themeSupplier));
        rb.setDisabledSelectedIcon(new ThemeToggleIcon(true, true, themeSupplier));
        DecodeBoxTheme t = themeSupplier.get();
        rb.setForeground(rb.isEnabled() ? t.text() : t.faintText());
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void styleComboBox(JComboBox combo, Supplier<DecodeBoxTheme> themeSupplier) {
        DecodeBoxTheme t = themeSupplier.get();
        if (t.followsZap()) {
            if (combo.getUI() instanceof ThemedComboBoxUI) combo.updateUI();
        } else if (!(combo.getUI() instanceof ThemedComboBoxUI)) {
            combo.setUI(new ThemedComboBoxUI(themeSupplier));
        }
        combo.setOpaque(true);
        combo.setBackground(t.secondarySurface());
        combo.setForeground(t.text());
        combo.setBorder(BorderFactory.createLineBorder(t.borderStrong(), 1));
        combo.setRenderer(new ThemedComboRenderer(themeSupplier));
    }

    public static void styleSpinner(JSpinner spinner, Supplier<DecodeBoxTheme> themeSupplier) {
        DecodeBoxTheme t = themeSupplier.get();
        if (t.followsZap()) {
            if (spinner.getUI() instanceof ThemedSpinnerUI) spinner.updateUI();
        } else if (!(spinner.getUI() instanceof ThemedSpinnerUI)) {
            spinner.setUI(new ThemedSpinnerUI(themeSupplier));
        }
        spinner.setOpaque(true);
        spinner.setBackground(t.secondarySurface());
        spinner.setForeground(t.text());
        spinner.setBorder(BorderFactory.createLineBorder(t.borderStrong(), 1));
        if (spinner.getEditor() instanceof JSpinner.DefaultEditor de) {
            de.setOpaque(true);
            de.setBackground(t.secondarySurface());
            JTextField tf = de.getTextField();
            tf.setOpaque(true);
            tf.setBackground(t.secondarySurface());
            tf.setForeground(t.text());
            tf.setCaretColor(t.accentText());
            tf.setSelectionColor(t.selectionBg());
            tf.setSelectedTextColor(t.selectionFg());
            tf.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
        }
    }

    public static void installTabbedPaneUI(
            JTabbedPane tabbedPane, Supplier<DecodeBoxTheme> themeSupplier) {
        tabbedPane.setOpaque(true);
        DecodeBoxTheme t = themeSupplier.get();
        if (t.followsZap()) {
            if (tabbedPane.getUI() instanceof DecodeBoxTabbedPaneUI) tabbedPane.updateUI();
        } else if (!(tabbedPane.getUI() instanceof DecodeBoxTabbedPaneUI)) {
            tabbedPane.setUI(new DecodeBoxTabbedPaneUI(themeSupplier));
        }
        tabbedPane.setBackground(t.bg());
        tabbedPane.setForeground(t.text());
    }

    private static Color blendColor(Color fg, Color bg, double fgRatio) {
        int r = (int) Math.round(fgRatio * fg.getRed() + (1.0 - fgRatio) * bg.getRed());
        int g = (int) Math.round(fgRatio * fg.getGreen() + (1.0 - fgRatio) * bg.getGreen());
        int b = (int) Math.round(fgRatio * fg.getBlue() + (1.0 - fgRatio) * bg.getBlue());
        return new Color(clampByte(r), clampByte(g), clampByte(b));
    }

    private static int clampByte(int value) {
        return Math.max(0, Math.min(255, value));
    }

    private static final class FlatCleanButtonUI extends BasicButtonUI {

        @Override
        public void paint(Graphics g, JComponent c) {
            AbstractButton b = (AbstractButton) c;
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(
                        RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                if (b.isOpaque()) {
                    g2.setColor(b.getBackground());
                    g2.fillRect(0, 0, b.getWidth(), b.getHeight());
                }
                super.paint(g2, c);
            } finally {
                g2.dispose();
            }
            Object supObj = b.getClientProperty(SUPPLIER_PROP);
            if (b.hasFocus() && b.isFocusPainted() && supObj instanceof Supplier<?> rawSup) {
                @SuppressWarnings("unchecked")
                DecodeBoxTheme t = ((Supplier<DecodeBoxTheme>) rawSup).get();
                if (t != null) {
                    g.setColor(t.accent());
                    g.drawRect(1, 1, b.getWidth() - 3, b.getHeight() - 3);
                }
            }
        }

        @Override
        protected void paintText(Graphics g, AbstractButton b, Rectangle textRect, String text) {
            g.setColor(b.getForeground());
            FontMetrics fm = g.getFontMetrics();
            g.drawString(text, textRect.x, textRect.y + fm.getAscent());
        }
    }

    private static final class ThemeToggleIcon implements Icon {

        private final boolean radio;
        private final boolean selected;
        private final Supplier<DecodeBoxTheme> themeSupplier;

        ThemeToggleIcon(boolean radio, boolean selected, Supplier<DecodeBoxTheme> themeSupplier) {
            this.radio = radio;
            this.selected = selected;
            this.themeSupplier = themeSupplier;
        }

        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            DecodeBoxTheme t = themeSupplier.get();
            boolean enabled = c == null || c.isEnabled();
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(
                        RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                if (!enabled) {
                    g2.setComposite(AlphaComposite.getInstance(AlphaComposite.SRC_OVER, 0.5f));
                }
                if (radio) {
                    g2.setColor(selected ? t.accent() : t.secondarySurface());
                    g2.fillOval(x + 1, y + 1, 13, 13);
                    g2.setColor(selected ? t.accent() : t.borderStrong());
                    g2.setStroke(new BasicStroke(1.25f));
                    g2.drawOval(x + 1, y + 1, 13, 13);
                    if (selected) {
                        g2.setColor(t.onAccent());
                        g2.fillOval(x + 5, y + 5, 5, 5);
                    }
                } else {
                    g2.setColor(selected ? t.accent() : t.secondarySurface());
                    g2.fillRoundRect(x + 1, y + 1, 13, 13, 3, 3);
                    g2.setColor(selected ? t.accent() : t.borderStrong());
                    g2.setStroke(new BasicStroke(1.25f));
                    g2.drawRoundRect(x + 1, y + 1, 13, 13, 3, 3);
                    if (selected) {
                        g2.setColor(t.onAccent());
                        g2.setStroke(
                                new BasicStroke(
                                        1.8f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                        GeneralPath check = new GeneralPath();
                        check.moveTo(x + 4.2f, y + 7.8f);
                        check.lineTo(x + 6.6f, y + 10.2f);
                        check.lineTo(x + 11.0f, y + 5.2f);
                        g2.draw(check);
                    }
                }
            } finally {
                g2.dispose();
            }
        }

        @Override
        public int getIconWidth() {
            return 16;
        }

        @Override
        public int getIconHeight() {
            return 16;
        }
    }

    private static final class ThemedComboBoxUI extends BasicComboBoxUI {

        private final Supplier<DecodeBoxTheme> themeSupplier;

        ThemedComboBoxUI(Supplier<DecodeBoxTheme> themeSupplier) {
            this.themeSupplier = themeSupplier;
        }

        @Override
        protected JButton createArrowButton() {
            JButton btn =
                    new JButton() {
                        private static final long serialVersionUID = 1L;

                        @Override
                        protected void paintComponent(Graphics g) {
                            DecodeBoxTheme t = themeSupplier.get();
                            Graphics2D g2 = (Graphics2D) g.create();
                            try {
                                g2.setRenderingHint(
                                        RenderingHints.KEY_ANTIALIASING,
                                        RenderingHints.VALUE_ANTIALIAS_ON);
                                g2.setColor(t.secondarySurface());
                                g2.fillRect(0, 0, getWidth(), getHeight());
                                g2.setColor(t.faintText());
                                int cx = getWidth() / 2;
                                int cy = getHeight() / 2;
                                g2.setStroke(
                                        new BasicStroke(
                                                1.4f,
                                                BasicStroke.CAP_ROUND,
                                                BasicStroke.JOIN_ROUND));
                                g2.drawLine(cx - 3, cy - 1, cx, cy + 2);
                                g2.drawLine(cx, cy + 2, cx + 3, cy - 1);
                            } finally {
                                g2.dispose();
                            }
                        }
                    };
            btn.setBorder(BorderFactory.createEmptyBorder());
            btn.setFocusPainted(false);
            btn.setPreferredSize(new Dimension(20, 20));
            return btn;
        }

        @Override
        public void paintCurrentValueBackground(Graphics g, Rectangle bounds, boolean hasFocus) {
            DecodeBoxTheme t = themeSupplier.get();
            g.setColor(t.secondarySurface());
            g.fillRect(bounds.x, bounds.y, bounds.width, bounds.height);
        }
    }

    private static final class ThemedComboRenderer extends DefaultListCellRenderer {

        private static final long serialVersionUID = 1L;
        private final transient Supplier<DecodeBoxTheme> themeSupplier;

        ThemedComboRenderer(Supplier<DecodeBoxTheme> themeSupplier) {
            this.themeSupplier = themeSupplier;
        }

        @Override
        public Component getListCellRendererComponent(
                JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
            JLabel lbl =
                    (JLabel)
                            super.getListCellRendererComponent(
                                    list, value, index, isSelected, cellHasFocus);
            DecodeBoxTheme t = themeSupplier.get();
            lbl.setOpaque(true);
            lbl.setToolTipText(index >= 0 ? lbl.getText() : null);
            lbl.setBorder(BorderFactory.createEmptyBorder(3, 7, 3, 7));
            if (isSelected) {
                lbl.setBackground(t.listActive());
                lbl.setForeground(t.listForeground());
            } else {
                lbl.setBackground(index < 0 ? t.secondarySurface() : t.surface());
                lbl.setForeground(t.text());
            }
            if (list != null) {
                list.setBackground(t.surface());
                list.setForeground(t.text());
            }
            return lbl;
        }
    }

    private static final class ThemedSpinnerUI extends BasicSpinnerUI {

        private final Supplier<DecodeBoxTheme> themeSupplier;

        ThemedSpinnerUI(Supplier<DecodeBoxTheme> themeSupplier) {
            this.themeSupplier = themeSupplier;
        }

        @Override
        protected Component createNextButton() {
            return createStepButton(true);
        }

        @Override
        protected Component createPreviousButton() {
            return createStepButton(false);
        }

        private JButton createStepButton(boolean up) {
            JButton btn =
                    new JButton() {
                        private static final long serialVersionUID = 1L;

                        @Override
                        protected void paintComponent(Graphics g) {
                            DecodeBoxTheme t = themeSupplier.get();
                            Graphics2D g2 = (Graphics2D) g.create();
                            try {
                                g2.setRenderingHint(
                                        RenderingHints.KEY_ANTIALIASING,
                                        RenderingHints.VALUE_ANTIALIAS_ON);
                                g2.setColor(t.elevatedSurface());
                                g2.fillRect(0, 0, getWidth(), getHeight());
                                g2.setColor(t.border());
                                g2.drawLine(0, 0, 0, getHeight());
                                if (up) {
                                    g2.drawLine(0, getHeight() - 1, getWidth(), getHeight() - 1);
                                }
                                g2.setColor(t.mutedText());
                                int cx = getWidth() / 2;
                                int cy = getHeight() / 2;
                                g2.setStroke(
                                        new BasicStroke(
                                                1.3f,
                                                BasicStroke.CAP_ROUND,
                                                BasicStroke.JOIN_ROUND));
                                if (up) {
                                    g2.drawLine(cx - 3, cy + 1, cx, cy - 2);
                                    g2.drawLine(cx, cy - 2, cx + 3, cy + 1);
                                } else {
                                    g2.drawLine(cx - 3, cy - 1, cx, cy + 2);
                                    g2.drawLine(cx, cy + 2, cx + 3, cy - 1);
                                }
                            } finally {
                                g2.dispose();
                            }
                        }
                    };
            btn.setBorder(BorderFactory.createEmptyBorder());
            btn.setFocusPainted(false);
            btn.setPreferredSize(new Dimension(18, 10));
            if (up) {
                installNextButtonListeners(btn);
            } else {
                installPreviousButtonListeners(btn);
            }
            return btn;
        }
    }

    /** Custom IDE-flat TabbedPaneUI eliminating L&F white content boxes in Dark mode. */
    private static final class DecodeBoxTabbedPaneUI extends BasicTabbedPaneUI {

        private final Supplier<DecodeBoxTheme> themeSupplier;

        DecodeBoxTabbedPaneUI(Supplier<DecodeBoxTheme> themeSupplier) {
            this.themeSupplier = themeSupplier;
        }

        @Override
        protected void installDefaults() {
            super.installDefaults();
            tabAreaInsets = new Insets(0, 0, 0, 0);
            contentBorderInsets = new Insets(1, 1, 1, 1);
            tabInsets = new Insets(6, 13, 6, 13);
            selectedTabPadInsets = new Insets(0, 0, 0, 0);
        }

        @Override
        protected void paintTabArea(Graphics g, int tabPlacement, int selectedIndex) {
            DecodeBoxTheme t = themeSupplier.get();
            g.setColor(t.surface());
            int barHeight = calculateTabAreaHeight(tabPlacement, runCount, maxTabHeight);
            g.fillRect(0, 0, tabPane.getWidth(), barHeight);
            g.setColor(t.border());
            g.drawLine(0, barHeight - 1, tabPane.getWidth(), barHeight - 1);
            super.paintTabArea(g, tabPlacement, selectedIndex);
        }

        @Override
        protected void paintTabBackground(
                Graphics g,
                int tabPlacement,
                int tabIndex,
                int x,
                int y,
                int w,
                int h,
                boolean isSelected) {
            DecodeBoxTheme t = themeSupplier.get();
            g.setColor(isSelected ? t.tabActiveBg() : t.tabInactiveBg());
            g.fillRect(x, y, w, h);
            if (isSelected) {
                g.setColor(t.tabActiveLine());
                g.fillRect(x, y, w, 2);
            }
        }

        @Override
        protected void paintTabBorder(
                Graphics g,
                int tabPlacement,
                int tabIndex,
                int x,
                int y,
                int w,
                int h,
                boolean isSelected) {
            DecodeBoxTheme t = themeSupplier.get();
            g.setColor(t.border());
            g.drawLine(x + w - 1, y, x + w - 1, y + h - 1);
            if (!isSelected) {
                g.drawLine(x, y + h - 1, x + w - 1, y + h - 1);
            }
        }

        @Override
        protected void paintText(
                Graphics g,
                int tabPlacement,
                Font font,
                FontMetrics metrics,
                int tabIndex,
                String title,
                Rectangle textRect,
                boolean isSelected) {
            DecodeBoxTheme t = themeSupplier.get();
            g.setFont(font.deriveFont(isSelected ? Font.BOLD : Font.PLAIN));
            g.setColor(isSelected ? t.tabActiveFg() : t.tabInactiveFg());
            g.drawString(title, textRect.x, textRect.y + metrics.getAscent());
        }

        @Override
        protected void paintContentBorder(Graphics g, int tabPlacement, int selectedIndex) {
            DecodeBoxTheme t = themeSupplier.get();
            int top = calculateTabAreaHeight(tabPlacement, runCount, maxTabHeight);
            int w = tabPane.getWidth();
            int h = tabPane.getHeight();
            g.setColor(t.bg());
            g.fillRect(0, top, w, h - top);
            g.setColor(t.border());
            g.drawRect(0, top - 1, w - 1, h - top);
        }

        @Override
        protected void paintFocusIndicator(
                Graphics g,
                int tabPlacement,
                Rectangle[] rects,
                int tabIndex,
                Rectangle iconRect,
                Rectangle textRect,
                boolean isSelected) {
            // Focus is indicated clearly via active accent line without dotted boxes.
        }
    }
}
