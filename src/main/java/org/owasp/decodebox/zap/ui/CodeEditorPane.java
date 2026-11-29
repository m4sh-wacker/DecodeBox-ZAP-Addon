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
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.util.function.Supplier;
import javax.swing.BorderFactory;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.BadLocationException;
import javax.swing.text.Element;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxScrollBarUI;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.zaproxy.zap.utils.ZapTextArea;

/**
 * Professional flat monospace editor pane with synchronized IDE line-number gutter, configurable
 * font size, Unicode-safe fallback typography, placeholder watermark, and theme awareness.
 */
public class CodeEditorPane extends JPanel {

    private static final long serialVersionUID = 1L;

    private final JTextArea textArea;
    private final JScrollPane scrollPane;
    private final LineNumberGutter gutter;

    private transient Supplier<DecodeBoxTheme> themeSupplier = ThemeSupport::activeTheme;
    private String placeholderText = "";
    private int fontSize = 13;
    private boolean showLineNumbers = true;

    @SuppressWarnings("this-escape")
    public CodeEditorPane(boolean editable, String placeholderText) {
        super(new BorderLayout());
        this.placeholderText = placeholderText == null ? "" : placeholderText;

        this.textArea = editable ? new WatermarkedZapTextArea() : new WatermarkedTextArea();
        this.textArea.setEditable(editable);
        this.textArea.setLineWrap(false);
        this.textArea.setWrapStyleWord(false);
        this.textArea.setMargin(new Insets(8, 10, 8, 10));
        this.textArea.setTabSize(2);

        this.gutter = new LineNumberGutter();

        this.scrollPane =
                new JScrollPane(
                        textArea,
                        JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                        JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        this.scrollPane.setRowHeaderView(gutter);
        DecodeBoxScrollBarUI.apply(scrollPane, () -> themeSupplier.get());

        add(scrollPane, BorderLayout.CENTER);

        textArea.getDocument()
                .addDocumentListener(
                        new DocumentListener() {
                            @Override
                            public void insertUpdate(DocumentEvent e) {
                                onTextOrLayoutChanged();
                            }

                            @Override
                            public void removeUpdate(DocumentEvent e) {
                                onTextOrLayoutChanged();
                            }

                            @Override
                            public void changedUpdate(DocumentEvent e) {
                                onTextOrLayoutChanged();
                            }
                        });
        textArea.addCaretListener(e -> gutter.repaint());

        applyTheme(themeSupplier.get());
        updateFontForContent();
    }

    public JTextArea getTextArea() {
        return textArea;
    }

    public JScrollPane getScrollPane() {
        return scrollPane;
    }

    public void setThemeSupplier(Supplier<DecodeBoxTheme> themeSupplier) {
        if (themeSupplier != null) {
            this.themeSupplier = themeSupplier;
            applyTheme(themeSupplier.get());
        }
    }

    public void setPlaceholderText(String placeholderText) {
        this.placeholderText = placeholderText == null ? "" : placeholderText;
        textArea.repaint();
    }

    public void setEditorFontSize(int size) {
        int clamped = Math.max(10, Math.min(22, size));
        if (this.fontSize != clamped) {
            this.fontSize = clamped;
            updateFontForContent();
            gutter.refreshDimensions();
        }
    }

    public void setShowLineNumbers(boolean show) {
        this.showLineNumbers = show;
        scrollPane.setRowHeaderView(show ? gutter : null);
        scrollPane.revalidate();
        scrollPane.repaint();
    }

    public boolean isShowLineNumbers() {
        return showLineNumbers;
    }

    public void setWordWrap(boolean wrap) {
        textArea.setLineWrap(wrap);
        textArea.setWrapStyleWord(wrap);
        SwingUtilities.invokeLater(gutter::refreshDimensions);
    }

    public void applyTheme(DecodeBoxTheme theme) {
        if (theme == null || textArea == null) {
            return;
        }
        setBackground(theme.bg());
        textArea.setBackground(textArea.isEditable() ? theme.bg() : theme.surface());
        textArea.setForeground(theme.text());
        textArea.setCaretColor(theme.accentText());
        textArea.setSelectionColor(theme.selectionBg());
        textArea.setSelectedTextColor(theme.selectionFg());

        scrollPane.setBackground(textArea.isEditable() ? theme.bg() : theme.surface());
        scrollPane
                .getViewport()
                .setBackground(textArea.isEditable() ? theme.bg() : theme.surface());
        scrollPane.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, theme.border()));
        gutter.applyTheme(theme);
        scrollPane.repaint();
    }

    private void onTextOrLayoutChanged() {
        updateFontForContent();
        gutter.refreshDimensions();
    }

    private void updateFontForContent() {
        String text = textArea.getText();
        String sample = text.length() > 4096 ? text.substring(0, 4096) : text;
        Font next = DecodeBoxTypography.monoFontFor(sample, Font.PLAIN, fontSize);
        if (!next.equals(textArea.getFont())) {
            textArea.setFont(next);
            gutter.setFont(next.deriveFont(Font.PLAIN, Math.max(10f, fontSize - 2f)));
        }
    }

    private void paintWatermarkIfEmpty(Graphics g, JTextArea target) {
        if (target.getDocument().getLength() > 0 || placeholderText.isEmpty()) {
            return;
        }
        DecodeBoxTheme t = themeSupplier.get();
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            g2.setRenderingHint(
                    RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g2.setColor(t.faintText());
            g2.setFont(DecodeBoxTypography.uiFont(Font.ITALIC, Math.max(11f, fontSize - 1f)));
            Insets ins = target.getInsets();
            FontMetrics fm = g2.getFontMetrics();
            int y = ins.top + fm.getAscent() + 1;
            int maxWidth = Math.max(80, target.getWidth() - ins.left - ins.right);
            String draw = placeholderText;
            if (fm.stringWidth(draw) > maxWidth && draw.length() > 16) {
                while (draw.length() > 4 && fm.stringWidth(draw + "\u2026") > maxWidth) {
                    draw = draw.substring(0, draw.length() - 1);
                }
                draw = draw + "\u2026";
            }
            g2.drawString(draw, ins.left + 1, y);
        } finally {
            g2.dispose();
        }
    }

    private final class WatermarkedZapTextArea extends ZapTextArea {
        private static final long serialVersionUID = 1L;

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            paintWatermarkIfEmpty(g, this);
        }
    }

    private final class WatermarkedTextArea extends JTextArea {
        private static final long serialVersionUID = 1L;

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            paintWatermarkIfEmpty(g, this);
        }
    }

    /** Line number gutter tracking soft-wrapped or unwrapped text lines seamlessly. */
    private final class LineNumberGutter extends JPanel {

        private static final long serialVersionUID = 1L;
        private int lastDigits = 3;

        LineNumberGutter() {
            setOpaque(true);
            refreshDimensions();
        }

        void applyTheme(DecodeBoxTheme t) {
            setBackground(t.gutterBg());
            setForeground(t.faintText());
            setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, t.border()));
            repaint();
        }

        void refreshDimensions() {
            Element root = textArea.getDocument().getDefaultRootElement();
            int lines = Math.max(1, root.getElementCount());
            int digits = Math.max(2, String.valueOf(lines).length());
            if (digits != lastDigits || getPreferredSize().width <= 0) {
                lastDigits = digits;
            }
            Font gutterFont =
                    DecodeBoxTypography.monoFont(Font.PLAIN, Math.max(10f, fontSize - 2f));
            FontMetrics fm = getFontMetrics(gutterFont);
            int width = 14 + fm.charWidth('0') * digits;
            Dimension pref = getPreferredSize();
            if (pref.width != width || pref.height < textArea.getHeight()) {
                setPreferredSize(new Dimension(width, Math.max(textArea.getHeight(), 200)));
                revalidate();
            }
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            DecodeBoxTheme t = themeSupplier.get();
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(
                        RenderingHints.KEY_TEXT_ANTIALIASING,
                        RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
                Rectangle clip = g2.getClipBounds();
                g2.setColor(t.gutterBg());
                g2.fillRect(clip.x, clip.y, clip.width, clip.height);

                Font gutterFont =
                        DecodeBoxTypography.monoFont(Font.PLAIN, Math.max(10f, fontSize - 2f));
                g2.setFont(gutterFont);
                FontMetrics fm = g2.getFontMetrics();

                Element root = textArea.getDocument().getDefaultRootElement();
                int lineCount = Math.max(1, root.getElementCount());
                int caretLine = root.getElementIndex(textArea.getCaretPosition());

                int startOffset = textArea.viewToModel2D(new java.awt.Point(0, clip.y));
                int endOffset = textArea.viewToModel2D(new java.awt.Point(0, clip.y + clip.height));
                int firstLine = Math.max(0, root.getElementIndex(startOffset));
                int lastLine = Math.min(lineCount - 1, root.getElementIndex(endOffset));

                int availableWidth = getWidth() - 7;
                for (int line = firstLine; line <= lastLine; line++) {
                    Element lineElem = root.getElement(line);
                    try {
                        var rect = textArea.modelToView2D(lineElem.getStartOffset());
                        if (rect == null) {
                            continue;
                        }
                        String label = String.valueOf(line + 1);
                        int x = availableWidth - fm.stringWidth(label);
                        int y = (int) Math.round(rect.getY()) + fm.getAscent() + 2;
                        g2.setColor(
                                line == caretLine && textArea.isFocusOwner()
                                        ? t.text()
                                        : t.faintText());
                        g2.drawString(label, x, y);
                    } catch (BadLocationException ignored) {
                    }
                }
            } finally {
                g2.dispose();
            }
        }
    }
}
