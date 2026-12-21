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
import java.awt.Insets;
import java.awt.Window;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;

/** Themed Keyboard Shortcuts & SDK Reference dialog matching {@code HelpDialog.tsx}. */
public class DecodeBoxShortcutsDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    @SuppressWarnings("this-escape")
    public DecodeBoxShortcutsDialog(Window owner, DecodeBoxTheme theme) {
        super(
                owner,
                DecodeBoxMessages.get("decodebox.shortcuts.title"),
                ModalityType.APPLICATION_MODAL);
        DecodeBoxTheme t = theme == null ? ThemeSupport.activeTheme() : theme;
        setIconImages(DecodeBoxIcons.officialLogoImages());
        setLayout(new BorderLayout(0, 0));
        getContentPane().setBackground(t.bg());

        JPanel header = new JPanel(new BorderLayout(8, 0));
        header.setOpaque(true);
        header.setBackground(t.secondarySurface());
        header.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(10, 14, 10, 14)));

        JLabel logo = new JLabel(DecodeBoxIcons.owaspMark(20, t::accent));
        JLabel titleLbl = new JLabel(DecodeBoxMessages.get("decodebox.shortcuts.title"));
        titleLbl.setFont(DecodeBoxTypography.brandFont(Font.BOLD, 13.5f));
        titleLbl.setForeground(t.text());
        JLabel subLbl = new JLabel(DecodeBoxMessages.get("decodebox.shortcuts.subtitle"));
        subLbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        subLbl.setForeground(t.faintText());

        JPanel titleText = new JPanel();
        titleText.setOpaque(false);
        titleText.setLayout(new BoxLayout(titleText, BoxLayout.Y_AXIS));
        titleText.add(titleLbl);
        titleText.add(subLbl);

        JPanel hdrLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        hdrLeft.setOpaque(false);
        hdrLeft.add(logo);
        hdrLeft.add(titleText);
        header.add(hdrLeft, BorderLayout.WEST);

        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        body.setOpaque(true);
        body.setBackground(t.bg());
        body.setBorder(BorderFactory.createEmptyBorder(12, 16, 12, 16));

        String[][] rows = {
            {
                Shortcuts.text(Shortcuts.FIND),
                DecodeBoxMessages.get("decodebox.output.watermark.shortcut.find")
            },
            {
                Shortcuts.text(Shortcuts.RUN),
                DecodeBoxMessages.get("decodebox.output.watermark.shortcut.run")
            },
            {
                Shortcuts.text(Shortcuts.SIDEBAR),
                DecodeBoxMessages.get("decodebox.output.watermark.shortcut.settings")
            },
            {Shortcuts.text(Shortcuts.HINTS), DecodeBoxMessages.get("decodebox.shortcuts.hints")},
            {
                Shortcuts.text(Shortcuts.COPY),
                DecodeBoxMessages.get("decodebox.output.watermark.shortcut.copy")
            },
            {
                Shortcuts.text(Shortcuts.UNDO) + " / " + Shortcuts.text(Shortcuts.REDO),
                DecodeBoxMessages.get("decodebox.shortcuts.undoRedo")
            }
        };

        for (String[] pair : rows) {
            JPanel line = new JPanel(new BorderLayout(12, 0));
            line.setOpaque(false);
            line.setBorder(BorderFactory.createEmptyBorder(4, 0, 4, 0));

            JLabel desc = new JLabel(pair[1]);
            desc.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
            desc.setForeground(t.mutedText());

            JLabel kbd = new JLabel(pair[0]);
            kbd.setOpaque(true);
            kbd.setBackground(t.secondarySurface());
            kbd.setForeground(t.text());
            kbd.setFont(DecodeBoxTypography.monoFontFor(pair[0], Font.PLAIN, 11f));
            kbd.setBorder(
                    BorderFactory.createCompoundBorder(
                            BorderFactory.createLineBorder(t.border(), 1),
                            BorderFactory.createEmptyBorder(2, 7, 2, 7)));

            line.add(desc, BorderLayout.CENTER);
            line.add(kbd, BorderLayout.EAST);
            line.setMaximumSize(new Dimension(Integer.MAX_VALUE, 30));
            body.add(line);
        }

        body.add(Box.createVerticalStrut(10));
        JTextArea note = new JTextArea(DecodeBoxMessages.get("decodebox.shortcuts.note"));
        note.setColumns(40);
        note.setRows(3);
        note.setLineWrap(true);
        note.setWrapStyleWord(true);
        note.setEditable(false);
        note.setOpaque(true);
        note.setBackground(t.surface());
        note.setForeground(t.faintText());
        note.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        note.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(t.border(), 1),
                        BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        body.add(note);

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 12, 8));
        footer.setOpaque(true);
        footer.setBackground(t.secondarySurface());
        footer.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()));
        JButton closeBtn = new JButton(DecodeBoxMessages.get("decodebox.settings.action.close"));
        closeBtn.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
        DecodeBoxUiStyle.configureButton(
                closeBtn,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(5, 16, 5, 16),
                () -> t);
        closeBtn.addActionListener(e -> dispose());
        footer.add(closeBtn);

        add(header, BorderLayout.NORTH);
        add(body, BorderLayout.CENTER);
        add(footer, BorderLayout.SOUTH);

        getRootPane()
                .getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "closeHelp");
        getRootPane()
                .getActionMap()
                .put(
                        "closeHelp",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                dispose();
                            }
                        });

        pack();
        setMinimumSize(new Dimension(Math.max(480, getWidth()), getHeight()));
        setLocationRelativeTo(owner);
    }
}
