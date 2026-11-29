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
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.lang.reflect.InvocationTargetException;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.sdk.SdkApprovalHandler;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;

/**
 * Interactive Swing confirmation dialog requiring explicit user approval before executing newly
 * encountered or modified external/local DecodeBox SDK bundles inside GraalJS.
 */
public final class SwingSdkApprovalHandler implements SdkApprovalHandler {

    private final Component parentComponent;

    public SwingSdkApprovalHandler(Component parentComponent) {
        this.parentComponent = parentComponent;
    }

    @Override
    public boolean requestApproval(ApprovalRequest request) {
        if (SwingUtilities.isEventDispatchThread()) {
            return showDialog(request);
        }
        AtomicBoolean decision = new AtomicBoolean(false);
        try {
            SwingUtilities.invokeAndWait(() -> decision.set(showDialog(request)));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return false;
        } catch (InvocationTargetException ex) {
            return false;
        }
        return decision.get();
    }

    private boolean showDialog(ApprovalRequest request) {
        DecodeBoxTheme t = ThemeSupport.activeTheme();
        JPanel content = new JPanel(new BorderLayout(0, 8));
        content.setPreferredSize(new Dimension(520, 250));

        String introKey =
                request.isChecksumChanged()
                        ? "decodebox.settings.approval.changed"
                        : "decodebox.settings.approval.new";
        JTextArea intro = new JTextArea(DecodeBoxMessages.get(introKey));
        intro.setEditable(false);
        intro.setOpaque(false);
        intro.setLineWrap(true);
        intro.setWrapStyleWord(true);
        intro.setFont(
                DecodeBoxTypography.uiFont(
                        request.isChecksumChanged() ? Font.BOLD : Font.PLAIN, 12f));
        if (request.isChecksumChanged()) {
            intro.setForeground(t.warning());
        }
        content.add(intro, BorderLayout.NORTH);

        JPanel details = new JPanel(new GridBagLayout());
        details.setBorder(BorderFactory.createEmptyBorder(4, 0, 4, 0));
        int row = 0;
        addDetailRow(details, row++, "Source:", request.sourceKind().getShortLabel(), false);
        addDetailRow(details, row++, "Location:", request.location(), true);
        addDetailRow(details, row++, "Transport:", request.transportNote(), false);
        addDetailRow(
                details, row++, "Size:", String.format("%,d bytes", request.byteSize()), false);
        if (request.isChecksumChanged()) {
            addDetailRow(details, row++, "Previous SHA-256:", request.previousSha256(), true);
        }
        addDetailRow(details, row, "Candidate SHA-256:", request.actualSha256(), true);
        content.add(details, BorderLayout.CENTER);

        String[] options = new String[] {"Approve & Trust", "Reject"};
        int choice =
                JOptionPane.showOptionDialog(
                        parentComponent,
                        content,
                        DecodeBoxMessages.get("decodebox.settings.approval.title"),
                        JOptionPane.YES_NO_OPTION,
                        request.isChecksumChanged()
                                ? JOptionPane.WARNING_MESSAGE
                                : JOptionPane.QUESTION_MESSAGE,
                        DecodeBoxIcons.owaspMark(28, t::accent),
                        options,
                        options[1]);
        return choice == 0;
    }

    private static void addDetailRow(
            JPanel panel, int row, String label, String value, boolean selectable) {
        GridBagConstraints lg = new GridBagConstraints();
        lg.gridx = 0;
        lg.gridy = row;
        lg.anchor = GridBagConstraints.WEST;
        lg.insets = new Insets(2, 0, 2, 8);
        JLabel lbl = new JLabel(label);
        lbl.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        panel.add(lbl, lg);

        GridBagConstraints vg = new GridBagConstraints();
        vg.gridx = 1;
        vg.gridy = row;
        vg.weightx = 1.0;
        vg.fill = GridBagConstraints.HORIZONTAL;
        vg.insets = new Insets(2, 0, 2, 0);
        if (selectable) {
            JTextField field = new JTextField(value, 32);
            field.setEditable(false);
            field.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
            field.setCaretPosition(0);
            panel.add(field, vg);
        } else {
            panel.add(new JLabel(value), vg);
        }
    }
}
