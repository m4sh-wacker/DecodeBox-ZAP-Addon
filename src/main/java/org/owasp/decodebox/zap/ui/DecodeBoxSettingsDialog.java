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
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Insets;
import java.awt.Window;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.util.function.Consumer;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.sdk.DecodeBoxUiPreferences;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;

/**
 * Branded modal Settings dialog opened via the header gear icon in {@link DecodeBoxPanel}, sharing
 * the exact same {@link DecodeBoxSettingsPanel} and persistent {@code DecodeBoxParam} configuration
 * as {@code Tools > Options > DecodeBox}, themed consistently end-to-end with zero L&F mismatch.
 */
public class DecodeBoxSettingsDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    private final transient DecodeBoxSdkController controller;
    private final transient Consumer<DecodeBoxUiPreferences> prefListener;

    private final DecodeBoxSettingsPanel settingsPanel;
    private final JPanel headerPanel;
    private final JLabel logoLabel;
    private final JLabel titleLabel;
    private final JLabel subtitleLabel;
    private final JButton headerCloseButton;
    private final JPanel bottomPanel;
    private final JButton closeButton;

    @SuppressWarnings("this-escape")
    public DecodeBoxSettingsDialog(Window owner, DecodeBoxSdkController controller) {
        super(
                owner,
                DecodeBoxMessages.get("decodebox.settings.dialog.title"),
                ModalityType.APPLICATION_MODAL);
        this.controller = controller;
        setIconImages(DecodeBoxIcons.officialLogoImages());
        setLayout(new BorderLayout(0, 0));

        // 1. Official OWASP DecodeBox dialog header matching Dialog.tsx
        logoLabel = new JLabel(DecodeBoxIcons.owaspMark(20, () -> currentTheme().accent()));
        titleLabel = new JLabel(DecodeBoxMessages.get("decodebox.settings.dialog.title"));
        titleLabel.setFont(DecodeBoxTypography.brandFont(Font.BOLD, 13.5f));
        subtitleLabel = new JLabel(DecodeBoxMessages.get("decodebox.settings.dialog.subtitle"));
        subtitleLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));

        titleLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        subtitleLabel.setAlignmentX(Component.LEFT_ALIGNMENT);

        JPanel titleText = new JPanel();
        titleText.setLayout(new BoxLayout(titleText, BoxLayout.Y_AXIS));
        titleText.setOpaque(false);
        titleText.add(titleLabel);
        titleText.add(subtitleLabel);

        headerCloseButton = new JButton(DecodeBoxIcons.close(14, () -> currentTheme().mutedText()));
        headerCloseButton.setToolTipText(DecodeBoxMessages.get("decodebox.settings.action.close"));
        headerCloseButton.addActionListener(e -> dispose());

        headerPanel = new JPanel(new BorderLayout(10, 0));
        headerPanel.add(logoLabel, BorderLayout.WEST);
        headerPanel.add(titleText, BorderLayout.CENTER);
        headerPanel.add(headerCloseButton, BorderLayout.EAST);

        // 2. Shared Settings tabs & controls
        this.settingsPanel = new DecodeBoxSettingsPanel(controller);

        // 3. Footer bar
        closeButton = new JButton(DecodeBoxMessages.get("decodebox.settings.action.close"));
        closeButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
        closeButton.addActionListener(e -> dispose());

        bottomPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 12, 8));
        bottomPanel.add(closeButton);

        add(headerPanel, BorderLayout.NORTH);
        add(settingsPanel, BorderLayout.CENTER);
        add(bottomPanel, BorderLayout.SOUTH);

        getRootPane()
                .getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "closeSettings");
        getRootPane()
                .getActionMap()
                .put(
                        "closeSettings",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                dispose();
                            }
                        });

        this.prefListener = prefs -> SwingUtilities.invokeLater(this::refreshTheme);
        if (controller != null) {
            controller.addPreferencesListener(this.prefListener);
        }

        refreshTheme();
        setSize(700, 680);
        setMinimumSize(new Dimension(560, 480));
        setLocationRelativeTo(owner);
    }

    public DecodeBoxSettingsPanel getSettingsPanel() {
        return settingsPanel;
    }

    public void refreshTheme() {
        DecodeBoxTheme t = currentTheme();
        getContentPane().setBackground(t.surface());
        if (getRootPane() != null) {
            getRootPane().setBackground(t.surface());
        }

        headerPanel.setOpaque(true);
        headerPanel.setBackground(t.secondarySurface());
        headerPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(10, 12, 10, 12)));
        titleLabel.setForeground(t.text());
        subtitleLabel.setForeground(t.faintText());
        DecodeBoxUiStyle.configureButton(
                headerCloseButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(4, 5, 4, 5),
                this::currentTheme);

        bottomPanel.setOpaque(true);
        bottomPanel.setBackground(t.secondarySurface());
        bottomPanel.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, t.border()));
        DecodeBoxUiStyle.configureButton(
                closeButton,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(5, 16, 5, 16),
                this::currentTheme);

        settingsPanel.refreshTheme();
        repaint();
    }

    private DecodeBoxTheme currentTheme() {
        if (settingsPanel != null && settingsPanel.getThemeModeCombo() != null) {
            var mode = settingsPanel.getThemeModeCombo().getSelectedItem();
            if (mode instanceof org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode tm) {
                return DecodeBoxTheme.resolve(tm);
            }
        }
        return controller != null
                ? DecodeBoxTheme.resolve(controller.getUiPreferences().themeMode())
                : ThemeSupport.activeTheme();
    }

    @Override
    public void dispose() {
        if (controller != null) {
            controller.removePreferencesListener(prefListener);
        }
        settingsPanel.dispose();
        super.dispose();
    }
}
