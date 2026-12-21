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
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.KeyStroke;
import javax.swing.filechooser.FileNameExtensionFilter;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.RecipeLibraryCodec;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SavedRecipeInfo;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxScrollBarUI;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;
import org.zaproxy.zap.utils.ZapTextField;

/**
 * Themed Saved Recipes modal library recreating OWASP DecodeBox's {@code RecipeLibrary} dialog,
 * storing user-defined multi-step SDK recipes cleanly inside {@link DecodeBoxParam}.
 */
public class SavedRecipesDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    private final transient DecodeBoxSdkController controller;
    private final transient List<RecipeStepInfo> currentSteps;
    private final transient OperationCatalogue catalogue;
    private final transient Consumer<List<RecipeStepInfo>> onLoadSteps;

    private final ZapTextField nameField;
    private final JButton saveButton;
    private final JButton importButton;
    private final JButton exportAllButton;
    private final JLabel savedCountLabel;
    private final JLabel statusLabel;
    private final JPanel listPanel;
    private final JScrollPane listScroll;

    @SuppressWarnings("this-escape")
    public SavedRecipesDialog(
            Window owner,
            DecodeBoxSdkController controller,
            List<RecipeStepInfo> currentSteps,
            OperationCatalogue catalogue,
            Consumer<List<RecipeStepInfo>> onLoadSteps) {
        super(
                owner,
                DecodeBoxMessages.get("decodebox.library.title"),
                ModalityType.APPLICATION_MODAL);
        this.controller = controller;
        this.currentSteps = currentSteps == null ? List.of() : List.copyOf(currentSteps);
        this.catalogue = catalogue;
        this.onLoadSteps = onLoadSteps;

        setIconImages(DecodeBoxIcons.officialLogoImages());
        setLayout(new BorderLayout(0, 0));

        DecodeBoxTheme t = currentTheme();
        getContentPane().setBackground(t.surface());

        JPanel headerPanel = new JPanel(new BorderLayout(8, 0));
        headerPanel.setOpaque(true);
        headerPanel.setBackground(t.secondarySurface());
        headerPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(10, 14, 10, 14)));

        JLabel logo = new JLabel(DecodeBoxIcons.owaspMark(20, () -> currentTheme().accent()));
        JLabel titleLbl = new JLabel(DecodeBoxMessages.get("decodebox.library.title"));
        titleLbl.setFont(DecodeBoxTypography.brandFont(Font.BOLD, 13.5f));
        titleLbl.setForeground(t.text());
        JLabel subLbl = new JLabel(DecodeBoxMessages.get("decodebox.library.subtitle"));
        subLbl.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        subLbl.setForeground(t.faintText());

        titleLbl.setAlignmentX(Component.LEFT_ALIGNMENT);
        subLbl.setAlignmentX(Component.LEFT_ALIGNMENT);

        JPanel titleText = new JPanel();
        titleText.setOpaque(false);
        titleText.setLayout(new BoxLayout(titleText, BoxLayout.Y_AXIS));
        titleText.add(titleLbl);
        titleText.add(subLbl);

        JButton hdrClose = new JButton(DecodeBoxIcons.close(14, () -> currentTheme().mutedText()));
        hdrClose.addActionListener(e -> dispose());
        DecodeBoxUiStyle.configureButton(
                hdrClose,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(4, 5, 4, 5),
                this::currentTheme);

        headerPanel.setLayout(new BorderLayout(10, 0));
        headerPanel.add(logo, BorderLayout.WEST);
        headerPanel.add(titleText, BorderLayout.CENTER);
        headerPanel.add(hdrClose, BorderLayout.EAST);

        // Body
        JPanel body = new JPanel(new BorderLayout(0, 10));
        body.setOpaque(true);
        body.setBackground(t.bg());
        body.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));

        nameField = new ZapTextField();
        nameField.setPrompt(DecodeBoxMessages.get("decodebox.library.namePlaceholder"));
        nameField.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        DecodeBoxUiStyle.styleTextInput(nameField, new Insets(5, 8, 5, 8), this::currentTheme);

        saveButton = new JButton(DecodeBoxMessages.get("decodebox.library.save"));
        saveButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        saveButton.setEnabled(!this.currentSteps.isEmpty());
        DecodeBoxUiStyle.configureButton(
                saveButton,
                DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOLID,
                new Insets(5, 12, 5, 12),
                this::currentTheme);
        saveButton.addActionListener(e -> saveCurrent());
        nameField.addActionListener(e -> saveCurrent());

        JPanel form = new JPanel(new BorderLayout(8, 0));
        form.setOpaque(false);
        form.add(nameField, BorderLayout.CENTER);
        form.add(saveButton, BorderLayout.EAST);

        savedCountLabel = new JLabel(DecodeBoxMessages.get("decodebox.library.savedCount", 0));
        savedCountLabel.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        savedCountLabel.setForeground(t.mutedText());

        importButton = new JButton(DecodeBoxMessages.get("decodebox.library.importRecipes"));
        importButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
        importButton.setToolTipText(
                DecodeBoxMessages.get("decodebox.library.importRecipes.tooltip"));
        importButton.setIcon(
                DecodeBoxIcons.fileUp(
                        12,
                        () ->
                                importButton.isEnabled()
                                        ? currentTheme().mutedText()
                                        : currentTheme().faintText()));
        importButton.setEnabled(this.catalogue != null && this.catalogue.size() > 0);
        DecodeBoxUiStyle.configureButton(
                importButton,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(4, 10, 4, 10),
                this::currentTheme);
        importButton.addActionListener(e -> onImportAction());

        exportAllButton = new JButton(DecodeBoxMessages.get("decodebox.library.exportAll"));
        exportAllButton.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
        exportAllButton.setToolTipText(
                DecodeBoxMessages.get("decodebox.library.exportAll.tooltip"));
        exportAllButton.setIcon(
                DecodeBoxIcons.arrowDown(
                        12,
                        () ->
                                exportAllButton.isEnabled()
                                        ? currentTheme().mutedText()
                                        : currentTheme().faintText()));
        DecodeBoxUiStyle.configureButton(
                exportAllButton,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(4, 10, 4, 10),
                this::currentTheme);
        exportAllButton.addActionListener(e -> onExportAllAction());

        JPanel libraryBarRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        libraryBarRight.setOpaque(false);
        libraryBarRight.add(importButton);
        libraryBarRight.add(exportAllButton);

        JPanel libraryBar = new JPanel(new BorderLayout(8, 0));
        libraryBar.setOpaque(false);
        libraryBar.setBorder(BorderFactory.createEmptyBorder(2, 0, 2, 0));
        libraryBar.add(savedCountLabel, BorderLayout.WEST);
        libraryBar.add(libraryBarRight, BorderLayout.EAST);

        statusLabel = new JLabel("");
        statusLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        statusLabel.setVisible(false);
        statusLabel.setOpaque(true);
        statusLabel.setBackground(t.surface());
        statusLabel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(t.border(), 1),
                        BorderFactory.createEmptyBorder(5, 8, 5, 8)));

        JPanel topSection = new JPanel();
        topSection.setOpaque(false);
        topSection.setLayout(new BoxLayout(topSection, BoxLayout.Y_AXIS));
        form.setAlignmentX(Component.LEFT_ALIGNMENT);
        libraryBar.setAlignmentX(Component.LEFT_ALIGNMENT);
        statusLabel.setAlignmentX(Component.LEFT_ALIGNMENT);
        statusLabel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 36));
        topSection.add(form);
        topSection.add(Box.createVerticalStrut(8));
        topSection.add(libraryBar);
        topSection.add(Box.createVerticalStrut(4));
        topSection.add(statusLabel);

        listPanel = new JPanel();
        listPanel.setLayout(new BoxLayout(listPanel, BoxLayout.Y_AXIS));
        listPanel.setOpaque(true);
        listPanel.setBackground(t.bg());

        listScroll =
                new JScrollPane(
                        listPanel,
                        JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                        JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        listScroll.setBorder(BorderFactory.createLineBorder(t.border(), 1));
        listScroll.getViewport().setBackground(t.bg());
        DecodeBoxScrollBarUI.apply(listScroll, this::currentTheme);

        body.add(topSection, BorderLayout.NORTH);
        body.add(listScroll, BorderLayout.CENTER);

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
                this::currentTheme);
        closeBtn.addActionListener(e -> dispose());
        footer.add(closeBtn);

        add(headerPanel, BorderLayout.NORTH);
        add(body, BorderLayout.CENTER);
        add(footer, BorderLayout.SOUTH);

        getRootPane()
                .getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "closeDialog");
        getRootPane()
                .getActionMap()
                .put(
                        "closeDialog",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                dispose();
                            }
                        });

        rebuildList();
        setSize(540, 460);
        setMinimumSize(new Dimension(440, 360));
        setLocationRelativeTo(owner);
    }

    public JButton getSaveButton() {
        return saveButton;
    }

    public JButton getImportButton() {
        return importButton;
    }

    public JButton getExportAllButton() {
        return exportAllButton;
    }

    public JLabel getStatusLabel() {
        return statusLabel;
    }

    public JLabel getSavedCountLabel() {
        return savedCountLabel;
    }

    /**
     * Exports all persisted recipes in DecodeBox v1 JSON format to {@code targetPath}.
     *
     * @return {@code true} if export succeeded
     */
    public boolean exportToPath(Path targetPath) {
        List<SavedRecipeInfo> recipes =
                controller != null ? controller.getParam().getSavedRecipes() : List.of();
        try {
            RecipeLibraryCodec.exportToFile(targetPath, recipes);
            String filename =
                    targetPath.getFileName() != null
                            ? targetPath.getFileName().toString()
                            : RecipeLibraryCodec.DEFAULT_EXPORT_FILENAME;
            showStatus(
                    DecodeBoxMessages.get("decodebox.library.exported", recipes.size(), filename),
                    false);
            return true;
        } catch (Exception ex) {
            showStatus(
                    DecodeBoxMessages.get("decodebox.library.exportError", ex.getMessage()), true);
            return false;
        }
    }

    /**
     * Imports recipes from a DecodeBox v1 JSON file at {@code sourcePath}, validates against the
     * active operation catalogue, persists newly imported entries to ZAP configuration, and updates
     * the visible list and feedback message.
     */
    public RecipeLibraryCodec.ImportResult importFromPath(Path sourcePath) {
        List<SavedRecipeInfo> existing =
                controller != null ? controller.getParam().getSavedRecipes() : List.of();
        RecipeLibraryCodec.ImportResult result =
                RecipeLibraryCodec.importFromFile(
                        sourcePath, catalogue, existing, DecodeBoxParam.MAX_SAVED_RECIPES);
        if (result.hasError()) {
            showStatus(localizeImportError(result.errorMessage()), true);
            return result;
        }
        if (controller != null && !result.importedRecipes().isEmpty()) {
            controller.getParam().addSavedRecipesAtEnd(result.importedRecipes());
            controller.getParam().saveImmediately();
        }
        rebuildList();
        showStatus(
                DecodeBoxMessages.get(
                        "decodebox.library.imported",
                        result.importedCount(),
                        result.skippedCount()),
                result.importedCount() == 0 && result.skippedCount() > 0);
        return result;
    }

    private void onExportAllAction() {
        List<SavedRecipeInfo> recipes =
                controller != null ? controller.getParam().getSavedRecipes() : List.of();
        if (recipes.isEmpty()) {
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(DecodeBoxMessages.get("decodebox.library.exportAll"));
        chooser.setFileFilter(new FileNameExtensionFilter("JSON files (*.json)", "json"));
        chooser.setSelectedFile(new File(RecipeLibraryCodec.DEFAULT_EXPORT_FILENAME));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File selected = chooser.getSelectedFile();
        if (selected == null) {
            return;
        }
        Path targetPath = selected.toPath();
        if (!targetPath
                .getFileName()
                .toString()
                .toLowerCase(java.util.Locale.ROOT)
                .endsWith(".json")) {
            targetPath = targetPath.resolveSibling(targetPath.getFileName() + ".json");
        }
        if (Files.exists(targetPath)) {
            int confirm =
                    JOptionPane.showConfirmDialog(
                            this,
                            DecodeBoxMessages.get(
                                    "decodebox.library.overwriteConfirm",
                                    targetPath.getFileName().toString()),
                            DecodeBoxMessages.get("decodebox.library.overwriteTitle"),
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE);
            if (confirm != JOptionPane.YES_OPTION) {
                return;
            }
        }
        exportToPath(targetPath);
    }

    private void onImportAction() {
        if (catalogue == null || catalogue.size() == 0) {
            showStatus(DecodeBoxMessages.get("decodebox.library.import.catalogueNotLoaded"), true);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(DecodeBoxMessages.get("decodebox.library.importRecipes"));
        chooser.setFileFilter(new FileNameExtensionFilter("JSON files (*.json)", "json"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File selected = chooser.getSelectedFile();
        if (selected != null) {
            importFromPath(selected.toPath());
        }
    }

    private void showStatus(String message, boolean isError) {
        DecodeBoxTheme t = currentTheme();
        statusLabel.setText(message);
        statusLabel.setForeground(isError ? t.error() : t.success());
        statusLabel.setBackground(t.surface());
        statusLabel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(isError ? t.error() : t.border(), 1),
                        BorderFactory.createEmptyBorder(5, 8, 5, 8)));
        statusLabel.setVisible(message != null && !message.isBlank());
        statusLabel.revalidate();
        statusLabel.repaint();
    }

    private static String localizeImportError(String raw) {
        if (raw == null) {
            return DecodeBoxMessages.get("decodebox.library.import.invalidJson");
        }
        return switch (raw) {
            case "File is too large." ->
                    DecodeBoxMessages.get("decodebox.library.import.fileTooLarge");
            case "Invalid JSON file." ->
                    DecodeBoxMessages.get("decodebox.library.import.invalidJson");
            case "Expected a versioned recipe export." ->
                    DecodeBoxMessages.get("decodebox.library.import.expectedVersioned");
            case "Unsupported export version." ->
                    DecodeBoxMessages.get("decodebox.library.import.unsupportedVersion");
            case "Expected a recipe list." ->
                    DecodeBoxMessages.get("decodebox.library.import.expectedList");
            case "Too many recipes in file." ->
                    DecodeBoxMessages.get("decodebox.library.import.tooMany");
            case "Operation catalogue not loaded." ->
                    DecodeBoxMessages.get("decodebox.library.import.catalogueNotLoaded");
            default -> raw;
        };
    }

    private void saveCurrent() {
        if (currentSteps.isEmpty() || controller == null) {
            return;
        }
        String rawName = nameField.getText();
        String name = rawName == null || rawName.isBlank() ? "Untitled recipe" : rawName.trim();
        SavedRecipeInfo info =
                new SavedRecipeInfo(
                        "r-" + UUID.randomUUID().toString().substring(0, 8),
                        name,
                        currentSteps,
                        System.currentTimeMillis());
        controller.getParam().addSavedRecipe(info);
        controller.getParam().saveImmediately();
        nameField.setText("");
        showStatus(DecodeBoxMessages.get("decodebox.library.savedStatus", name), false);
        rebuildList();
    }

    private void rebuildList() {
        DecodeBoxTheme t = currentTheme();
        listPanel.removeAll();
        List<SavedRecipeInfo> recipes =
                controller != null ? controller.getParam().getSavedRecipes() : List.of();
        savedCountLabel.setText(
                DecodeBoxMessages.get("decodebox.library.savedCount", recipes.size()));
        exportAllButton.setEnabled(!recipes.isEmpty());
        if (recipes.isEmpty()) {
            JLabel empty = new JLabel(DecodeBoxMessages.get("decodebox.library.empty"));
            empty.setFont(DecodeBoxTypography.uiFont(Font.ITALIC, 12f));
            empty.setForeground(t.faintText());
            empty.setBorder(BorderFactory.createEmptyBorder(20, 12, 20, 12));
            empty.setAlignmentX(Component.LEFT_ALIGNMENT);
            listPanel.add(empty);
        } else {
            for (SavedRecipeInfo recipe : recipes) {
                listPanel.add(createRecipeRow(recipe, t));
                listPanel.add(Box.createVerticalStrut(4));
            }
        }
        listPanel.add(Box.createVerticalGlue());
        listPanel.revalidate();
        listPanel.repaint();
    }

    private JPanel createRecipeRow(SavedRecipeInfo recipe, DecodeBoxTheme t) {
        JPanel row = new JPanel(new BorderLayout(8, 2));
        row.setOpaque(true);
        row.setBackground(t.surface());
        row.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(6, 10, 6, 8)));

        JLabel title = new JLabel(recipe.name());
        title.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12f));
        title.setForeground(t.text());

        StringBuilder chainDesc = new StringBuilder();
        for (int i = 0; i < recipe.steps().size(); i++) {
            if (i > 0) {
                chainDesc.append(" \u2192 ");
            }
            String id = recipe.steps().get(i).getOpId();
            String display =
                    catalogue != null
                            ? catalogue.findById(id).map(o -> o.getName()).orElse(id)
                            : id;
            chainDesc.append(display);
        }
        JLabel sub = new JLabel(chainDesc.toString());
        sub.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));
        sub.setForeground(t.faintText());

        JPanel left = new JPanel();
        left.setOpaque(false);
        left.setLayout(new BoxLayout(left, BoxLayout.Y_AXIS));
        left.add(title);
        left.add(sub);

        JButton loadBtn = new JButton(DecodeBoxMessages.get("decodebox.library.load"));
        loadBtn.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));
        DecodeBoxUiStyle.configureButton(
                loadBtn,
                DecodeBoxUiStyle.ButtonVariant.SECONDARY,
                new Insets(3, 10, 3, 10),
                this::currentTheme);
        loadBtn.addActionListener(
                e -> {
                    if (onLoadSteps != null) {
                        onLoadSteps.accept(recipe.steps());
                    }
                    dispose();
                });

        JButton delBtn = new JButton(DecodeBoxIcons.trash(12, () -> t.error()));
        delBtn.setToolTipText(DecodeBoxMessages.get("decodebox.library.delete"));
        DecodeBoxUiStyle.configureButton(
                delBtn,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(3, 6, 3, 6),
                this::currentTheme);
        delBtn.addActionListener(
                e -> {
                    if (controller != null) {
                        controller.getParam().removeSavedRecipe(recipe.id());
                        controller.getParam().saveImmediately();
                        showStatus(
                                DecodeBoxMessages.get(
                                        "decodebox.library.deletedStatus", recipe.name()),
                                false);
                        rebuildList();
                    }
                });

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        right.setOpaque(false);
        right.add(loadBtn);
        right.add(delBtn);

        row.add(left, BorderLayout.CENTER);
        row.add(right, BorderLayout.EAST);
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 50));
        row.setAlignmentX(Component.LEFT_ALIGNMENT);
        return row;
    }

    private DecodeBoxTheme currentTheme() {
        return controller != null
                ? DecodeBoxTheme.resolve(controller.getUiPreferences().themeMode())
                : ThemeSupport.activeTheme();
    }
}
