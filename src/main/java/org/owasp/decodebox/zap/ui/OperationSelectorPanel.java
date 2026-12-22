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
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.MouseMotionAdapter;
import java.awt.font.TextAttribute;
import java.awt.font.TextLayout;
import java.text.AttributedString;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.ListCellRenderer;
import javax.swing.ListSelectionModel;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxScrollBarUI;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;
import org.zaproxy.zap.utils.ZapTextField;

/**
 * Unified VS Code Explorer-style searchable, category-grouped Operations pane inspired by OWASP
 * DecodeBox's {@code OperationsPane.tsx}.
 *
 * <p>Eliminates the legacy disconnected button dropdown: live search, collapsible categories,
 * ranked highlighting, inline alias chips, flow-control styling, full keyboard navigation, and
 * active operation description live together in one compact scrollable panel.
 */
public class OperationSelectorPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    public static final String GROUP_FAVOURITES = "__decodebox_favourites__";
    public static final String GROUP_RECENT = "__decodebox_recent__";

    private sealed interface ExplorerEntry permits CategoryEntry, OperationEntry {}

    private record CategoryEntry(
            String key, String displayName, int count, boolean expanded, boolean personal)
            implements ExplorerEntry {}

    private record OperationEntry(
            OperationInfo operation,
            String matchedAlias,
            boolean starred,
            int matchStart,
            int matchEnd)
            implements ExplorerEntry {

        static OperationEntry forQuery(OperationInfo operation, String query, boolean starred) {
            String name = operation.getName();
            String alias = OperationCatalogue.matchingAlias(operation, query);
            if (!query.isEmpty()) {
                for (int i = 0; i <= name.length() - query.length(); i++) {
                    if (name.regionMatches(true, i, query, 0, query.length())) {
                        return new OperationEntry(operation, alias, starred, i, i + query.length());
                    }
                }
            }
            return new OperationEntry(operation, alias, starred, -1, -1);
        }
    }

    private final JLabel headerTitleLabel;
    private final JLabel countBadgeLabel;
    private final JButton collapseButton;
    private final JPanel headerBar;
    private final JPanel searchBoxPanel;
    private final JLabel searchIconLabel;
    private final ZapTextField searchField;
    private final JButton clearSearchButton;
    private final JLabel shortcutHintLabel;

    private final DefaultListModel<ExplorerEntry> listModel;
    private final JList<ExplorerEntry> explorerList;
    private final JScrollPane explorerScroll;
    private final JLabel emptyStateLabel;

    private final transient List<Consumer<OperationInfo>> listeners = new ArrayList<>();
    private final transient List<Consumer<OperationInfo>> addStepListeners = new ArrayList<>();
    private final transient List<Consumer<OperationInfo>> favouriteToggleListeners =
            new ArrayList<>();
    private transient Runnable onCollapseRequested;
    private final transient Map<String, Boolean> expandedCategories = new LinkedHashMap<>();
    private final transient List<String> favouriteIds = new ArrayList<>();
    private final transient List<String> recentIds = new ArrayList<>();

    private transient Supplier<DecodeBoxTheme> themeSupplier = ThemeSupport::activeTheme;
    private transient OperationCatalogue catalogue;
    private transient OperationInfo selectedOperation;
    private int matchedOperationCount;
    private int hoveredRow = -1;
    private boolean suppressFilterEvents;

    @SuppressWarnings("this-escape")
    public OperationSelectorPanel() {
        super(new BorderLayout(0, 0));

        // 1. Header bar ("OPERATIONS" + count chip + collapse toggle)
        headerTitleLabel = new JLabel(DecodeBoxMessages.get("decodebox.ops.title").toUpperCase());
        headerTitleLabel.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 10.5f));

        countBadgeLabel = new JLabel("");
        countBadgeLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10f));

        collapseButton =
                new JButton(DecodeBoxIcons.panelLeft(12, () -> themeSupplier.get().faintText()));
        collapseButton.setToolTipText(DecodeBoxMessages.get("decodebox.rail.explorer"));
        collapseButton.addActionListener(
                e -> {
                    if (onCollapseRequested != null) {
                        onCollapseRequested.run();
                    }
                });

        JPanel hdrRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        hdrRight.setOpaque(false);
        hdrRight.add(countBadgeLabel);
        hdrRight.add(collapseButton);

        headerBar = new JPanel(new BorderLayout(6, 0));
        headerBar.setBorder(BorderFactory.createEmptyBorder(5, 10, 4, 6));
        headerBar.add(headerTitleLabel, BorderLayout.WEST);
        headerBar.add(hdrRight, BorderLayout.EAST);

        // 2. Integrated search input box
        searchIconLabel =
                new JLabel(DecodeBoxIcons.search(12, () -> themeSupplier.get().faintText()));
        searchIconLabel.setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 2));

        searchField = new ZapTextField();
        searchField
                .getAccessibleContext()
                .setAccessibleName(DecodeBoxMessages.get("decodebox.header.quickSearch"));
        searchField.setPrompt(DecodeBoxMessages.get("decodebox.ops.search.placeholder"));
        searchField.setToolTipText(
                DecodeBoxMessages.get(
                        "decodebox.ops.search.tooltip",
                        Shortcuts.text(Shortcuts.FIND),
                        KeyEvent.getKeyText(KeyEvent.VK_UP),
                        KeyEvent.getKeyText(KeyEvent.VK_DOWN),
                        KeyEvent.getKeyText(KeyEvent.VK_ENTER)));
        searchField.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        searchField.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        searchField.setEnabled(false);

        clearSearchButton =
                new JButton(DecodeBoxIcons.close(11, () -> themeSupplier.get().faintText()));
        clearSearchButton.setToolTipText(DecodeBoxMessages.get("decodebox.ops.clear"));
        clearSearchButton.setMargin(new Insets(1, 4, 1, 4));
        clearSearchButton.setBorderPainted(false);
        clearSearchButton.setContentAreaFilled(false);
        clearSearchButton.setFocusable(false);
        clearSearchButton.setVisible(false);
        clearSearchButton.addActionListener(
                e -> {
                    searchField.setText("");
                    searchField.requestFocusInWindow();
                });

        shortcutHintLabel = new JLabel(Shortcuts.text(Shortcuts.FIND));
        shortcutHintLabel.setFont(
                DecodeBoxTypography.monoFontFor(shortcutHintLabel.getText(), Font.PLAIN, 10f));
        shortcutHintLabel.setBorder(BorderFactory.createEmptyBorder(1, 5, 1, 5));

        JPanel searchRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 3, 2));
        searchRight.setOpaque(false);
        searchRight.add(clearSearchButton);
        searchRight.add(shortcutHintLabel);

        searchBoxPanel = new JPanel(new BorderLayout(2, 0));
        searchBoxPanel.add(searchIconLabel, BorderLayout.WEST);
        searchBoxPanel.add(searchField, BorderLayout.CENTER);
        searchBoxPanel.add(searchRight, BorderLayout.EAST);

        JPanel topControls = new JPanel(new BorderLayout(0, 0));
        topControls.setOpaque(false);
        topControls.add(headerBar, BorderLayout.NORTH);
        JPanel searchPadding = new JPanel(new BorderLayout());
        searchPadding.setOpaque(false);
        searchPadding.setBorder(BorderFactory.createEmptyBorder(0, 8, 6, 8));
        searchPadding.add(searchBoxPanel, BorderLayout.CENTER);
        topControls.add(searchPadding, BorderLayout.SOUTH);

        // 3. Scrollable category-grouped Explorer list
        listModel = new DefaultListModel<>();
        explorerList = new JList<>(listModel);
        explorerList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        explorerList.setCellRenderer(new ExplorerCellRenderer());
        explorerList.setFixedCellHeight(24);

        emptyStateLabel = new JLabel(DecodeBoxMessages.get("decodebox.ops.loading"));
        emptyStateLabel.setHorizontalAlignment(JLabel.CENTER);
        emptyStateLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 12f));
        emptyStateLabel.setBorder(BorderFactory.createEmptyBorder(16, 12, 16, 12));

        explorerScroll = new JScrollPane(explorerList);
        explorerScroll.setBorder(BorderFactory.createEmptyBorder());
        explorerScroll.setPreferredSize(new Dimension(240, 180));
        DecodeBoxScrollBarUI.apply(explorerScroll, () -> themeSupplier.get());

        add(topControls, BorderLayout.NORTH);
        add(explorerScroll, BorderLayout.CENTER);

        installListeners();
        applyTheme(themeSupplier.get());
    }

    public void setOnCollapseRequested(Runnable onCollapseRequested) {
        this.onCollapseRequested = onCollapseRequested;
    }

    public void setThemeSupplier(Supplier<DecodeBoxTheme> themeSupplier) {
        if (themeSupplier != null) {
            this.themeSupplier = themeSupplier;
            applyTheme(themeSupplier.get());
        }
    }

    public void setCatalogue(OperationCatalogue catalogue) {
        setCatalogue(catalogue, true);
    }

    public void setCatalogue(OperationCatalogue catalogue, boolean selectDefaultIfMissing) {
        this.catalogue = catalogue;
        boolean hasOps = catalogue != null && catalogue.size() > 0;
        searchField.setEnabled(hasOps);

        if (!hasOps) {
            selectedOperation = null;
            matchedOperationCount = 0;
            countBadgeLabel.setText(DecodeBoxMessages.get("decodebox.ops.count.total", 0));
            listModel.clear();
            emptyStateLabel.setText(DecodeBoxMessages.get("decodebox.ops.none"));
            explorerScroll.setViewportView(emptyStateLabel);
            return;
        }

        // Preserve user collapse choices while defaulting every category (Recent, Favourites,
        // and all SDK categories) collapsed on initial launch.
        expandedCategories.putIfAbsent(GROUP_RECENT, false);
        expandedCategories.putIfAbsent(GROUP_FAVOURITES, false);
        for (String cat : catalogue.getCategories()) {
            expandedCategories.putIfAbsent(cat, false);
        }

        OperationInfo previous = selectedOperation;
        OperationInfo nextSel =
                previous != null ? catalogue.findById(previous.getId()).orElse(null) : null;
        rebuildList(searchField.getText());
        selectOperation(nextSel, false);
    }

    public void setPersonalLists(List<String> favourites, List<String> recent) {
        favouriteIds.clear();
        if (favourites != null) {
            favouriteIds.addAll(favourites);
        }
        recentIds.clear();
        if (recent != null) {
            recentIds.addAll(recent);
        }
        rebuildList(searchField.getText());
    }

    public void addOperationActivatedListener(Consumer<OperationInfo> listener) {
        if (listener != null) {
            addStepListeners.add(listener);
        }
    }

    public void addFavouriteToggleListener(Consumer<OperationInfo> listener) {
        if (listener != null) {
            favouriteToggleListeners.add(listener);
        }
    }

    /**
     * Clears the active operation selection so external imports stay inspection-only until user
     * picks one.
     */
    public void clearSelection() {
        explorerList.clearSelection();
        selectOperation(null, true);
    }

    public OperationInfo getSelectedOperation() {
        return selectedOperation;
    }

    public int getMatchedOperationCount() {
        return matchedOperationCount;
    }

    public ZapTextField getSearchField() {
        return searchField;
    }

    public JLabel getCountBadgeLabel() {
        return countBadgeLabel;
    }

    public JList<?> getExplorerList() {
        return explorerList;
    }

    public boolean selectOperationById(String opId) {
        if (catalogue == null || opId == null) {
            return false;
        }
        return catalogue
                .findById(opId)
                .map(
                        op -> {
                            expandedCategories.put(op.getCategory(), true);
                            rebuildList(searchField.getText());
                            selectOperation(op, true);
                            return true;
                        })
                .orElse(false);
    }

    public void addSelectionListener(Consumer<OperationInfo> listener) {
        listeners.add(listener);
    }

    public void focusSearch() {
        if (searchField.isEnabled()) {
            searchField.requestFocusInWindow();
            searchField.selectAll();
        }
    }

    public void refreshTheme() {
        applyTheme(themeSupplier.get());
    }

    public void applyTheme(DecodeBoxTheme t) {
        if (t == null || headerBar == null) {
            return;
        }
        setBackground(t.surface());
        headerBar.setBackground(t.surface());
        headerBar.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(5, 10, 4, 6)));
        headerTitleLabel.setForeground(t.mutedText());
        countBadgeLabel.setForeground(t.faintText());
        DecodeBoxUiStyle.configureButton(
                collapseButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(2, 4, 2, 4),
                themeSupplier);

        searchBoxPanel.setBackground(t.secondarySurface());
        searchBoxPanel.setBorder(
                BorderFactory.createLineBorder(
                        searchField.isFocusOwner() ? t.accentLine() : t.border(), 1));
        searchField.setOpaque(true);
        searchField.setBackground(t.secondarySurface());
        searchField.setForeground(t.text());
        searchField.setDisabledTextColor(t.faintText());
        searchField.setCaretColor(t.accentText());
        searchField.setSelectionColor(t.selectionBg());
        searchField.setSelectedTextColor(t.selectionFg());

        shortcutHintLabel.setOpaque(true);
        shortcutHintLabel.setBackground(t.surface());
        shortcutHintLabel.setForeground(t.faintText());
        shortcutHintLabel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(t.border(), 1),
                        BorderFactory.createEmptyBorder(1, 5, 1, 5)));
        DecodeBoxUiStyle.configureButton(
                clearSearchButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(1, 4, 1, 4),
                themeSupplier);

        explorerList.setBackground(t.surface());
        explorerList.setForeground(t.text());
        explorerList.setSelectionBackground(t.listActive());
        explorerList.setSelectionForeground(t.listForeground());
        explorerScroll.setBackground(t.surface());
        explorerScroll.getViewport().setBackground(t.surface());

        emptyStateLabel.setBackground(t.surface());
        emptyStateLabel.setForeground(t.faintText());

        explorerList.repaint();
        repaint();
    }

    @Override
    public void updateUI() {
        super.updateUI();
        if (themeSupplier != null) {
            applyTheme(themeSupplier.get());
        }
    }

    private void installListeners() {
        searchField
                .getDocument()
                .addDocumentListener(
                        new DocumentListener() {
                            @Override
                            public void insertUpdate(DocumentEvent e) {
                                onSearchChanged();
                            }

                            @Override
                            public void removeUpdate(DocumentEvent e) {
                                onSearchChanged();
                            }

                            @Override
                            public void changedUpdate(DocumentEvent e) {
                                onSearchChanged();
                            }
                        });

        searchField.addKeyListener(
                new KeyAdapter() {
                    @Override
                    public void keyPressed(KeyEvent e) {
                        switch (e.getKeyCode()) {
                            case KeyEvent.VK_DOWN -> {
                                moveSelection(1);
                                e.consume();
                            }
                            case KeyEvent.VK_UP -> {
                                moveSelection(-1);
                                e.consume();
                            }
                            case KeyEvent.VK_ENTER -> {
                                activateHighlightedOrFirstMatch();
                                e.consume();
                            }
                            case KeyEvent.VK_ESCAPE -> {
                                if (!searchField.getText().isEmpty()) {
                                    searchField.setText("");
                                }
                                e.consume();
                            }
                            default -> {}
                        }
                    }
                });

        searchField.addFocusListener(
                new FocusAdapter() {
                    @Override
                    public void focusGained(FocusEvent e) {
                        DecodeBoxTheme t = themeSupplier.get();
                        searchBoxPanel.setBorder(BorderFactory.createLineBorder(t.accentLine(), 1));
                    }

                    @Override
                    public void focusLost(FocusEvent e) {
                        DecodeBoxTheme t = themeSupplier.get();
                        searchBoxPanel.setBorder(BorderFactory.createLineBorder(t.border(), 1));
                    }
                });

        explorerList.addMouseMotionListener(
                new MouseMotionAdapter() {
                    @Override
                    public void mouseMoved(MouseEvent e) {
                        int idx = explorerList.locationToIndex(e.getPoint());
                        if (idx >= 0) {
                            var bounds = explorerList.getCellBounds(idx, idx);
                            if (bounds == null || !bounds.contains(e.getPoint())) {
                                idx = -1;
                            }
                        }
                        if (idx != hoveredRow) {
                            hoveredRow = idx;
                            explorerList.repaint();
                        }
                    }
                });

        explorerList.addMouseListener(
                new MouseAdapter() {
                    private OperationInfo firstClick;

                    @Override
                    public void mouseExited(MouseEvent e) {
                        if (hoveredRow != -1) {
                            hoveredRow = -1;
                            explorerList.repaint();
                        }
                    }

                    @Override
                    public void mouseClicked(MouseEvent e) {
                        // Selection can immediately reorder Recent rows. Resolve a double
                        // click against the original operation, never its new neighbour.
                        if (e.getClickCount() == 2 && firstClick != null) {
                            OperationInfo operation = firstClick;
                            firstClick = null;
                            notifyOperationActivated(operation);
                            return;
                        }
                        firstClick = null;
                        int idx = explorerList.locationToIndex(e.getPoint());
                        if (idx < 0) {
                            return;
                        }
                        ExplorerEntry entry = listModel.getElementAt(idx);
                        if (entry instanceof CategoryEntry cat) {
                            toggleCategory(cat.key());
                        } else if (entry instanceof OperationEntry opEntry) {
                            java.awt.Rectangle bounds = explorerList.getCellBounds(idx, idx);
                            if (bounds != null) {
                                int rightEdge = bounds.x + bounds.width;
                                if (e.getX() >= rightEdge - 24) {
                                    notifyFavouriteToggle(opEntry.operation());
                                    return;
                                }
                                if (e.getX() >= rightEdge - 44) {
                                    selectOperation(opEntry.operation(), true);
                                    notifyOperationActivated(opEntry.operation());
                                    return;
                                }
                            }
                            firstClick = opEntry.operation();
                            selectOperation(firstClick, true);
                        }
                    }
                });

        explorerList.addKeyListener(
                new KeyAdapter() {
                    @Override
                    public void keyPressed(KeyEvent e) {
                        ExplorerEntry entry = explorerList.getSelectedValue();
                        if (e.getKeyCode() == KeyEvent.VK_ENTER
                                || e.getKeyCode() == KeyEvent.VK_SPACE) {
                            if (entry instanceof CategoryEntry cat) {
                                toggleCategory(cat.key());
                                e.consume();
                            } else if (entry instanceof OperationEntry opEntry) {
                                selectOperation(opEntry.operation(), true);
                                e.consume();
                            }
                        } else if (e.getKeyCode() == KeyEvent.VK_RIGHT
                                && entry instanceof CategoryEntry cat
                                && !cat.expanded()) {
                            toggleCategory(cat.key());
                            e.consume();
                        } else if (e.getKeyCode() == KeyEvent.VK_LEFT
                                && entry instanceof CategoryEntry cat
                                && cat.expanded()) {
                            toggleCategory(cat.key());
                            e.consume();
                        }
                    }
                });
    }

    private void onSearchChanged() {
        if (suppressFilterEvents) {
            return;
        }
        String query = searchField.getText();
        boolean hasQuery = query != null && !query.isBlank();
        clearSearchButton.setVisible(hasQuery);
        shortcutHintLabel.setVisible(!hasQuery);
        rebuildList(query);
    }

    public boolean isCategoryExpanded(String categoryKey) {
        return categoryKey != null && expandedCategories.getOrDefault(categoryKey, false);
    }

    public Map<String, Boolean> getCategoryExpandedStates() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(expandedCategories));
    }

    private void toggleCategory(String key) {
        boolean current = expandedCategories.getOrDefault(key, false);
        expandedCategories.put(key, !current);
        rebuildList(searchField.getText());
    }

    private void rebuildList(String rawQuery) {
        listModel.clear();
        if (catalogue == null) {
            matchedOperationCount = 0;
            return;
        }
        String trimmed = rawQuery == null ? "" : rawQuery.trim();
        boolean searching = !trimmed.isEmpty();

        Map<String, List<OperationInfo>> grouped = catalogue.searchGrouped(trimmed);
        Map<String, OperationInfo> matchedById = new LinkedHashMap<>();
        matchedOperationCount = 0;
        for (List<OperationInfo> ops : grouped.values()) {
            for (OperationInfo op : ops) {
                matchedById.put(op.getId(), op);
                matchedOperationCount++;
            }
        }

        // Virtual Recent group populated strictly by ID lookup in active SDK catalogue
        List<OperationInfo> recentOps = new ArrayList<>();
        for (String recentId : recentIds) {
            OperationInfo match = matchedById.get(recentId);
            if (match != null) {
                recentOps.add(match);
            }
        }
        if (!recentOps.isEmpty()) {
            boolean open = searching || expandedCategories.getOrDefault(GROUP_RECENT, false);
            listModel.addElement(
                    new CategoryEntry(
                            GROUP_RECENT,
                            DecodeBoxMessages.get("decodebox.ops.recent"),
                            recentOps.size(),
                            open,
                            true));
            if (open) {
                for (OperationInfo op : recentOps) {
                    listModel.addElement(
                            OperationEntry.forQuery(
                                    op, trimmed, favouriteIds.contains(op.getId())));
                }
            }
        }

        // Virtual Favourites group populated strictly by ID lookup in active SDK catalogue
        List<OperationInfo> favOps = new ArrayList<>();
        for (String favId : favouriteIds) {
            OperationInfo match = matchedById.get(favId);
            if (match != null) {
                favOps.add(match);
            }
        }
        if (!favOps.isEmpty()) {
            boolean open = searching || expandedCategories.getOrDefault(GROUP_FAVOURITES, false);
            listModel.addElement(
                    new CategoryEntry(
                            GROUP_FAVOURITES,
                            DecodeBoxMessages.get("decodebox.ops.favourites"),
                            favOps.size(),
                            open,
                            true));
            if (open) {
                for (OperationInfo op : favOps) {
                    listModel.addElement(OperationEntry.forQuery(op, trimmed, true));
                }
            }
        }

        for (Map.Entry<String, List<OperationInfo>> entry : grouped.entrySet()) {
            String category = entry.getKey();
            List<OperationInfo> ops = entry.getValue();
            boolean open = searching || expandedCategories.getOrDefault(category, false);
            listModel.addElement(new CategoryEntry(category, category, ops.size(), open, false));
            if (open) {
                for (OperationInfo op : ops) {
                    listModel.addElement(
                            OperationEntry.forQuery(
                                    op, trimmed, favouriteIds.contains(op.getId())));
                }
            }
        }

        if (searching) {
            countBadgeLabel.setText(
                    DecodeBoxMessages.get(
                            "decodebox.ops.count.filtered",
                            matchedOperationCount,
                            catalogue.size()));
        } else {
            countBadgeLabel.setText(
                    DecodeBoxMessages.get("decodebox.ops.count.total", catalogue.size()));
        }

        if (listModel.isEmpty()) {
            emptyStateLabel.setText(DecodeBoxMessages.get("decodebox.ops.none"));
            explorerScroll.setViewportView(emptyStateLabel);
        } else {
            if (explorerScroll.getViewport().getView() != explorerList) {
                explorerScroll.setViewportView(explorerList);
            }
            if (searching) {
                selectFirstOperationRow();
            } else {
                highlightSelectedInList();
            }
        }
    }

    private void moveSelection(int delta) {
        int size = listModel.size();
        if (size == 0) {
            return;
        }
        int cur = explorerList.getSelectedIndex();
        int idx = cur < 0 ? 0 : cur + delta;
        while (idx >= 0 && idx < size) {
            if (listModel.getElementAt(idx) instanceof OperationEntry) {
                explorerList.setSelectedIndex(idx);
                explorerList.ensureIndexIsVisible(idx);
                return;
            }
            idx += delta;
        }
    }

    private void selectFirstOperationRow() {
        for (int i = 0; i < listModel.size(); i++) {
            if (listModel.getElementAt(i) instanceof OperationEntry) {
                explorerList.setSelectedIndex(i);
                explorerList.ensureIndexIsVisible(i);
                return;
            }
        }
    }

    private void activateHighlightedOrFirstMatch() {
        int sel = explorerList.getSelectedIndex();
        if (sel >= 0 && listModel.getElementAt(sel) instanceof OperationEntry opEntry) {
            selectOperation(opEntry.operation(), true);
            return;
        }
        for (int i = 0; i < listModel.size(); i++) {
            if (listModel.getElementAt(i) instanceof OperationEntry opEntry) {
                selectOperation(opEntry.operation(), true);
                return;
            }
        }
    }

    private void notifyOperationActivated(OperationInfo op) {
        if (op == null) {
            return;
        }
        for (Consumer<OperationInfo> l : addStepListeners) {
            l.accept(op);
        }
    }

    private void notifyFavouriteToggle(OperationInfo op) {
        if (op == null) {
            return;
        }
        for (Consumer<OperationInfo> l : favouriteToggleListeners) {
            l.accept(op);
        }
    }

    private void highlightSelectedInList() {
        if (selectedOperation == null) {
            return;
        }
        for (int i = 0; i < listModel.size(); i++) {
            ExplorerEntry item = listModel.getElementAt(i);
            if (item instanceof OperationEntry opEntry
                    && opEntry.operation().getId().equals(selectedOperation.getId())) {
                explorerList.setSelectedIndex(i);
                explorerList.ensureIndexIsVisible(i);
                return;
            }
        }
    }

    private void selectOperation(OperationInfo op, boolean notify) {
        this.selectedOperation = op;
        if (op == null) {
            if (notify) {
                for (Consumer<OperationInfo> listener : listeners) {
                    listener.accept(null);
                }
            }
            explorerList.repaint();
            return;
        }

        highlightSelectedInList();
        explorerList.repaint();

        if (notify) {
            for (Consumer<OperationInfo> listener : listeners) {
                listener.accept(op);
            }
        }
    }

    private final class ExplorerCellRenderer extends JPanel
            implements ListCellRenderer<ExplorerEntry> {

        private static final long serialVersionUID = 1L;
        private final JLabel chevronOrIcon = new JLabel();
        private final TitleLabel titleLabel = new TitleLabel();
        private final JLabel trailingLabel = new JLabel();
        private final JLabel addIconLabel = new JLabel();
        private final JLabel starIconLabel = new JLabel();

        ExplorerCellRenderer() {
            super(new BorderLayout(5, 0));
            setOpaque(true);
            JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
            left.setOpaque(false);
            left.add(chevronOrIcon);
            left.add(titleLabel);
            JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 2));
            right.setOpaque(false);
            right.add(trailingLabel);
            right.add(addIconLabel);
            right.add(starIconLabel);
            add(left, BorderLayout.CENTER);
            add(right, BorderLayout.EAST);
        }

        @Override
        public Component getListCellRendererComponent(
                JList<? extends ExplorerEntry> list,
                ExplorerEntry value,
                int index,
                boolean isSelected,
                boolean cellHasFocus) {
            DecodeBoxTheme t = themeSupplier.get();

            if (value instanceof CategoryEntry cat) {
                setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 10));
                chevronOrIcon.setIcon(
                        DecodeBoxIcons.chevron(11, () -> t.mutedText(), cat.expanded()));
                titleLabel.setIcon(
                        GROUP_FAVOURITES.equals(cat.key())
                                ? DecodeBoxIcons.star(12, () -> t.warning(), true)
                                : DecodeBoxIcons.folder(13, () -> t.warning(), cat.expanded()));
                titleLabel.setIconTextGap(5);
                titleLabel.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 12.5f));
                titleLabel.setForeground(t.mutedText());
                titleLabel.setText(cat.displayName());
                trailingLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10f));
                trailingLabel.setForeground(t.faintText());
                trailingLabel.setText(String.valueOf(cat.count()));
                starIconLabel.setIcon(null);
                starIconLabel.setVisible(false);
                addIconLabel.setIcon(null);
                addIconLabel.setVisible(false);
                setBackground((isSelected || index == hoveredRow) ? t.listHover() : t.surface());
                return this;
            }

            if (value instanceof OperationEntry opEntry) {
                OperationInfo op = opEntry.operation();
                boolean isActiveSelection =
                        selectedOperation != null && selectedOperation.getId().equals(op.getId());
                boolean selected = isSelected || isActiveSelection;
                boolean nativeSelection = selected && t.followsZap();
                Color highlight = nativeSelection ? t.listForeground() : t.accentText();
                if (selected) {
                    setBackground(t.listActive());
                    setBorder(
                            BorderFactory.createCompoundBorder(
                                    BorderFactory.createMatteBorder(0, 2, 0, 0, t.accent()),
                                    BorderFactory.createEmptyBorder(0, 14, 0, 6)));
                } else {
                    setBackground(index == hoveredRow ? t.listHover() : t.surface());
                    setBorder(
                            BorderFactory.createCompoundBorder(
                                    BorderFactory.createEmptyBorder(0, 11, 0, 0),
                                    BorderFactory.createCompoundBorder(
                                            BorderFactory.createMatteBorder(
                                                    0, 1, 0, 0, t.indentGuide()),
                                            BorderFactory.createEmptyBorder(0, 9, 0, 6))));
                }

                chevronOrIcon.setIcon(
                        DecodeBoxIcons.fileCode(
                                12,
                                () ->
                                        op.isFlowControl() && !nativeSelection
                                                ? t.warning()
                                                : highlight));
                titleLabel.setIcon(null);
                titleLabel.setFont(
                        DecodeBoxTypography.uiFontFor(
                                op.getName(),
                                op.isFlowControl() ? Font.ITALIC : Font.PLAIN,
                                12.5f));
                titleLabel.setForeground(
                        nativeSelection
                                ? t.listForeground()
                                : op.isFlowControl() ? t.mutedText() : t.text());
                titleLabel.setText(op.getName());
                if (opEntry.matchStart() >= 0) {
                    titleLabel.highlight(opEntry.matchStart(), opEntry.matchEnd(), highlight);
                }

                trailingLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10f));
                if (opEntry.matchedAlias() != null) {
                    trailingLabel.setForeground(highlight);
                    trailingLabel.setText(opEntry.matchedAlias());
                } else if (op.isFlowControl()) {
                    trailingLabel.setForeground(nativeSelection ? t.listForeground() : t.warning());
                    trailingLabel.setText(DecodeBoxMessages.get("decodebox.ops.recipe"));
                } else {
                    trailingLabel.setText("");
                }

                if (index == hoveredRow || isActiveSelection) {
                    addIconLabel.setIcon(DecodeBoxIcons.plus(11, () -> highlight));
                    addIconLabel.setVisible(true);
                } else {
                    addIconLabel.setIcon(null);
                    addIconLabel.setVisible(false);
                }

                if (opEntry.starred()) {
                    starIconLabel.setIcon(DecodeBoxIcons.star(11, () -> t.warning(), true));
                    starIconLabel.setVisible(true);
                } else if (index == hoveredRow) {
                    starIconLabel.setIcon(DecodeBoxIcons.star(11, () -> t.faintText(), false));
                    starIconLabel.setVisible(true);
                } else {
                    starIconLabel.setIcon(null);
                    starIconLabel.setVisible(false);
                }
                setToolTipText(op.getDescription());
            }
            return this;
        }
    }

    private static final class TitleLabel extends JLabel {
        private static final long serialVersionUID = 1L;
        private transient TextLayout highlightedLayout;

        TitleLabel() {
            putClientProperty("html.disable", Boolean.TRUE);
        }

        @Override
        public void setText(String text) {
            highlightedLayout = null;
            super.setText(text);
        }

        void highlight(int start, int end, Color accent) {
            Font font = getFont();
            AttributedString title = new AttributedString(getText());
            title.addAttribute(TextAttribute.FONT, font);
            title.addAttribute(
                    TextAttribute.FONT, font.deriveFont(font.getStyle() | Font.BOLD), start, end);
            title.addAttribute(TextAttribute.FOREGROUND, accent, start, end);
            highlightedLayout =
                    new TextLayout(
                            title.getIterator(), getFontMetrics(font).getFontRenderContext());
        }

        @Override
        public Dimension getPreferredSize() {
            if (highlightedLayout == null) {
                return super.getPreferredSize();
            }
            return new Dimension(
                    (int) Math.ceil(highlightedLayout.getAdvance()),
                    getFontMetrics(getFont()).getHeight());
        }

        @Override
        protected void paintComponent(Graphics g) {
            if (highlightedLayout == null) {
                super.paintComponent(g);
                return;
            }
            g.setColor(getForeground());
            highlightedLayout.draw((Graphics2D) g, 0, getBaseline(getWidth(), getHeight()));
        }
    }
}
