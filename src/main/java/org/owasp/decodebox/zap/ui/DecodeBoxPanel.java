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
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.awt.datatransfer.Transferable;
import java.awt.event.ActionEvent;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.beans.PropertyChangeListener;
import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JToggleButton;
import javax.swing.KeyStroke;
import javax.swing.OverlayLayout;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.TransferHandler;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.BadLocationException;
import javax.swing.text.PlainDocument;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.ExtensionDecodeBox;
import org.owasp.decodebox.zap.context.DecodeBoxSelectionData;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.CtfReportInfo;
import org.owasp.decodebox.zap.model.DecodedPayload;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.InputEncoding;
import org.owasp.decodebox.zap.model.InspectResultInfo;
import org.owasp.decodebox.zap.model.JsonCodec;
import org.owasp.decodebox.zap.model.OperationArgInfo;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.OutputViewMode;
import org.owasp.decodebox.zap.model.PayloadCodec;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;
import org.owasp.decodebox.zap.runtime.GraalJsDecodeBoxEngine;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.sdk.DecodeBoxUiPreferences;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle;
import org.parosproxy.paros.extension.AbstractPanel;

/**
 * Main ZAP Work Panel hosting the OWASP DecodeBox native desktop workbench.
 *
 * <p>Mirrors the official OWASP DecodeBox workspace layout: narrow left application navigation
 * rail, collapsible Operations Explorer & Detection Tree sidebar, middle {@code recipe.yaml}
 * multi-step Recipe workspace, Input ({@code input.txt}) / Output ({@code output.hex}) editors with
 * detection banner & empty-state watermark, full-pane CTF Hints search view ({@code
 * DecodeBox.hints()}), and accent status bar driven strictly by the active DecodeBox JavaScript
 * SDK.
 */
public class DecodeBoxPanel extends AbstractPanel {

    public static final int LIVE_DEBOUNCE_MS = 220;

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(DecodeBoxPanel.class);

    private static final int DEFAULT_SIDEBAR_WIDTH = 250;
    private static final int MIN_SIDEBAR_WIDTH = 196;
    private static final int DEFAULT_RECIPE_WIDTH = 270;
    private static final int MIN_RECIPE_WIDTH = 216;
    private static final int MIN_IO_WIDTH = 340;
    private static final int NARROW_WIDTH_THRESHOLD = 780;

    private enum ExecutionMode {
        NONE,
        SINGLE_OPERATION,
        RECIPE
    }

    private final transient DecodeBoxSdkController controller;
    private final transient DecodeBoxEngine engine;
    private final AtomicLong analysisSeq = new AtomicLong(0);
    private final AtomicLong bakeSeq = new AtomicLong(0);
    private final AtomicLong hintsSeq = new AtomicLong(0);
    private volatile boolean disposed;

    private final Timer debounceTimer;
    private final Timer configSaveTimer;

    // Header
    private final JPanel headerPanel;
    private final JLabel brandMarkLabel;
    private final JLabel brandOrgLabel;
    private final JLabel brandNameLabel;
    private final JLabel zapAddonBadgeLabel;
    private final JButton explorerToggleButton;
    private final JButton recipeToggleButton;
    private final JPanel sdkStatusPillPanel;
    private final JLabel sdkStatusDotLabel;
    private final JLabel sdkSourceBadgeLabel;
    private final JLabel sdkVersionLabel;
    private final JButton retryInitButton;
    private final JButton shortcutsButton;
    private final JButton themeToggleButton;
    private final JButton settingsButton;

    // Left Collapsible Column (Operations Explorer)
    private final JPanel leftSidebarPanel = new JPanel(new BorderLayout(0, 0));
    private final OperationSelectorPanel operationSelector;

    // Center Workspace Column (Operation Control Bar + Detection/Hints + Vertical Input/Output)
    private final JPanel centerWorkspacePanel = new JPanel(new BorderLayout(0, 0));
    private final OperationControlBarPanel operationControlBar;
    private final DetectionPanel detectionPanel;
    private final SearchHintsPanel searchHintsPanel;
    private final JSplitPane rightEditorSplit;

    // Right Collapsible Column (Recipe Explorer)
    private final RecipePanel recipePanel;
    private final JSplitPane outerMainSplit;
    private final JSplitPane recipeAndIoSplit;

    // Input Editor Pane
    private final JPanel inputSectionPanel;
    private final JPanel inputTabStrip;
    private final JPanel inputTabItem;
    private final JLabel inputTabGlyph;
    private final JLabel inputTabTitle;
    private final JPanel inputToolbarPanel;
    private final JLabel inputTitleLabel;
    private final JLabel inputMetaLabel;
    private final JComboBox<InputEncoding> inputEncodingCombo;
    private final JCheckBox inputWrapCheck;
    private final JButton pasteInputBtn;
    private final JButton openFileInputBtn;
    private final JButton copyInputBtn;
    private final JButton clearInputBtn;
    private final CodeEditorPane inputEditorPane;

    // Output Editor Pane + Official Watermark
    private final JPanel outputSectionPanel;
    private final JPanel outputTabStrip;
    private final JPanel outputTabItem;
    private final JLabel outputTabGlyph;
    private final JLabel outputTabTitle;
    private final JButton maximiseOutputButton;
    private final JPanel outputToolbarPanel;
    private final JLabel outputTitleLabel;
    private final JLabel outputTypeChip;
    private final JLabel outputSourceBadgeLabel;
    private final JLabel outputMetaLabel;
    private final JLabel staleBadgeLabel;
    private final JComboBox<OutputViewMode> outputViewCombo;
    private final JCheckBox outputWrapCheck;
    private final JButton useOutputAsInputButton;
    private final JButton copyOutputButton;
    private final JButton clearOutputButton;
    private final JLabel outputNoticeLabel;
    private final JPanel outputWatermarkPanel;
    private final JLabel watermarkLogoLabel;
    private final JLabel watermarkOrgLabel;
    private final JLabel watermarkBrandLabel;
    private final JLabel watermarkTaglineLabel;
    private final JLabel watermarkHintLabel;
    private final JPanel watermarkShortcutsPanel;
    private final CodeEditorPane outputEditorPane;

    // Compatible status-synced Auto Bake toggle backed by ControlBar, RecipePanel & StatusBar
    private final JToggleButton autoBakeCompatToggle;

    // Accent Status Bar
    private final JPanel statusBar;
    private final JLabel statusStateLabel;
    private final JLabel statusErrorLabel;
    private final JLabel statusOpLabel;
    private final JButton statusAutoBakeButton;
    private final JLabel statusDurationLabel;
    private final JLabel statusIoLabel;
    private final JLabel statusEncodingLabel;
    private final JLabel statusSdkLabel;

    private final transient PropertyChangeListener lafListener;
    private final transient Consumer<DecodeBoxSdkController.RuntimeSnapshot> controllerListener;
    private final transient Consumer<DecodeBoxUiPreferences> preferencesListener;

    private transient DecodeBoxTheme activeTheme;
    private transient DecodeBoxUiPreferences activePreferences;
    private transient OperationCatalogue lastLoadedCatalogue;
    private transient DecodedPayload currentOutputPayload;
    private transient String currentErrorMessage;
    private transient double lastDurationMs = -1.0;
    // Owned by the EDT. One encoding per edit, shared by metrics and all SDK submissions.
    private transient byte[] encodedInput;
    private transient IllegalArgumentException encodingError;
    private transient boolean blankInput = true;
    private transient byte[] inspectionInput;
    private transient int inspectionDepth;
    private transient long inspectionGeneration;
    private transient CompletableFuture<InspectResultInfo> pendingInspection;
    private transient CompletableFuture<CtfReportInfo> pendingHints;
    private transient CompletableFuture<BakeResultInfo> pendingBake;
    private transient boolean bakedSinceEdit;
    private static final int LARGE_DOCUMENT = 64 * 1024;
    private transient CompletableFuture<PlainDocument> pendingRender;
    // Large alternate views can be requested faster than they can be formatted. Only
    // the latest pending view is useful. Release the worker when no longer needed.
    private final transient ThreadPoolExecutor renderWorker =
            new ThreadPoolExecutor(
                    0,
                    1,
                    10,
                    TimeUnit.SECONDS,
                    new ArrayBlockingQueue<>(1),
                    task -> {
                        Thread thread = new Thread(task, "DecodeBox-Output");
                        thread.setDaemon(true);
                        return thread;
                    },
                    new ThreadPoolExecutor.DiscardOldestPolicy());
    private int currentDecodeDepth = DecodeBoxUiPreferences.DEFAULT_DECODE_DEPTH;
    private ExecutionMode executionMode = ExecutionMode.NONE;
    private boolean sdkReady;
    private boolean bakeBusy;
    private boolean outputFromDetection;
    private boolean outputStale;
    private boolean outputMaximised;
    private boolean sidebarOpen;
    private boolean recipePanelOpen;
    private boolean verticalSplitInitialized;
    private int lastSidebarDividerLocation = DEFAULT_SIDEBAR_WIDTH;
    private int lastRecipeWidth = DEFAULT_RECIPE_WIDTH;
    private boolean suppressInputEvents;
    private boolean suppressPrefEvents;
    private boolean suppressSplitTracking;
    private volatile boolean pendingExternalImport;
    private String fullHeaderVersionText = "";
    private String compactHeaderVersionText = "";
    private String fullStatusSdkText = "";
    private String compactStatusSdkText = "";

    public DecodeBoxPanel(DecodeBoxEngine engine, Icon tabIcon) {
        this(
                new DecodeBoxSdkController(new DecodeBoxParam(), Objects.requireNonNull(engine)),
                tabIcon,
                null);
    }

    @SuppressWarnings("this-escape")
    public DecodeBoxPanel(DecodeBoxSdkController controller, Icon tabIcon, Icon settingsIcon) {
        super();
        this.controller = Objects.requireNonNull(controller, "controller");
        this.engine = controller.getEngine();
        this.activePreferences = controller.getUiPreferences();
        this.currentDecodeDepth = activePreferences.defaultDecodeDepth();
        this.activeTheme = DecodeBoxTheme.resolve(activePreferences.themeMode());
        ThemeSupport.setActiveMode(activePreferences.themeMode());

        DecodeBoxParam param = controller.getParam();
        this.sidebarOpen = param.isSidebarOpen();
        this.recipePanelOpen = param.isRecipePanelOpen();

        setName(DecodeBoxMessages.get(ExtensionDecodeBox.PREFIX + ".panel.title"));
        if (tabIcon != null) {
            setIcon(tabIcon);
        }
        setShowByDefault(true);
        setHideable(true);
        setLayout(new BorderLayout(0, 0));

        this.debounceTimer = new Timer(LIVE_DEBOUNCE_MS, e -> onDebounceFired());
        this.debounceTimer.setRepeats(false);
        this.configSaveTimer = new Timer(900, e -> flushParamAsync());
        this.configSaveTimer.setRepeats(false);

        // 1. Compact Application Header (Official OWASP DecodeBox logo + ZAP Add-on + panel toggles
        //    on left; SDK status/version/ops + Retry + Shortcuts + Theme + single
        //    Settings on right)
        brandMarkLabel = new JLabel(DecodeBoxIcons.owaspMark(16, () -> activeTheme.accent()));
        brandOrgLabel = new JLabel(DecodeBoxMessages.get("decodebox.header.org"));
        brandOrgLabel.setFont(DecodeBoxTypography.brandFont(Font.BOLD, 12.5f));
        brandNameLabel = new JLabel(DecodeBoxMessages.get("decodebox.header.brand"));
        brandNameLabel.setFont(DecodeBoxTypography.brandFont(Font.PLAIN, 12.5f));

        zapAddonBadgeLabel = new JLabel(DecodeBoxMessages.get("decodebox.header.zapAddon"));
        zapAddonBadgeLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 9.5f));
        zapAddonBadgeLabel.setOpaque(true);
        zapAddonBadgeLabel.setBorder(BorderFactory.createEmptyBorder(1, 6, 1, 6));

        explorerToggleButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.header.toggleExplorer"),
                        DecodeBoxIcons.panelLeft(12, () -> activeTheme.mutedText()));
        explorerToggleButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 10.5f));
        explorerToggleButton.setToolTipText(DecodeBoxMessages.get("decodebox.rail.explorer"));
        explorerToggleButton.addActionListener(e -> setSidebarOpen(!sidebarOpen));

        recipeToggleButton =
                new JButton(
                        DecodeBoxMessages.get("decodebox.header.toggleRecipe"),
                        DecodeBoxIcons.panelRight(12, () -> activeTheme.mutedText()));
        recipeToggleButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 10.5f));
        recipeToggleButton.setToolTipText(DecodeBoxMessages.get("decodebox.recipe.title"));
        recipeToggleButton.addActionListener(e -> setRecipePanelOpen(!recipePanelOpen));

        JPanel headerLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 5));
        headerLeft.setOpaque(false);
        headerLeft.add(brandMarkLabel);
        headerLeft.add(brandOrgLabel);
        headerLeft.add(brandNameLabel);
        headerLeft.add(zapAddonBadgeLabel);
        headerLeft.add(explorerToggleButton);
        headerLeft.add(recipeToggleButton);

        sdkStatusDotLabel = new JLabel(DecodeBoxIcons.statusDot(8, () -> activeTheme.warning()));
        sdkSourceBadgeLabel = new JLabel(DecodeBoxMessages.get("decodebox.header.sdk.source.none"));
        sdkSourceBadgeLabel.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10.5f));
        sdkVersionLabel = new JLabel("");
        sdkVersionLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));

        sdkStatusPillPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 2));
        sdkStatusPillPanel.setOpaque(true);
        sdkStatusPillPanel.setCursor(
                java.awt.Cursor.getPredefinedCursor(java.awt.Cursor.HAND_CURSOR));
        sdkStatusPillPanel.add(sdkStatusDotLabel);
        sdkStatusPillPanel.add(sdkSourceBadgeLabel);
        sdkStatusPillPanel.add(sdkVersionLabel);
        sdkStatusPillPanel.addMouseListener(
                new java.awt.event.MouseAdapter() {
                    @Override
                    public void mouseClicked(java.awt.event.MouseEvent e) {
                        openSettingsDialog(true);
                    }
                });

        retryInitButton = new JButton(DecodeBoxMessages.get("decodebox.header.retry"));
        retryInitButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        retryInitButton.setVisible(false);
        retryInitButton.addActionListener(e -> startSdkInitialization());

        shortcutsButton = new JButton(DecodeBoxIcons.helpCircle(14, () -> activeTheme.mutedText()));
        shortcutsButton.setToolTipText(DecodeBoxMessages.get("decodebox.rail.help"));
        shortcutsButton.setPreferredSize(new Dimension(26, 26));
        shortcutsButton.addActionListener(e -> openShortcutsDialog());

        themeToggleButton = new JButton();
        themeToggleButton.setToolTipText(DecodeBoxMessages.get("decodebox.header.theme.tooltip"));
        themeToggleButton.setPreferredSize(new Dimension(26, 26));
        themeToggleButton.addActionListener(e -> controller.cycleThemeMode(true));

        settingsButton =
                new JButton(DecodeBoxIcons.settingsGear(14, () -> activeTheme.mutedText()));
        settingsButton.setToolTipText(DecodeBoxMessages.get("decodebox.header.settings.tooltip"));
        settingsButton.setPreferredSize(new Dimension(26, 26));
        settingsButton.addActionListener(e -> openSettingsDialog(false));

        JPanel headerRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 4));
        headerRight.setOpaque(false);
        headerRight.add(sdkStatusPillPanel);
        headerRight.add(retryInitButton);
        headerRight.add(shortcutsButton);
        headerRight.add(themeToggleButton);
        headerRight.add(settingsButton);

        headerPanel = new JPanel(new BorderLayout(8, 0));
        headerPanel.setPreferredSize(new Dimension(100, 36));
        headerPanel.add(headerLeft, BorderLayout.WEST);
        headerPanel.add(headerRight, BorderLayout.EAST);

        // 2. Left Column: Operations Explorer (~250px initial, collapsible & resizable)
        operationSelector = new OperationSelectorPanel();
        operationSelector.setThemeSupplier(() -> activeTheme);
        operationSelector.setPersonalLists(param.getFavourites(), param.getRecentOperations());
        operationSelector.setOnCollapseRequested(() -> setSidebarOpen(false));

        leftSidebarPanel.setOpaque(true);
        leftSidebarPanel.setMinimumSize(new Dimension(MIN_SIDEBAR_WIDTH, 200));
        leftSidebarPanel.setPreferredSize(new Dimension(DEFAULT_SIDEBAR_WIDTH, 480));
        leftSidebarPanel.add(operationSelector, BorderLayout.CENTER);

        // 3. Center Main Workspace: Operation Control Bar + Collapsible Detection/Hints + Vertical
        // Input/Output
        operationControlBar = new OperationControlBarPanel();
        operationControlBar.setThemeSupplier(() -> activeTheme);
        operationControlBar.setAutoBakeSelected(activePreferences.autoBakeEnabled());

        searchHintsPanel = new SearchHintsPanel();
        searchHintsPanel.setThemeSupplier(() -> activeTheme);

        detectionPanel = new DetectionPanel();
        detectionPanel.setThemeSupplier(() -> activeTheme);
        detectionPanel.attachHintsPanel(searchHintsPanel);

        // Center-A: Input Tab + Toolbar + Editor (~45% height, ABOVE Output)
        inputTabGlyph = new JLabel("\u2261");
        inputTabGlyph.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10.5f));
        inputTabTitle = new JLabel(DecodeBoxMessages.get("decodebox.input.tab"));
        inputTabTitle.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
        inputTabItem = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 5));
        inputTabItem.setOpaque(true);
        inputTabItem.add(inputTabGlyph);
        inputTabItem.add(inputTabTitle);
        inputTabStrip = new JPanel(new BorderLayout());
        inputTabStrip.setOpaque(true);
        inputTabStrip.setPreferredSize(new Dimension(100, 26));
        inputTabStrip.add(inputTabItem, BorderLayout.WEST);

        inputTitleLabel =
                new JLabel("1  \u203A  " + DecodeBoxMessages.get("decodebox.input.title"));
        inputTitleLabel.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));
        inputMetaLabel =
                new JLabel(
                        DecodeBoxMessages.get(
                                "decodebox.input.meta", PayloadCodec.formatByteSize(0), 0));
        inputMetaLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));

        JPanel inputTitleGroup = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 3));
        inputTitleGroup.setOpaque(false);
        inputTitleGroup.add(inputTitleLabel);
        inputTitleGroup.add(inputMetaLabel);

        inputEncodingCombo = new JComboBox<>(InputEncoding.values());
        inputEncodingCombo
                .getAccessibleContext()
                .setAccessibleName(DecodeBoxMessages.get("decodebox.input.encoding"));
        inputEncodingCombo.setSelectedItem(InputEncoding.UTF8);
        inputEncodingCombo.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11f));
        inputEncodingCombo.setToolTipText(
                DecodeBoxMessages.get("decodebox.input.encoding.tooltip"));

        inputWrapCheck =
                new JCheckBox(
                        DecodeBoxMessages.get("decodebox.input.wrap"),
                        activePreferences.inputWordWrap());
        inputWrapCheck.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));

        pasteInputBtn =
                createToolbarBtn(
                        DecodeBoxMessages.get("decodebox.input.paste"),
                        DecodeBoxIcons.paste(11, () -> activeTheme.mutedText()));
        openFileInputBtn =
                createToolbarBtn(
                        DecodeBoxMessages.get("decodebox.input.openFile"),
                        DecodeBoxIcons.folderOpen(11, () -> activeTheme.mutedText()));
        openFileInputBtn.setToolTipText(DecodeBoxMessages.get("decodebox.input.openFile.tooltip"));
        copyInputBtn =
                createToolbarBtn(
                        DecodeBoxMessages.get("decodebox.input.copy"),
                        DecodeBoxIcons.copy(11, () -> activeTheme.mutedText()));
        clearInputBtn =
                createToolbarBtn(
                        DecodeBoxMessages.get("decodebox.input.clear"),
                        DecodeBoxIcons.close(11, () -> activeTheme.mutedText()));

        JPanel inputActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 2));
        inputActions.setOpaque(false);
        inputActions.add(inputEncodingCombo);
        inputActions.add(inputWrapCheck);
        inputActions.add(pasteInputBtn);
        inputActions.add(openFileInputBtn);
        inputActions.add(copyInputBtn);
        inputActions.add(clearInputBtn);

        inputToolbarPanel = new ResponsiveToolbarPanel(inputTitleGroup, inputActions);
        inputToolbarPanel.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));

        JPanel inputTopStack = new JPanel(new BorderLayout(0, 0));
        inputTopStack.setOpaque(false);
        inputTopStack.add(inputTabStrip, BorderLayout.NORTH);
        inputTopStack.add(inputToolbarPanel, BorderLayout.SOUTH);

        inputEditorPane =
                new CodeEditorPane(true, DecodeBoxMessages.get("decodebox.input.placeholder"));
        getInputArea()
                .getAccessibleContext()
                .setAccessibleName(DecodeBoxMessages.get("decodebox.input.title"));
        inputEditorPane.setThemeSupplier(() -> activeTheme);
        inputEditorPane.setEditorFontSize(activePreferences.editorFontSize());
        inputEditorPane.setShowLineNumbers(activePreferences.showLineNumbers());
        inputEditorPane.setWordWrap(activePreferences.inputWordWrap());
        installFileDropSupport();

        inputSectionPanel =
                new JPanel(new BorderLayout()) {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public Dimension getMinimumSize() {
                        // Leave a line of input visible when localized controls wrap.
                        return new Dimension(
                                240, Math.max(110, inputTopStack.getPreferredSize().height + 36));
                    }
                };
        inputSectionPanel.add(inputTopStack, BorderLayout.NORTH);
        inputSectionPanel.add(inputEditorPane, BorderLayout.CENTER);

        // Center-B: Output Tab + Toolbar + Pane + Official Watermark (~55% height, BELOW Input)
        outputTabGlyph = new JLabel("0x");
        outputTabGlyph.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10f));
        outputTabTitle = new JLabel(DecodeBoxMessages.get("decodebox.output.tab"));
        outputTabTitle.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11.5f));
        outputTabItem = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 5));
        outputTabItem.setOpaque(true);
        outputTabItem.add(outputTabGlyph);
        outputTabItem.add(outputTabTitle);

        maximiseOutputButton =
                new JButton(DecodeBoxIcons.maximize(12, () -> activeTheme.faintText()));
        maximiseOutputButton.setToolTipText(DecodeBoxMessages.get("decodebox.output.maximise"));
        maximiseOutputButton.setPreferredSize(new Dimension(24, 24));
        maximiseOutputButton.addActionListener(e -> setOutputMaximised(!outputMaximised));

        JPanel outputTabRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 2));
        outputTabRight.setOpaque(false);
        outputTabRight.add(maximiseOutputButton);

        outputTabStrip = new JPanel(new BorderLayout());
        outputTabStrip.setOpaque(true);
        outputTabStrip.setPreferredSize(new Dimension(100, 26));
        outputTabStrip.add(outputTabItem, BorderLayout.WEST);
        outputTabStrip.add(outputTabRight, BorderLayout.EAST);

        outputTitleLabel =
                new JLabel("2  \u203A  " + DecodeBoxMessages.get("decodebox.output.title"));
        outputTitleLabel.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11.5f));

        outputTypeChip = new JLabel("");
        outputTypeChip.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10f));
        outputTypeChip.setBorder(BorderFactory.createEmptyBorder(1, 5, 1, 5));
        outputTypeChip.setOpaque(true);
        outputTypeChip.setVisible(false);

        outputSourceBadgeLabel =
                new JLabel(DecodeBoxMessages.get("decodebox.output.fromDetection"));
        outputSourceBadgeLabel.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10f));
        outputSourceBadgeLabel.setBorder(BorderFactory.createEmptyBorder(1, 5, 1, 5));
        outputSourceBadgeLabel.setToolTipText(
                DecodeBoxMessages.get("decodebox.output.fromDetection.tooltip"));
        outputSourceBadgeLabel.setOpaque(true);
        outputSourceBadgeLabel.setVisible(false);

        outputMetaLabel = new JLabel("");
        outputMetaLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));

        staleBadgeLabel = new JLabel(DecodeBoxMessages.get("decodebox.output.stale"));
        staleBadgeLabel.setFont(DecodeBoxTypography.monoFont(Font.BOLD, 10f));
        staleBadgeLabel.setBorder(BorderFactory.createEmptyBorder(1, 6, 1, 6));
        staleBadgeLabel.setToolTipText(
                DecodeBoxMessages.get(
                        "decodebox.output.stale.tooltip", Shortcuts.text(Shortcuts.RUN)));
        staleBadgeLabel.setOpaque(true);
        staleBadgeLabel.setVisible(false);

        JPanel outputTitleGroup = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        outputTitleGroup.setOpaque(false);
        outputTitleGroup.add(outputTitleLabel);
        outputTitleGroup.add(outputTypeChip);
        outputTitleGroup.add(outputSourceBadgeLabel);
        outputTitleGroup.add(outputMetaLabel);
        outputTitleGroup.add(staleBadgeLabel);

        outputViewCombo = new JComboBox<>(OutputViewMode.values());
        outputViewCombo
                .getAccessibleContext()
                .setAccessibleName(DecodeBoxMessages.get("decodebox.output.view"));
        outputViewCombo.setSelectedItem(OutputViewMode.AUTO);
        outputViewCombo.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11f));

        outputWrapCheck =
                new JCheckBox(
                        DecodeBoxMessages.get("decodebox.output.wrap"),
                        activePreferences.outputWordWrap());
        outputWrapCheck.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));

        useOutputAsInputButton =
                createToolbarBtn(
                        DecodeBoxMessages.get("decodebox.output.useAsInput"),
                        DecodeBoxIcons.arrowUp(11, () -> activeTheme.mutedText()));
        useOutputAsInputButton.setToolTipText(
                DecodeBoxMessages.get("decodebox.output.useAsInput.tooltip"));

        copyOutputButton =
                createToolbarBtn(
                        DecodeBoxMessages.get("decodebox.output.copy"),
                        DecodeBoxIcons.copy(11, () -> activeTheme.mutedText()));
        clearOutputButton =
                createToolbarBtn(
                        DecodeBoxMessages.get("decodebox.output.clear"),
                        DecodeBoxIcons.close(11, () -> activeTheme.mutedText()));

        JPanel outputActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 2));
        outputActions.setOpaque(false);
        outputActions.add(outputViewCombo);
        outputActions.add(outputWrapCheck);
        outputActions.add(useOutputAsInputButton);
        outputActions.add(copyOutputButton);
        outputActions.add(clearOutputButton);

        outputToolbarPanel = new ResponsiveToolbarPanel(outputTitleGroup, outputActions);
        outputToolbarPanel.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));

        outputNoticeLabel = new JLabel("");
        outputNoticeLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        outputNoticeLabel.setBorder(BorderFactory.createEmptyBorder(4, 10, 4, 10));
        outputNoticeLabel.setOpaque(true);
        outputNoticeLabel.setVisible(false);

        JPanel outputTopStack = new JPanel(new BorderLayout(0, 0));
        outputTopStack.setOpaque(false);
        outputTopStack.add(outputTabStrip, BorderLayout.NORTH);
        JPanel outputBarAndNotice = new JPanel(new BorderLayout(0, 0));
        outputBarAndNotice.setOpaque(false);
        outputBarAndNotice.add(outputToolbarPanel, BorderLayout.NORTH);
        outputBarAndNotice.add(outputNoticeLabel, BorderLayout.SOUTH);
        outputTopStack.add(outputBarAndNotice, BorderLayout.SOUTH);

        outputEditorPane =
                new CodeEditorPane(false, DecodeBoxMessages.get("decodebox.output.placeholder"));
        getOutputArea()
                .getAccessibleContext()
                .setAccessibleName(DecodeBoxMessages.get("decodebox.output.title"));
        outputEditorPane.setThemeSupplier(() -> activeTheme);
        outputEditorPane.setEditorFontSize(activePreferences.editorFontSize());
        outputEditorPane.setShowLineNumbers(activePreferences.showLineNumbers());
        outputEditorPane.setWordWrap(activePreferences.outputWordWrap());

        // Official empty-state watermark matching Watermark.tsx
        watermarkLogoLabel = new JLabel(DecodeBoxIcons.owaspMark(72, () -> activeTheme.accent()));
        watermarkOrgLabel = new JLabel(DecodeBoxMessages.get("decodebox.header.org"));
        watermarkOrgLabel.setFont(DecodeBoxTypography.brandFont(Font.BOLD, 15f));
        watermarkBrandLabel = new JLabel(DecodeBoxMessages.get("decodebox.header.brand"));
        watermarkBrandLabel.setFont(DecodeBoxTypography.brandFont(Font.PLAIN, 15f));
        watermarkTaglineLabel = new JLabel(DecodeBoxMessages.get("decodebox.header.tagline"));
        watermarkTaglineLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 11f));
        watermarkHintLabel = new JLabel(DecodeBoxMessages.get("decodebox.output.watermark.hint"));
        watermarkHintLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11.5f));
        watermarkShortcutsPanel = createWatermarkShortcutsGrid();

        outputWatermarkPanel = createWatermarkPanel();

        JPanel outputCenterHost = new JPanel();
        outputCenterHost.setLayout(new OverlayLayout(outputCenterHost));
        outputCenterHost.setOpaque(false);
        outputWatermarkPanel.setAlignmentX(0.5f);
        outputWatermarkPanel.setAlignmentY(0.5f);
        outputEditorPane.setAlignmentX(0.5f);
        outputEditorPane.setAlignmentY(0.5f);
        outputCenterHost.add(outputWatermarkPanel);
        outputCenterHost.add(outputEditorPane);

        outputSectionPanel = new JPanel(new BorderLayout(0, 0));
        outputSectionPanel.setMinimumSize(new Dimension(240, 120));
        outputSectionPanel.add(outputTopStack, BorderLayout.NORTH);
        outputSectionPanel.add(outputCenterHost, BorderLayout.CENTER);

        rightEditorSplit =
                new JSplitPane(JSplitPane.VERTICAL_SPLIT, inputSectionPanel, outputSectionPanel);
        rightEditorSplit.setContinuousLayout(true);
        rightEditorSplit.setResizeWeight(0.45);
        rightEditorSplit.setDividerSize(4);
        rightEditorSplit.setBorder(BorderFactory.createEmptyBorder());

        JPanel centerTopStack =
                new JPanel(new BorderLayout()) {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public Dimension getPreferredSize() {
                        Dimension size = super.getPreferredSize();
                        if (detectionPanel.isVisible() && centerWorkspacePanel.getHeight() > 0) {
                            // Scroll the detection details before wrapped controls crowd out the
                            // editors.
                            int available =
                                    centerWorkspacePanel.getHeight()
                                            - rightEditorSplit.getMinimumSize().height;
                            int minimum = operationControlBar.getPreferredSize().height + 32;
                            size.height = Math.min(size.height, Math.max(minimum, available));
                        }
                        return size;
                    }
                };
        centerTopStack.setOpaque(false);
        centerTopStack.add(operationControlBar, BorderLayout.NORTH);
        centerTopStack.add(detectionPanel, BorderLayout.CENTER);

        centerWorkspacePanel.setOpaque(true);
        centerWorkspacePanel.setMinimumSize(new Dimension(MIN_IO_WIDTH, 240));
        centerWorkspacePanel.add(centerTopStack, BorderLayout.NORTH);
        centerWorkspacePanel.add(rightEditorSplit, BorderLayout.CENTER);

        // 4. Right Column: Recipe Panel (~270px initial, collapsible & resizable)
        recipePanel = new RecipePanel();
        recipePanel.setThemeSupplier(() -> activeTheme);
        recipePanel.setMinimumSize(new Dimension(MIN_RECIPE_WIDTH, 200));
        recipePanel.setPreferredSize(new Dimension(DEFAULT_RECIPE_WIDTH, 480));
        recipePanel.setAutoBakeSelected(activePreferences.autoBakeEnabled());

        autoBakeCompatToggle = new JToggleButton("", activePreferences.autoBakeEnabled());

        // 5. Three-Column Adaptive Workbench Split Layout (Operations | Center | Recipes)
        recipeAndIoSplit =
                new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, centerWorkspacePanel, recipePanel);
        recipeAndIoSplit.setContinuousLayout(true);
        recipeAndIoSplit.setResizeWeight(1.0);
        recipeAndIoSplit.setDividerSize(4);
        recipeAndIoSplit.setBorder(BorderFactory.createEmptyBorder());
        recipeAndIoSplit.setMinimumSize(new Dimension(MIN_IO_WIDTH, 200));

        outerMainSplit =
                new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftSidebarPanel, recipeAndIoSplit);
        outerMainSplit.setContinuousLayout(true);
        outerMainSplit.setResizeWeight(0.0);
        outerMainSplit.setDividerLocation(DEFAULT_SIDEBAR_WIDTH);
        outerMainSplit.setDividerSize(4);
        outerMainSplit.setBorder(BorderFactory.createEmptyBorder());

        // 6. Signature Full-Width Accent Status Bar (24px)
        statusStateLabel = new JLabel(DecodeBoxMessages.get("decodebox.status.initializing"));
        statusStateLabel.setIcon(DecodeBoxIcons.checkCircle(12, () -> activeTheme.statusFg()));
        statusStateLabel.setIconTextGap(5);
        statusStateLabel.setFont(DecodeBoxTypography.uiFont(Font.BOLD, 11f));

        statusErrorLabel = new JLabel(DecodeBoxMessages.get("decodebox.status.errors", 0));
        statusErrorLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));
        statusErrorLabel.setOpaque(false);
        statusErrorLabel.setBorder(BorderFactory.createEmptyBorder(1, 6, 1, 6));

        statusOpLabel = new JLabel("");
        statusOpLabel.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));

        statusAutoBakeButton =
                new JButton(
                        DecodeBoxMessages.get(
                                activePreferences.autoBakeEnabled()
                                        ? "decodebox.status.autoRunOn"
                                        : "decodebox.status.autoRunOff"),
                        DecodeBoxIcons.zap(11, () -> activeTheme.statusFg()));
        statusAutoBakeButton.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        statusAutoBakeButton.setBorderPainted(false);
        statusAutoBakeButton.setContentAreaFilled(false);
        statusAutoBakeButton.setFocusPainted(false);
        statusAutoBakeButton.setMargin(new Insets(0, 6, 0, 6));
        statusAutoBakeButton.setToolTipText(
                DecodeBoxMessages.get("decodebox.action.autoBake.tooltip"));
        statusAutoBakeButton.addActionListener(e -> setAutoBakeEnabled(!isAutoBakeEnabled()));

        statusDurationLabel = new JLabel("");
        statusDurationLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));

        statusIoLabel =
                new JLabel(
                        DecodeBoxMessages.get(
                                "decodebox.status.io",
                                PayloadCodec.formatByteSize(0),
                                PayloadCodec.formatByteSize(0)));
        statusIoLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));

        statusEncodingLabel = new JLabel(InputEncoding.UTF8.label());
        statusEncodingLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));

        statusSdkLabel = new JLabel(DecodeBoxMessages.get("decodebox.header.sdk.source.none"));
        statusSdkLabel.setFont(DecodeBoxTypography.monoFont(Font.PLAIN, 10.5f));

        JPanel statusLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 3));
        statusLeft.setOpaque(false);
        statusLeft.add(statusStateLabel);
        statusLeft.add(statusErrorLabel);
        statusLeft.add(statusOpLabel);
        statusLeft.add(statusAutoBakeButton);

        JPanel statusRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 3));
        statusRight.setOpaque(false);
        statusRight.add(statusIoLabel);
        statusRight.add(statusDurationLabel);
        statusRight.add(statusEncodingLabel);
        statusRight.add(statusSdkLabel);

        statusBar = new JPanel(new BorderLayout());
        statusBar.setOpaque(true);
        statusBar.setPreferredSize(new Dimension(100, 24));
        statusBar.add(statusLeft, BorderLayout.WEST);
        statusRight.setOpaque(false);
        statusBar.add(statusRight, BorderLayout.EAST);

        add(headerPanel, BorderLayout.NORTH);
        add(outerMainSplit, BorderLayout.CENTER);
        add(statusBar, BorderLayout.SOUTH);

        installListeners();
        installShortcuts();
        installResponsiveSplitManager();
        applyActivityAndLayoutState(false);
        applyPreferences(activePreferences);
        applyDecodeBoxTheme(activeTheme);
        updateHeaderCommandLabel();
        updateActionStates();
        updateOutputControls();
        updateIoStatus();
        updateStatusBarText();

        this.lafListener =
                evt -> {
                    if ("lookAndFeel".equals(evt.getPropertyName())) {
                        SwingUtilities.invokeLater(this::refreshTheme);
                    }
                };
        UIManager.addPropertyChangeListener(this.lafListener);

        this.controllerListener =
                snap -> SwingUtilities.invokeLater(() -> applyRuntimeSnapshot(snap));
        this.controller.addStateListener(this.controllerListener);

        this.preferencesListener =
                prefs -> SwingUtilities.invokeLater(() -> applyPreferences(prefs));
        this.controller.addPreferencesListener(this.preferencesListener);

        DecodeBoxSdkController.RuntimeSnapshot initialSnap = this.controller.getRuntimeSnapshot();
        if (initialSnap != null
                && initialSnap.status() != DecodeBoxSdkController.Status.UNINITIALIZED) {
            applyRuntimeSnapshot(initialSnap);
        }
    }

    /** Begins asynchronous SDK initialization from the bundled resource. */
    public void startSdkInitialization() {
        if (disposed) {
            return;
        }
        controller.initializeStartup();
    }

    public void openSettingsDialog() {
        openSettingsDialog(false);
    }

    public void openSettingsDialog(boolean focusSdkTab) {
        DecodeBoxSettingsDialog dialog =
                new DecodeBoxSettingsDialog(SwingUtilities.getWindowAncestor(this), controller);
        if (focusSdkTab) {
            dialog.getSettingsPanel().selectSdkTab();
        }
        dialog.setVisible(true);
    }

    public void openSavedRecipesDialog() {
        SavedRecipesDialog dialog =
                new SavedRecipesDialog(
                        SwingUtilities.getWindowAncestor(this),
                        controller,
                        recipePanel.getSteps(),
                        lastLoadedCatalogue,
                        this::applyRecipeSteps);
        dialog.setVisible(true);
    }

    public void openShortcutsDialog() {
        DecodeBoxShortcutsDialog dialog =
                new DecodeBoxShortcutsDialog(SwingUtilities.getWindowAncestor(this), activeTheme);
        dialog.setVisible(true);
    }

    /** Refreshes active theme colors immediately without touching ZAP's global L&F. */
    public void refreshTheme() {
        DecodeBoxTheme resolved = DecodeBoxTheme.resolve(activePreferences.themeMode());
        this.activeTheme = resolved;
        ThemeSupport.setActiveMode(activePreferences.themeMode());
        applyDecodeBoxTheme(resolved);
    }

    public DecodeBoxTheme getActiveTheme() {
        return activeTheme;
    }

    public int getDebounceTimerDelayMs() {
        return debounceTimer.getDelay();
    }

    public boolean isAutoBakeEnabled() {
        return recipePanel.isAutoBakeSelected();
    }

    public void setAutoBakeEnabled(boolean enabled) {
        if (recipePanel.isAutoBakeSelected() != enabled) {
            recipePanel.setAutoBakeSelected(enabled);
        }
        if (operationControlBar.isAutoBakeSelected() != enabled) {
            operationControlBar.setAutoBakeSelected(enabled);
        }
        if (autoBakeCompatToggle.isSelected() != enabled) {
            autoBakeCompatToggle.setSelected(enabled);
        }
        if (!suppressPrefEvents) {
            controller.updateUiPreferences(activePreferences.withAutoBakeEnabled(enabled), true);
        }
        updateAutoBakeVisuals();
        if (enabled && sdkReady && getInputArea().getDocument().getLength() > 0) {
            if (shouldExecuteSingleOperation()) {
                executeSelectedOperation(true);
            } else if (recipePanel.getStepCount() > 0) {
                submitRecipeBake(false, null);
            }
        }
    }

    public boolean isOutputStale() {
        return outputStale;
    }

    /** Executes the active operation or recipe manually via the DecodeBox SDK. */
    public void runSelectedOperation() {
        if (!sdkReady) {
            return;
        }
        if (shouldExecuteSingleOperation()) {
            executeSelectedOperation(false);
        } else {
            runRecipe();
        }
    }

    private boolean shouldExecuteSingleOperation() {
        OperationInfo op = operationControlBar.getCurrentOperation();
        if (op == null || op.isFlowControl()) {
            return false;
        }
        return executionMode == ExecutionMode.SINGLE_OPERATION || recipePanel.getStepCount() == 0;
    }

    public void runRecipe() {
        if (!sdkReady || recipePanel.getStepCount() == 0) {
            return;
        }
        executionMode = ExecutionMode.RECIPE;
        submitRecipeBake(false, null);
    }

    public void stepRecipeOnce() {
        if (!sdkReady || recipePanel.getStepCount() == 0) {
            return;
        }
        executionMode = ExecutionMode.RECIPE;
        Integer pausedAt = recipePanel.getPausedBeforeStep();
        int nextLimit = pausedAt != null ? Math.min(recipePanel.getStepCount(), pausedAt + 1) : 1;
        submitRecipeBake(false, nextLimit);
    }

    /** Triggers live inspection / detection immediately (optional manual Detect refresh). */
    public void runDetect() {
        if (!sdkReady) {
            return;
        }
        if (getInputArea().getDocument().getLength() == 0) {
            detectionPanel.clear();
            return;
        }
        triggerLiveInspect(currentDecodeDepth, true);
    }

    /** Compatibility helper running inspection and expanding multilayer view immediately. */
    public void runAutoDecode() {
        detectionPanel.setLayersExpanded(true);
        runDetect();
    }

    public void analyseDeeper() {
        int nextDepth = Math.min(currentDecodeDepth + 64, DecodeBoxUiPreferences.MAX_DECODE_DEPTH);
        if (nextDepth == currentDecodeDepth) {
            return;
        }
        currentDecodeDepth = nextDepth;
        if (sdkReady && getInputArea().getDocument().getLength() > 0) {
            triggerLiveInspect(currentDecodeDepth, true);
        }
    }

    public boolean isSidebarOpen() {
        return sidebarOpen;
    }

    public void setSidebarOpen(boolean open) {
        if (outputMaximised && open) {
            setOutputMaximised(false);
        }
        this.sidebarOpen = open;
        applyActivityAndLayoutState(true);
    }

    public boolean isRecipePanelOpen() {
        return recipePanelOpen;
    }

    public void setRecipePanelOpen(boolean open) {
        if (outputMaximised && open) {
            setOutputMaximised(false);
        }
        this.recipePanelOpen = open;
        applyActivityAndLayoutState(true);
    }

    public void focusOperationSearch() {
        if (outputMaximised) {
            setOutputMaximised(false);
        }
        this.sidebarOpen = true;
        applyActivityAndLayoutState(true);
        operationSelector.focusSearch();
    }

    public OperationSelectorPanel getOperationSelector() {
        return operationSelector;
    }

    public OperationControlBarPanel getOperationControlBar() {
        return operationControlBar;
    }

    public JPanel getCenterWorkspacePanel() {
        return centerWorkspacePanel;
    }

    public JSplitPane getRightEditorSplit() {
        return rightEditorSplit;
    }

    public RecipePanel getRecipePanel() {
        return recipePanel;
    }

    public SearchHintsPanel getSearchHintsPanel() {
        return searchHintsPanel;
    }

    public DetectionPanel getDetectionPanel() {
        return detectionPanel;
    }

    public JTextArea getInputArea() {
        return inputEditorPane.getTextArea();
    }

    public JTextArea getOutputArea() {
        return outputEditorPane.getTextArea();
    }

    public CodeEditorPane getInputEditorPane() {
        return inputEditorPane;
    }

    public CodeEditorPane getOutputEditorPane() {
        return outputEditorPane;
    }

    public JButton getExecuteButton() {
        return operationControlBar.getRunButton();
    }

    public JToggleButton getAutoBakeToggle() {
        return autoBakeCompatToggle;
    }

    public JButton getExplorerToggleButton() {
        return explorerToggleButton;
    }

    public JButton getRecipeToggleButton() {
        return recipeToggleButton;
    }

    public JButton getShortcutsButton() {
        return shortcutsButton;
    }

    public JPanel getLeftSidebarPanel() {
        return leftSidebarPanel;
    }

    public JSplitPane getOuterMainSplit() {
        return outerMainSplit;
    }

    public JSplitPane getRecipeAndIoSplit() {
        return recipeAndIoSplit;
    }

    public JLabel getStaleBadgeLabel() {
        return staleBadgeLabel;
    }

    public JLabel getSdkStatusLabel() {
        return statusSdkLabel;
    }

    public JLabel getSdkSourceBadgeLabel() {
        return sdkSourceBadgeLabel;
    }

    public JLabel getSdkVersionLabel() {
        return sdkVersionLabel;
    }

    public JButton getSettingsButton() {
        return settingsButton;
    }

    public JButton getThemeToggleButton() {
        return themeToggleButton;
    }

    public DecodeBoxSdkController getSdkController() {
        return controller;
    }

    public JLabel getStatusStateLabel() {
        return statusStateLabel;
    }

    public JLabel getStatusErrorLabel() {
        return statusErrorLabel;
    }

    public JLabel getStatusOpLabel() {
        return statusOpLabel;
    }

    public JLabel getInputMetaLabel() {
        return inputMetaLabel;
    }

    public JLabel getStatusIoLabel() {
        return statusIoLabel;
    }

    public boolean isSdkReady() {
        return sdkReady;
    }

    public boolean isDisposed() {
        return disposed;
    }

    /**
     * Imports external data sent from a ZAP context menu into the workbench without duplicating
     * analysis requests or mutating the originating ZAP HTTP message.
     */
    public void importExternalData(DecodeBoxSelectionData data) {
        if (disposed || data == null || data.isEmpty()) {
            return;
        }
        debounceTimer.stop();
        cancelAnalysis();
        cancelPendingBakeState();
        currentDecodeDepth = activePreferences.defaultDecodeDepth();

        if (outputMaximised) {
            setOutputMaximised(false);
        }

        pendingExternalImport = true;
        executionMode = ExecutionMode.NONE;
        operationSelector.clearSelection();
        operationControlBar.setOperation(null);
        recipePanel.clearRecipe();
        detectionPanel.clear();
        inspectionInput = null;
        clearOutput();

        suppressInputEvents = true;
        try {
            inputEncodingCombo.setSelectedItem(data.encoding());
            getInputArea().setText(data.displayTextForInput());
            getInputArea().setCaretPosition(0);
        } finally {
            suppressInputEvents = false;
        }

        statusEncodingLabel.setText(getInputEncoding().label());
        updateInputMetrics();
        updateHeaderCommandLabel();
        updateActionStates();

        if (data.noticeMessage() != null && !data.noticeMessage().isBlank()) {
            DecodeBoxTheme t = activeTheme;
            outputNoticeLabel.setText(data.noticeMessage());
            outputNoticeLabel.setBackground(t.warningWash());
            outputNoticeLabel.setForeground(t.warning());
            outputNoticeLabel.setVisible(true);
        }

        if (sdkReady) {
            pendingExternalImport = false;
            if (activePreferences.liveDetectionEnabled()) {
                debounceTimer.restart();
            }
            updateStatusBarText();
            return;
        }

        // Preserve transferred input cleanly even when the SDK is still loading or errored.
        DecodeBoxSdkController.RuntimeSnapshot snap = controller.getRuntimeSnapshot();
        if (snap.status() == DecodeBoxSdkController.Status.ERROR) {
            String err =
                    snap.errorMessage() != null
                            ? snap.errorMessage()
                            : DecodeBoxMessages.get("decodebox.sdk.unavailable");
            detectionPanel.showError(
                    DecodeBoxMessages.get("decodebox.context.error.sdkUnavailable", err));
        }
        updateStatusBarText();
    }

    public void setInputEncoding(InputEncoding encoding) {
        inputEncodingCombo.setSelectedItem(encoding);
    }

    public InputEncoding getInputEncoding() {
        InputEncoding sel = (InputEncoding) inputEncodingCombo.getSelectedItem();
        return sel == null ? InputEncoding.UTF8 : sel;
    }

    public void setOutputViewMode(OutputViewMode mode) {
        outputViewCombo.setSelectedItem(mode);
    }

    public void dispose() {
        disposed = true;
        cancelPendingRender();
        renderWorker.shutdownNow();
        debounceTimer.stop();
        if (configSaveTimer.isRunning()) {
            configSaveTimer.stop();
            controller.getParam().saveImmediately();
        }
        cancelAnalysis();
        cancelPendingBakeState();
        encodedInput = null;
        inspectionInput = null;
        controller.removeStateListener(controllerListener);
        controller.removePreferencesListener(preferencesListener);
        UIManager.removePropertyChangeListener(lafListener);
        engine.close();
    }

    private void scheduleParamSave() {
        configSaveTimer.restart();
    }

    private void flushParamAsync() {
        if (disposed) {
            return;
        }
        DecodeBoxParam p = controller.getParam();
        CompletableFuture.runAsync(p::saveImmediately);
    }

    private void applyPreferences(DecodeBoxUiPreferences prefs) {
        if (prefs == null) {
            return;
        }
        suppressPrefEvents = true;
        try {
            this.activePreferences = prefs;
            this.currentDecodeDepth = prefs.defaultDecodeDepth();
            if (recipePanel.isAutoBakeSelected() != prefs.autoBakeEnabled()) {
                recipePanel.setAutoBakeSelected(prefs.autoBakeEnabled());
            }
            if (operationControlBar.isAutoBakeSelected() != prefs.autoBakeEnabled()) {
                operationControlBar.setAutoBakeSelected(prefs.autoBakeEnabled());
            }
            if (autoBakeCompatToggle.isSelected() != prefs.autoBakeEnabled()) {
                autoBakeCompatToggle.setSelected(prefs.autoBakeEnabled());
            }
            inputEditorPane.setEditorFontSize(prefs.editorFontSize());
            outputEditorPane.setEditorFontSize(prefs.editorFontSize());
            inputEditorPane.setShowLineNumbers(prefs.showLineNumbers());
            outputEditorPane.setShowLineNumbers(prefs.showLineNumbers());

            if (inputWrapCheck.isSelected() != prefs.inputWordWrap()) {
                inputWrapCheck.setSelected(prefs.inputWordWrap());
            }
            inputEditorPane.setWordWrap(prefs.inputWordWrap());

            if (outputWrapCheck.isSelected() != prefs.outputWordWrap()) {
                outputWrapCheck.setSelected(prefs.outputWordWrap());
            }
            outputEditorPane.setWordWrap(prefs.outputWordWrap());

            refreshTheme();
            updateAutoBakeVisuals();
        } finally {
            suppressPrefEvents = false;
        }
    }

    private void applyRuntimeSnapshot(DecodeBoxSdkController.RuntimeSnapshot snap) {
        if (disposed || snap == null) {
            return;
        }
        if (snap.status() == DecodeBoxSdkController.Status.LOADING) {
            // ZAP loads registered options after hook() constructs the panel, before postInit().
            DecodeBoxParam param = controller.getParam();
            DecodeBoxUiPreferences saved = controller.getUiPreferences();
            if (!saved.equals(activePreferences)) {
                applyPreferences(saved);
            }
            if (sidebarOpen != param.isSidebarOpen()
                    || recipePanelOpen != param.isRecipePanelOpen()) {
                sidebarOpen = param.isSidebarOpen();
                recipePanelOpen = param.isRecipePanelOpen();
                applyActivityAndLayoutState(false);
            }
            operationSelector.setPersonalLists(param.getFavourites(), param.getRecentOperations());
            cancelPendingBakeState();
            sdkReady = false;
            recipePanel.setSdkReady(false);
            operationControlBar.setSdkReady(false);
            String loading = DecodeBoxMessages.get("decodebox.status.initializing");
            sdkSourceBadgeLabel.setText(DecodeBoxMessages.get("decodebox.header.sdk.bundled"));
            setSdkHeaderAndStatusText(loading, loading, loading, loading);
            sdkStatusPillPanel.setToolTipText(loading);
            statusSdkLabel.setToolTipText(loading);
            retryInitButton.setVisible(false);
            applyBadgeColors(snap);
            updateStatusBarText();
            updateActionStates();
            return;
        }

        if (snap.status() == DecodeBoxSdkController.Status.ERROR) {
            String errMsg =
                    snap.errorMessage() != null
                            ? snap.errorMessage()
                            : DecodeBoxMessages.get("decodebox.sdk.unknown");
            String categoryLabel = DecodeBoxSdkException.describeCategory(snap.errorCode());
            cancelPendingBakeState();
            sdkReady = false;
            recipePanel.setSdkReady(false);
            operationControlBar.setSdkReady(false);
            sdkSourceBadgeLabel.setText(DecodeBoxMessages.get("decodebox.header.sdk.error"));
            setSdkHeaderAndStatusText(categoryLabel, categoryLabel, categoryLabel, categoryLabel);
            sdkStatusPillPanel.setToolTipText(categoryLabel + ": " + errMsg);
            statusSdkLabel.setToolTipText(categoryLabel + ": " + errMsg);
            retryInitButton.setVisible(true);
            showOutputError(new DecodeBoxSdkException(snap.errorCode(), errMsg));
            applyBadgeColors(snap);
            updateStatusBarText();
            updateActionStates();
            return;
        }

        if (snap.hasActiveSdk()) {
            SdkMetadata meta = snap.activeMetadata();
            sdkReady = true;
            recipePanel.setSdkReady(true);
            operationControlBar.setSdkReady(true);
            retryInitButton.setVisible(false);

            String badge = DecodeBoxMessages.get("decodebox.header.sdk.bundled");
            String version = "v" + meta.getEngineVersion();
            String summary =
                    version
                            + " · "
                            + DecodeBoxMessages.get(
                                    "decodebox.ops.count.total", meta.getOperationCount());
            sdkSourceBadgeLabel.setText(badge);
            setSdkHeaderAndStatusText(
                    summary,
                    version,
                    DecodeBoxMessages.get(
                            "decodebox.header.sdk.summary", badge, summary, meta.getApiVersion()),
                    badge + " · " + version);
            sdkStatusPillPanel.setToolTipText(buildMetadataTooltip(meta));
            statusSdkLabel.setToolTipText(buildMetadataTooltip(meta));

            boolean catalogueChanged = snap.activeCatalogue() != lastLoadedCatalogue;
            if (catalogueChanged) {
                String prevOpId =
                        operationSelector.getSelectedOperation() != null
                                ? operationSelector.getSelectedOperation().getId()
                                : null;
                lastLoadedCatalogue = snap.activeCatalogue();
                operationSelector.setCatalogue(lastLoadedCatalogue, false);
                recipePanel.setCatalogue(lastLoadedCatalogue);
                if (prevOpId != null) {
                    operationSelector.selectOperationById(prevOpId);
                    operationControlBar.setOperation(operationSelector.getSelectedOperation());
                } else {
                    operationControlBar.setOperation(null);
                }
            }

            if (currentOutputPayload == null && currentErrorMessage != null) {
                clearOutput();
            }

            applyBadgeColors(snap);
            updateStatusBarText();
            updateActionStates();

            boolean hadPendingImport = pendingExternalImport;
            pendingExternalImport = false;
            if (getInputArea().getDocument().getLength() > 0) {
                debounceTimer.stop();
                processInput(!hadPendingImport);
            }
        }
    }

    private void installListeners() {
        getInputArea()
                .getDocument()
                .addDocumentListener(
                        new DocumentListener() {
                            @Override
                            public void insertUpdate(DocumentEvent e) {
                                if (!suppressInputEvents) {
                                    onInputEditedOrReplaced();
                                }
                            }

                            @Override
                            public void removeUpdate(DocumentEvent e) {
                                if (!suppressInputEvents) {
                                    onInputEditedOrReplaced();
                                }
                            }

                            @Override
                            public void changedUpdate(DocumentEvent e) {
                                if (!suppressInputEvents) {
                                    onInputEditedOrReplaced();
                                }
                            }
                        });

        inputEncodingCombo.addActionListener(
                e -> {
                    statusEncodingLabel.setText(getInputEncoding().label());
                    if (!suppressInputEvents) {
                        updateInputMetrics();
                        inputChanged(true);
                    }
                });

        inputWrapCheck.addActionListener(
                e -> {
                    boolean wrap = inputWrapCheck.isSelected();
                    inputEditorPane.setWordWrap(wrap);
                    if (!suppressPrefEvents) {
                        controller.updateUiPreferences(
                                activePreferences.withInputWordWrap(wrap), true);
                    }
                });

        pasteInputBtn.addActionListener(
                e -> {
                    try {
                        var clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
                        if (clipboard.isDataFlavorAvailable(DataFlavor.stringFlavor)) {
                            String pasted = (String) clipboard.getData(DataFlavor.stringFlavor);
                            getInputArea().setText(pasted);
                            getInputArea().setCaretPosition(0);
                        }
                    } catch (Exception ex) {
                        LOGGER.debug("Clipboard paste failed", ex);
                    }
                });

        openFileInputBtn.addActionListener(e -> openFileIntoInput());
        copyInputBtn.addActionListener(e -> copyToClipboard(getInputArea().getText()));
        clearInputBtn.addActionListener(e -> getInputArea().setText(""));

        operationSelector.addSelectionListener(
                op -> {
                    operationControlBar.setOperation(op);
                    if (op == null) {
                        executionMode =
                                recipePanel.getStepCount() > 0
                                        ? ExecutionMode.RECIPE
                                        : ExecutionMode.NONE;
                        updateActionStates();
                        return;
                    }
                    pendingExternalImport = false;
                    DecodeBoxParam param = controller.getParam();
                    param.recordRecentOperation(op.getId());
                    scheduleParamSave();
                    operationSelector.setPersonalLists(
                            param.getFavourites(), param.getRecentOperations());

                    executionMode = ExecutionMode.SINGLE_OPERATION;
                    updateActionStates();

                    if (sdkReady
                            && getInputArea().getDocument().getLength() > 0
                            && !op.isFlowControl()) {
                        if (isAutoBakeEnabled()) {
                            executeSelectedOperation(true);
                        } else if (currentOutputPayload != null || currentErrorMessage != null) {
                            markOutputStale(true);
                        }
                    }
                });

        operationSelector.addOperationActivatedListener(
                op -> {
                    if (op == null) {
                        return;
                    }
                    pendingExternalImport = false;
                    DecodeBoxParam param = controller.getParam();
                    param.recordRecentOperation(op.getId());
                    scheduleParamSave();
                    operationSelector.setPersonalLists(
                            param.getFavourites(), param.getRecentOperations());
                    if (!recipePanelOpen) {
                        setRecipePanelOpen(true);
                    }
                    executionMode = ExecutionMode.RECIPE;
                    recipePanel.addOperationStep(op);
                });

        operationSelector.addFavouriteToggleListener(
                op -> {
                    if (op == null) {
                        return;
                    }
                    DecodeBoxParam param = controller.getParam();
                    param.toggleFavourite(op.getId());
                    scheduleParamSave();
                    operationSelector.setPersonalLists(
                            param.getFavourites(), param.getRecentOperations());
                });

        operationControlBar.setOnSelectOperationRequested(this::focusOperationSearch);
        operationControlBar.setOnRunRequested(this::runSelectedOperation);
        operationControlBar.setOnAutoBakeToggled(this::setAutoBakeEnabled);
        operationControlBar.setOnHintsToggleRequested(
                () -> detectionPanel.setHintsExpanded(!detectionPanel.isHintsExpanded()));
        operationControlBar.setOnArgumentsChanged(
                () -> {
                    executionMode = ExecutionMode.SINGLE_OPERATION;
                    updateActionStates();
                    if (sdkReady
                            && isAutoBakeEnabled()
                            && shouldExecuteSingleOperation()
                            && getInputArea().getDocument().getLength() > 0) {
                        executeSelectedOperation(true);
                    } else if (currentOutputPayload != null || currentErrorMessage != null) {
                        markOutputStale(true);
                    }
                });
        operationControlBar.setOnAddToRecipeRequested(
                () -> {
                    OperationInfo op = operationControlBar.getCurrentOperation();
                    if (op == null) {
                        return;
                    }
                    pendingExternalImport = false;
                    List<OperationArgInfo> currentArgs = operationControlBar.collectUpdatedArgs();
                    List<RecipeStepInfo> next = new ArrayList<>(recipePanel.getSteps());
                    next.add(
                            new RecipeStepInfo(
                                    op.getId() + "-" + UUID.randomUUID().toString().substring(0, 6),
                                    op.getId(),
                                    currentArgs,
                                    false));
                    applyRecipeSteps(next);
                });

        recipePanel.setOnRunRequested(this::runRecipe);
        recipePanel.setOnStepOnceRequested(this::stepRecipeOnce);
        recipePanel.setOnAddOperationRequested(
                () -> {
                    OperationInfo curOp = operationControlBar.getCurrentOperation();
                    if (curOp != null && recipePanel.getStepCount() == 0) {
                        operationControlBar.getAddToRecipeButton().doClick();
                    } else {
                        focusOperationSearch();
                    }
                });
        recipePanel.setOnSaveRecipesRequested(this::openSavedRecipesDialog);
        recipePanel.setOnCollapseRequested(() -> setRecipePanelOpen(false));
        recipePanel.setOnAutoBakeToggled(this::setAutoBakeEnabled);
        recipePanel.setOnRecipeChanged(this::onRecipeChanged);

        searchHintsPanel.setOnSearchRequested(this::runHintsSearch);
        searchHintsPanel.setOnApplyHintSteps(this::applyRecipeSteps);

        detectionPanel.setOnApplyStepsRequested(this::applyRecipeSteps);
        detectionPanel.setOnManualRefreshRequested(this::runDetect);
        detectionPanel.setOnAnalyseDeeperRequested(this::analyseDeeper);
        detectionPanel.setOnHintsToggled(
                () -> {
                    boolean open = detectionPanel.isHintsExpanded();
                    operationControlBar.setHintsActive(open);
                    if (open) {
                        runHintsSearch();
                    } else {
                        cancelHints();
                    }
                });
        detectionPanel.setOnLayerSelected(
                layer -> {
                    if (layer != null && recipePanel.getStepCount() == 0 && layer.getDepth() > 0) {
                        updateOutputFromDetection(detectionPanel.getCurrentInspection(), layer);
                    }
                });
        detectionPanel.setOnDismissed(
                () -> {
                    cancelAnalysis();
                    inspectionInput = null;
                    operationControlBar.setHintsActive(false);
                    if (recipePanel.getStepCount() == 0 && outputFromDetection) {
                        clearOutput();
                    }
                });

        outputViewCombo.addActionListener(e -> renderOutput());
        outputWrapCheck.addActionListener(
                e -> {
                    boolean wrap = outputWrapCheck.isSelected();
                    outputEditorPane.setWordWrap(wrap);
                    if (!suppressPrefEvents) {
                        controller.updateUiPreferences(
                                activePreferences.withOutputWordWrap(wrap), true);
                    }
                });

        useOutputAsInputButton.addActionListener(e -> moveOutputToInput());
        copyOutputButton.addActionListener(
                e -> {
                    copyToClipboard(getOutputArea().getText());
                    String orig = DecodeBoxMessages.get("decodebox.output.copy");
                    copyOutputButton.setText(DecodeBoxMessages.get("decodebox.output.copied"));
                    Timer resetCopy = new Timer(1400, ev -> copyOutputButton.setText(orig));
                    resetCopy.setRepeats(false);
                    resetCopy.start();
                });
        clearOutputButton.addActionListener(e -> clearOutput());
    }

    private void installShortcuts() {
        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(Shortcuts.FIND, "focusOpSearch");
        getActionMap()
                .put(
                        "focusOpSearch",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                focusOperationSearch();
                            }
                        });

        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(Shortcuts.SIDEBAR, "toggleSidebar");
        getActionMap()
                .put(
                        "toggleSidebar",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                setSidebarOpen(!sidebarOpen);
                            }
                        });

        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(Shortcuts.HINTS, "actHints");
        getActionMap()
                .put(
                        "actHints",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                detectionPanel.setHintsExpanded(!detectionPanel.isHintsExpanded());
                            }
                        });

        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(Shortcuts.RUN, "executeRecipeGlobal");
        getActionMap()
                .put(
                        "executeRecipeGlobal",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                runSelectedOperation();
                            }
                        });

        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(Shortcuts.COPY, "copyOut");
        getActionMap()
                .put(
                        "copyOut",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                if (copyOutputButton.isEnabled()) {
                                    copyToClipboard(getOutputArea().getText());
                                }
                            }
                        });

        // Keep the input editor’s existing Control+Enter alias on macOS too.
        getInputArea()
                .getInputMap(JComponent.WHEN_FOCUSED)
                .put(Shortcuts.RUN, "executeRecipeInput");
        getInputArea()
                .getInputMap(JComponent.WHEN_FOCUSED)
                .put(
                        KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.CTRL_DOWN_MASK),
                        "executeRecipeInput");
        getInputArea()
                .getActionMap()
                .put(
                        "executeRecipeInput",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                runSelectedOperation();
                            }
                        });
    }

    private void installResponsiveSplitManager() {
        outerMainSplit.addPropertyChangeListener(
                JSplitPane.DIVIDER_LOCATION_PROPERTY,
                evt -> {
                    if (!suppressSplitTracking && !outputMaximised && sidebarOpen) {
                        int loc = outerMainSplit.getDividerLocation();
                        if (loc >= MIN_SIDEBAR_WIDTH) {
                            lastSidebarDividerLocation = loc;
                        }
                    }
                });
        recipeAndIoSplit.addPropertyChangeListener(
                JSplitPane.DIVIDER_LOCATION_PROPERTY,
                evt -> {
                    if (!suppressSplitTracking && !outputMaximised && recipePanelOpen) {
                        int total = recipeAndIoSplit.getWidth();
                        int loc = recipeAndIoSplit.getDividerLocation();
                        int rightWidth = total - loc - recipeAndIoSplit.getDividerSize();
                        if (total > 0 && rightWidth >= MIN_RECIPE_WIDTH) {
                            lastRecipeWidth = rightWidth;
                        }
                    }
                });
        addComponentListener(
                new ComponentAdapter() {
                    @Override
                    public void componentResized(ComponentEvent e) {
                        adjustResponsiveSplitDividers();
                    }
                });
    }

    @Override
    public void doLayout() {
        super.doLayout();
        adjustResponsiveSplitDividers();
    }

    private void adjustResponsiveSplitDividers() {
        int totalWidth = getWidth();
        if (totalWidth <= 0) {
            return;
        }
        if (outputMaximised) {
            return;
        }

        boolean effectiveSidebarOpen = sidebarOpen;
        boolean effectiveRecipeOpen = recipePanelOpen;
        if (totalWidth < NARROW_WIDTH_THRESHOLD) {
            effectiveRecipeOpen = false;
            if (totalWidth < 560) {
                effectiveSidebarOpen = false;
            }
        }

        suppressSplitTracking = true;
        try {
            if (leftSidebarPanel.isVisible() != effectiveSidebarOpen) {
                leftSidebarPanel.setVisible(effectiveSidebarOpen);
                outerMainSplit.setDividerSize(effectiveSidebarOpen ? 4 : 0);
            }
            if (recipePanel.isVisible() != effectiveRecipeOpen) {
                recipePanel.setVisible(effectiveRecipeOpen);
                recipeAndIoSplit.setDividerSize(effectiveRecipeOpen ? 4 : 0);
            }

            int remAfterSidebar = totalWidth;
            if (effectiveSidebarOpen) {
                int minNeedRight =
                        effectiveRecipeOpen ? (MIN_RECIPE_WIDTH + MIN_IO_WIDTH) : MIN_IO_WIDTH;
                int proportionalCap =
                        totalWidth < 960
                                ? Math.max(MIN_SIDEBAR_WIDTH, (int) (totalWidth * 0.25))
                                : totalWidth;
                int maxSidebar =
                        Math.min(
                                proportionalCap,
                                Math.max(MIN_SIDEBAR_WIDTH, totalWidth - minNeedRight));
                int clampedSidebar =
                        Math.max(
                                MIN_SIDEBAR_WIDTH,
                                Math.min(lastSidebarDividerLocation, maxSidebar));
                if (outerMainSplit.getDividerLocation() != clampedSidebar) {
                    outerMainSplit.setDividerLocation(clampedSidebar);
                }
                outerMainSplit.doLayout();
                remAfterSidebar = Math.max(320, totalWidth - clampedSidebar - 4);
            } else {
                outerMainSplit.doLayout();
            }

            if (effectiveRecipeOpen) {
                int proportionalRecipeCap =
                        totalWidth < 960
                                ? Math.max(MIN_RECIPE_WIDTH, (int) (totalWidth * 0.27))
                                : remAfterSidebar;
                int maxRecipe =
                        Math.min(
                                proportionalRecipeCap,
                                Math.max(MIN_RECIPE_WIDTH, remAfterSidebar - MIN_IO_WIDTH));
                int clampedRecipe =
                        Math.max(MIN_RECIPE_WIDTH, Math.min(lastRecipeWidth, maxRecipe));
                int dividerPos = Math.max(MIN_IO_WIDTH, remAfterSidebar - clampedRecipe - 4);
                if (recipeAndIoSplit.getDividerLocation() != dividerPos) {
                    recipeAndIoSplit.setDividerLocation(dividerPos);
                }
            }
            recipeAndIoSplit.doLayout();
            applyResponsiveHeaderAndStatusWidth(totalWidth);
            centerWorkspacePanel.doLayout();

            int vH = rightEditorSplit.getHeight();
            if (!verticalSplitInitialized && vH > 140) {
                verticalSplitInitialized = true;
                int vDiv =
                        Math.max(
                                110,
                                (int) Math.round((vH - rightEditorSplit.getDividerSize()) * 0.45));
                rightEditorSplit.setDividerLocation(vDiv);
            }
            rightEditorSplit.doLayout();
            inputSectionPanel.doLayout();
            outputSectionPanel.doLayout();
            inputEditorPane.doLayout();
            outputEditorPane.doLayout();
        } finally {
            suppressSplitTracking = false;
        }
    }

    private void applyActivityAndLayoutState(boolean persist) {
        if (!outputMaximised) {
            suppressSplitTracking = true;
            try {
                leftSidebarPanel.setVisible(sidebarOpen);
                outerMainSplit.setDividerSize(sidebarOpen ? 4 : 0);
                recipePanel.setVisible(recipePanelOpen);
                recipeAndIoSplit.setDividerSize(recipePanelOpen ? 4 : 0);
            } finally {
                suppressSplitTracking = false;
            }
            adjustResponsiveSplitDividers();
        }

        styleHeaderToggleButtons();

        if (persist) {
            DecodeBoxParam param = controller.getParam();
            param.setSidebarOpen(sidebarOpen);
            param.setRecipePanelOpen(recipePanelOpen);
            param.saveImmediately();
        }
        revalidate();
        repaint();
    }

    private void onRecipeChanged() {
        cancelPendingBakeState();
        if (recipePanel.getStepCount() > 0) {
            executionMode = ExecutionMode.RECIPE;
        } else if (operationControlBar.getCurrentOperation() != null) {
            executionMode = ExecutionMode.SINGLE_OPERATION;
        } else {
            executionMode = ExecutionMode.NONE;
        }
        detectionPanel.setRecipeHasSteps(recipePanel.getStepCount() > 0);
        updateHeaderCommandLabel();
        updateActionStates();
        updateStatusBarText();

        if (recipePanel.getStepCount() == 0) {
            if (isAutoBakeEnabled()) {
                if (shouldExecuteSingleOperation()
                        && getInputArea().getDocument().getLength() > 0) {
                    executeSelectedOperation(true);
                    return;
                }
                InspectResultInfo activeInsp = detectionPanel.getCurrentInspection();
                if (!blankInput
                        && activeInsp != null
                        && activeInsp.hasDecodedLayers()
                        && !detectionPanel.isDismissed()) {
                    updateOutputFromDetection(activeInsp, null);
                } else {
                    clearOutput();
                }
            } else if (currentOutputPayload != null || currentErrorMessage != null) {
                markOutputStale(true);
            }
            return;
        }

        if (getInputArea().getDocument().getLength() == 0) {
            if (isAutoBakeEnabled()) {
                clearOutput();
            } else if (currentOutputPayload != null || currentErrorMessage != null) {
                markOutputStale(true);
            }
            return;
        }

        if (isAutoBakeEnabled()) {
            if (sdkReady) {
                submitRecipeBake(true, null);
            }
        } else if (currentOutputPayload != null || currentErrorMessage != null) {
            markOutputStale(true);
        }
    }

    private void cancelAnalysis() {
        analysisSeq.incrementAndGet();
        if (pendingInspection != null) {
            pendingInspection.cancel(false);
            pendingInspection = null;
            inspectionInput = null;
        }
        cancelHints();
    }

    private void cancelHints() {
        hintsSeq.incrementAndGet();
        if (pendingHints != null) {
            pendingHints.cancel(false);
            pendingHints = null;
        }
    }

    private void onInputEditedOrReplaced() {
        currentDecodeDepth = activePreferences.defaultDecodeDepth();
        encodedInput = null;
        encodingError = null;
        // Do not read and encode a large document on every keystroke.
        if (getInputArea().getDocument().getLength() < LARGE_DOCUMENT) {
            updateInputMetrics();
        } else {
            blankInput = false;
        }
        inputChanged(false);
    }

    private void inputChanged(boolean immediate) {
        cancelAnalysis();
        cancelPendingBakeState();
        bakedSinceEdit = false;
        debounceTimer.stop();
        if (currentOutputPayload != null || currentErrorMessage != null) {
            markOutputStale(true);
        }
        if (detectionPanel.isHintsExpanded() && searchHintsPanel.getCurrentReport() != null) {
            searchHintsPanel.showEmpty();
        }
        updateStatusBarText();
        if (blankInput) {
            // setText and replaceSelection deliver a removal followed by an insertion.
            // Only a genuinely empty document should collapse the previous result.
            long edit = analysisSeq.get();
            SwingUtilities.invokeLater(
                    () -> {
                        if (!disposed && edit == analysisSeq.get() && blankInput) {
                            clearEmptyInput();
                        }
                    });
            return;
        }
        detectionPanel.invalidateInspection();
        if (immediate) {
            onDebounceFired();
        } else {
            debounceTimer.restart();
        }
    }

    private void clearEmptyInput() {
        inspectionInput = null;
        detectionPanel.clear();
        if (detectionPanel.isHintsExpanded()) {
            searchHintsPanel.showEmpty();
        }
        if (isAutoBakeEnabled()) {
            clearOutput();
        }
        updateStatusBarText();
    }

    private void onDebounceFired() {
        if (disposed) {
            return;
        }
        if (encodedInput == null && encodingError == null) {
            updateInputMetrics();
        }
        if (blankInput) {
            clearEmptyInput();
        } else if (sdkReady) {
            processInput(!bakedSinceEdit);
        }
    }

    private void processInput(boolean autoBake) {
        // The SDK worker is serialized. Give requested output priority over background analysis.
        if (autoBake && isAutoBakeEnabled()) {
            if (shouldExecuteSingleOperation()) {
                executeSelectedOperation(true);
            } else if (recipePanel.getStepCount() > 0) {
                submitRecipeBake(true, null);
            }
        }
        if (activePreferences.liveDetectionEnabled()) {
            triggerLiveInspect(currentDecodeDepth, false);
        } else if (detectionPanel.isStale()) {
            detectionPanel.clear();
            inspectionInput = null;
        }
        if (detectionPanel.isHintsExpanded()) {
            runHintsSearch();
        }
    }

    private void executeSelectedOperation(boolean coalesced) {
        OperationInfo op = operationControlBar.getCurrentOperation();
        if (disposed || !sdkReady || op == null || op.isFlowControl()) {
            return;
        }
        Map<String, Object> args;
        try {
            args = operationControlBar.collectArguments();
        } catch (IllegalArgumentException ex) {
            showValidationError(ex.getMessage());
            return;
        }
        byte[] inputBytes;
        try {
            inputBytes = encodeCurrentInput();
        } catch (IllegalArgumentException ex) {
            showValidationError(ex.getMessage());
            return;
        }

        cancelPendingBakeState();
        bakedSinceEdit = true;
        long token = bakeSeq.get();
        long expectedGen =
                engine instanceof GraalJsDecodeBoxEngine gj ? gj.getRuntimeGeneration() : 0L;
        bakeBusy = true;
        updateActionStates();
        updateStatusBarText();

        CompletableFuture<BakeResultInfo> future =
                coalesced
                        ? engine.submitLiveBake(op.getId(), inputBytes, args)
                        : engine.executeOperation(op.getId(), inputBytes, args);
        pendingBake = future;
        future.whenComplete(
                (result, error) ->
                        SwingUtilities.invokeLater(
                                () -> finishBakeRequest(token, expectedGen, result, error)));
    }

    private void triggerLiveInspect(int depth, boolean manual) {
        if (disposed || !sdkReady) {
            return;
        }
        byte[] inputBytes;
        try {
            inputBytes = encodeCurrentInput();
        } catch (IllegalArgumentException ex) {
            inspectionInput = null;
            detectionPanel.showError(ex.getMessage());
            return;
        }

        long expectedGen =
                engine instanceof GraalJsDecodeBoxEngine gj ? gj.getRuntimeGeneration() : 0L;
        if (!manual
                && inspectionDepth == depth
                && inspectionGeneration == expectedGen
                && Arrays.equals(inputBytes, inspectionInput)) {
            if (pendingInspection != null) {
                return;
            }
            InspectResultInfo previous = detectionPanel.previousInspection();
            if (previous != null) {
                showInspectionResult(previous);
                return;
            }
        }
        long token = analysisSeq.incrementAndGet();
        if (pendingInspection != null) {
            pendingInspection.cancel(false);
        }
        inspectionInput = inputBytes;
        inspectionDepth = depth;
        inspectionGeneration = expectedGen;

        CompletableFuture<InspectResultInfo> fut =
                manual
                        ? engine.inspect(inputBytes, depth)
                        : engine.submitLiveInspect(inputBytes, depth);
        pendingInspection = fut;
        fut.whenComplete(
                (result, error) ->
                        SwingUtilities.invokeLater(
                                () -> {
                                    if (pendingInspection == fut) {
                                        pendingInspection = null;
                                    }
                                    if (disposed
                                            || token != analysisSeq.get()
                                            || (engine instanceof GraalJsDecodeBoxEngine gj
                                                    && gj.getRuntimeGeneration() != expectedGen)) {
                                        return;
                                    }
                                    if (error != null) {
                                        inspectionInput = null;
                                        Throwable cause = unwrapCause(error);
                                        if (!(cause instanceof CancellationException)) {
                                            detectionPanel.showError(cause.getMessage());
                                        } else if (detectionPanel.isStale()) {
                                            detectionPanel.clear();
                                        }
                                        return;
                                    }
                                    showInspectionResult(result);
                                }));
    }

    private void showInspectionResult(InspectResultInfo result) {
        detectionPanel.showInspection(result);
        if (recipePanel.getStepCount() == 0 && !shouldExecuteSingleOperation()) {
            updateOutputFromDetection(result, null);
        }
    }

    private void runHintsSearch() {
        if (disposed) {
            return;
        }
        if (blankInput) {
            searchHintsPanel.showEmpty();
            return;
        }
        if (!sdkReady) {
            searchHintsPanel.showError(DecodeBoxMessages.get("decodebox.header.sdk.initializing"));
            return;
        }
        byte[] inputBytes;
        try {
            inputBytes = encodeCurrentInput();
        } catch (IllegalArgumentException ex) {
            searchHintsPanel.showError(ex.getMessage());
            return;
        }
        cancelHints();
        long token = hintsSeq.get();
        long expectedGen =
                engine instanceof GraalJsDecodeBoxEngine gj ? gj.getRuntimeGeneration() : 0L;
        searchHintsPanel.showWorking();
        pendingHints = engine.hints(inputBytes, searchHintsPanel.getFormatPrefix());
        pendingHints.whenComplete(
                (report, error) ->
                        SwingUtilities.invokeLater(
                                () -> {
                                    if (token == hintsSeq.get()) {
                                        pendingHints = null;
                                    }
                                    if (disposed
                                            || token != hintsSeq.get()
                                            || (engine instanceof GraalJsDecodeBoxEngine gj
                                                    && gj.getRuntimeGeneration() != expectedGen)) {
                                        return;
                                    }
                                    if (error != null) {
                                        Throwable cause = unwrapCause(error);
                                        if (!(cause instanceof CancellationException)) {
                                            searchHintsPanel.showError(cause.getMessage());
                                        }
                                        return;
                                    }
                                    searchHintsPanel.showReport(
                                            report != null ? report : CtfReportInfo.empty());
                                }));
    }

    private void submitRecipeBake(boolean coalesced, Integer explicitStepLimit) {
        if (disposed || !sdkReady || recipePanel.getStepCount() == 0) {
            return;
        }

        RecipePanel.StepExecutionPlan plan = recipePanel.computeExecutionPlan(explicitStepLimit);
        recipePanel.setPausedBeforeStep(plan.pausedBeforeIndex());
        recipePanel.setStepError(null, null);

        byte[] inputBytes;
        try {
            inputBytes = encodeCurrentInput();
        } catch (IllegalArgumentException ex) {
            showValidationError(ex.getMessage());
            return;
        }

        cancelPendingBakeState();
        bakedSinceEdit = true;
        long token = bakeSeq.get();
        long expectedGen =
                engine instanceof GraalJsDecodeBoxEngine gj ? gj.getRuntimeGeneration() : 0L;
        bakeBusy = true;
        recipePanel.setRunning(true);
        updateActionStates();
        updateStatusBarText();

        CompletableFuture<BakeResultInfo> future =
                coalesced
                        ? engine.submitLiveBake(inputBytes, plan.stepsToRun())
                        : engine.bake(inputBytes, plan.stepsToRun());

        pendingBake = future;
        future.whenComplete(
                (result, error) ->
                        SwingUtilities.invokeLater(
                                () -> finishBakeRequest(token, expectedGen, result, error)));
    }

    private void finishBakeRequest(
            long token, long expectedGen, BakeResultInfo result, Throwable error) {
        if (disposed
                || token != bakeSeq.get()
                || (engine instanceof GraalJsDecodeBoxEngine gj
                        && gj.getRuntimeGeneration() != expectedGen)) {
            return;
        }
        pendingBake = null;
        bakeBusy = false;
        recipePanel.setRunning(false);
        updateActionStates();

        if (error != null) {
            Throwable cause = unwrapCause(error);
            if (!(cause instanceof CancellationException)) {
                recipePanel.setStepError(null, cause.getMessage());
                showOutputError(cause);
            }
            updateStatusBarText();
            return;
        }
        if (result.hasError()) {
            recipePanel.setStepError(result.getErrorStepIndex(), result.getErrorMessage());
            showValidationError(result.getErrorMessage());
            return;
        }

        recipePanel.setStepError(null, null);
        currentErrorMessage = null;
        outputFromDetection = false;
        currentOutputPayload = result.getPayload();
        lastDurationMs = result.getDurationMs();
        recipePanel.setLastDurationMs(lastDurationMs);
        markOutputStale(false);
        renderOutput();
        updateIoStatus();
        updateStatusBarText();
    }

    private void updateOutputFromDetection(InspectResultInfo insp, DetectionLayer preferredLayer) {
        if (disposed
                || recipePanel.getStepCount() > 0
                || currentErrorMessage != null
                || !sdkReady) {
            return;
        }
        if (insp == null || !insp.hasDecodedLayers() || detectionPanel.isDismissed()) {
            if (outputFromDetection) {
                clearOutput();
            }
            return;
        }
        DetectionLayer target = preferredLayer;
        if (target == null || target.getDepth() <= 0 || target.getPayload() == null) {
            List<DetectionLayer> chain = insp.chain();
            target = chain.isEmpty() ? null : chain.get(chain.size() - 1);
        }
        if (target == null || target.getDepth() <= 0 || target.getPayload() == null) {
            if (outputFromDetection) {
                clearOutput();
            }
            return;
        }
        outputFromDetection = true;
        currentOutputPayload = target.getPayload();
        lastDurationMs = -1.0;
        markOutputStale(false);
        renderOutput();
        updateIoStatus();
        updateStatusBarText();
    }

    private void applyRecipeSteps(List<RecipeStepInfo> steps) {
        if (!sdkReady || steps == null || steps.isEmpty()) {
            return;
        }
        cancelPendingBakeState();
        executionMode = ExecutionMode.RECIPE;
        recipePanelOpen = true;
        applyActivityAndLayoutState(true);

        DecodeBoxParam param = controller.getParam();
        for (RecipeStepInfo step : steps) {
            if (step.getOpId() != null && !step.getOpId().isBlank()) {
                param.recordRecentOperation(step.getOpId());
            }
        }
        param.saveImmediately();
        operationSelector.setPersonalLists(param.getFavourites(), param.getRecentOperations());

        recipePanel.setSteps(steps);

        // setSteps notifies onRecipeChanged, which already submits when Auto Bake is on.
        if (!isAutoBakeEnabled()) {
            submitRecipeBake(false, null);
        }
    }

    private void moveOutputToInput() {
        if (currentOutputPayload == null) {
            return;
        }
        debounceTimer.stop();
        suppressInputEvents = true;
        try {
            if (currentOutputPayload.isBinary()) {
                inputEncodingCombo.setSelectedItem(InputEncoding.HEX);
                getInputArea()
                        .setText(PayloadCodec.formatHex(currentOutputPayload.getRawBytes(), true));
            } else {
                inputEncodingCombo.setSelectedItem(InputEncoding.UTF8);
                getInputArea().setText(currentOutputPayload.getText());
            }
            getInputArea().setCaretPosition(0);
        } finally {
            suppressInputEvents = false;
        }
        statusEncodingLabel.setText(getInputEncoding().label());
        onInputEditedOrReplaced();
    }

    public boolean isOutputMaximised() {
        return outputMaximised;
    }

    public void setOutputMaximised(boolean maximised) {
        if (this.outputMaximised == maximised) {
            return;
        }
        this.outputMaximised = maximised;
        if (maximised) {
            suppressSplitTracking = true;
            try {
                if (sidebarOpen) {
                    int loc = outerMainSplit.getDividerLocation();
                    if (loc >= MIN_SIDEBAR_WIDTH) {
                        lastSidebarDividerLocation = loc;
                    }
                }
                if (recipePanelOpen) {
                    int total = recipeAndIoSplit.getWidth();
                    int rLoc = recipeAndIoSplit.getDividerLocation();
                    int measuredW = total - rLoc - recipeAndIoSplit.getDividerSize();
                    if (total > 0 && measuredW >= MIN_RECIPE_WIDTH) {
                        lastRecipeWidth = measuredW;
                    }
                }
                leftSidebarPanel.setVisible(false);
                recipePanel.setVisible(false);
                operationControlBar.setVisible(false);
                detectionPanel.setVisible(false);
                inputSectionPanel.setVisible(false);
                outerMainSplit.setDividerSize(0);
                recipeAndIoSplit.setDividerSize(0);
                rightEditorSplit.setDividerSize(0);
            } finally {
                suppressSplitTracking = false;
            }
        } else {
            suppressSplitTracking = true;
            try {
                leftSidebarPanel.setVisible(sidebarOpen);
                recipePanel.setVisible(recipePanelOpen);
                operationControlBar.setVisible(true);
                detectionPanel.setVisible(detectionPanel.hasContent());
                inputSectionPanel.setVisible(true);
                outerMainSplit.setDividerSize(sidebarOpen ? 4 : 0);
                recipeAndIoSplit.setDividerSize(recipePanelOpen ? 4 : 0);
                rightEditorSplit.setDividerSize(4);
                rightEditorSplit.setDividerLocation(0.45);
            } finally {
                suppressSplitTracking = false;
            }
            adjustResponsiveSplitDividers();
        }
        if (activeTheme != null) {
            maximiseOutputButton.setIcon(
                    maximised
                            ? DecodeBoxIcons.minimize(12, activeTheme::mutedText)
                            : DecodeBoxIcons.maximize(12, activeTheme::faintText));
        }
        maximiseOutputButton.setToolTipText(
                DecodeBoxMessages.get(
                        maximised ? "decodebox.output.restore" : "decodebox.output.maximise"));
        revalidate();
        repaint();
    }

    public JPanel getOutputWatermarkPanel() {
        return outputWatermarkPanel;
    }

    public JButton getMaximiseOutputButton() {
        return maximiseOutputButton;
    }

    private void cancelPendingRender() {
        if (pendingRender != null) {
            pendingRender.cancel(false);
            pendingRender = null;
        }
    }

    private void clearOutput() {
        cancelPendingRender();
        currentOutputPayload = null;
        currentErrorMessage = null;
        outputFromDetection = false;
        lastDurationMs = -1.0;
        recipePanel.setLastDurationMs(-1.0);
        recipePanel.setStepError(null, null);
        markOutputStale(false);
        outputTypeChip.setVisible(false);
        outputSourceBadgeLabel.setVisible(false);
        getOutputArea().setText("");
        outputNoticeLabel.setVisible(false);
        outputMetaLabel.setText("");
        statusDurationLabel.setText("");
        outputWatermarkPanel.setVisible(true);
        updateOutputControls();
        updateIoStatus();
        updateStatusBarText();
    }

    private void renderOutput() {
        cancelPendingRender();
        DecodeBoxTheme t = activeTheme;
        if (currentErrorMessage != null) {
            outputWatermarkPanel.setVisible(false);
            outputNoticeLabel.setText(
                    DecodeBoxMessages.get("decodebox.output.error.prefix")
                            + " "
                            + currentErrorMessage);
            outputNoticeLabel.setBackground(t.errorWash());
            outputNoticeLabel.setForeground(t.error());
            outputNoticeLabel.setVisible(true);
            getOutputArea().setText(currentErrorMessage);
            getOutputArea().setCaretPosition(0);
            outputTypeChip.setVisible(false);
            outputSourceBadgeLabel.setVisible(false);
            outputMetaLabel.setText("");
            updateOutputControls();
            return;
        }

        if (currentOutputPayload == null) {
            outputNoticeLabel.setVisible(false);
            getOutputArea().setText("");
            outputTypeChip.setVisible(false);
            outputSourceBadgeLabel.setVisible(false);
            outputMetaLabel.setText("");
            outputWatermarkPanel.setVisible(true);
            updateOutputControls();
            return;
        }

        outputWatermarkPanel.setVisible(false);
        OutputViewMode selected = (OutputViewMode) outputViewCombo.getSelectedItem();
        OutputViewMode mode = selected == null ? OutputViewMode.AUTO : selected;
        DecodedPayload payload = currentOutputPayload;
        if (payload.getByteLength() >= LARGE_DOCUMENT) {
            // Build the detached document on a worker. Only install it if the payload and
            // requested view are still current. Never mutate a displayed document off the EDT.
            CompletableFuture<PlainDocument> render =
                    CompletableFuture.supplyAsync(
                            () -> {
                                PlainDocument document = new PlainDocument();
                                document.putProperty(PlainDocument.tabSizeAttribute, 2);
                                try {
                                    document.insertString(0, formatOutput(payload, mode), null);
                                } catch (BadLocationException ex) {
                                    throw new IllegalStateException(ex);
                                }
                                return document;
                            },
                            renderWorker);
            pendingRender = render;
            render.whenCompleteAsync(
                    (document, error) -> {
                        if (disposed
                                || pendingRender != render
                                || payload != currentOutputPayload) {
                            return;
                        }
                        pendingRender = null;
                        if (error != null) {
                            showOutputError(unwrapCause(error));
                            return;
                        }
                        getOutputArea().setDocument(document);
                        finishOutput(mode);
                    },
                    SwingUtilities::invokeLater);
            return;
        }
        getOutputArea().setText(formatOutput(payload, mode));
        finishOutput(mode);
    }

    private static String formatOutput(DecodedPayload payload, OutputViewMode mode) {
        String rendered = payload.render(mode);
        return (mode == OutputViewMode.AUTO || mode == OutputViewMode.TEXT) && payload.isJsonText()
                ? prettyPrintJsonIfValid(rendered)
                : rendered;
    }

    private void finishOutput(OutputViewMode mode) {
        DecodeBoxTheme t = activeTheme;
        getOutputArea().setCaretPosition(0);

        String typeLabel =
                currentOutputPayload.isBinary()
                        ? DecodeBoxMessages.get("decodebox.output.type.binary")
                        : (currentOutputPayload.isJsonText()
                                ? "JSON"
                                : DecodeBoxMessages.get("decodebox.output.type.text"));
        outputTypeChip.setText(typeLabel);
        outputTypeChip.setVisible(true);
        outputSourceBadgeLabel.setVisible(outputFromDetection && recipePanel.getStepCount() == 0);
        outputMetaLabel.setText(
                DecodeBoxMessages.get(
                        "decodebox.input.meta",
                        PayloadCodec.formatByteSize(currentOutputPayload.getByteLength()),
                        getOutputArea().getDocument().getLength() == 0
                                ? 0
                                : getOutputArea().getLineCount()));

        if (currentOutputPayload.isBinary()) {
            String activeView =
                    mode == OutputViewMode.AUTO
                            ? OutputViewMode.HEXDUMP.toString()
                            : mode.toString();
            outputNoticeLabel.setText(
                    DecodeBoxMessages.get(
                            "decodebox.output.binary.notice",
                            PayloadCodec.formatByteSize(currentOutputPayload.getByteLength()),
                            activeView));
            outputNoticeLabel.setBackground(t.warningWash());
            outputNoticeLabel.setForeground(t.warning());
            outputNoticeLabel.setVisible(true);
        } else {
            outputNoticeLabel.setVisible(false);
        }

        updateOutputControls();
    }

    private void showValidationError(String message) {
        currentOutputPayload = null;
        currentErrorMessage =
                message == null
                        ? DecodeBoxMessages.get("decodebox.input.invalidArguments")
                        : message;
        markOutputStale(false);
        renderOutput();
        updateStatusBarText();
        updateIoStatus();
    }

    private void showOutputError(Throwable cause) {
        String msg;
        if (cause instanceof DecodeBoxSdkException sdkEx) {
            msg = sdkEx.formatDisplayMessage();
        } else {
            msg = cause.getMessage() != null ? cause.getMessage() : cause.toString();
        }
        currentOutputPayload = null;
        currentErrorMessage = msg;
        markOutputStale(false);
        renderOutput();
        updateIoStatus();
    }

    private byte[] encodeCurrentInput() {
        if (encodedInput == null && encodingError == null) {
            updateInputMetrics();
        }
        if (encodingError != null) {
            throw encodingError;
        }
        return encodedInput;
    }

    private void updateInputMetrics() {
        String text = getInputArea().getText();
        blankInput = text.chars().allMatch(c -> c <= ' ');
        encodedInput = null;
        encodingError = null;
        String byteSummary;
        try {
            encodedInput = PayloadCodec.encodeInput(text, getInputEncoding());
            byteSummary = PayloadCodec.formatByteSize(encodedInput.length);
        } catch (IllegalArgumentException invalid) {
            encodingError = invalid;
            byteSummary =
                    DecodeBoxMessages.get(
                            "decodebox.input.invalidSummary",
                            String.valueOf(text.length()),
                            getInputEncoding().label());
        }
        int lines = text.isEmpty() ? 0 : getInputArea().getLineCount();
        inputMetaLabel.setText(DecodeBoxMessages.get("decodebox.input.meta", byteSummary, lines));
        updateIoStatus();
    }

    private void updateIoStatus() {
        String inText =
                encodingError == null
                        ? PayloadCodec.formatByteSize(
                                encodedInput == null ? 0 : encodedInput.length)
                        : DecodeBoxMessages.get("decodebox.input.invalid");
        String outText =
                currentOutputPayload == null
                        ? PayloadCodec.formatByteSize(0)
                        : PayloadCodec.formatByteSize(currentOutputPayload.getByteLength());
        statusIoLabel.setText(DecodeBoxMessages.get("decodebox.status.io", inText, outText));
        if (lastDurationMs >= 0.0) {
            statusDurationLabel.setText(
                    DecodeBoxMessages.get(
                            "decodebox.status.duration", String.format("%.1f", lastDurationMs)));
        }
    }

    private void cancelPendingBakeState() {
        bakeSeq.incrementAndGet();
        if (pendingBake != null) {
            pendingBake.cancel(false);
            pendingBake = null;
        }
        if (bakeBusy) {
            bakeBusy = false;
            recipePanel.setRunning(false);
            operationControlBar.setRunning(false);
            updateActionStates();
        }
    }

    private void setSdkHeaderAndStatusText(
            String fullHeaderVersion,
            String compactHeaderVersion,
            String fullStatusSdk,
            String compactStatusSdk) {
        this.fullHeaderVersionText = fullHeaderVersion == null ? "" : fullHeaderVersion;
        this.compactHeaderVersionText = compactHeaderVersion == null ? "" : compactHeaderVersion;
        this.fullStatusSdkText = fullStatusSdk == null ? "" : fullStatusSdk;
        this.compactStatusSdkText = compactStatusSdk == null ? "" : compactStatusSdk;
        applyResponsiveHeaderAndStatusWidth(getWidth());
    }

    private void applyResponsiveHeaderAndStatusWidth(int totalWidth) {
        boolean narrowHeader = totalWidth > 0 && totalWidth < 940;
        boolean narrowStatus = totalWidth > 0 && totalWidth < 1000;
        boolean ultraNarrowStatus = totalWidth > 0 && totalWidth < 720;
        boolean hideSdkInStatus = totalWidth > 0 && totalWidth < 600;

        String headerVersion = narrowHeader ? compactHeaderVersionText : fullHeaderVersionText;
        if (!headerVersion.equals(sdkVersionLabel.getText())) {
            sdkVersionLabel.setText(headerVersion);
        }

        String statusSdk = narrowStatus ? compactStatusSdkText : fullStatusSdkText;
        if (!statusSdk.equals(statusSdkLabel.getText())) {
            statusSdkLabel.setText(statusSdk);
        }
        statusSdkLabel.setVisible(!hideSdkInStatus);
        statusEncodingLabel.setVisible(!ultraNarrowStatus);
    }

    private void updateActionStates() {
        boolean hasRecipe = recipePanel.getStepCount() > 0;
        recipePanel.setSdkReady(sdkReady);
        recipePanel.setRunning(bakeBusy);
        operationControlBar.setSdkReady(sdkReady);
        operationControlBar.setRunning(bakeBusy);
        operationControlBar.setRecipeFallbackAvailable(
                hasRecipe
                        && (executionMode == ExecutionMode.RECIPE
                                || operationControlBar.getCurrentOperation() == null
                                || operationControlBar.getCurrentOperation().isFlowControl()));
    }

    private void updateHeaderCommandLabel() {
        updateActionStates();
    }

    private void updateOutputControls() {
        boolean hasPayload = currentOutputPayload != null;
        boolean hasText =
                hasPayload || (currentErrorMessage != null && !currentErrorMessage.isEmpty());
        useOutputAsInputButton.setEnabled(hasPayload);
        copyOutputButton.setEnabled(hasText);
        clearOutputButton.setEnabled(hasText);
    }

    private void markOutputStale(boolean stale) {
        this.outputStale = stale;
        if (staleBadgeLabel != null) {
            staleBadgeLabel.setVisible(stale && currentOutputPayload != null);
        }
    }

    private void updateAutoBakeVisuals() {
        boolean on = isAutoBakeEnabled();
        statusAutoBakeButton.setText(
                DecodeBoxMessages.get(
                        on ? "decodebox.status.autoRunOn" : "decodebox.status.autoRunOff"));
    }

    private void updateStatusBarText() {
        String stateText;
        Icon stateIcon =
                DecodeBoxIcons.checkCircle(
                        12, () -> activeTheme == null ? Color.WHITE : activeTheme.statusFg());
        if (!sdkReady
                && controller.getRuntimeSnapshot().status()
                        == DecodeBoxSdkController.Status.ERROR) {
            stateText =
                    DecodeBoxSdkException.describeCategory(
                            controller.getRuntimeSnapshot().errorCode());
            stateIcon =
                    DecodeBoxIcons.alertCircle(
                            12, () -> activeTheme == null ? Color.WHITE : activeTheme.statusFg());
        } else if (!sdkReady) {
            stateText = DecodeBoxMessages.get("decodebox.status.initializing");
            stateIcon =
                    DecodeBoxIcons.refresh(
                            12, () -> activeTheme == null ? Color.WHITE : activeTheme.statusFg());
        } else if (bakeBusy) {
            stateText = DecodeBoxMessages.get("decodebox.status.running");
            stateIcon =
                    DecodeBoxIcons.refresh(
                            12, () -> activeTheme == null ? Color.WHITE : activeTheme.statusFg());
        } else if (recipePanel.getPausedBeforeStep() != null) {
            stateText = DecodeBoxMessages.get("decodebox.status.paused");
            stateIcon =
                    DecodeBoxIcons.alertCircle(
                            12, () -> activeTheme == null ? Color.WHITE : activeTheme.statusFg());
        } else if (currentErrorMessage != null) {
            stateText = DecodeBoxMessages.get("decodebox.status.error");
            stateIcon =
                    DecodeBoxIcons.alertCircle(
                            12, () -> activeTheme == null ? Color.WHITE : activeTheme.statusFg());
        } else {
            stateText = DecodeBoxMessages.get("decodebox.status.ready");
        }
        statusStateLabel.setIcon(stateIcon);
        statusStateLabel.setText(stateText);

        boolean hasError = currentErrorMessage != null && !currentErrorMessage.isBlank();
        statusErrorLabel.setVisible(true);
        statusErrorLabel.setOpaque(hasError);
        if (hasError) {
            statusErrorLabel.setText(DecodeBoxMessages.get("decodebox.status.errorsOne"));
            if (activeTheme != null) {
                statusErrorLabel.setBackground(activeTheme.error());
            }
        } else {
            statusErrorLabel.setText(DecodeBoxMessages.get("decodebox.status.errors", 0));
        }

        int totalSteps = recipePanel.getStepCount();
        int enabledSteps = recipePanel.getEnabledStepCount();
        statusOpLabel.setText(
                DecodeBoxMessages.get("decodebox.status.steps", enabledSteps, totalSteps));
    }

    private void styleHeaderToggleButtons() {
        if (activeTheme == null) {
            return;
        }
        DecodeBoxUiStyle.configureButton(
                explorerToggleButton,
                sidebarOpen
                        ? DecodeBoxUiStyle.ButtonVariant.SECONDARY
                        : DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(2, 7, 2, 7),
                () -> activeTheme);
        DecodeBoxUiStyle.configureButton(
                recipeToggleButton,
                recipePanelOpen
                        ? DecodeBoxUiStyle.ButtonVariant.SECONDARY
                        : DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(2, 7, 2, 7),
                () -> activeTheme);
    }

    private void applyDecodeBoxTheme(DecodeBoxTheme t) {
        if (t == null) {
            return;
        }
        setBackground(t.bg());

        headerPanel.setBackground(t.secondarySurface());
        headerPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(0, 8, 0, 8)));
        brandOrgLabel.setForeground(t.accentText());
        brandNameLabel.setForeground(t.text());
        zapAddonBadgeLabel.setBackground(t.surface());
        zapAddonBadgeLabel.setForeground(t.faintText());
        zapAddonBadgeLabel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(t.borderStrong(), 1),
                        BorderFactory.createEmptyBorder(1, 5, 1, 5)));
        styleHeaderToggleButtons();

        DecodeBoxUiStyle.configureButton(
                shortcutsButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(4, 5, 4, 5),
                () -> activeTheme);

        themeToggleButton.setIcon(
                t.isDark()
                        ? DecodeBoxIcons.sun(14, t::mutedText)
                        : DecodeBoxIcons.moon(14, t::mutedText));
        DecodeBoxUiStyle.configureButton(
                themeToggleButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(4, 5, 4, 5),
                () -> activeTheme);

        DecodeBoxUiStyle.configureButton(
                settingsButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(4, 5, 4, 5),
                () -> activeTheme);
        DecodeBoxUiStyle.configureButton(
                retryInitButton,
                DecodeBoxUiStyle.ButtonVariant.PRIMARY_SOFT,
                new Insets(2, 8, 2, 8),
                () -> activeTheme);

        applyBadgeColors(controller.getRuntimeSnapshot());

        // Columns: Operations Explorer, Center Workspace & Operation Control Bar, Recipes
        leftSidebarPanel.setBackground(t.surface());
        leftSidebarPanel.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, t.border()));
        operationSelector.applyTheme(t);
        centerWorkspacePanel.setBackground(t.bg());
        operationControlBar.applyTheme(t);
        recipePanel.refreshTheme();
        searchHintsPanel.refreshTheme();

        // Split pane backgrounds & divider colors
        outerMainSplit.setBackground(t.border());
        recipeAndIoSplit.setBackground(t.border());
        rightEditorSplit.setBackground(t.border());

        // Input tabstrip & pane
        styleEditorTabStrip(
                inputTabStrip, inputTabItem, inputTabGlyph, inputTabTitle, t.faintText(), t);
        inputSectionPanel.setBackground(t.bg());
        inputToolbarPanel.setBackground(t.bg());
        inputToolbarPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(2, 6, 2, 6)));
        inputTitleLabel.setForeground(t.faintText());
        inputMetaLabel.setForeground(t.faintText());
        DecodeBoxUiStyle.styleComboBox(inputEncodingCombo, () -> activeTheme);
        DecodeBoxUiStyle.styleCheckBox(inputWrapCheck, () -> activeTheme);
        inputWrapCheck.setForeground(t.mutedText());
        styleToolbarButton(pasteInputBtn);
        styleToolbarButton(openFileInputBtn);
        styleToolbarButton(copyInputBtn);
        styleToolbarButton(clearInputBtn);
        inputEditorPane.applyTheme(t);

        // Output tabstrip, detection, watermark & pane
        styleEditorTabStrip(
                outputTabStrip, outputTabItem, outputTabGlyph, outputTabTitle, t.accentText(), t);
        maximiseOutputButton.setIcon(
                outputMaximised
                        ? DecodeBoxIcons.minimize(12, t::mutedText)
                        : DecodeBoxIcons.maximize(12, t::faintText));
        DecodeBoxUiStyle.configureButton(
                maximiseOutputButton,
                DecodeBoxUiStyle.ButtonVariant.GHOST,
                new Insets(2, 4, 2, 4),
                () -> activeTheme);

        outputSectionPanel.setBackground(t.surface());
        outputToolbarPanel.setBackground(t.bg());
        outputToolbarPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()),
                        BorderFactory.createEmptyBorder(2, 6, 2, 6)));
        outputTitleLabel.setForeground(t.faintText());
        outputTypeChip.setBackground(t.secondarySurface());
        outputTypeChip.setForeground(t.mutedText());
        outputTypeChip.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(t.border(), 1),
                        BorderFactory.createEmptyBorder(1, 5, 1, 5)));
        outputSourceBadgeLabel.setBackground(t.accentSoft());
        outputSourceBadgeLabel.setForeground(t.accentText());
        outputSourceBadgeLabel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(t.accentLine(), 1),
                        BorderFactory.createEmptyBorder(1, 5, 1, 5)));
        outputMetaLabel.setForeground(t.faintText());
        staleBadgeLabel.setBackground(t.warningWash());
        staleBadgeLabel.setForeground(t.warning());
        DecodeBoxUiStyle.styleComboBox(outputViewCombo, () -> activeTheme);
        DecodeBoxUiStyle.styleCheckBox(outputWrapCheck, () -> activeTheme);
        outputWrapCheck.setForeground(t.mutedText());
        styleToolbarButton(useOutputAsInputButton);
        styleToolbarButton(copyOutputButton);
        styleToolbarButton(clearOutputButton);
        detectionPanel.refreshTheme();
        outputEditorPane.applyTheme(t);
        applyWatermarkTheme(t);

        if (outputNoticeLabel.isVisible()) {
            if (currentErrorMessage != null) {
                outputNoticeLabel.setBackground(t.errorWash());
                outputNoticeLabel.setForeground(t.error());
            } else {
                outputNoticeLabel.setBackground(t.warningWash());
                outputNoticeLabel.setForeground(t.warning());
            }
        }

        // Accent Status Bar (#9d4edd / #5a189a, white fg)
        statusBar.setBackground(t.statusBg());
        statusStateLabel.setForeground(t.statusFg());
        statusErrorLabel.setBackground(t.error());
        statusErrorLabel.setForeground(t.statusFg());
        statusOpLabel.setForeground(t.statusFg());
        statusAutoBakeButton.setForeground(t.statusFg());
        statusDurationLabel.setForeground(t.statusFg());
        statusIoLabel.setForeground(t.statusFg());
        statusEncodingLabel.setForeground(t.statusFg());
        statusSdkLabel.setForeground(t.statusFg());

        repaint();
    }

    private void applyBadgeColors(DecodeBoxSdkController.RuntimeSnapshot snap) {
        if (sdkStatusPillPanel == null || activeTheme == null) {
            return;
        }
        DecodeBoxTheme t = activeTheme;
        Color fgColor;
        Color borderColor;
        if (snap == null || !snap.hasActiveSdk()) {
            fgColor =
                    snap != null && snap.status() == DecodeBoxSdkController.Status.ERROR
                            ? t.error()
                            : t.warning();
            borderColor = fgColor;
        } else {
            fgColor = t.success();
            borderColor = t.borderStrong();
        }
        sdkStatusDotLabel.setIcon(DecodeBoxIcons.statusDot(8, () -> fgColor));
        sdkStatusPillPanel.setBackground(t.surface());
        sdkSourceBadgeLabel.setForeground(fgColor);
        sdkVersionLabel.setForeground(t.mutedText());
        sdkStatusPillPanel.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(borderColor, 1),
                        BorderFactory.createEmptyBorder(1, 6, 1, 7)));
    }

    private void openFileIntoInput() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(DecodeBoxMessages.get("decodebox.input.openFile.tooltip"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        if (file != null) {
            loadLocalFileIntoInput(file);
        }
    }

    private void installFileDropSupport() {
        JTextArea area = inputEditorPane.getTextArea();
        TransferHandler existing = area.getTransferHandler();
        area.setTransferHandler(
                new TransferHandler() {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public boolean canImport(TransferSupport support) {
                        if (support.isDataFlavorSupported(DataFlavor.javaFileListFlavor)) {
                            return true;
                        }
                        return existing != null
                                ? existing.canImport(support)
                                : support.isDataFlavorSupported(DataFlavor.stringFlavor);
                    }

                    @Override
                    @SuppressWarnings("unchecked")
                    public boolean importData(TransferSupport support) {
                        if (support.isDataFlavorSupported(DataFlavor.javaFileListFlavor)) {
                            try {
                                List<File> files =
                                        (List<File>)
                                                support.getTransferable()
                                                        .getTransferData(
                                                                DataFlavor.javaFileListFlavor);
                                if (files != null && !files.isEmpty()) {
                                    loadLocalFileIntoInput(files.get(0));
                                    return true;
                                }
                            } catch (Exception ex) {
                                LOGGER.debug("File drop failed", ex);
                            }
                            return false;
                        }
                        if (existing != null) {
                            return existing.importData(support);
                        }
                        try {
                            Transferable tr = support.getTransferable();
                            if (tr.isDataFlavorSupported(DataFlavor.stringFlavor)) {
                                String s = (String) tr.getTransferData(DataFlavor.stringFlavor);
                                area.replaceSelection(s);
                                return true;
                            }
                        } catch (Exception ignored) {
                        }
                        return false;
                    }
                });
    }

    private void loadLocalFileIntoInput(File file) {
        if (file == null || !file.isFile()) {
            return;
        }
        try {
            long len = file.length();
            if (len > 4 * 1024 * 1024L) {
                showValidationError(
                        DecodeBoxMessages.get("decodebox.input.fileLimit", String.valueOf(len)));
                return;
            }
            byte[] bytes = Files.readAllBytes(file.toPath());
            importExternalData(
                    DecodeBoxSelectionData.fromRawBytes(
                            DecodeBoxMessages.get("decodebox.input.fileSource", file.getName()),
                            bytes));
        } catch (Exception ex) {
            showOutputError(ex);
        }
    }

    private static void styleEditorTabStrip(
            JPanel strip,
            JPanel tabItem,
            JLabel glyph,
            JLabel title,
            Color glyphColor,
            DecodeBoxTheme t) {
        strip.setBackground(t.surface());
        strip.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, t.border()));
        tabItem.setBackground(t.tabActiveBg());
        tabItem.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(2, 0, 0, 0, t.tabActiveLine()),
                        BorderFactory.createCompoundBorder(
                                BorderFactory.createMatteBorder(0, 0, 0, 1, t.border()),
                                BorderFactory.createEmptyBorder(2, 8, 3, 12))));
        glyph.setForeground(glyphColor);
        title.setForeground(t.tabActiveFg());
    }

    private JPanel createWatermarkPanel() {
        JPanel outer = new JPanel(new BorderLayout());
        JPanel card = new JPanel(new GridBagLayout());
        card.setOpaque(false);

        GridBagConstraints g = new GridBagConstraints();
        g.gridx = 0;
        g.gridy = 0;
        g.insets = new Insets(0, 0, 12, 0);
        g.anchor = GridBagConstraints.CENTER;
        card.add(watermarkLogoLabel, g);

        JPanel brandLine = new JPanel(new FlowLayout(FlowLayout.CENTER, 4, 0));
        brandLine.setOpaque(false);
        brandLine.add(watermarkOrgLabel);
        brandLine.add(watermarkBrandLabel);
        g.gridy = 1;
        g.insets = new Insets(0, 0, 3, 0);
        card.add(brandLine, g);

        g.gridy = 2;
        g.insets = new Insets(0, 0, 10, 0);
        card.add(watermarkTaglineLabel, g);

        g.gridy = 3;
        g.insets = new Insets(0, 12, 14, 12);
        card.add(watermarkHintLabel, g);

        g.gridy = 4;
        g.insets = new Insets(0, 0, 0, 0);
        card.add(watermarkShortcutsPanel, g);

        // Keep every hint reachable even when the editor split is short.
        JScrollPane scroll = new JScrollPane(card);
        scroll.setBorder(null);
        scroll.setOpaque(false);
        scroll.getViewport().setOpaque(false);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        outer.add(scroll);
        return outer;
    }

    private JPanel createWatermarkShortcutsGrid() {
        JPanel grid = new JPanel(new GridBagLayout());
        grid.setOpaque(false);
        addShortcutRow(
                grid,
                0,
                DecodeBoxMessages.get("decodebox.output.watermark.shortcut.find"),
                Shortcuts.text(Shortcuts.FIND));
        addShortcutRow(
                grid,
                1,
                DecodeBoxMessages.get("decodebox.output.watermark.shortcut.run"),
                Shortcuts.text(Shortcuts.RUN));
        addShortcutRow(
                grid,
                2,
                DecodeBoxMessages.get("decodebox.output.watermark.shortcut.copy"),
                Shortcuts.text(Shortcuts.COPY));
        addShortcutRow(
                grid,
                3,
                DecodeBoxMessages.get("decodebox.output.watermark.shortcut.settings"),
                Shortcuts.text(Shortcuts.SIDEBAR));
        return grid;
    }

    private static void addShortcutRow(JPanel grid, int row, String label, String key) {
        GridBagConstraints lg = new GridBagConstraints();
        lg.gridx = 0;
        lg.gridy = row;
        lg.anchor = GridBagConstraints.WEST;
        lg.insets = new Insets(3, 0, 3, 24);
        JLabel what = new JLabel(label);
        what.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        grid.add(what, lg);

        GridBagConstraints kg = new GridBagConstraints();
        kg.gridx = 1;
        kg.gridy = row;
        kg.anchor = GridBagConstraints.EAST;
        kg.insets = new Insets(3, 0, 3, 0);
        JLabel keyCap = new JLabel(key);
        keyCap.setFont(DecodeBoxTypography.monoFontFor(key, Font.PLAIN, 10f));
        keyCap.setOpaque(true);
        grid.add(keyCap, kg);
    }

    private void applyWatermarkTheme(DecodeBoxTheme t) {
        if (outputWatermarkPanel == null) {
            return;
        }
        outputWatermarkPanel.setBackground(t.surface());
        watermarkOrgLabel.setForeground(t.accentText());
        watermarkBrandLabel.setForeground(t.text());
        watermarkTaglineLabel.setForeground(t.faintText());
        watermarkHintLabel.setForeground(t.faintText());

        for (java.awt.Component comp : watermarkShortcutsPanel.getComponents()) {
            if (comp instanceof JLabel lbl) {
                if (lbl.isOpaque()) {
                    lbl.setBackground(t.bg());
                    lbl.setForeground(t.faintText());
                    lbl.setBorder(
                            BorderFactory.createCompoundBorder(
                                    BorderFactory.createLineBorder(t.border(), 1),
                                    BorderFactory.createEmptyBorder(1, 6, 1, 6)));
                } else {
                    lbl.setForeground(t.faintText());
                }
            }
        }
        outputWatermarkPanel.repaint();
    }

    private static JButton createToolbarBtn(String text, Icon icon) {
        JButton btn = new JButton(text, icon);
        btn.setFont(DecodeBoxTypography.uiFont(Font.PLAIN, 11f));
        return btn;
    }

    private void styleToolbarButton(JButton btn) {
        DecodeBoxUiStyle.configureButton(
                btn,
                DecodeBoxUiStyle.ButtonVariant.SURFACE,
                new Insets(3, 8, 3, 8),
                () -> activeTheme);
    }

    private static String buildMetadataTooltip(SdkMetadata m) {
        StringBuilder sb = new StringBuilder("<html>");
        sb.append(escapeHtml(DecodeBoxMessages.get("decodebox.header.sdk.bundled")));
        sb.append("<br><b>")
                .append(escapeHtml(DecodeBoxMessages.get("decodebox.header.sdk.versions")))
                .append("</b> ")
                .append(escapeHtml(m.getApiVersion()))
                .append(" / ")
                .append(escapeHtml(m.getEngineVersion()));
        sb.append("<br><b>")
                .append(escapeHtml(DecodeBoxMessages.get("decodebox.header.sdk.runtime")))
                .append("</b> ")
                .append(
                        escapeHtml(
                                DecodeBoxMessages.get(
                                        "decodebox.header.sdk.operations",
                                        m.getRuntimeName(),
                                        m.getOperationCount())));
        if (!m.getSha256().isBlank()) {
            sb.append("<br><b>SHA-256:</b> ").append(escapeHtml(m.getSha256()));
        }
        sb.append("</html>");
        return sb.toString();
    }

    private static String prettyPrintJsonIfValid(String raw) {
        String trimmed = raw.trim();
        if (!(trimmed.startsWith("{") || trimmed.startsWith("["))) {
            return raw;
        }
        try {
            Object parsed =
                    trimmed.startsWith("{")
                            ? JsonCodec.parseObject(trimmed)
                            : JsonCodec.parseArray(trimmed);
            return formatJsonPretty(parsed, 0);
        } catch (Exception ignored) {
            return raw;
        }
    }

    private static String formatJsonPretty(Object val, int indent) {
        if (val == null) {
            return "null";
        }
        if (val instanceof Map<?, ?> map) {
            if (map.isEmpty()) {
                return "{}";
            }
            StringBuilder sb = new StringBuilder("{\n");
            int i = 0;
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (i++ > 0) {
                    sb.append(",\n");
                }
                sb.append("  ".repeat(indent + 1))
                        .append(JsonCodec.stringify(String.valueOf(e.getKey())))
                        .append(": ")
                        .append(formatJsonPretty(e.getValue(), indent + 1));
            }
            sb.append("\n").append("  ".repeat(indent)).append("}");
            return sb.toString();
        }
        if (val instanceof List<?> list) {
            if (list.isEmpty()) {
                return "[]";
            }
            StringBuilder sb = new StringBuilder("[\n");
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) {
                    sb.append(",\n");
                }
                sb.append("  ".repeat(indent + 1))
                        .append(formatJsonPretty(list.get(i), indent + 1));
            }
            sb.append("\n").append("  ".repeat(indent)).append("]");
            return sb.toString();
        }
        return JsonCodec.stringify(val);
    }

    private static void copyToClipboard(String content) {
        if (content == null) {
            return;
        }
        try {
            Toolkit.getDefaultToolkit()
                    .getSystemClipboard()
                    .setContents(new StringSelection(content), null);
        } catch (Exception ex) {
            LOGGER.debug("Clipboard copy failed", ex);
        }
    }

    private static Throwable unwrapCause(Throwable throwable) {
        Throwable current = throwable;
        while (current instanceof CompletionException && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    private static String escapeHtml(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    /**
     * Responsive toolbar strip that keeps left title metadata and right action controls on one row
     * on wide viewports and wraps actions cleanly onto a second row below the title when narrow,
     * preventing horizontal text overlap.
     */
    private static final class ResponsiveToolbarPanel extends JPanel {

        private static final long serialVersionUID = 1L;
        private final JPanel left;
        private final JPanel right;
        private boolean stacked;

        ResponsiveToolbarPanel(JPanel left, JPanel right) {
            super(null);
            this.left = left;
            this.right = right;
            setOpaque(true);
            add(left);
            add(right);
        }

        // FlowLayout wraps long translated button labels but reports a single row.
        private int actionHeight(int width) {
            FlowLayout layout = (FlowLayout) right.getLayout();
            int gap = layout.getHgap();
            int available = width - 2 * gap;
            int used = 0;
            int row = 0;
            int height = 2 * layout.getVgap();
            for (Component child : right.getComponents()) {
                if (!child.isVisible()) continue;
                Dimension size = child.getPreferredSize();
                if (used > 0 && used + gap + size.width > available) {
                    height += row + layout.getVgap();
                    used = 0;
                    row = 0;
                }
                used += (used == 0 ? 0 : gap) + size.width;
                row = Math.max(row, size.height);
            }
            return height + row;
        }

        private boolean shouldStackForWidth(int width) {
            if (width <= 0) {
                return false;
            }
            Insets in = getInsets();
            int avail = Math.max(80, width - in.left - in.right);
            int minSingleRow = left.getPreferredSize().width + right.getPreferredSize().width + 8;
            return avail < minSingleRow;
        }

        @Override
        public Dimension getPreferredSize() {
            Insets in = getInsets();
            Dimension l = left.getPreferredSize();
            Dimension r = right.getPreferredSize();
            int refW =
                    getWidth() > 0
                            ? getWidth()
                            : (getParent() != null && getParent().getWidth() > 0
                                    ? getParent().getWidth()
                                    : 600);
            boolean wrap = shouldStackForWidth(refW);
            int w = l.width + r.width + in.left + in.right + 12;
            int h =
                    wrap
                            ? (l.height
                                    + actionHeight(refW - in.left - in.right)
                                    + 2
                                    + in.top
                                    + in.bottom)
                            : (Math.max(l.height, r.height) + in.top + in.bottom);
            return new Dimension(w, h);
        }

        @Override
        public void doLayout() {
            Insets in = getInsets();
            int w = getWidth();
            int h = getHeight();
            int availW = Math.max(40, w - in.left - in.right);
            Dimension l = left.getPreferredSize();
            Dimension r = right.getPreferredSize();
            boolean nextStacked = shouldStackForWidth(w);
            if (right.getLayout() instanceof FlowLayout fl) {
                fl.setAlignment(nextStacked ? FlowLayout.LEFT : FlowLayout.RIGHT);
            }
            if (nextStacked != stacked) {
                stacked = nextStacked;
                SwingUtilities.invokeLater(
                        () -> {
                            if (getParent() != null) {
                                getParent().revalidate();
                                getParent().doLayout();
                            }
                        });
            }
            if (nextStacked) {
                int lw = Math.min(availW, l.width);
                int lh = Math.max(20, l.height);
                int rw = availW;
                int rh = Math.max(22, actionHeight(rw));
                left.setBounds(in.left, in.top, lw, lh);
                right.setBounds(in.left, in.top + lh + 2, rw, rh);
            } else {
                int availH = Math.max(20, h - in.top - in.bottom);
                int lw = Math.min(availW, l.width);
                int rw = Math.min(Math.max(20, availW - lw - 4), r.width);
                left.setBounds(in.left, in.top + Math.max(0, (availH - l.height) / 2), lw, availH);
                right.setBounds(
                        Math.max(in.left + lw + 4, w - in.right - rw),
                        in.top + Math.max(0, (availH - r.height) / 2),
                        rw,
                        availH);
            }
        }
    }
}
