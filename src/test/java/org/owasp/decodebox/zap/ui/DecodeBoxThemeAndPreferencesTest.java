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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Color;
import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import javax.swing.LookAndFeel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.ExtensionDecodeBox;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.sdk.DecodeBoxUiPreferences;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTypography;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

class DecodeBoxThemeAndPreferencesTest {

    @BeforeAll
    static void setupZapHome(@TempDir Path tempZapHome) {
        Constant.setZapHome(tempZapHome.toAbsolutePath().toString());
        Constant.getInstance();
        Constant.messages.addMessageBundle(
                ExtensionDecodeBox.PREFIX,
                ResourceBundle.getBundle("org.owasp.decodebox.zap.resources.Messages"));
    }

    @AfterAll
    static void shutdownLogs() {
        LogManager.shutdown();
    }

    @Test
    void shouldMatchOfficialWebThemeColorTokensExactly() {
        DecodeBoxTheme dark = DecodeBoxTheme.DARK;
        assertTrue(dark.isDark());
        assertRgb(0x121314, dark.bg());
        assertRgb(0x191a1b, dark.surface());
        assertRgb(0x232527, dark.elevatedSurface());
        assertRgb(0x26282a, dark.border());
        assertRgb(0x34373a, dark.borderStrong());
        assertRgb(0xcccccc, dark.text());
        assertRgb(0xa6a6a6, dark.faintText());
        assertRgb(0x9d4edd, dark.accent());
        assertRgb(0xc77dff, dark.accentText());
        assertRgb(0x4ec9b0, dark.success());
        assertRgb(0xeab308, dark.warning());
        assertRgb(0xf14c4c, dark.error());
        assertRgb(0x9d4edd, dark.statusBg());
        assertRgb(0xffffff, dark.statusFg());

        DecodeBoxTheme light = DecodeBoxTheme.LIGHT;
        assertFalse(light.isDark());
        assertRgb(0xffffff, light.bg());
        assertRgb(0xf3f3f3, light.surface());
        assertRgb(0xececec, light.secondarySurface());
        assertRgb(0xe0e0e0, light.border());
        assertRgb(0xc8c8c8, light.borderStrong());
        assertRgb(0x1f1f1f, light.text());
        assertRgb(0x5c5c5c, light.faintText());
        assertRgb(0x5a189a, light.accent());
        assertRgb(0x521485, light.accentText());
        assertRgb(0x1a7f37, light.success());
        assertRgb(0x854d0e, light.warning());
        assertRgb(0xc81e1e, light.error());
        assertRgb(0x5a189a, light.statusBg());
        assertRgb(0xffffff, light.statusFg());
    }

    @Test
    void shouldSwitchDecodeBoxThemeLocallyWithoutModifyingGlobalZapLookAndFeel() {
        LookAndFeel globalLafBefore = UIManager.getLookAndFeel();
        ThemeSupport.setActiveMode(DecodeBoxThemeMode.FOLLOW_ZAP);
        try {
            ThemeSupport.setActiveMode(DecodeBoxThemeMode.DARK);
            assertSame(DecodeBoxTheme.DARK, ThemeSupport.activeTheme());
            assertSame(globalLafBefore, UIManager.getLookAndFeel());

            ThemeSupport.setActiveMode(DecodeBoxThemeMode.LIGHT);
            assertSame(DecodeBoxTheme.LIGHT, ThemeSupport.activeTheme());
            assertSame(globalLafBefore, UIManager.getLookAndFeel());

            assertSame(DecodeBoxTheme.DARK, DecodeBoxTheme.resolve(DecodeBoxThemeMode.DARK));
            assertSame(DecodeBoxTheme.LIGHT, DecodeBoxTheme.resolve(DecodeBoxThemeMode.LIGHT));
        } finally {
            ThemeSupport.setActiveMode(DecodeBoxThemeMode.FOLLOW_ZAP);
        }
    }

    @Test
    void shouldProvideUnicodeCompositeFontFallbackForEditorsAndUiCopy() {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires font metrics");
        String unicodeSample = "café ☕ سلام 🚀 DecodeBox";
        Font mono = DecodeBoxTypography.monoFontFor(unicodeSample, Font.PLAIN, 13f);
        Font ui = DecodeBoxTypography.uiFontFor(unicodeSample, Font.PLAIN, 12f);
        assertEquals(13, mono.getSize());
        assertEquals(12, ui.getSize());
        assertTrue(mono.canDisplay('A'));
        assertTrue(mono.canDisplay('é'));
    }

    @Test
    void shouldPersistAndRestoreAppearanceEditorAndBehaviorPreferencesAcrossRestarts()
            throws Exception {
        ZapXmlConfiguration cfg = new ZapXmlConfiguration();
        DecodeBoxParam saved = new DecodeBoxParam();
        saved.load(cfg);

        DecodeBoxUiPreferences custom =
                new DecodeBoxUiPreferences(
                        DecodeBoxThemeMode.DARK, false, false, 16, false, true, false, 32);
        saved.applyUiPreferences(custom);

        assertEquals(DecodeBoxThemeMode.DARK, saved.getThemeMode());
        assertFalse(saved.isAutoBakeEnabled());
        assertFalse(saved.isLiveDetectionEnabled());
        assertEquals(16, saved.getEditorFontSize());
        assertFalse(saved.isShowLineNumbers());
        assertTrue(saved.isInputWordWrap());
        assertFalse(saved.isOutputWordWrap());
        assertEquals(32, saved.getDefaultDecodeDepth());

        // Simulate clean ZAP restart reading the persisted XML configuration.
        DecodeBoxParam reloaded = new DecodeBoxParam();
        reloaded.load(cfg);
        DecodeBoxUiPreferences restored = reloaded.toUiPreferencesSnapshot();
        assertEquals(custom, restored);

        // Verify bounds clamping & resetToDefaults
        reloaded.applyUiPreferences(
                new DecodeBoxUiPreferences(
                        DecodeBoxThemeMode.LIGHT, true, true, 99, true, false, true, 999));
        assertEquals(DecodeBoxUiPreferences.MAX_FONT_SIZE, reloaded.getEditorFontSize());
        assertEquals(DecodeBoxUiPreferences.MAX_DECODE_DEPTH, reloaded.getDefaultDecodeDepth());

        reloaded.resetToDefaults();
        assertEquals(DecodeBoxUiPreferences.defaults(), reloaded.toUiPreferencesSnapshot());
    }

    @Test
    void shouldToggleThemeDirectlyOnWorkbenchWithoutAffectingZapLookAndFeel() throws Exception {
        Assumptions.assumeFalse(GraphicsEnvironment.isHeadless(), "Requires Swing display");

        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, minimalStubEngine());

        LookAndFeel lafBefore = UIManager.getLookAndFeel();
        DecodeBoxPanel[] ref = new DecodeBoxPanel[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    DecodeBoxPanel panel = new DecodeBoxPanel(controller, null, null);
                    ref[0] = panel;
                    panel.getThemeToggleButton().doClick();
                });
        SwingUtilities.invokeAndWait(() -> {});

        DecodeBoxTheme[] captured = new DecodeBoxTheme[2];
        SwingUtilities.invokeAndWait(
                () -> {
                    captured[0] = ref[0].getActiveTheme();
                    assertSame(lafBefore, UIManager.getLookAndFeel());
                    ref[0].getThemeToggleButton().doClick();
                });
        SwingUtilities.invokeAndWait(() -> {});

        SwingUtilities.invokeAndWait(
                () -> {
                    captured[1] = ref[0].getActiveTheme();
                    assertNotEquals(captured[0].isDark(), captured[1].isDark());
                    assertSame(lafBefore, UIManager.getLookAndFeel());
                    ref[0].dispose();
                });
    }

    @Test
    void followZapUsesTheActualPaletteAndSelectionPairsEvenWithoutABrightnessChange()
            throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var previous = new java.util.HashMap<String, Object>();
                    var host =
                            Map.ofEntries(
                                    Map.entry("Panel.background", new Color(0xe4f8ff)),
                                    Map.entry("Label.foreground", new Color(0x102433)),
                                    Map.entry("TextArea.background", new Color(0xf3ffff)),
                                    Map.entry("TextArea.foreground", new Color(0x202653)),
                                    Map.entry("TextArea.selectionBackground", new Color(0x173752)),
                                    Map.entry("TextArea.selectionForeground", new Color(0xffffef)),
                                    Map.entry("List.selectionBackground", new Color(0x144e36)),
                                    Map.entry("List.selectionForeground", new Color(0xeeffee)),
                                    Map.entry("Component.accentColor", new Color(0x216648)),
                                    Map.entry("Button.default.background", new Color(0xe0eeee)),
                                    Map.entry("Button.default.foreground", new Color(0x102030)),
                                    Map.entry("StatusBar.background", new Color(0xd6ebdb)),
                                    Map.entry("StatusBar.foreground", new Color(0x252122)));
                    DecodeBoxPanel panel = null;
                    try {
                        host.forEach((key, value) -> previous.put(key, UIManager.put(key, value)));
                        var param = new DecodeBoxParam();
                        param.load(new ZapXmlConfiguration());
                        panel =
                                new DecodeBoxPanel(
                                        new DecodeBoxSdkController(param, minimalStubEngine()),
                                        null,
                                        null);
                        var theme = panel.getActiveTheme();
                        assertTrue(theme.followsZap());
                        assertFalse(theme.isDark());
                        assertEquals(host.get("Panel.background"), theme.surface());
                        assertEquals(host.get("Label.foreground"), theme.text());
                        assertEquals(host.get("Component.accentColor"), theme.accent());
                        assertEquals(
                                host.get("TextArea.background"),
                                panel.getInputArea().getBackground());
                        assertEquals(
                                host.get("TextArea.foreground"),
                                panel.getOutputArea().getForeground());
                        assertEquals(
                                host.get("TextArea.selectionBackground"),
                                panel.getInputArea().getSelectionColor());
                        assertEquals(
                                host.get("TextArea.selectionForeground"),
                                panel.getInputArea().getSelectedTextColor());
                        assertEquals(host.get("List.selectionBackground"), theme.listActive());
                        assertEquals(host.get("List.selectionForeground"), theme.listForeground());
                        assertEquals(host.get("Button.default.foreground"), theme.primaryFg());
                        assertEquals(
                                host.get("StatusBar.background"),
                                panel.getStatusErrorLabel().getParent().getBackground());
                        assertEquals(
                                host.get("StatusBar.foreground"),
                                panel.getStatusErrorLabel().getForeground());

                        Color second = new Color(0xfff0e4);
                        UIManager.put("Panel.background", second);
                        panel.refreshTheme();
                        assertFalse(panel.getActiveTheme().isDark());
                        assertEquals(second, panel.getActiveTheme().surface());
                        assertEquals(second, UIManager.getColor("Panel.background"));
                        assertSame(
                                DecodeBoxTheme.DARK,
                                DecodeBoxTheme.resolve(DecodeBoxThemeMode.DARK));
                        assertSame(
                                DecodeBoxTheme.LIGHT,
                                DecodeBoxTheme.resolve(DecodeBoxThemeMode.LIGHT));
                    } finally {
                        if (panel != null) panel.dispose();
                        previous.forEach(UIManager::put);
                    }
                });
    }

    @Test
    void followZapUsesDarkHostColorsAndKeepsLightSelectionTextReadable() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var bg = UIManager.put("Panel.background", new Color(0x102935));
                    var fg = UIManager.put("Label.foreground", new Color(0xe0ffff));
                    var sel = UIManager.put("List.selectionBackground", Color.WHITE);
                    var selFg = UIManager.put("List.selectionForeground", Color.WHITE);
                    try {
                        var theme = DecodeBoxTheme.resolve(DecodeBoxThemeMode.FOLLOW_ZAP);
                        assertTrue(theme.isDark());
                        assertRgb(0x102935, theme.surface());
                        assertRgb(0xe0ffff, theme.text());
                        assertEquals(Color.BLACK, theme.listForeground());
                        assertNotEquals(theme.error(), theme.onError());
                    } finally {
                        UIManager.put("Panel.background", bg);
                        UIManager.put("Label.foreground", fg);
                        UIManager.put("List.selectionBackground", sel);
                        UIManager.put("List.selectionForeground", selFg);
                    }
                });
    }

    @Test
    void followSnapshotIsCachedUntilInvalidated() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    ThemeSupport.setActiveMode(DecodeBoxThemeMode.FOLLOW_ZAP);
                    var old = UIManager.put("Panel.background", new Color(0x102935));
                    try {
                        ThemeSupport.invalidate();
                        var first = ThemeSupport.activeTheme();
                        assertSame(first, ThemeSupport.activeTheme());
                        assertRgb(0x102935, first.surface());

                        UIManager.put("Panel.background", new Color(0xfafafa));
                        assertSame(first, ThemeSupport.activeTheme());
                        ThemeSupport.invalidate();
                        assertRgb(0xfafafa, ThemeSupport.activeTheme().surface());
                    } finally {
                        UIManager.put("Panel.background", old);
                        ThemeSupport.invalidate();
                    }
                });
    }

    private static DecodeBoxEngine minimalStubEngine() {
        OperationCatalogue cat =
                new OperationCatalogue(
                        List.of(
                                new OperationInfo(
                                        "from-base64",
                                        "From Base64",
                                        "Data format",
                                        "Decodes Base64",
                                        List.of(),
                                        List.of(),
                                        false)));
        return new DecodeBoxEngine() {
            @Override
            public CompletableFuture<SdkInitResult> initialize() {
                return CompletableFuture.completedFuture(
                        new SdkInitResult(
                                new SdkMetadata(
                                        "1.0.0", "0.2.0", "stub", 1, 1024, 1024, 64, false, false),
                                cat));
            }

            @Override
            public CompletableFuture<BakeResultInfo> executeOperation(
                    String operationId, byte[] inputBytes, Map<String, Object> args) {
                return CompletableFuture.completedFuture(
                        BakeResultInfo.fromOperationOutput("", 0.0));
            }

            @Override
            public CompletableFuture<BakeResultInfo> bake(
                    byte[] inputBytes, List<RecipeStepInfo> steps) {
                return CompletableFuture.completedFuture(
                        BakeResultInfo.fromOperationOutput("", 0.0));
            }

            @Override
            public CompletableFuture<List<DetectionCandidate>> detect(byte[] inputBytes) {
                return CompletableFuture.completedFuture(List.of());
            }

            @Override
            public CompletableFuture<DetectionLayer> autoDecode(byte[] inputBytes) {
                return new CompletableFuture<>();
            }

            @Override
            public void close() {}
        };
    }

    private static void assertRgb(int expectedHex, Color actual) {
        assertEquals(expectedHex, actual.getRGB() & 0xFFFFFF, () -> "Color mismatch");
    }
}
