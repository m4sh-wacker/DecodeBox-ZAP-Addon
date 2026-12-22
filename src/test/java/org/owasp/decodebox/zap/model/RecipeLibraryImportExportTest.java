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
package org.owasp.decodebox.zap.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Color;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.ExtensionDecodeBox;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.ui.RecipePanel;
import org.owasp.decodebox.zap.ui.SavedRecipesDialog;
import org.owasp.decodebox.zap.ui.ThemeSupport;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/**
 * Tests Saved Recipes persistence alongside upstream-compatible v1 JSON export, import, validation,
 * duplicate skipping, limits, and disabled button contrast in {@link SavedRecipesDialog}.
 */
class RecipeLibraryImportExportTest {

    @BeforeAll
    static void initBundle(@TempDir Path zapHome) {
        Constant.setZapHome(zapHome.toAbsolutePath().toString());
        Constant.getInstance();
        Constant.messages.addMessageBundle(
                ExtensionDecodeBox.PREFIX,
                ResourceBundle.getBundle("org.owasp.decodebox.zap.resources.Messages"));
    }

    @AfterAll
    static void shutdownLogs() {
        LogManager.shutdown();
    }

    private static OperationCatalogue sampleCatalogue() {
        OperationInfo fromBase64 =
                new OperationInfo(
                        "from_base64",
                        "From Base64",
                        "Encodings",
                        "Decode Base64 text",
                        List.of("base64"),
                        List.of(
                                new OperationArgInfo(
                                        "alphabet",
                                        ArgType.OPTION,
                                        "standard",
                                        List.of("standard", "url"),
                                        Map.of("standard", "Standard", "url", "URL Safe"),
                                        List.of(),
                                        null,
                                        null,
                                        null,
                                        null),
                                new OperationArgInfo(
                                        "strict",
                                        ArgType.BOOLEAN,
                                        Boolean.FALSE,
                                        List.of(),
                                        Map.of(),
                                        List.of(),
                                        null,
                                        null,
                                        null,
                                        null)),
                        false);
        OperationInfo xor =
                new OperationInfo(
                        "xor",
                        "XOR",
                        "Encryption",
                        "XOR bytes with key",
                        List.of(),
                        List.of(
                                new OperationArgInfo(
                                        "key",
                                        ArgType.TOGGLE_STRING,
                                        "secret",
                                        List.of(),
                                        Map.of(),
                                        List.of("utf8", "hex"),
                                        "utf8",
                                        null,
                                        null,
                                        null),
                                new OperationArgInfo(
                                        "rounds",
                                        ArgType.NUMBER,
                                        1,
                                        List.of(),
                                        Map.of(),
                                        List.of(),
                                        null,
                                        null,
                                        1.0,
                                        16.0)),
                        false);
        return new OperationCatalogue(List.of(fromBase64, xor));
    }

    @Test
    void validatesEditedArgumentsAndPreservesQuotedValuesAndFormats() {
        var cat = sampleCatalogue();
        var json =
                """
                [{"opId":"xor","args":[{"name":"key","value":"0012","toggleValue":"hex"}]}]
                """;
        var key = RecipePanel.parseRecipeText(json, cat).get(0).getArgs().get(0);
        assertEquals("0012", key.getValue());
        assertEquals("hex", key.getToggleValue());
        String yaml = "steps:\n  - op: xor\n    args:\n      ";
        assertEquals(
                "0012",
                RecipePanel.parseRecipeText(yaml + "key: \"0012\"", cat)
                        .get(0)
                        .getArgs()
                        .get(0)
                        .getValue());
        for (String invalid :
                List.of(
                        yaml + "rounds: 17",
                        yaml + "rounds: true",
                        json.replace("hex", "bogus"),
                        yaml + "key: true")) {
            org.junit.jupiter.api.Assertions.assertThrows(
                    IllegalArgumentException.class,
                    () -> RecipePanel.parseRecipeText(invalid, cat));
        }
    }

    @Test
    void shouldExportAndImportVersion1JsonRoundTripAcrossZapRestart(@TempDir Path tempDir)
            throws Exception {
        OperationCatalogue catalogue = sampleCatalogue();
        RecipeStepInfo step1 =
                new RecipeStepInfo(
                        "s1",
                        "from_base64",
                        List.of(
                                catalogue
                                        .findById("from_base64")
                                        .orElseThrow()
                                        .getArgs()
                                        .get(0)
                                        .withValue("url"),
                                catalogue
                                        .findById("from_base64")
                                        .orElseThrow()
                                        .getArgs()
                                        .get(1)
                                        .withValue(Boolean.TRUE)),
                        false);
        SavedRecipeInfo initial =
                new SavedRecipeInfo("r-alpha", "URL Base64", List.of(step1), 1_700_000_000_000L);

        Path cfgFile = tempDir.resolve("config.xml");
        ZapXmlConfiguration cfg1 = new ZapXmlConfiguration();
        cfg1.setFile(cfgFile.toFile());
        DecodeBoxParam param1 = new DecodeBoxParam();
        param1.load(cfg1);
        param1.addSavedRecipe(initial);
        param1.saveImmediately();

        Path exportFile = tempDir.resolve(RecipeLibraryCodec.DEFAULT_EXPORT_FILENAME);
        RecipeLibraryCodec.exportToFile(exportFile, param1.getSavedRecipes());

        String rawJson = Files.readString(exportFile, StandardCharsets.UTF_8);
        Map<String, Object> parsed = JsonCodec.parseObject(rawJson);
        assertEquals(1.0, ((Number) parsed.get("version")).doubleValue());
        assertEquals(1, JsonCodec.asList(parsed.get("recipes")).size());

        // Import duplicate r-alpha + new r-beta into same library -> skips r-alpha, imports r-beta.
        String incoming =
                """
                {
                  "version": 1,
                  "recipes": [
                    {
                      "id": "r-alpha",
                      "name": "Duplicate Alpha",
                      "savedAt": 1700000001000,
                      "steps": [
                        {
                          "uid": "s1",
                          "opId": "from_base64",
                          "disabled": false,
                          "args": []
                        }
                      ]
                    },
                    {
                      "id": "r-beta",
                      "name": "XOR Chain",
                      "savedAt": 1700000002000,
                      "steps": [
                        {
                          "uid": "s2",
                          "opId": "xor",
                          "disabled": false,
                          "args": [
                            {"name": "key", "type": "toggleString", "value": "cafe", "toggleValue": "hex"},
                            {"name": "rounds", "type": "number", "value": 99}
                          ]
                        }
                      ]
                    }
                  ]
                }
                """;
        Path importFile = tempDir.resolve("incoming.json");
        Files.writeString(importFile, incoming, StandardCharsets.UTF_8);

        RecipeLibraryCodec.ImportResult res =
                RecipeLibraryCodec.importFromFile(
                        importFile,
                        catalogue,
                        param1.getSavedRecipes(),
                        DecodeBoxParam.MAX_SAVED_RECIPES);
        assertFalse(res.hasError());
        assertEquals(1, res.importedCount());
        assertEquals(1, res.skippedCount());
        SavedRecipeInfo importedBeta = res.importedRecipes().get(0);
        assertEquals("r-beta", importedBeta.id());
        // Number arg out of max bound (99 > 16) normalizes safely to catalogue default (1).
        assertEquals("hex", importedBeta.steps().get(0).getArgs().get(0).getToggleValue());
        assertEquals(
                1, ((Number) importedBeta.steps().get(0).getArgs().get(1).getValue()).intValue());

        param1.addSavedRecipesAtEnd(res.importedRecipes());
        param1.saveImmediately();

        // Reload fresh DecodeBoxParam from disk XML -> verifies persistence.
        DecodeBoxParam reloaded = new DecodeBoxParam();
        reloaded.load(new ZapXmlConfiguration(cfgFile.toFile()));
        assertEquals(2, reloaded.getSavedRecipes().size());
        assertEquals("r-alpha", reloaded.getSavedRecipes().get(0).id());
        assertEquals("r-beta", reloaded.getSavedRecipes().get(1).id());
    }

    @Test
    void shouldRejectOrSkipInvalidImportsUnknownOpsVersionMismatchOversizeAndCapacityLimits(
            @TempDir Path tempDir) throws Exception {
        OperationCatalogue catalogue = sampleCatalogue();

        // 1. Malformed JSON
        RecipeLibraryCodec.ImportResult badJson =
                RecipeLibraryCodec.parseImportJson("{not json", catalogue, List.of(), 100);
        assertTrue(badJson.hasError());
        assertEquals("Invalid JSON file.", badJson.errorMessage());

        // 2. Non-object JSON
        RecipeLibraryCodec.ImportResult arrayRoot =
                RecipeLibraryCodec.parseImportJson("[]", catalogue, List.of(), 100);
        assertTrue(arrayRoot.hasError());
        assertEquals("Expected a versioned recipe export.", arrayRoot.errorMessage());

        // 3. Unsupported version
        RecipeLibraryCodec.ImportResult badVersion =
                RecipeLibraryCodec.parseImportJson(
                        "{\"version\":2,\"recipes\":[]}", catalogue, List.of(), 100);
        assertTrue(badVersion.hasError());
        assertEquals("Unsupported export version.", badVersion.errorMessage());

        // 4. Too many entries (>1000)
        List<Map<String, Object>> overLimit = new ArrayList<>(1001);
        for (int i = 0; i < 1001; i++) {
            overLimit.add(Map.of("id", "id-" + i, "name", "n", "steps", List.of()));
        }
        String overLimitJson = JsonCodec.stringify(Map.of("version", 1, "recipes", overLimit));
        RecipeLibraryCodec.ImportResult tooMany =
                RecipeLibraryCodec.parseImportJson(overLimitJson, catalogue, List.of(), 100);
        assertTrue(tooMany.hasError());
        assertEquals("Too many recipes in file.", tooMany.errorMessage());

        // 5. Empty/unloaded catalogue
        RecipeLibraryCodec.ImportResult noCatalogue =
                RecipeLibraryCodec.parseImportJson(
                        "{\"version\":1,\"recipes\":[]}",
                        new OperationCatalogue(List.of()),
                        List.of(),
                        100);
        assertTrue(noCatalogue.hasError());
        assertEquals("Operation catalogue not loaded.", noCatalogue.errorMessage());

        // 6. Unknown operations, malformed entries, and MAX_SAVED_RECIPES capacity cap
        String mixed =
                """
                {
                  "version": 1,
                  "recipes": [
                    {"id": "bad-unknown", "name": "Unknown Op", "steps": [{"opId": "does_not_exist", "args": []}]},
                    {"id": "bad-empty-steps", "name": "Empty", "steps": []},
                    "not-an-object",
                    {"id": "ok-1", "name": "Valid 1", "steps": [{"opId": "from_base64", "args": []}]},
                    {"id": "ok-2", "name": "Valid 2", "steps": [{"opId": "from_base64", "args": []}]}
                  ]
                }
                """;
        RecipeLibraryCodec.ImportResult capped =
                RecipeLibraryCodec.parseImportJson(mixed, catalogue, List.of(), 1);
        assertFalse(capped.hasError());
        assertEquals(1, capped.importedCount());
        assertEquals(4, capped.skippedCount());
        assertEquals("ok-1", capped.importedRecipes().get(0).id());

        // 7. File over 1 MB limit rejected before parsing
        Path giantFile = tempDir.resolve("huge.json");
        byte[] over1Mb = new byte[RecipeLibraryCodec.MAX_IMPORT_FILE_BYTES + 8];
        java.util.Arrays.fill(over1Mb, (byte) ' ');
        Files.write(giantFile, over1Mb);
        RecipeLibraryCodec.ImportResult huge =
                RecipeLibraryCodec.importFromFile(giantFile, catalogue, List.of(), 100);
        assertTrue(huge.hasError());
        assertEquals("File is too large.", huge.errorMessage());
    }

    @Test
    void savedRecipesDialogSupportsImportExportAndReadableDisabledSaveButtonContrast(
            @TempDir Path tempDir) throws Exception {
        OperationCatalogue catalogue = sampleCatalogue();
        DecodeBoxParam param = new DecodeBoxParam();
        param.load(new ZapXmlConfiguration());
        param.setThemeMode(DecodeBoxThemeMode.DARK);
        DecodeBoxSdkController controller = new DecodeBoxSdkController(param, new NoopEngine());

        Path jsonFile = tempDir.resolve("library.json");
        RecipeLibraryCodec.exportToFile(
                jsonFile,
                List.of(
                        new SavedRecipeInfo(
                                "r-ui-1",
                                "UI Recipe",
                                List.of(
                                        new RecipeStepInfo(
                                                "s-1",
                                                "from_base64",
                                                catalogue
                                                        .findById("from_base64")
                                                        .orElseThrow()
                                                        .getArgs(),
                                                false)),
                                1_700_000_000_000L)));

        SwingUtilities.invokeAndWait(
                () -> {
                    SavedRecipesDialog dialog =
                            new SavedRecipesDialog(
                                    null, controller, List.of(), catalogue, steps -> {});
                    try {
                        // With no active steps, Save Current and Export All start disabled but stay
                        // crisp.
                        assertFalse(dialog.getSaveButton().isEnabled());
                        assertFalse(dialog.getExportAllButton().isEnabled());
                        assertTrue(dialog.getImportButton().isEnabled());

                        assertButtonContrastSufficient(dialog.getSaveButton(), DecodeBoxTheme.DARK);
                        ThemeSupport.setActiveMode(DecodeBoxThemeMode.LIGHT);
                        param.setThemeMode(DecodeBoxThemeMode.LIGHT);
                        org.owasp.decodebox.zap.ui.theme.DecodeBoxUiStyle.applyButtonTheme(
                                dialog.getSaveButton());
                        assertButtonContrastSufficient(
                                dialog.getSaveButton(), DecodeBoxTheme.LIGHT);

                        // Import from file via dialog -> persists and shows feedback + enables
                        // Export All
                        RecipeLibraryCodec.ImportResult importRes = dialog.importFromPath(jsonFile);
                        assertFalse(importRes.hasError());
                        assertEquals(1, importRes.importedCount());
                        assertTrue(dialog.getExportAllButton().isEnabled());
                        assertTrue(dialog.getStatusLabel().isVisible());
                        assertTrue(dialog.getStatusLabel().getText().contains("Imported 1"));
                        assertEquals("Saved (1)", dialog.getSavedCountLabel().getText());

                        Path exportedOut = tempDir.resolve("exported-out.json");
                        assertTrue(dialog.exportToPath(exportedOut));
                        assertTrue(Files.exists(exportedOut));
                        assertTrue(dialog.getStatusLabel().getText().contains("Exported 1"));
                    } finally {
                        dialog.dispose();
                    }
                });
    }

    private static void assertButtonContrastSufficient(
            javax.swing.JButton button, DecodeBoxTheme theme) {
        button.setSize(130, 32);
        BufferedImage img = new BufferedImage(130, 32, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g2 = img.createGraphics();
        button.paint(g2);
        FontMetrics fm = g2.getFontMetrics(button.getFont());
        g2.dispose();

        assertNotNull(fm);
        // Sample interior background away from borders and compare against foreground/rendered text
        // contrast.
        Color renderedBg = new Color(img.getRGB(6, 6), true);
        Color fg = button.getForeground();
        double contrast = contrastRatio(fg, renderedBg);
        assertTrue(
                contrast >= 3.0,
                "Expected legible disabled button contrast >= 3.0 in "
                        + (theme.isDark() ? "Dark" : "Light")
                        + " but was "
                        + contrast
                        + " (fg="
                        + fg
                        + ", bg="
                        + renderedBg
                        + ")");
    }

    private static double contrastRatio(Color a, Color b) {
        double la = relativeLuminance(a);
        double lb = relativeLuminance(b);
        double lighter = Math.max(la, lb);
        double darker = Math.min(la, lb);
        return (lighter + 0.05) / (darker + 0.05);
    }

    private static double relativeLuminance(Color c) {
        double r = channel(c.getRed() / 255.0);
        double g = channel(c.getGreen() / 255.0);
        double b = channel(c.getBlue() / 255.0);
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }

    private static double channel(double v) {
        return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    }

    private static final class NoopEngine implements DecodeBoxEngine {

        @Override
        public CompletableFuture<SdkInitResult> initialize() {
            return new CompletableFuture<>();
        }

        @Override
        public CompletableFuture<BakeResultInfo> executeOperation(
                String opId, byte[] inputBytes, Map<String, Object> args) {
            return CompletableFuture.completedFuture(BakeResultInfo.fromOperationOutput("", 0.0));
        }

        @Override
        public CompletableFuture<BakeResultInfo> bake(
                byte[] inputBytes, List<RecipeStepInfo> steps) {
            return CompletableFuture.completedFuture(BakeResultInfo.fromOperationOutput("", 0.0));
        }

        @Override
        public CompletableFuture<List<DetectionCandidate>> detect(byte[] inputBytes) {
            return CompletableFuture.completedFuture(List.of());
        }

        @Override
        public CompletableFuture<DetectionLayer> autoDecode(byte[] inputBytes) {
            return CompletableFuture.completedFuture(null);
        }

        @Override
        public void close() {}
    }
}
