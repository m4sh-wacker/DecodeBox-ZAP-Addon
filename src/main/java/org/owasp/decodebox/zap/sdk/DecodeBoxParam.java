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
package org.owasp.decodebox.zap.sdk;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.commons.configuration.ConfigurationException;
import org.apache.commons.configuration.FileConfiguration;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.decodebox.zap.model.JsonCodec;
import org.owasp.decodebox.zap.model.SavedRecipeInfo;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;
import org.zaproxy.zap.common.VersionedAbstractParam;

/**
 * Persistent configuration parameters for DecodeBox appearance, editor preferences, and live
 * workbench behavior stored via ZAP's native {@code OptionsParam} ({@code config.xml}).
 */
public class DecodeBoxParam extends VersionedAbstractParam {

    private static final Logger LOGGER = LogManager.getLogger(DecodeBoxParam.class);

    private static final String PARAM_BASE_KEY = "decodebox";
    private static final String CONFIG_VERSION_KEY = PARAM_BASE_KEY + VERSION_ATTRIBUTE;

    private static final String THEME_MODE_KEY = PARAM_BASE_KEY + ".ui.themeMode";
    private static final String EDITOR_FONT_SIZE_KEY = PARAM_BASE_KEY + ".ui.editorFontSize";
    private static final String SHOW_LINE_NUMBERS_KEY = PARAM_BASE_KEY + ".ui.showLineNumbers";
    private static final String INPUT_WORD_WRAP_KEY = PARAM_BASE_KEY + ".ui.inputWordWrap";
    private static final String OUTPUT_WORD_WRAP_KEY = PARAM_BASE_KEY + ".ui.outputWordWrap";

    private static final String AUTO_BAKE_KEY = PARAM_BASE_KEY + ".behavior.autoBake";
    private static final String LIVE_DETECTION_KEY = PARAM_BASE_KEY + ".behavior.liveDetection";
    private static final String DECODE_DEPTH_KEY = PARAM_BASE_KEY + ".behavior.decodeDepth";

    private static final String FAVOURITES_KEY = PARAM_BASE_KEY + ".workspace.favouritesB64";
    private static final String RECENT_OPS_KEY = PARAM_BASE_KEY + ".workspace.recentOpsB64";
    private static final String SAVED_RECIPES_KEY = PARAM_BASE_KEY + ".workspace.savedRecipesB64";
    private static final String LEFT_ACTIVITY_KEY = PARAM_BASE_KEY + ".workspace.activity";
    private static final String SIDEBAR_OPEN_KEY = PARAM_BASE_KEY + ".workspace.sidebarOpen";
    private static final String RECIPE_OPEN_KEY = PARAM_BASE_KEY + ".workspace.recipeOpen";

    private static final int MAX_RECENT_OPS = 8;
    public static final int MAX_SAVED_RECIPES = 100;

    private static final int CURRENT_CONFIG_VERSION = 3;

    private DecodeBoxThemeMode themeMode = DecodeBoxThemeMode.FOLLOW_ZAP;
    private boolean autoBakeEnabled = DecodeBoxUiPreferences.defaults().autoBakeEnabled();
    private boolean liveDetectionEnabled = DecodeBoxUiPreferences.defaults().liveDetectionEnabled();
    private int editorFontSize = DecodeBoxUiPreferences.DEFAULT_FONT_SIZE;
    private boolean showLineNumbers = DecodeBoxUiPreferences.defaults().showLineNumbers();
    private boolean inputWordWrap = DecodeBoxUiPreferences.defaults().inputWordWrap();
    private boolean outputWordWrap = DecodeBoxUiPreferences.defaults().outputWordWrap();
    private int defaultDecodeDepth = DecodeBoxUiPreferences.DEFAULT_DECODE_DEPTH;

    private List<String> favourites = new ArrayList<>();
    private List<String> recentOperations = new ArrayList<>();
    private List<SavedRecipeInfo> savedRecipes = new ArrayList<>();
    private String leftActivity = "operations";
    private boolean sidebarOpen = true;
    private boolean recipePanelOpen = true;

    @Override
    protected int getCurrentVersion() {
        return CURRENT_CONFIG_VERSION;
    }

    @Override
    protected String getConfigVersionKey() {
        return CONFIG_VERSION_KEY;
    }

    @Override
    protected void updateConfigsImpl(int fileVersion) {
        // Legacy decodebox.sdk.* keys are deliberately ignored, including URLs and approvals.
    }

    @Override
    protected void parseImpl() {
        themeMode =
                DecodeBoxThemeMode.fromConfigValue(
                        getString(THEME_MODE_KEY, DecodeBoxThemeMode.FOLLOW_ZAP.name()));
        autoBakeEnabled = getBoolean(AUTO_BAKE_KEY, true);
        liveDetectionEnabled = getBoolean(LIVE_DETECTION_KEY, true);
        editorFontSize =
                clampFontSize(
                        getInt(EDITOR_FONT_SIZE_KEY, DecodeBoxUiPreferences.DEFAULT_FONT_SIZE));
        showLineNumbers = getBoolean(SHOW_LINE_NUMBERS_KEY, true);
        inputWordWrap = getBoolean(INPUT_WORD_WRAP_KEY, false);
        outputWordWrap = getBoolean(OUTPUT_WORD_WRAP_KEY, true);
        defaultDecodeDepth =
                clampDecodeDepth(
                        getInt(DECODE_DEPTH_KEY, DecodeBoxUiPreferences.DEFAULT_DECODE_DEPTH));

        favourites = decodeStringList(getString(FAVOURITES_KEY, ""));
        recentOperations = decodeStringList(getString(RECENT_OPS_KEY, ""));
        savedRecipes = decodeSavedRecipes(getString(SAVED_RECIPES_KEY, ""));
        leftActivity = getString(LEFT_ACTIVITY_KEY, "operations");
        sidebarOpen = getBoolean(SIDEBAR_OPEN_KEY, true);
        recipePanelOpen = getBoolean(RECIPE_OPEN_KEY, true);
    }

    public synchronized DecodeBoxUiPreferences toUiPreferencesSnapshot() {
        return new DecodeBoxUiPreferences(
                themeMode,
                autoBakeEnabled,
                liveDetectionEnabled,
                editorFontSize,
                showLineNumbers,
                inputWordWrap,
                outputWordWrap,
                defaultDecodeDepth);
    }

    public synchronized void applyUiPreferences(DecodeBoxUiPreferences prefs) {
        if (prefs == null) {
            return;
        }
        setThemeMode(prefs.themeMode());
        setAutoBakeEnabled(prefs.autoBakeEnabled());
        setLiveDetectionEnabled(prefs.liveDetectionEnabled());
        setEditorFontSize(prefs.editorFontSize());
        setShowLineNumbers(prefs.showLineNumbers());
        setInputWordWrap(prefs.inputWordWrap());
        setOutputWordWrap(prefs.outputWordWrap());
        setDefaultDecodeDepth(prefs.defaultDecodeDepth());
    }

    public synchronized void resetToDefaults() {
        applyUiPreferences(DecodeBoxUiPreferences.defaults());
    }

    public boolean saveImmediately() {
        FileConfiguration cfg = getConfig();
        if (cfg == null || (cfg.getFile() == null && cfg.getFileName() == null)) {
            return true;
        }
        try {
            cfg.save();
            return true;
        } catch (ConfigurationException ex) {
            LOGGER.error("Failed to save DecodeBox settings to ZAP configuration", ex);
            return false;
        }
    }

    public synchronized DecodeBoxThemeMode getThemeMode() {
        return themeMode;
    }

    public synchronized void setThemeMode(DecodeBoxThemeMode themeMode) {
        this.themeMode = themeMode == null ? DecodeBoxThemeMode.FOLLOW_ZAP : themeMode;
        writeProperty(THEME_MODE_KEY, this.themeMode.name());
    }

    public synchronized boolean isAutoBakeEnabled() {
        return autoBakeEnabled;
    }

    public synchronized void setAutoBakeEnabled(boolean autoBakeEnabled) {
        this.autoBakeEnabled = autoBakeEnabled;
        writeProperty(AUTO_BAKE_KEY, autoBakeEnabled);
    }

    public synchronized boolean isLiveDetectionEnabled() {
        return liveDetectionEnabled;
    }

    public synchronized void setLiveDetectionEnabled(boolean liveDetectionEnabled) {
        this.liveDetectionEnabled = liveDetectionEnabled;
        writeProperty(LIVE_DETECTION_KEY, liveDetectionEnabled);
    }

    public synchronized int getEditorFontSize() {
        return editorFontSize;
    }

    public synchronized void setEditorFontSize(int editorFontSize) {
        this.editorFontSize = clampFontSize(editorFontSize);
        writeProperty(EDITOR_FONT_SIZE_KEY, this.editorFontSize);
    }

    public synchronized boolean isShowLineNumbers() {
        return showLineNumbers;
    }

    public synchronized void setShowLineNumbers(boolean showLineNumbers) {
        this.showLineNumbers = showLineNumbers;
        writeProperty(SHOW_LINE_NUMBERS_KEY, showLineNumbers);
    }

    public synchronized boolean isInputWordWrap() {
        return inputWordWrap;
    }

    public synchronized void setInputWordWrap(boolean inputWordWrap) {
        this.inputWordWrap = inputWordWrap;
        writeProperty(INPUT_WORD_WRAP_KEY, inputWordWrap);
    }

    public synchronized boolean isOutputWordWrap() {
        return outputWordWrap;
    }

    public synchronized void setOutputWordWrap(boolean outputWordWrap) {
        this.outputWordWrap = outputWordWrap;
        writeProperty(OUTPUT_WORD_WRAP_KEY, outputWordWrap);
    }

    public synchronized int getDefaultDecodeDepth() {
        return defaultDecodeDepth;
    }

    public synchronized void setDefaultDecodeDepth(int defaultDecodeDepth) {
        this.defaultDecodeDepth = clampDecodeDepth(defaultDecodeDepth);
        writeProperty(DECODE_DEPTH_KEY, this.defaultDecodeDepth);
    }

    public synchronized List<String> getFavourites() {
        return List.copyOf(favourites);
    }

    public synchronized boolean toggleFavourite(String opId) {
        if (opId == null || opId.isBlank()) {
            return false;
        }
        boolean added;
        if (favourites.contains(opId)) {
            favourites.remove(opId);
            added = false;
        } else {
            favourites.add(opId);
            added = true;
        }
        writeProperty(FAVOURITES_KEY, encodeStringList(favourites));
        return added;
    }

    public synchronized List<String> getRecentOperations() {
        return List.copyOf(recentOperations);
    }

    public synchronized void recordRecentOperation(String opId) {
        if (opId == null || opId.isBlank()) {
            return;
        }
        recentOperations.remove(opId);
        recentOperations.add(0, opId);
        while (recentOperations.size() > MAX_RECENT_OPS) {
            recentOperations.remove(recentOperations.size() - 1);
        }
        writeProperty(RECENT_OPS_KEY, encodeStringList(recentOperations));
    }

    public synchronized List<SavedRecipeInfo> getSavedRecipes() {
        return List.copyOf(savedRecipes);
    }

    public synchronized List<SavedRecipeInfo> addSavedRecipesAtEnd(List<SavedRecipeInfo> imported) {
        if (imported == null || imported.isEmpty()) {
            return List.of();
        }
        Set<String> seenIds = new LinkedHashSet<>();
        for (SavedRecipeInfo existing : savedRecipes) {
            if (!existing.id().isBlank()) {
                seenIds.add(existing.id());
            }
        }
        List<SavedRecipeInfo> added = new ArrayList<>();
        for (SavedRecipeInfo recipe : imported) {
            if (savedRecipes.size() >= MAX_SAVED_RECIPES) {
                break;
            }
            if (recipe == null || recipe.id().isBlank() || recipe.steps().isEmpty()) {
                continue;
            }
            if (!seenIds.add(recipe.id())) {
                continue;
            }
            savedRecipes.add(recipe);
            added.add(recipe);
        }
        if (!added.isEmpty()) {
            writeProperty(SAVED_RECIPES_KEY, encodeSavedRecipes(savedRecipes));
        }
        return List.copyOf(added);
    }

    public synchronized void addSavedRecipe(SavedRecipeInfo recipe) {
        if (recipe == null || recipe.steps().isEmpty()) {
            return;
        }
        savedRecipes.add(0, recipe);
        while (savedRecipes.size() > MAX_SAVED_RECIPES) {
            savedRecipes.remove(savedRecipes.size() - 1);
        }
        writeProperty(SAVED_RECIPES_KEY, encodeSavedRecipes(savedRecipes));
    }

    public synchronized void removeSavedRecipe(String recipeId) {
        if (recipeId == null || recipeId.isBlank()) {
            return;
        }
        if (savedRecipes.removeIf(r -> r.id().equals(recipeId))) {
            writeProperty(SAVED_RECIPES_KEY, encodeSavedRecipes(savedRecipes));
        }
    }

    public synchronized String getLeftActivity() {
        return leftActivity == null ? "operations" : leftActivity;
    }

    public synchronized void setLeftActivity(String leftActivity) {
        this.leftActivity = leftActivity == null ? "operations" : leftActivity;
        writeProperty(LEFT_ACTIVITY_KEY, this.leftActivity);
    }

    public synchronized boolean isSidebarOpen() {
        return sidebarOpen;
    }

    public synchronized void setSidebarOpen(boolean sidebarOpen) {
        this.sidebarOpen = sidebarOpen;
        writeProperty(SIDEBAR_OPEN_KEY, sidebarOpen);
    }

    public synchronized boolean isRecipePanelOpen() {
        return recipePanelOpen;
    }

    public synchronized void setRecipePanelOpen(boolean recipePanelOpen) {
        this.recipePanelOpen = recipePanelOpen;
        writeProperty(RECIPE_OPEN_KEY, recipePanelOpen);
    }

    private static String encodeStringList(List<String> items) {
        if (items == null || items.isEmpty()) {
            return "";
        }
        String json = JsonCodec.stringify(items);
        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static List<String> decodeStringList(String b64) {
        if (b64 == null || b64.isBlank()) {
            return new ArrayList<>();
        }
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(b64.trim());
            List<Object> raw =
                    JsonCodec.asList(JsonCodec.parse(new String(bytes, StandardCharsets.UTF_8)));
            List<String> out = new ArrayList<>();
            for (Object item : raw) {
                if (item instanceof String s && !s.isBlank()) {
                    out.add(s);
                }
            }
            return out;
        } catch (Exception ex) {
            return new ArrayList<>();
        }
    }

    private static String encodeSavedRecipes(List<SavedRecipeInfo> recipes) {
        if (recipes == null || recipes.isEmpty()) {
            return "";
        }
        List<Map<String, Object>> list = new ArrayList<>(recipes.size());
        for (SavedRecipeInfo r : recipes) {
            list.add(r.toMap());
        }
        String json = JsonCodec.stringify(list);
        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static List<SavedRecipeInfo> decodeSavedRecipes(String b64) {
        if (b64 == null || b64.isBlank()) {
            return new ArrayList<>();
        }
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(b64.trim());
            List<Object> raw =
                    JsonCodec.asList(JsonCodec.parse(new String(bytes, StandardCharsets.UTF_8)));
            List<SavedRecipeInfo> out = new ArrayList<>();
            for (Object item : raw) {
                Map<String, Object> map = JsonCodec.asMap(item);
                if (!map.isEmpty()) {
                    SavedRecipeInfo parsed = SavedRecipeInfo.fromMap(map);
                    if (!parsed.steps().isEmpty()) {
                        out.add(parsed);
                    }
                }
            }
            return out;
        } catch (Exception ex) {
            return new ArrayList<>();
        }
    }

    private void writeProperty(String key, Object value) {
        FileConfiguration cfg = getConfig();
        if (cfg != null) {
            cfg.setProperty(key, value);
        }
    }

    private static int clampFontSize(int raw) {
        return Math.max(
                DecodeBoxUiPreferences.MIN_FONT_SIZE,
                Math.min(DecodeBoxUiPreferences.MAX_FONT_SIZE, raw));
    }

    private static int clampDecodeDepth(int raw) {
        return Math.max(
                DecodeBoxUiPreferences.MIN_DECODE_DEPTH,
                Math.min(DecodeBoxUiPreferences.MAX_DECODE_DEPTH, raw));
    }
}
