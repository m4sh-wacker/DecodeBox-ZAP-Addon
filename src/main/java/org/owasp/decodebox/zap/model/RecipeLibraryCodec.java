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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.owasp.decodebox.zap.DecodeBoxMessages;

/**
 * Versioned JSON serializer, validator, and catalogue normalizer for Saved Recipes matching
 * upstream OWASP DecodeBox's {@code decodebox-recipes.json} v1 schema.
 */
public final class RecipeLibraryCodec {

    public static final int EXPORT_FORMAT_VERSION = 1;
    public static final int MAX_IMPORT_FILE_BYTES = 1_000_000;
    public static final int MAX_IMPORT_ENTRIES = 1000;
    public static final String DEFAULT_EXPORT_FILENAME = "decodebox-recipes.json";

    private static final Set<String> SUPPORTED_ARG_TYPES =
            Set.of("string", "number", "boolean", "option", "toggleString", "textarea");

    private RecipeLibraryCodec() {}

    /** Outcome of validating and parsing an imported v1 recipe library payload. */
    public record ImportResult(
            List<SavedRecipeInfo> importedRecipes,
            int importedCount,
            int skippedCount,
            String errorMessage,
            String displayMessage) {
        public ImportResult(
                List<SavedRecipeInfo> importedRecipes,
                int importedCount,
                int skippedCount,
                String errorMessage) {
            this(importedRecipes, importedCount, skippedCount, errorMessage, errorMessage);
        }

        public ImportResult {
            importedRecipes = importedRecipes == null ? List.of() : List.copyOf(importedRecipes);
        }

        public static ImportResult success(
                List<SavedRecipeInfo> importedRecipes, int importedCount, int skippedCount) {
            return new ImportResult(importedRecipes, importedCount, skippedCount, null);
        }

        public static ImportResult error(String errorMessage) {
            return new ImportResult(List.of(), 0, 0, errorMessage);
        }

        public boolean hasError() {
            return errorMessage != null && !errorMessage.isBlank();
        }
    }

    /** Exports saved recipes to upstream DecodeBox v1 JSON format with 2-space indentation. */
    public static String exportToJson(List<SavedRecipeInfo> recipes) {
        List<SavedRecipeInfo> safe = recipes == null ? List.of() : recipes;
        List<Map<String, Object>> encoded = new ArrayList<>(safe.size());
        for (SavedRecipeInfo recipe : safe) {
            if (recipe != null) {
                encoded.add(recipe.toMap());
            }
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("version", EXPORT_FORMAT_VERSION);
        payload.put("recipes", encoded);
        return JsonCodec.stringifyPretty(payload);
    }

    /** Writes exported recipes as UTF-8 JSON to {@code targetPath}. */
    public static void exportToFile(Path targetPath, List<SavedRecipeInfo> recipes)
            throws IOException {
        if (targetPath == null) {
            throw new IOException("Export path must not be null.");
        }
        Path parent = targetPath.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(targetPath, exportToJson(recipes), StandardCharsets.UTF_8);
    }

    /**
     * Reads and validates a recipe export file from disk, enforcing the 1 MB file limit before
     * parsing JSON.
     */
    public static ImportResult importFromFile(
            Path sourcePath,
            OperationCatalogue catalogue,
            List<SavedRecipeInfo> existingRecipes,
            int maxSaved) {
        if (sourcePath == null || !Files.isRegularFile(sourcePath)) {
            return ImportResult.error(DecodeBoxMessages.get("decodebox.library.import.missing"));
        }
        try {
            long size = Files.size(sourcePath);
            if (size > MAX_IMPORT_FILE_BYTES) {
                return new ImportResult(
                        List.of(),
                        0,
                        0,
                        DecodeBoxMessages.get("decodebox.library.import.tooLarge"),
                        DecodeBoxMessages.get("decodebox.library.import.fileTooLarge"));
            }
            String rawJson = Files.readString(sourcePath, StandardCharsets.UTF_8);
            return parseImportJson(rawJson, catalogue, existingRecipes, maxSaved);
        } catch (IOException ex) {
            return ImportResult.error(
                    DecodeBoxMessages.get("decodebox.library.import.readFailed", ex.getMessage()));
        }
    }

    /**
     * Parses and validates a raw JSON string against the v1 recipe format and active operation
     * catalogue, skipping invalid entries, unknown operations, duplicate IDs, and entries beyond
     * {@code maxSaved}.
     */
    public static ImportResult parseImportJson(
            String rawJson,
            OperationCatalogue catalogue,
            List<SavedRecipeInfo> existingRecipes,
            int maxSaved) {
        if (rawJson == null || rawJson.isBlank()) {
            return ImportResult.error(
                    DecodeBoxMessages.get("decodebox.library.import.invalidJson"));
        }
        final Object parsed;
        try {
            parsed = JsonCodec.parse(rawJson);
        } catch (IllegalArgumentException ex) {
            return ImportResult.error(
                    DecodeBoxMessages.get("decodebox.library.import.invalidJson"));
        }

        if (!(parsed instanceof Map<?, ?> obj)) {
            return ImportResult.error(
                    DecodeBoxMessages.get("decodebox.library.import.expectedVersioned"));
        }

        Object rawVersion = obj.get("version");
        if (!(rawVersion instanceof Number numVersion)
                || rawVersion instanceof Boolean
                || !Double.isFinite(numVersion.doubleValue())
                || numVersion.doubleValue() != EXPORT_FORMAT_VERSION) {
            return ImportResult.error(
                    DecodeBoxMessages.get("decodebox.library.import.unsupportedVersion"));
        }

        Object rawRecipes = obj.get("recipes");
        if (!(rawRecipes instanceof List<?> list)) {
            return ImportResult.error(
                    DecodeBoxMessages.get("decodebox.library.import.expectedList"));
        }

        if (list.size() > MAX_IMPORT_ENTRIES) {
            return ImportResult.error(DecodeBoxMessages.get("decodebox.library.import.tooMany"));
        }

        if (catalogue == null || catalogue.size() == 0) {
            return ImportResult.error(
                    DecodeBoxMessages.get("decodebox.library.import.catalogueNotLoaded"));
        }

        Set<String> seenIds = new LinkedHashSet<>();
        int totalSaved = 0;
        if (existingRecipes != null) {
            for (SavedRecipeInfo existing : existingRecipes) {
                if (existing != null) {
                    totalSaved++;
                    if (!existing.id().isBlank()) {
                        seenIds.add(existing.id());
                    }
                }
            }
        }

        int effectiveMax = Math.max(0, maxSaved);
        List<SavedRecipeInfo> imported = new ArrayList<>();
        int skipped = 0;

        for (Object entry : list) {
            SavedRecipeInfo recipe = parseRecipe(entry, catalogue);
            if (recipe == null) {
                skipped++;
                continue;
            }
            if (seenIds.contains(recipe.id())) {
                skipped++;
                continue;
            }
            if (totalSaved >= effectiveMax) {
                skipped++;
                continue;
            }
            seenIds.add(recipe.id());
            totalSaved++;
            imported.add(recipe);
        }

        return ImportResult.success(imported, imported.size(), skipped);
    }

    private static SavedRecipeInfo parseRecipe(Object value, OperationCatalogue catalogue) {
        if (!(value instanceof Map<?, ?> map)) {
            return null;
        }
        Object rawId = map.get("id");
        Object rawName = map.get("name");
        if (!(rawId instanceof String id) || id.isBlank() || !(rawName instanceof String name)) {
            return null;
        }
        if (name.isBlank()) {
            return null;
        }
        if (!(map.get("steps") instanceof List<?> rawSteps) || rawSteps.isEmpty()) {
            return null;
        }

        List<RecipeStepInfo> steps = new ArrayList<>(rawSteps.size());
        for (Object rawStep : rawSteps) {
            RecipeStepInfo step = parseStep(rawStep, catalogue);
            if (step == null) {
                return null;
            }
            steps.add(step);
        }

        long savedAt = 0L;
        Object rawSavedAt = map.get("savedAt");
        if (rawSavedAt instanceof Number n && Double.isFinite(n.doubleValue())) {
            savedAt = (long) n.doubleValue();
        }
        return new SavedRecipeInfo(id, name.trim(), steps, savedAt);
    }

    private static RecipeStepInfo parseStep(Object value, OperationCatalogue catalogue) {
        if (!(value instanceof Map<?, ?> map)) {
            return null;
        }
        Object rawOpId = map.get("opId");
        Object rawArgsObj = map.get("args");
        if (!(rawOpId instanceof String opId)
                || opId.isBlank()
                || !(rawArgsObj instanceof List<?> rawArgs)) {
            return null;
        }

        OperationInfo op = catalogue.findById(opId).orElse(null);
        if (op == null) {
            return null;
        }

        Map<String, ImportedArg> byName = new LinkedHashMap<>();
        for (Object rawArg : rawArgs) {
            ImportedArg importedArg = validateImportedArg(rawArg);
            if (importedArg == null) {
                return null;
            }
            byName.put(importedArg.name, importedArg);
        }

        List<OperationArgInfo> normalizedArgs = new ArrayList<>(op.getArgs().size());
        for (OperationArgInfo def : op.getArgs()) {
            ImportedArg found = byName.get(def.getName());
            Object normalizedValue =
                    found != null ? normalizeArgValue(def, found.value) : def.getValue();
            String normalizedToggle = def.getToggleValue();
            if (found != null && found.toggleValue != null) {
                if (def.getToggleValues().isEmpty()
                        || def.getToggleValues().contains(found.toggleValue)) {
                    normalizedToggle = found.toggleValue;
                }
            }
            normalizedArgs.add(def.withToggle(normalizedToggle, normalizedValue));
        }

        String uid = map.get("uid") instanceof String u && !u.isBlank() ? u : opId + "-restored";
        boolean disabled = Boolean.TRUE.equals(map.get("disabled"));
        return new RecipeStepInfo(uid, opId, normalizedArgs, disabled);
    }

    private static ImportedArg validateImportedArg(Object value) {
        if (!(value instanceof Map<?, ?> map)) {
            return null;
        }
        Object rawName = map.get("name");
        Object rawType = map.get("type");
        if (!(rawName instanceof String name)
                || name.isBlank()
                || !(rawType instanceof String typeName)
                || !SUPPORTED_ARG_TYPES.contains(typeName)) {
            return null;
        }

        Object rawOptions = map.get("options");
        if (rawOptions != null) {
            if (!(rawOptions instanceof List<?> optsList) || !allStrings(optsList)) {
                return null;
            }
        }

        Object rawLabels = map.get("optionLabels");
        if (rawLabels != null) {
            if (!(rawLabels instanceof Map<?, ?> labelsMap) || !allStringValues(labelsMap)) {
                return null;
            }
        }

        Object rawToggleValues = map.get("toggleValues");
        if (rawToggleValues != null) {
            if (!(rawToggleValues instanceof List<?> tvList) || !allStrings(tvList)) {
                return null;
            }
        }

        String toggleValue = map.get("toggleValue") instanceof String tv ? tv : null;
        return new ImportedArg(name, map.get("value"), toggleValue);
    }

    private static Object normalizeArgValue(OperationArgInfo def, Object rawValue) {
        ArgType type = def.getType();
        Object fallback = def.getValue();
        return switch (type) {
            case STRING, TEXTAREA, TOGGLE_STRING -> rawValue instanceof String s ? s : fallback;
            case OPTION -> {
                if (!(rawValue instanceof String s)) {
                    yield fallback;
                }
                if (!def.getOptions().isEmpty() && !def.getOptions().contains(s)) {
                    yield fallback;
                }
                yield s;
            }
            case NUMBER -> {
                if (!(rawValue instanceof Number num) || !Double.isFinite(num.doubleValue())) {
                    yield fallback;
                }
                double v = num.doubleValue();
                if (def.getMin() != null && v < def.getMin()) {
                    yield fallback;
                }
                if (def.getMax() != null && v > def.getMax()) {
                    yield fallback;
                }
                yield rawValue;
            }
            case BOOLEAN -> rawValue instanceof Boolean b ? b : fallback;
        };
    }

    private static boolean allStrings(List<?> list) {
        for (Object item : list) {
            if (!(item instanceof String)) {
                return false;
            }
        }
        return true;
    }

    private static boolean allStringValues(Map<?, ?> map) {
        for (Object value : map.values()) {
            if (!(value instanceof String)) {
                return false;
            }
        }
        return true;
    }

    private record ImportedArg(String name, Object value, String toggleValue) {}
}
