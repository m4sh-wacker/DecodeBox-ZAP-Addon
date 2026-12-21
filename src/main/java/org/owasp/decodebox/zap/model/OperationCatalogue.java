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

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Dynamic catalogue of operations loaded from {@code DecodeBox.listOperations()}.
 *
 * <p>Supports category grouping and case-insensitive ranked search across operation names, IDs,
 * aliases, categories, and descriptions without hardcoding operation counts or categories.
 */
public final class OperationCatalogue {

    private final List<OperationInfo> operations;
    private final Map<String, OperationInfo> byId;
    private final List<String> categories;

    public OperationCatalogue(List<OperationInfo> operations) {
        this.operations = Collections.unmodifiableList(new ArrayList<>(operations));
        Map<String, OperationInfo> index = new LinkedHashMap<>();
        List<String> orderedCategories = new ArrayList<>();
        for (OperationInfo op : operations) {
            index.put(op.getId(), op);
            if (!orderedCategories.contains(op.getCategory())) {
                orderedCategories.add(op.getCategory());
            }
        }
        this.byId = Collections.unmodifiableMap(index);
        this.categories = Collections.unmodifiableList(orderedCategories);
    }

    public List<OperationInfo> getOperations() {
        return operations;
    }

    public List<String> getCategories() {
        return categories;
    }

    public int size() {
        return operations.size();
    }

    public Optional<OperationInfo> findById(String id) {
        return Optional.ofNullable(byId.get(id));
    }

    /**
     * Groups matching operations by their real SDK category, preserving SDK category order. When
     * {@code query} is non-blank, matches are ranked by relevance across name, ID, aliases,
     * category, and description.
     */
    public Map<String, List<OperationInfo>> searchGrouped(String query) {
        String trimmed = query == null ? "" : query.trim();
        Map<String, List<OperationInfo>> grouped = new LinkedHashMap<>();

        if (trimmed.isEmpty()) {
            for (OperationInfo op : operations) {
                grouped.computeIfAbsent(op.getCategory(), k -> new ArrayList<>()).add(op);
            }
            return grouped;
        }

        String q = trimmed.toLowerCase(Locale.ROOT);
        List<RankedMatch> matches = new ArrayList<>();
        for (OperationInfo op : operations) {
            int rank = score(op, q);
            if (rank >= 0) {
                matches.add(new RankedMatch(op, rank));
            }
        }

        matches.sort(
                Comparator.comparingInt((RankedMatch m) -> m.rank)
                        .thenComparing(m -> m.op.getName(), String.CASE_INSENSITIVE_ORDER));

        for (RankedMatch match : matches) {
            grouped.computeIfAbsent(match.op.getCategory(), k -> new ArrayList<>()).add(match.op);
        }
        return grouped;
    }

    /** Matches an operation against a lowercased search query, returning -1 if not matched. */
    public static int score(OperationInfo op, String lowerQuery) {
        String name = op.getName().toLowerCase(Locale.ROOT);
        String id = op.getId().toLowerCase(Locale.ROOT);
        String category = op.getCategory().toLowerCase(Locale.ROOT);

        if (name.equals(lowerQuery) || id.equals(lowerQuery)) {
            return 0;
        }
        if (name.startsWith(lowerQuery) || id.startsWith(lowerQuery)) {
            return 1;
        }
        for (String alias : op.getAliases()) {
            if (alias.toLowerCase(Locale.ROOT).startsWith(lowerQuery)) {
                return 2;
            }
        }
        if (name.contains(lowerQuery) || id.contains(lowerQuery)) {
            return 3;
        }
        for (String alias : op.getAliases()) {
            if (alias.toLowerCase(Locale.ROOT).contains(lowerQuery)) {
                return 4;
            }
        }
        if (category.contains(lowerQuery)) {
            return 5;
        }
        if (op.getDescription().toLowerCase(Locale.ROOT).contains(lowerQuery)) {
            return 6;
        }
        return -1;
    }

    /** Returns the first matching alias when the name/ID alone did not match the query. */
    public static String matchingAlias(OperationInfo op, String query) {
        if (query == null || query.isBlank()) {
            return null;
        }
        String q = query.trim().toLowerCase(Locale.ROOT);
        if (op.getName().toLowerCase(Locale.ROOT).contains(q)
                || op.getId().toLowerCase(Locale.ROOT).contains(q)) {
            return null;
        }
        for (String alias : op.getAliases()) {
            if (alias.toLowerCase(Locale.ROOT).contains(q)) {
                return alias;
            }
        }
        return null;
    }

    private record RankedMatch(OperationInfo op, int rank) {}
}
