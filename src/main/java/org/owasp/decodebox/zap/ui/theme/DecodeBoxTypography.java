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
package org.owasp.decodebox.zap.ui.theme;

import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import org.zaproxy.zap.utils.FontUtils;

/**
 * Typography resolver matching OWASP DecodeBox brand & editor stacks:
 *
 * <ul>
 *   <li>Brand/Headings: {@code Poppins -> Barlow -> Segoe UI -> SansSerif}
 *   <li>UI Copy: {@code Barlow -> Barlow Condensed -> Segoe UI -> SansSerif}
 *   <li>Data Editors: {@code JetBrains Mono -> Cascadia Mono -> Consolas -> Monospaced}
 * </ul>
 *
 * <p>Falls back cleanly to JVM Unicode-composite logical fonts whenever a physical typeface cannot
 * display characters in the active string (such as non-Latin scripts or emoji).
 */
public final class DecodeBoxTypography {

    private static final String[] BRAND_CANDIDATES = {
        "Poppins", "Barlow", "Segoe UI", Font.SANS_SERIF
    };
    private static final String[] UI_CANDIDATES = {
        "Barlow", "Segoe UI", "Barlow Condensed", Font.SANS_SERIF
    };
    private static final String[] MONO_CANDIDATES = {
        "JetBrains Mono", "Cascadia Mono", "Cascadia Code", "Consolas", Font.MONOSPACED
    };

    private static volatile String resolvedBrandFamily;
    private static volatile String resolvedUiFamily;
    private static volatile String resolvedMonoFamily;

    private DecodeBoxTypography() {}

    public static Font brandFont(int style, float size) {
        return FontUtils.getFont(brandFamily(), style, Math.round(size)).deriveFont(style, size);
    }

    public static Font uiFont(int style, float size) {
        return FontUtils.getFont(uiFamily(), style, Math.round(size)).deriveFont(style, size);
    }

    public static Font monoFont(int style, float size) {
        return FontUtils.getFont(monoFamily(), style, Math.round(size)).deriveFont(style, size);
    }

    /**
     * Returns the preferred monospace font if it can display all characters in {@code sample}, or
     * JVM's Unicode-composite {@link Font#MONOSPACED} when glyphs outside the primary face are
     * present (preventing tofu boxes on mixed Unicode payloads).
     */
    public static Font monoFontFor(String sample, int style, float size) {
        Font primary = monoFont(style, size);
        if (sample == null || sample.isEmpty() || primary.canDisplayUpTo(sample) == -1) {
            return primary;
        }
        return new Font(Font.MONOSPACED, style, Math.round(size)).deriveFont(style, size);
    }

    public static Font uiFontFor(String sample, int style, float size) {
        Font primary = uiFont(style, size);
        if (sample == null || sample.isEmpty() || primary.canDisplayUpTo(sample) == -1) {
            return primary;
        }
        return new Font(Font.SANS_SERIF, style, Math.round(size)).deriveFont(style, size);
    }

    public static String brandFamily() {
        String cached = resolvedBrandFamily;
        if (cached == null) {
            cached = pickFirstAvailable(BRAND_CANDIDATES, Font.SANS_SERIF);
            resolvedBrandFamily = cached;
        }
        return cached;
    }

    public static String uiFamily() {
        String cached = resolvedUiFamily;
        if (cached == null) {
            cached = pickFirstAvailable(UI_CANDIDATES, Font.SANS_SERIF);
            resolvedUiFamily = cached;
        }
        return cached;
    }

    public static String monoFamily() {
        String cached = resolvedMonoFamily;
        if (cached == null) {
            cached = pickFirstAvailable(MONO_CANDIDATES, Font.MONOSPACED);
            resolvedMonoFamily = cached;
        }
        return cached;
    }

    private static String pickFirstAvailable(String[] candidates, String fallback) {
        try {
            String[] names =
                    GraphicsEnvironment.getLocalGraphicsEnvironment()
                            .getAvailableFontFamilyNames(Locale.ROOT);
            Set<String> available = new HashSet<>();
            for (String n : names) {
                available.add(n.toLowerCase(Locale.ROOT));
            }
            for (String candidate : candidates) {
                if (available.contains(candidate.toLowerCase(Locale.ROOT))) {
                    return candidate;
                }
            }
        } catch (Throwable ignored) {
        }
        return fallback;
    }
}
