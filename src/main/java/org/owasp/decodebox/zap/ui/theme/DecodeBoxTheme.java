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

import java.awt.Color;
import java.awt.SystemColor;
import javax.swing.UIManager;
import org.zaproxy.zap.utils.DisplayUtils;

/**
 * Native Java port of the official OWASP DecodeBox {@code theme.css} color tokens.
 *
 * <p>Provides exact Dark and Light palettes plus opaque alpha-composited Swing surfaces so theme
 * switching affects only DecodeBox components without touching ZAP's global Look and Feel.
 */
public final class DecodeBoxTheme {

    public static final DecodeBoxTheme DARK =
            new DecodeBoxTheme(
                    true,
                    hex(0x121314), // --bg
                    hex(0x191a1b), // --surface
                    hex(0x191a1b), // --surface-2
                    hex(0x232527), // --surface-3 (elevated surface)
                    hex(0x151618), // line number gutter bg
                    hex(0x26282a), // --border
                    hex(0x34373a), // --border-strong
                    hex(0x34373a), // --indent-guide
                    hex(0x121314), // --tab-active-bg
                    hex(0x191a1b), // --tab-inactive-bg
                    hex(0xffffff), // --tab-active-fg
                    hex(0x969696), // --tab-inactive-fg
                    hex(0xc77dff), // --tab-active-line
                    hex(0xcccccc), // --text
                    hex(0xc5c5c5), // --text-muted
                    hex(0xa6a6a6), // --text-faint
                    hex(0x9d4edd), // --accent
                    hex(0xc77dff), // --accent-text
                    blend(0x9d4edd, 0.22, hex(0x191a1b)), // --accent-soft on surface
                    blend(0xc77dff, 0.45, hex(0x191a1b)), // --accent-line
                    blend(0x9d4edd, 0.12, hex(0x191a1b)), // --accent-wash on surface
                    hex(0x4ec9b0), // --green
                    blend(0x4ec9b0, 0.12, hex(0x191a1b)), // success wash
                    hex(0xeab308), // --amber
                    blend(0xeab308, 0.10, hex(0x191a1b)), // --amber-wash on surface
                    hex(0xf14c4c), // --red
                    blend(0xf14c4c, 0.12, hex(0x191a1b)), // error wash
                    hex(0x9d4edd), // --status-bg
                    hex(0xffffff), // --status-fg
                    hex(0x202224), // --list-hover
                    blend(0x9d4edd, 0.28, hex(0x191a1b)), // --list-active
                    blend(0x9d4edd, 0.30, hex(0x121314)), // selection bg
                    hex(0xffffff)); // selection fg

    public static final DecodeBoxTheme LIGHT =
            new DecodeBoxTheme(
                    false,
                    hex(0xffffff), // --bg
                    hex(0xf3f3f3), // --surface
                    hex(0xececec), // --surface-2
                    hex(0xe4e6f1), // --surface-3
                    hex(0xf7f7f8), // gutter bg
                    hex(0xe0e0e0), // --border
                    hex(0xc8c8c8), // --border-strong
                    hex(0xd3d3d3), // --indent-guide
                    hex(0xffffff), // --tab-active-bg
                    hex(0xececec), // --tab-inactive-bg
                    hex(0x1f1f1f), // --tab-active-fg
                    hex(0x6b6b6b), // --tab-inactive-fg
                    hex(0x5a189a), // --tab-active-line
                    hex(0x1f1f1f), // --text
                    hex(0x3b3b3b), // --text-muted
                    hex(0x5c5c5c), // --text-faint
                    hex(0x5a189a), // --accent
                    hex(0x521485), // --accent-text
                    blend(0x5a189a, 0.12, hex(0xf3f3f3)), // --accent-soft on surface
                    blend(0x5a189a, 0.42, hex(0xf3f3f3)), // --accent-line
                    blend(0x5a189a, 0.06, hex(0xf3f3f3)), // --accent-wash on surface
                    hex(0x1a7f37), // --green
                    blend(0x1a7f37, 0.08, hex(0xf3f3f3)), // success wash
                    hex(0x854d0e), // --amber
                    blend(0x854d0e, 0.08, hex(0xf3f3f3)), // --amber-wash
                    hex(0xc81e1e), // --red
                    blend(0xc81e1e, 0.08, hex(0xf3f3f3)), // error wash
                    hex(0x5a189a), // --status-bg
                    hex(0xffffff), // --status-fg
                    hex(0xe8e8e8), // --list-hover
                    blend(0x5a189a, 0.14, hex(0xf3f3f3)), // --list-active
                    blend(0x5a189a, 0.18, hex(0xffffff)), // selection bg
                    hex(0x1f1f1f)); // selection fg

    private final boolean followsZap;
    private final Color editorText;
    private final Color primaryBg;
    private final Color primaryFg;
    private final Color listForeground;
    private final boolean dark;
    private final Color bg;
    private final Color surface;
    private final Color secondarySurface;
    private final Color elevatedSurface;
    private final Color gutterBg;
    private final Color border;
    private final Color borderStrong;
    private final Color indentGuide;
    private final Color tabActiveBg;
    private final Color tabInactiveBg;
    private final Color tabActiveFg;
    private final Color tabInactiveFg;
    private final Color tabActiveLine;
    private final Color text;
    private final Color mutedText;
    private final Color faintText;
    private final Color accent;
    private final Color accentText;
    private final Color accentSoft;
    private final Color accentLine;
    private final Color accentWash;
    private final Color success;
    private final Color successWash;
    private final Color warning;
    private final Color warningWash;
    private final Color error;
    private final Color errorWash;
    private final Color statusBg;
    private final Color statusFg;
    private final Color listHover;
    private final Color listActive;
    private final Color selectionBg;
    private final Color selectionFg;

    private DecodeBoxTheme(
            boolean dark,
            Color bg,
            Color surface,
            Color secondarySurface,
            Color elevatedSurface,
            Color gutterBg,
            Color border,
            Color borderStrong,
            Color indentGuide,
            Color tabActiveBg,
            Color tabInactiveBg,
            Color tabActiveFg,
            Color tabInactiveFg,
            Color tabActiveLine,
            Color text,
            Color mutedText,
            Color faintText,
            Color accent,
            Color accentText,
            Color accentSoft,
            Color accentLine,
            Color accentWash,
            Color success,
            Color successWash,
            Color warning,
            Color warningWash,
            Color error,
            Color errorWash,
            Color statusBg,
            Color statusFg,
            Color listHover,
            Color listActive,
            Color selectionBg,
            Color selectionFg) {
        followsZap = false;
        editorText = text;
        primaryBg = accent;
        primaryFg = statusFg;
        listForeground = text;
        this.dark = dark;
        this.bg = bg;
        this.surface = surface;
        this.secondarySurface = secondarySurface;
        this.elevatedSurface = elevatedSurface;
        this.gutterBg = gutterBg;
        this.border = border;
        this.borderStrong = borderStrong;
        this.indentGuide = indentGuide;
        this.tabActiveBg = tabActiveBg;
        this.tabInactiveBg = tabInactiveBg;
        this.tabActiveFg = tabActiveFg;
        this.tabInactiveFg = tabInactiveFg;
        this.tabActiveLine = tabActiveLine;
        this.text = text;
        this.mutedText = mutedText;
        this.faintText = faintText;
        this.accent = accent;
        this.accentText = accentText;
        this.accentSoft = accentSoft;
        this.accentLine = accentLine;
        this.accentWash = accentWash;
        this.success = success;
        this.successWash = successWash;
        this.warning = warning;
        this.warningWash = warningWash;
        this.error = error;
        this.errorWash = errorWash;
        this.statusBg = statusBg;
        this.statusFg = statusFg;
        this.listHover = listHover;
        this.listActive = listActive;
        this.selectionBg = selectionBg;
        this.selectionFg = selectionFg;
    }

    /**
     * Snapshot Swing defaults on the EDT. Do not retain UIResource instances across L&F changes.
     */
    private DecodeBoxTheme() {
        followsZap = true;
        surface = color(SystemColor.control, "Panel.background", "control");
        text =
                color(
                        SystemColor.controlText,
                        "Label.foreground",
                        "Panel.foreground",
                        "controlText");
        bg = color(surface, "TextArea.background", "TextField.background", "window");
        editorText = color(text, "TextArea.foreground", "TextField.foreground");
        dark = luminance(surface) < luminance(text);
        secondarySurface = color(surface, "Button.background", "ToolBar.background");
        elevatedSurface = color(blend(text.getRGB(), 0.09, surface), "Button.hoverBackground");
        gutterBg = color(surface, "TextArea.gutterBackground", "TableHeader.background");
        border =
                color(blend(text.getRGB(), 0.22, surface), "Separator.foreground", "controlShadow");
        borderStrong =
                color(border, "Component.borderColor", "Button.borderColor", "controlDkShadow");
        indentGuide = color(border, "Tree.hash");
        mutedText = readable(color(text, "Label.disabledForeground"), surface, text);
        faintText =
                readable(
                        color(blend(text.getRGB(), 0.74, surface), "Label.disabledForeground"),
                        surface,
                        text);

        listActive =
                color(
                        SystemColor.textHighlight,
                        "List.selectionBackground",
                        "Table.selectionBackground",
                        "textHighlight");
        listForeground =
                readable(
                        color(
                                SystemColor.textHighlightText,
                                "List.selectionForeground",
                                "Table.selectionForeground",
                                "textHighlightText"),
                        listActive,
                        text);
        selectionBg =
                color(listActive, "TextArea.selectionBackground", "TextField.selectionBackground");
        selectionFg =
                readable(
                        color(
                                listForeground,
                                "TextArea.selectionForeground",
                                "TextField.selectionForeground"),
                        selectionBg,
                        editorText);
        listHover = color(blend(listActive.getRGB(), 0.15, surface), "List.hoverBackground");

        accent =
                color(
                        listActive,
                        "Component.accentColor",
                        "TabbedPane.underlineColor",
                        "Button.default.background",
                        "Component.focusColor");
        accentText =
                readable(
                        color(accent, "Component.linkColor", "Hyperlink.foreground"),
                        surface,
                        text);
        accentSoft = blend(accent.getRGB(), 0.15, surface);
        accentLine = color(accent, "Component.focusColor", "Focus.color");
        accentWash = blend(accent.getRGB(), 0.08, surface);
        primaryBg = color(accent, "Button.default.background");
        primaryFg = readable(color(listForeground, "Button.default.foreground"), primaryBg, text);
        tabActiveBg = color(bg, "TabbedPane.selectedBackground", "TabbedPane.selected");
        tabInactiveBg = color(surface, "TabbedPane.background");
        tabActiveFg = readable(color(text, "TabbedPane.selectedForeground"), tabActiveBg, text);
        tabInactiveFg = color(text, "TabbedPane.foreground");
        tabActiveLine = color(accent, "TabbedPane.underlineColor");
        statusBg = color(surface, "StatusBar.background", "ToolBar.background");
        statusFg =
                readable(color(text, "StatusBar.foreground", "ToolBar.foreground"), statusBg, text);

        // Some look and feels provide icon colors only. Keep the hue but ensure readable text.
        success =
                semanticColor(
                        dark ? hex(0x65ca92) : hex(0x21753a), "Actions.Green", "Objects.Green");
        warning =
                semanticColor(
                        dark ? hex(0xffc454) : hex(0x854d0e),
                        "Actions.Yellow",
                        "Component.warning.focusedBorderColor");
        error =
                semanticColor(
                        dark ? hex(0xff8080) : hex(0xb3261e),
                        "Actions.Red",
                        "Component.error.focusedBorderColor");
        successWash = blend(success.getRGB(), 0.10, surface);
        warningWash = blend(warning.getRGB(), 0.10, surface);
        errorWash = blend(error.getRGB(), 0.10, surface);
    }

    private static Color color(Color fallback, String... keys) {
        for (String key : keys) {
            Color c = UIManager.getColor(key);
            if (c != null && c.getAlpha() != 0) {
                return c.getAlpha() == 255
                        ? new Color(c.getRGB())
                        : blend(c.getRGB(), c.getAlpha() / 255.0, fallback);
            }
        }
        return fallback;
    }

    private Color semanticColor(Color fallback, String... keys) {
        Color base = color(fallback, keys);
        for (int i = 0; i < 10; i++) {
            Color candidate = blend(text.getRGB(), i / 10.0, base);
            if (contrast(candidate, blend(candidate.getRGB(), 0.10, surface)) >= 4.5) {
                return candidate;
            }
        }
        return text;
    }

    private static Color readable(Color fg, Color bg, Color alternative) {
        if (contrast(fg, bg) >= 4.5) return fg;
        if (contrast(alternative, bg) >= 4.5) return alternative;
        return contrast(Color.BLACK, bg) > contrast(Color.WHITE, bg) ? Color.BLACK : Color.WHITE;
    }

    private static double contrast(Color first, Color second) {
        double a = luminance(first), b = luminance(second);
        return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    }

    private static double luminance(Color c) {
        return 0.2126 * linear(c.getRed())
                + 0.7152 * linear(c.getGreen())
                + 0.0722 * linear(c.getBlue());
    }

    private static double linear(int channel) {
        double v = channel / 255.0;
        return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    }

    public boolean followsZap() {
        return followsZap;
    }

    public Color editorText() {
        return editorText;
    }

    public Color listForeground() {
        return listForeground;
    }

    public Color primaryBg() {
        return primaryBg;
    }

    public Color primaryFg() {
        return primaryFg;
    }

    public Color onAccent() {
        return followsZap ? readable(primaryFg, accent, text) : statusFg;
    }

    public Color onError() {
        return followsZap ? readable(statusFg, error, text) : statusFg;
    }

    public static DecodeBoxTheme resolve(DecodeBoxThemeMode mode) {
        if (mode == DecodeBoxThemeMode.DARK) {
            return DARK;
        }
        if (mode == DecodeBoxThemeMode.LIGHT) {
            return LIGHT;
        }
        return new DecodeBoxTheme();
    }

    public static boolean isZapDark() {
        try {
            if (DisplayUtils.isDarkLookAndFeel()) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        Color bg = UIManager.getColor("Panel.background");
        if (bg == null) {
            return false;
        }
        double luminance =
                (0.299 * bg.getRed() + 0.587 * bg.getGreen() + 0.114 * bg.getBlue()) / 255.0;
        return luminance < 0.5;
    }

    public boolean isDark() {
        return dark;
    }

    public Color bg() {
        return bg;
    }

    public Color surface() {
        return surface;
    }

    public Color secondarySurface() {
        return secondarySurface;
    }

    public Color elevatedSurface() {
        return elevatedSurface;
    }

    public Color gutterBg() {
        return gutterBg;
    }

    public Color border() {
        return border;
    }

    public Color borderStrong() {
        return borderStrong;
    }

    public Color indentGuide() {
        return indentGuide;
    }

    public Color tabActiveBg() {
        return tabActiveBg;
    }

    public Color tabInactiveBg() {
        return tabInactiveBg;
    }

    public Color tabActiveFg() {
        return tabActiveFg;
    }

    public Color tabInactiveFg() {
        return tabInactiveFg;
    }

    public Color tabActiveLine() {
        return tabActiveLine;
    }

    public Color text() {
        return text;
    }

    public Color mutedText() {
        return mutedText;
    }

    public Color faintText() {
        return faintText;
    }

    public Color accent() {
        return accent;
    }

    public Color accentText() {
        return accentText;
    }

    public Color accentSoft() {
        return accentSoft;
    }

    public Color accentLine() {
        return accentLine;
    }

    public Color accentWash() {
        return accentWash;
    }

    public Color success() {
        return success;
    }

    public Color successWash() {
        return successWash;
    }

    public Color warning() {
        return warning;
    }

    public Color warningWash() {
        return warningWash;
    }

    public Color error() {
        return error;
    }

    public Color errorWash() {
        return errorWash;
    }

    public Color statusBg() {
        return statusBg;
    }

    public Color statusFg() {
        return statusFg;
    }

    public Color statusFgDim() {
        return dark ? statusFg : blend(0x5a189a, 0.14, statusFg);
    }

    public Color statusHoverBg() {
        return dark ? blend(0x000000, 0.22, statusBg) : blend(0xffffff, 0.18, statusBg);
    }

    public Color listHover() {
        return listHover;
    }

    public Color listActive() {
        return listActive;
    }

    public Color selectionBg() {
        return selectionBg;
    }

    public Color selectionFg() {
        return selectionFg;
    }

    public Color activityBg() {
        if (followsZap) return secondarySurface;
        return dark ? surface : hex(0xe8e8e8);
    }

    public Color activityFg() {
        if (followsZap) return text;
        return dark ? hex(0xffffff) : hex(0x1f1f1f);
    }

    public Color activityFgDim() {
        if (followsZap) return faintText;
        return dark ? hex(0x8c8c8c) : hex(0x616161);
    }

    public Color activityActiveLine() {
        return accentText;
    }

    public Color confidenceColor(double confidence) {
        if (confidence >= 0.75) {
            return success;
        }
        if (confidence >= 0.50) {
            return warning;
        }
        return faintText;
    }

    public Color severityColor(String severity) {
        if ("critical".equalsIgnoreCase(severity) || "high".equalsIgnoreCase(severity)) {
            return error;
        }
        if ("medium".equalsIgnoreCase(severity)) {
            return warning;
        }
        if ("low".equalsIgnoreCase(severity)) {
            return accentText;
        }
        return faintText;
    }

    private static Color hex(int rgb) {
        return new Color((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF);
    }

    private static Color blend(int fgRgb, double alpha, Color bg) {
        int fgR = (fgRgb >> 16) & 0xFF;
        int fgG = (fgRgb >> 8) & 0xFF;
        int fgB = fgRgb & 0xFF;
        int r = (int) Math.round(alpha * fgR + (1.0 - alpha) * bg.getRed());
        int g = (int) Math.round(alpha * fgG + (1.0 - alpha) * bg.getGreen());
        int b = (int) Math.round(alpha * fgB + (1.0 - alpha) * bg.getBlue());
        return new Color(clamp(r), clamp(g), clamp(b));
    }

    private static int clamp(int v) {
        return Math.max(0, Math.min(255, v));
    }
}
