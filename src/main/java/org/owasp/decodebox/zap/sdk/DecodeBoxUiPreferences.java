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

import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;

/** Persistent workbench appearance, editor, and behavior preferences stored via DecodeBoxParam. */
public record DecodeBoxUiPreferences(
        DecodeBoxThemeMode themeMode,
        boolean autoBakeEnabled,
        boolean liveDetectionEnabled,
        int editorFontSize,
        boolean showLineNumbers,
        boolean inputWordWrap,
        boolean outputWordWrap,
        int defaultDecodeDepth) {

    public static final int DEFAULT_FONT_SIZE = 13;
    public static final int MIN_FONT_SIZE = 10;
    public static final int MAX_FONT_SIZE = 22;
    public static final int DEFAULT_DECODE_DEPTH = 64;
    public static final int MIN_DECODE_DEPTH = 8;
    public static final int MAX_DECODE_DEPTH = 64;

    public DecodeBoxUiPreferences {
        themeMode = themeMode == null ? DecodeBoxThemeMode.FOLLOW_ZAP : themeMode;
        editorFontSize = Math.max(MIN_FONT_SIZE, Math.min(MAX_FONT_SIZE, editorFontSize));
        defaultDecodeDepth =
                Math.max(MIN_DECODE_DEPTH, Math.min(MAX_DECODE_DEPTH, defaultDecodeDepth));
    }

    public static DecodeBoxUiPreferences defaults() {
        return new DecodeBoxUiPreferences(
                DecodeBoxThemeMode.FOLLOW_ZAP,
                true,
                true,
                DEFAULT_FONT_SIZE,
                true,
                false,
                true,
                DEFAULT_DECODE_DEPTH);
    }

    public DecodeBoxUiPreferences withThemeMode(DecodeBoxThemeMode nextThemeMode) {
        return new DecodeBoxUiPreferences(
                nextThemeMode,
                autoBakeEnabled,
                liveDetectionEnabled,
                editorFontSize,
                showLineNumbers,
                inputWordWrap,
                outputWordWrap,
                defaultDecodeDepth);
    }

    public DecodeBoxUiPreferences withAutoBakeEnabled(boolean enabled) {
        return new DecodeBoxUiPreferences(
                themeMode,
                enabled,
                liveDetectionEnabled,
                editorFontSize,
                showLineNumbers,
                inputWordWrap,
                outputWordWrap,
                defaultDecodeDepth);
    }

    public DecodeBoxUiPreferences withInputWordWrap(boolean wrap) {
        return new DecodeBoxUiPreferences(
                themeMode,
                autoBakeEnabled,
                liveDetectionEnabled,
                editorFontSize,
                showLineNumbers,
                wrap,
                outputWordWrap,
                defaultDecodeDepth);
    }

    public DecodeBoxUiPreferences withOutputWordWrap(boolean wrap) {
        return new DecodeBoxUiPreferences(
                themeMode,
                autoBakeEnabled,
                liveDetectionEnabled,
                editorFontSize,
                showLineNumbers,
                inputWordWrap,
                wrap,
                defaultDecodeDepth);
    }
}
