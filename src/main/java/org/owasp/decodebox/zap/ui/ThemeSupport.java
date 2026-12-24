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

import java.awt.Color;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;

/** Convenience bridge delegating static theme lookups to {@link DecodeBoxTheme}. */
public final class ThemeSupport {

    private static volatile DecodeBoxThemeMode activeMode = DecodeBoxThemeMode.FOLLOW_ZAP;
    private static volatile DecodeBoxTheme followSnapshot;

    private ThemeSupport() {}

    public static void setActiveMode(DecodeBoxThemeMode mode) {
        activeMode = mode == null ? DecodeBoxThemeMode.FOLLOW_ZAP : mode;
        invalidate();
    }

    /**
     * Drops the cached "Follow ZAP" snapshot; call whenever ZAP's Look and Feel may have changed.
     */
    public static void invalidate() {
        followSnapshot = null;
    }

    public static DecodeBoxTheme activeTheme() {
        DecodeBoxThemeMode mode = activeMode;
        if (mode != DecodeBoxThemeMode.FOLLOW_ZAP) {
            return DecodeBoxTheme.resolve(mode);
        }
        DecodeBoxTheme snapshot = followSnapshot;
        if (snapshot == null) {
            snapshot = DecodeBoxTheme.resolve(mode);
            followSnapshot = snapshot;
        }
        return snapshot;
    }

    public static boolean isDark() {
        return activeTheme().isDark();
    }

    public static Color accentColor() {
        return activeTheme().accent();
    }

    public static Color successColor() {
        return activeTheme().success();
    }

    public static Color warningColor() {
        return activeTheme().warning();
    }

    public static Color errorColor() {
        return activeTheme().error();
    }

    public static Color mutedForeground() {
        return activeTheme().faintText();
    }

    public static Color borderColor() {
        return activeTheme().border();
    }

    public static Color subtleSurface() {
        return activeTheme().surface();
    }

    public static Color confidenceColor(double confidence) {
        return activeTheme().confidenceColor(confidence);
    }
}
