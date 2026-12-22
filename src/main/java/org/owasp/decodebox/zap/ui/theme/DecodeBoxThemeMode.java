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

import java.util.Locale;
import org.owasp.decodebox.zap.DecodeBoxMessages;

/** Persistent appearance mode selecting dark/light tokens independently of ZAP's global L&F. */
public enum DecodeBoxThemeMode {
    FOLLOW_ZAP("decodebox.settings.theme.follow"),
    DARK("decodebox.settings.theme.dark"),
    LIGHT("decodebox.settings.theme.light");

    private final String messageKey;

    DecodeBoxThemeMode(String messageKey) {
        this.messageKey = messageKey;
    }

    public String getLabel() {
        return DecodeBoxMessages.get(messageKey);
    }

    @Override
    public String toString() {
        return getLabel();
    }

    public static DecodeBoxThemeMode fromConfigValue(String raw) {
        if (raw == null || raw.isBlank()) {
            return FOLLOW_ZAP;
        }
        String norm = raw.trim().toUpperCase(Locale.ROOT);
        for (DecodeBoxThemeMode mode : values()) {
            if (mode.name().equals(norm)) {
                return mode;
            }
        }
        return FOLLOW_ZAP;
    }
}
