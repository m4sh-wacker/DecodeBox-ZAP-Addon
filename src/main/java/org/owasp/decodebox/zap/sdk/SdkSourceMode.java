/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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

/** Selectable SDK source mode persisted in configuration. */
public enum SdkSourceMode {
    BUNDLED,
    HOSTED,
    SELF_HOSTED;

    public static SdkSourceMode fromConfigValue(String raw) {
        if (raw == null || raw.isBlank()) {
            return BUNDLED;
        }
        String normalized = raw.trim().toUpperCase(java.util.Locale.ROOT);
        for (SdkSourceMode mode : values()) {
            if (mode.name().equals(normalized)) {
                return mode;
            }
        }
        // Migrate any legacy EMBEDDED/LOCAL_FILE configuration directly to official Hosted SDK.
        return HOSTED;
    }
}
