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
package org.owasp.decodebox.zap;

import java.text.MessageFormat;
import java.util.ResourceBundle;
import org.parosproxy.paros.Constant;

/**
 * Resolves localized strings via ZAP's {@link Constant#messages} when running inside ZAP, falling
 * back to the add-on's own {@link ResourceBundle} only when {@code Constant.messages} is null (such
 * as standalone Swing unit tests).
 */
public final class DecodeBoxMessages {

    private static final String BUNDLE_NAME = "org.owasp.decodebox.zap.resources.Messages";
    private static volatile ResourceBundle fallbackBundle;

    private DecodeBoxMessages() {}

    public static String get(String key) {
        if (Constant.messages != null) {
            return Constant.messages.getString(key);
        }
        return getFallbackBundle().getString(key);
    }

    public static String get(String key, Object... args) {
        if (Constant.messages != null) {
            return Constant.messages.getString(key, args);
        }
        return MessageFormat.format(getFallbackBundle().getString(key), args);
    }

    private static ResourceBundle getFallbackBundle() {
        ResourceBundle bundle = fallbackBundle;
        if (bundle == null) {
            bundle = ResourceBundle.getBundle(BUNDLE_NAME);
            fallbackBundle = bundle;
        }
        return bundle;
    }
}
