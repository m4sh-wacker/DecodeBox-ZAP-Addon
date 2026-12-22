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

import java.util.Map;

/** Immutable representation of an SDK {@code FoundFlag} returned by {@code DecodeBox.hints()}. */
public record CtfFlagInfo(String text, int depth, String path, boolean known) {

    public static CtfFlagInfo fromMap(Map<String, Object> map) {
        return new CtfFlagInfo(
                JsonCodec.asString(map, "text", ""),
                JsonCodec.asInt(map, "depth", 0),
                JsonCodec.asString(map, "path", ""),
                JsonCodec.asBoolean(map, "known", false));
    }
}
