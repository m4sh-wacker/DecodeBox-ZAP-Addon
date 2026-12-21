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
import java.util.List;
import java.util.Map;

/** Hash match metadata inside {@link TerminusInfo} and {@link HashIdentificationInfo}. */
public record HashMatchInfo(
        String name,
        double confidence,
        String reason,
        String context,
        boolean saltPresent,
        String saltValue,
        String saltNote) {

    public HashMatchInfo(String name, double confidence, String reason, String context) {
        this(name, confidence, reason, context, false, null, null);
    }

    public boolean hasSaltInfo() {
        return saltNote != null && !saltNote.isBlank();
    }

    public static HashMatchInfo fromMap(Map<String, Object> map) {
        Map<String, Object> saltMap = JsonCodec.asMap(map.get("salt"));
        boolean hasSalt = !saltMap.isEmpty();
        return new HashMatchInfo(
                JsonCodec.asString(map, "name", ""),
                JsonCodec.asDouble(map, "confidence", 0.0),
                JsonCodec.asString(map, "reason", ""),
                JsonCodec.asString(map, "context"),
                hasSalt && JsonCodec.asBoolean(saltMap, "present", false),
                hasSalt ? JsonCodec.asString(saltMap, "value") : null,
                hasSalt ? JsonCodec.asString(saltMap, "note") : null);
    }

    public static List<HashMatchInfo> listFromRaw(Object raw) {
        List<HashMatchInfo> matches = new ArrayList<>();
        for (Object item : JsonCodec.asList(raw)) {
            matches.add(fromMap(JsonCodec.asMap(item)));
        }
        return matches;
    }
}
