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

import java.util.List;
import java.util.Map;

/** Hash identification result returned by {@code DecodeBox.identify(input)}. */
public record HashIdentificationInfo(
        List<HashMatchInfo> matches, String summary, boolean oneWay, boolean terminal) {

    public static HashIdentificationInfo fromMap(Map<String, Object> map) {
        if (map == null || map.isEmpty()) {
            return null;
        }
        List<HashMatchInfo> matches = List.copyOf(HashMatchInfo.listFromRaw(map.get("matches")));
        if (matches.isEmpty()) {
            return null;
        }
        return new HashIdentificationInfo(
                matches,
                JsonCodec.asString(map, "summary", ""),
                JsonCodec.asBoolean(map, "oneWay", false),
                JsonCodec.asBoolean(map, "terminal", false));
    }
}
