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

/** Terminus state of an {@code autoDecode} layer chain. */
public record TerminusInfo(
        String reason,
        String note,
        boolean complete,
        String identificationSummary,
        boolean oneWay,
        List<HashMatchInfo> hashMatches) {

    public static TerminusInfo fromMap(Map<String, Object> map) {
        if (map == null || map.isEmpty()) {
            return null;
        }
        Map<String, Object> idMap = JsonCodec.asMap(map.get("identification"));
        String summary = idMap.isEmpty() ? null : JsonCodec.asString(idMap, "summary");
        boolean oneWay = !idMap.isEmpty() && JsonCodec.asBoolean(idMap, "oneWay", false);
        List<HashMatchInfo> matches =
                idMap.isEmpty()
                        ? List.of()
                        : List.copyOf(HashMatchInfo.listFromRaw(idMap.get("matches")));
        return new TerminusInfo(
                JsonCodec.asString(map, "reason", ""),
                JsonCodec.asString(map, "note", ""),
                JsonCodec.asBoolean(map, "complete", true),
                summary,
                oneWay,
                matches);
    }
}
