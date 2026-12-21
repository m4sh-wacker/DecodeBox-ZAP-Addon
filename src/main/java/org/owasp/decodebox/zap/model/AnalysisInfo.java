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

/** Full layer-tree analysis report produced by {@code DecodeBox.inspect()} / {@code analyse()}. */
public record AnalysisInfo(
        AnalysisNodeInfo root,
        int nodes,
        int maxDepth,
        List<AnalysisIndicator> indicators,
        List<AnalysisFinding> findings,
        double durationMs,
        boolean truncated) {

    public static AnalysisInfo fromMap(Map<String, Object> map) {
        if (map == null || map.isEmpty()) {
            return null;
        }
        return new AnalysisInfo(
                AnalysisNodeInfo.fromMap(JsonCodec.asMap(map.get("root"))),
                JsonCodec.asInt(map, "nodes", 0),
                JsonCodec.asInt(map, "maxDepth", 0),
                AnalysisIndicator.listFromRaw(map.get("indicators")),
                AnalysisFinding.listFromRaw(map.get("findings")),
                JsonCodec.asDouble(map, "durationMs", 0.0),
                JsonCodec.asBoolean(map, "truncated", false));
    }
}
