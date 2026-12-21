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

/** Tree node inside {@link AnalysisInfo} returned by {@code DecodeBox.analyse()/inspect()}. */
public record AnalysisNodeInfo(
        String id,
        String format,
        double confidence,
        int depth,
        String path,
        int byteLength,
        DecodedPayload payload,
        String preview,
        List<RecipeStepInfo> steps,
        List<AnalysisNodeInfo> children,
        Integer originOffset) {

    public static AnalysisNodeInfo fromMap(Map<String, Object> map) {
        if (map == null || map.isEmpty()) {
            return null;
        }
        DecodedPayload payload =
                PayloadCodec.fromSdkByteString(JsonCodec.asString(map, "output", ""));
        List<AnalysisNodeInfo> children = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("children"))) {
            AnalysisNodeInfo child = fromMap(JsonCodec.asMap(item));
            if (child != null) {
                children.add(child);
            }
        }
        Map<String, Object> origin = JsonCodec.asMap(map.get("origin"));
        Integer offset = origin.isEmpty() ? null : JsonCodec.asInt(origin, "offset", 0);
        return new AnalysisNodeInfo(
                JsonCodec.asString(map, "id", ""),
                JsonCodec.asString(map, "format", ""),
                JsonCodec.asDouble(map, "confidence", 0.0),
                JsonCodec.asInt(map, "depth", 0),
                JsonCodec.asString(map, "path", ""),
                JsonCodec.asInt(map, "byteLength", payload.getByteLength()),
                payload,
                JsonCodec.asString(map, "preview", ""),
                List.copyOf(RecipeStepInfo.listFromRaw(map.get("steps"))),
                List.copyOf(children),
                offset);
    }

    public List<AnalysisNodeInfo> flatten() {
        List<AnalysisNodeInfo> all = new ArrayList<>();
        collect(this, all);
        return all;
    }

    private static void collect(AnalysisNodeInfo node, List<AnalysisNodeInfo> out) {
        out.add(node);
        for (AnalysisNodeInfo child : node.children) {
            collect(child, out);
        }
    }
}
