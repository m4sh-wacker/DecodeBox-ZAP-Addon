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

/** Defanged indicator extracted during {@code DecodeBox.inspect()} analysis. */
public record AnalysisIndicator(
        String kind, String value, String defanged, int depth, String path) {

    public static AnalysisIndicator fromMap(Map<String, Object> map) {
        return new AnalysisIndicator(
                JsonCodec.asString(map, "kind", ""),
                JsonCodec.asString(map, "value", ""),
                JsonCodec.asString(map, "defanged", JsonCodec.asString(map, "value", "")),
                JsonCodec.asInt(map, "depth", 0),
                JsonCodec.asString(map, "path", ""));
    }

    public static List<AnalysisIndicator> listFromRaw(Object raw) {
        List<AnalysisIndicator> list = new ArrayList<>();
        for (Object item : JsonCodec.asList(raw)) {
            list.add(fromMap(JsonCodec.asMap(item)));
        }
        return List.copyOf(list);
    }
}
