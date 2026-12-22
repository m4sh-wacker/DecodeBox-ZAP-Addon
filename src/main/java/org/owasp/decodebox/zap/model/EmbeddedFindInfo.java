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

/** Encoded substring detected inside a larger non-encoded input. */
public record EmbeddedFindInfo(
        String format,
        int offset,
        int length,
        String preview,
        double confidence,
        List<RecipeStepInfo> steps) {

    public static EmbeddedFindInfo fromMap(Map<String, Object> map) {
        return new EmbeddedFindInfo(
                JsonCodec.asString(map, "format", ""),
                JsonCodec.asInt(map, "offset", 0),
                JsonCodec.asInt(map, "length", 0),
                JsonCodec.asString(map, "preview", ""),
                JsonCodec.asDouble(map, "confidence", 0.0),
                List.copyOf(RecipeStepInfo.listFromRaw(map.get("steps"))));
    }

    public static List<EmbeddedFindInfo> listFromRaw(Object raw) {
        List<EmbeddedFindInfo> finds = new ArrayList<>();
        for (Object item : JsonCodec.asList(raw)) {
            finds.add(fromMap(JsonCodec.asMap(item)));
        }
        return finds;
    }
}
