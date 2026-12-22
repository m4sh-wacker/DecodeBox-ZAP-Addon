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

/** Security finding detected across decoded layers by {@code DecodeBox.inspect()}. */
public record AnalysisFinding(
        String id,
        String severity,
        String title,
        String detail,
        String evidence,
        int depth,
        String path,
        String reference) {

    public static AnalysisFinding fromMap(Map<String, Object> map) {
        return new AnalysisFinding(
                JsonCodec.asString(map, "id", ""),
                JsonCodec.asString(map, "severity", "info"),
                JsonCodec.asString(map, "title", ""),
                JsonCodec.asString(map, "detail", ""),
                JsonCodec.asString(map, "evidence", ""),
                JsonCodec.asInt(map, "depth", 0),
                JsonCodec.asString(map, "path", ""),
                JsonCodec.asString(map, "reference"));
    }

    public static List<AnalysisFinding> listFromRaw(Object raw) {
        List<AnalysisFinding> list = new ArrayList<>();
        for (Object item : JsonCodec.asList(raw)) {
            list.add(fromMap(JsonCodec.asMap(item)));
        }
        return List.copyOf(list);
    }
}
