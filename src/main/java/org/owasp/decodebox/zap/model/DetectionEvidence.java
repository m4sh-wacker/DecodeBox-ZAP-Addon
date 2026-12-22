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

/** Supporting detection evidence item returned by the SDK. */
public record DetectionEvidence(String label, String detail, double weight) {

    public static DetectionEvidence fromMap(Map<String, Object> map) {
        return new DetectionEvidence(
                JsonCodec.asString(map, "label", ""),
                JsonCodec.asString(map, "detail", ""),
                JsonCodec.asDouble(map, "weight", 0.0));
    }

    public static List<DetectionEvidence> listFromRaw(Object raw) {
        List<DetectionEvidence> items = new ArrayList<>();
        for (Object item : JsonCodec.asList(raw)) {
            items.add(fromMap(JsonCodec.asMap(item)));
        }
        return items;
    }
}
