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

/** Immutable representation of an SDK {@code CtfReport} returned by {@code DecodeBox.hints()}. */
public record CtfReportInfo(
        List<CtfFlagInfo> flags,
        List<CtfHintInfo> hints,
        int layers,
        boolean truncated,
        double durationMs) {

    public CtfReportInfo {
        flags = flags == null ? List.of() : List.copyOf(flags);
        hints = hints == null ? List.of() : List.copyOf(hints);
    }

    public static CtfReportInfo empty() {
        return new CtfReportInfo(List.of(), List.of(), 0, false, 0.0);
    }

    public static CtfReportInfo fromMap(Map<String, Object> map) {
        if (map == null || map.isEmpty()) {
            return empty();
        }
        List<CtfFlagInfo> flags = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("flags"))) {
            flags.add(CtfFlagInfo.fromMap(JsonCodec.asMap(item)));
        }
        List<CtfHintInfo> hints = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("hints"))) {
            hints.add(CtfHintInfo.fromMap(JsonCodec.asMap(item)));
        }
        return new CtfReportInfo(
                flags,
                hints,
                JsonCodec.asInt(map, "layers", 0),
                JsonCodec.asBoolean(map, "truncated", false),
                JsonCodec.asDouble(map, "durationMs", 0.0));
    }
}
