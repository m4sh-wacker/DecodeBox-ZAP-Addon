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
import java.util.Collections;
import java.util.List;
import java.util.Map;

/** Format candidate returned by {@code DecodeBox.detect(input)}. */
public final class DetectionCandidate {

    private final String id;
    private final String format;
    private final double confidence;
    private final List<DetectionEvidence> evidence;
    private final String preview;
    private final List<RecipeStepInfo> steps;

    public DetectionCandidate(
            String id,
            String format,
            double confidence,
            List<DetectionEvidence> evidence,
            String preview,
            List<RecipeStepInfo> steps) {
        this.id = id;
        this.format = format;
        this.confidence = confidence;
        this.evidence =
                evidence == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(evidence));
        this.preview = preview;
        this.steps =
                steps == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(steps));
    }

    public static DetectionCandidate fromMap(Map<String, Object> map) {
        return new DetectionCandidate(
                JsonCodec.asString(map, "id", ""),
                JsonCodec.asString(map, "format", ""),
                JsonCodec.asDouble(map, "confidence", 0.0),
                DetectionEvidence.listFromRaw(map.get("evidence")),
                JsonCodec.asString(map, "preview", ""),
                RecipeStepInfo.listFromRaw(map.get("steps")));
    }

    public static List<DetectionCandidate> listFromRaw(Object raw) {
        List<DetectionCandidate> list = new ArrayList<>();
        for (Object item : JsonCodec.asList(raw)) {
            list.add(fromMap(JsonCodec.asMap(item)));
        }
        return list;
    }

    public String getId() {
        return id;
    }

    public String getFormat() {
        return format;
    }

    public double getConfidence() {
        return confidence;
    }

    public List<DetectionEvidence> getEvidence() {
        return evidence;
    }

    public String getPreview() {
        return preview;
    }

    public List<RecipeStepInfo> getSteps() {
        return steps;
    }
}
