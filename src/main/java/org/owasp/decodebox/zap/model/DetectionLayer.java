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

/** Recursive layer node returned by {@code DecodeBox.autoDecode(input)}. */
public final class DetectionLayer {

    private final String id;
    private final int depth;
    private final String format;
    private final double confidence;
    private final int byteLength;
    private final DecodedPayload payload;
    private final List<DetectionEvidence> evidence;
    private final List<RecipeStepInfo> steps;
    private final List<DetectionLayer> children;
    private final TerminusInfo terminus;
    private final List<EmbeddedFindInfo> embedded;
    private final List<DetectionCandidate> alternatives;

    public DetectionLayer(
            String id,
            int depth,
            String format,
            double confidence,
            int byteLength,
            DecodedPayload payload,
            List<DetectionEvidence> evidence,
            List<RecipeStepInfo> steps,
            List<DetectionLayer> children,
            TerminusInfo terminus,
            List<EmbeddedFindInfo> embedded,
            List<DetectionCandidate> alternatives) {
        this.id = id;
        this.depth = depth;
        this.format = format;
        this.confidence = confidence;
        this.byteLength = byteLength;
        this.payload = payload;
        this.evidence =
                evidence == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(evidence));
        this.steps =
                steps == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(steps));
        this.children =
                children == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(children));
        this.terminus = terminus;
        this.embedded =
                embedded == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(embedded));
        this.alternatives =
                alternatives == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(alternatives));
    }

    public static DetectionLayer fromMap(Map<String, Object> map) {
        String rawOutput = JsonCodec.asString(map, "output", "");
        DecodedPayload payload = PayloadCodec.fromSdkByteString(rawOutput);

        List<DetectionLayer> children = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("children"))) {
            children.add(fromMap(JsonCodec.asMap(item)));
        }

        TerminusInfo terminus = TerminusInfo.fromMap(JsonCodec.asMap(map.get("terminus")));
        List<EmbeddedFindInfo> embedded = EmbeddedFindInfo.listFromRaw(map.get("embedded"));
        List<DetectionCandidate> alternatives =
                DetectionCandidate.listFromRaw(map.get("alternatives"));

        return new DetectionLayer(
                JsonCodec.asString(map, "id", ""),
                JsonCodec.asInt(map, "depth", 0),
                JsonCodec.asString(map, "format", ""),
                JsonCodec.asDouble(map, "confidence", 0.0),
                JsonCodec.asInt(map, "byteLength", payload.getByteLength()),
                payload,
                DetectionEvidence.listFromRaw(map.get("evidence")),
                RecipeStepInfo.listFromRaw(map.get("steps")),
                children,
                terminus,
                embedded,
                alternatives);
    }

    public String getId() {
        return id;
    }

    public int getDepth() {
        return depth;
    }

    public String getFormat() {
        return format;
    }

    public double getConfidence() {
        return confidence;
    }

    public int getByteLength() {
        return byteLength;
    }

    public DecodedPayload getPayload() {
        return payload;
    }

    public List<DetectionEvidence> getEvidence() {
        return evidence;
    }

    public List<RecipeStepInfo> getSteps() {
        return steps;
    }

    public List<DetectionLayer> getChildren() {
        return children;
    }

    public TerminusInfo getTerminus() {
        return terminus;
    }

    public List<EmbeddedFindInfo> getEmbedded() {
        return embedded;
    }

    public List<DetectionCandidate> getAlternatives() {
        return alternatives;
    }

    /** Returns the linear chain from this root layer down through its first child. */
    public List<DetectionLayer> flattenChain() {
        List<DetectionLayer> chain = new ArrayList<>();
        DetectionLayer current = this;
        while (current != null) {
            chain.add(current);
            current = current.children.isEmpty() ? null : current.children.get(0);
        }
        return chain;
    }
}
