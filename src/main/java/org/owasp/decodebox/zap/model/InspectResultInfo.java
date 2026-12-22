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

/**
 * Combined result of a unified live inspection pass ({@code DecodeBox.inspect()}, {@code
 * DecodeBox.identify()}, and optional fallback {@code DecodeBox.detect()} candidates).
 */
public record InspectResultInfo(
        DetectionLayer root,
        AnalysisInfo analysis,
        HashIdentificationInfo identification,
        List<DetectionCandidate> fallbackCandidates,
        int decodeDepthUsed) {

    public InspectResultInfo {
        fallbackCandidates =
                fallbackCandidates == null ? List.of() : List.copyOf(fallbackCandidates);
    }

    public static InspectResultInfo fromMap(Map<String, Object> map, int decodeDepthUsed) {
        Map<String, Object> rootMap = JsonCodec.asMap(map.get("root"));
        DetectionLayer root = rootMap.isEmpty() ? null : DetectionLayer.fromMap(rootMap);
        AnalysisInfo analysis = AnalysisInfo.fromMap(JsonCodec.asMap(map.get("analysis")));
        HashIdentificationInfo identification =
                HashIdentificationInfo.fromMap(JsonCodec.asMap(map.get("identification")));
        List<DetectionCandidate> candidates = DetectionCandidate.listFromRaw(map.get("candidates"));
        return new InspectResultInfo(root, analysis, identification, candidates, decodeDepthUsed);
    }

    public List<DetectionLayer> chain() {
        return root == null ? List.of() : root.flattenChain();
    }

    public boolean hasDecodedLayers() {
        return chain().size() > 1;
    }

    public boolean hasAnythingToDisplay() {
        if (hasDecodedLayers()) {
            return true;
        }
        if (identification != null && !identification.matches().isEmpty()) {
            return true;
        }
        if (root != null && (!root.getEmbedded().isEmpty() || !root.getAlternatives().isEmpty())) {
            return true;
        }
        if (analysis != null
                && (!analysis.findings().isEmpty() || !analysis.indicators().isEmpty())) {
            return true;
        }
        return !fallbackCandidates.isEmpty();
    }
}
