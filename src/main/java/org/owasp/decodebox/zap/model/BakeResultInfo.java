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

/**
 * Result of executing a single operation or applying a detected recipe via {@code DecodeBox.bake}.
 */
public final class BakeResultInfo {

    private final List<String> completedOperations;
    private final DecodedPayload payload;
    private final String outputType;
    private final int byteLength;
    private final double durationMs;
    private final Integer errorStepIndex;
    private final String errorMessage;

    public BakeResultInfo(
            List<String> completedOperations,
            DecodedPayload payload,
            String outputType,
            int byteLength,
            double durationMs,
            Integer errorStepIndex,
            String errorMessage) {
        this.completedOperations =
                completedOperations == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(completedOperations));
        this.payload = payload;
        this.outputType = outputType;
        this.byteLength = byteLength;
        this.durationMs = durationMs;
        this.errorStepIndex = errorStepIndex;
        this.errorMessage = errorMessage;
    }

    public static BakeResultInfo fromOperationOutput(String rawOutput, double durationMs) {
        DecodedPayload payload = PayloadCodec.fromSdkByteString(rawOutput);
        String type = payload.isBinary() ? "bytes" : (payload.isJsonText() ? "json" : "text");
        return new BakeResultInfo(
                Collections.emptyList(),
                payload,
                type,
                payload.getByteLength(),
                durationMs,
                null,
                null);
    }

    public static BakeResultInfo fromBakeMap(Map<String, Object> map) {
        List<String> completed = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("completedOperations"))) {
            completed.add(JsonCodec.asString(item));
        }

        Map<String, Object> errorMap = JsonCodec.asMap(map.get("error"));
        Integer errStep = errorMap.isEmpty() ? null : JsonCodec.asInt(errorMap, "stepIndex", 0);
        String errMsg = errorMap.isEmpty() ? null : JsonCodec.asString(errorMap, "message");

        String rawOutput = JsonCodec.asString(map, "output", "");
        DecodedPayload payload = PayloadCodec.fromSdkByteString(rawOutput);
        String outputType = JsonCodec.asString(map, "outputType", "text");
        int byteLength = JsonCodec.asInt(map, "byteLength", payload.getByteLength());
        double durationMs = JsonCodec.asDouble(map, "durationMs", 0.0);

        return new BakeResultInfo(
                completed, payload, outputType, byteLength, durationMs, errStep, errMsg);
    }

    public List<String> getCompletedOperations() {
        return completedOperations;
    }

    public DecodedPayload getPayload() {
        return payload;
    }

    public String getOutputType() {
        return outputType;
    }

    public int getByteLength() {
        return byteLength;
    }

    public double getDurationMs() {
        return durationMs;
    }

    public boolean hasError() {
        return errorMessage != null;
    }

    public Integer getErrorStepIndex() {
        return errorStepIndex;
    }

    public String getErrorMessage() {
        return errorMessage;
    }
}
