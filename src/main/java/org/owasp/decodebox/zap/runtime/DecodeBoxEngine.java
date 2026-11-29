/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
package org.owasp.decodebox.zap.runtime;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.CtfReportInfo;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.InspectResultInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.sdk.SdkApprovalHandler;
import org.owasp.decodebox.zap.sdk.SdkSourceConfig;

/** Asynchronous interface to the DecodeBox JavaScript SDK executing in GraalJS. */
public interface DecodeBoxEngine extends AutoCloseable {

    CompletableFuture<SdkInitResult> initialize();

    default CompletableFuture<SdkInitResult> reload(
            SdkSourceConfig config, SdkApprovalHandler approvalHandler) {
        return initialize();
    }

    default CompletableFuture<SdkInitResult> validateCandidate(
            SdkSourceConfig config, SdkApprovalHandler approvalHandler) {
        return CompletableFuture.failedFuture(
                new DecodeBoxSdkException("Candidate validation is not supported."));
    }

    default SdkInitResult getActiveInitResult() {
        return null;
    }

    CompletableFuture<BakeResultInfo> executeOperation(
            String operationId, byte[] inputBytes, Map<String, Object> args);

    /**
     * Submits a live Auto Bake operation using bounded single-slot coalescing so rapid edits never
     * build an unbounded execution queue.
     */
    default CompletableFuture<BakeResultInfo> submitLiveBake(
            String operationId, byte[] inputBytes, Map<String, Object> args) {
        return executeOperation(operationId, inputBytes, args);
    }

    CompletableFuture<BakeResultInfo> bake(byte[] inputBytes, List<RecipeStepInfo> steps);

    /** Submits a live multi-step Auto Bake using bounded single-slot coalescing. */
    default CompletableFuture<BakeResultInfo> submitLiveBake(
            byte[] inputBytes, List<RecipeStepInfo> steps) {
        return bake(inputBytes, steps);
    }

    CompletableFuture<List<DetectionCandidate>> detect(byte[] inputBytes);

    CompletableFuture<DetectionLayer> autoDecode(byte[] inputBytes);

    default CompletableFuture<InspectResultInfo> inspect(byte[] inputBytes, int maxDepth) {
        return autoDecode(inputBytes)
                .thenApply(
                        layer ->
                                new InspectResultInfo(
                                        layer,
                                        null,
                                        layer.getTerminus() == null ? null : null,
                                        List.of(),
                                        maxDepth));
    }

    /**
     * Submits a unified live {@code inspect()} + {@code identify()} pass using bounded single-slot
     * latest-wins coalescing.
     */
    default CompletableFuture<InspectResultInfo> submitLiveInspect(
            byte[] inputBytes, int maxDepth) {
        return inspect(inputBytes, maxDepth);
    }

    /** Calls {@code DecodeBox.hints()} to generate ranked next-step hints and flag scan results. */
    default CompletableFuture<CtfReportInfo> hints(byte[] inputBytes, String formatPrefix) {
        return CompletableFuture.completedFuture(CtfReportInfo.empty());
    }

    @Override
    void close();
}
