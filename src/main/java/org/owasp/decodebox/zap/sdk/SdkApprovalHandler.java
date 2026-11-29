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
package org.owasp.decodebox.zap.sdk;

/**
 * Interactive user approval callback invoked only on explicit user actions before evaluating a
 * newly encountered or modified external/local SDK bundle.
 */
@FunctionalInterface
public interface SdkApprovalHandler {

    SdkApprovalHandler DENY_ALL = request -> false;

    /** Details presented to the user when requesting explicit trust approval. */
    record ApprovalRequest(
            ActiveSdkSourceKind sourceKind,
            String approvalKey,
            String location,
            String actualSha256,
            String previousSha256,
            int byteSize,
            String transportNote) {

        public boolean isChecksumChanged() {
            return previousSha256 != null && !previousSha256.isBlank();
        }
    }

    boolean requestApproval(ApprovalRequest request);
}
