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

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** Immutable snapshot of configured SDK source settings and approved checksum pins. */
public record SdkSourceConfig(
        SdkSourceMode sourceMode,
        String hostedUrl,
        String selfHostedUrl,
        String pinnedChecksum,
        Map<String, String> approvedChecksums) {

    public SdkSourceConfig {
        sourceMode = sourceMode == null ? SdkSourceMode.BUNDLED : sourceMode;
        hostedUrl =
                hostedUrl == null || hostedUrl.isBlank()
                        ? SdkSecurityPolicy.DEFAULT_HOSTED_URL
                        : hostedUrl.trim();
        selfHostedUrl =
                selfHostedUrl == null || selfHostedUrl.isBlank()
                        ? SdkSecurityPolicy.DEFAULT_SELF_HOSTED_URL
                        : selfHostedUrl.trim();
        pinnedChecksum = pinnedChecksum == null ? "" : pinnedChecksum.trim();
        approvedChecksums =
                approvedChecksums == null
                        ? Map.of()
                        : Collections.unmodifiableMap(new LinkedHashMap<>(approvedChecksums));
    }

    public static SdkSourceConfig defaults() {
        return new SdkSourceConfig(
                SdkSourceMode.BUNDLED,
                SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                SdkSecurityPolicy.DEFAULT_SELF_HOSTED_URL,
                "",
                Map.of());
    }

    public ActiveSdkSourceKind targetSourceKind() {
        return switch (sourceMode) {
            case BUNDLED -> ActiveSdkSourceKind.BUNDLED;
            case HOSTED -> ActiveSdkSourceKind.HOSTED;
            case SELF_HOSTED -> ActiveSdkSourceKind.SELF_HOSTED;
        };
    }

    public String targetLocationDisplay() {
        return switch (sourceMode) {
            case BUNDLED -> BundledSdkSource.LOCATION;
            case HOSTED -> hostedUrl;
            case SELF_HOSTED -> selfHostedUrl;
        };
    }

    public SdkSourceConfig withApprovedChecksum(String approvalKey, String sha256) {
        Objects.requireNonNull(approvalKey, "approvalKey");
        Objects.requireNonNull(sha256, "sha256");
        Map<String, String> next = new LinkedHashMap<>(approvedChecksums);
        next.put(approvalKey, sha256);
        return new SdkSourceConfig(sourceMode, hostedUrl, selfHostedUrl, pinnedChecksum, next);
    }

    public String approvedChecksumFor(String approvalKey) {
        return approvalKey == null ? null : approvedChecksums.get(approvalKey);
    }

    public SdkSourceConfig withSourceMode(SdkSourceMode nextMode) {
        return new SdkSourceConfig(
                nextMode, hostedUrl, selfHostedUrl, pinnedChecksum, approvedChecksums);
    }
}
