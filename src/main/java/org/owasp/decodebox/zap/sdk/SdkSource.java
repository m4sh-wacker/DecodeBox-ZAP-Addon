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

import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

/** Modular abstraction for resolving, downloading, and verifying a DecodeBox JS SDK bundle. */
public interface SdkSource {

    ActiveSdkSourceKind getKind();

    String getLocationDisplay();

    SdkBundle load(SdkLoadRequest request) throws DecodeBoxSdkException;

    /** Context supplied when resolving a candidate SDK bundle. */
    record SdkLoadRequest(
            SdkSourceConfig config,
            SdkApprovalHandler approvalHandler,
            SignedManifestVerifier manifestVerifier,
            String signedManifestJson,
            SdkCacheStore cacheStore,
            boolean bypassCache) {

        public static SdkLoadRequest background(SdkSourceConfig config, SdkCacheStore cacheStore) {
            return new SdkLoadRequest(
                    config, SdkApprovalHandler.DENY_ALL, null, null, cacheStore, false);
        }

        public static SdkLoadRequest interactive(
                SdkSourceConfig config,
                SdkApprovalHandler approvalHandler,
                SdkCacheStore cacheStore) {
            return new SdkLoadRequest(
                    config,
                    approvalHandler == null ? SdkApprovalHandler.DENY_ALL : approvalHandler,
                    null,
                    null,
                    cacheStore,
                    false);
        }

        public static SdkLoadRequest withSignedManifest(
                SdkSourceConfig config,
                SignedManifestVerifier verifier,
                String manifestJson,
                SdkCacheStore cacheStore) {
            return new SdkLoadRequest(
                    config, SdkApprovalHandler.DENY_ALL, verifier, manifestJson, cacheStore, true);
        }
    }
}
