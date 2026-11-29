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

import java.util.Objects;

/** Verified DecodeBox JavaScript SDK bundle ready for evaluation in GraalJS. */
public record SdkBundle(
        ActiveSdkSourceKind sourceKind,
        String location,
        String jsSource,
        String sha256,
        boolean loadedFromCache,
        String integrityMethod) {

    public SdkBundle {
        Objects.requireNonNull(sourceKind, "sourceKind");
        Objects.requireNonNull(location, "location");
        Objects.requireNonNull(jsSource, "jsSource");
        Objects.requireNonNull(sha256, "sha256");
        integrityMethod = integrityMethod == null ? "" : integrityMethod;
    }
}
