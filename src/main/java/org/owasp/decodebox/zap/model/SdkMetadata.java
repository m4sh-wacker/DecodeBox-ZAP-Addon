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
package org.owasp.decodebox.zap.model;

import java.util.Map;
import org.owasp.decodebox.zap.sdk.ActiveSdkSourceKind;
import org.owasp.decodebox.zap.sdk.SdkBundle;

/** Metadata, capability limits, and verified source provenance of an initialized DecodeBox SDK. */
public final class SdkMetadata {

    private final String apiVersion;
    private final String engineVersion;
    private final String runtimeName;
    private final int operationCount;
    private final int maxInputLength;
    private final int maxOutputLength;
    private final int maxSteps;
    private final boolean cryptography;
    private final boolean secureRandom;
    private final ActiveSdkSourceKind sourceKind;
    private final String sourceLocation;
    private final String sha256;
    private final boolean loadedFromCache;
    private final String integrityMethod;

    public SdkMetadata(
            String apiVersion,
            String engineVersion,
            String runtimeName,
            int operationCount,
            int maxInputLength,
            int maxOutputLength,
            int maxSteps,
            boolean cryptography,
            boolean secureRandom) {
        this(
                apiVersion,
                engineVersion,
                runtimeName,
                operationCount,
                maxInputLength,
                maxOutputLength,
                maxSteps,
                cryptography,
                secureRandom,
                ActiveSdkSourceKind.HOSTED,
                "",
                "",
                false,
                "");
    }

    public SdkMetadata(
            String apiVersion,
            String engineVersion,
            String runtimeName,
            int operationCount,
            int maxInputLength,
            int maxOutputLength,
            int maxSteps,
            boolean cryptography,
            boolean secureRandom,
            ActiveSdkSourceKind sourceKind,
            String sourceLocation,
            String sha256,
            boolean loadedFromCache,
            String integrityMethod) {
        this.apiVersion = apiVersion;
        this.engineVersion = engineVersion;
        this.runtimeName = runtimeName;
        this.operationCount = operationCount;
        this.maxInputLength = maxInputLength;
        this.maxOutputLength = maxOutputLength;
        this.maxSteps = maxSteps;
        this.cryptography = cryptography;
        this.secureRandom = secureRandom;
        this.sourceKind = sourceKind == null ? ActiveSdkSourceKind.NONE : sourceKind;
        this.sourceLocation = sourceLocation == null ? "" : sourceLocation;
        this.sha256 = sha256 == null ? "" : sha256;
        this.loadedFromCache = loadedFromCache;
        this.integrityMethod = integrityMethod == null ? "" : integrityMethod;
    }

    public static SdkMetadata fromInitPayload(Map<String, Object> root, int operationCount) {
        return fromInitPayload(root, operationCount, null);
    }

    public static SdkMetadata fromInitPayload(
            Map<String, Object> root, int operationCount, SdkBundle bundle) {
        Map<String, Object> caps = JsonCodec.asMap(root.get("capabilities"));
        return new SdkMetadata(
                JsonCodec.asString(root, "apiVersion", "?"),
                JsonCodec.asString(root, "engineVersion", "?"),
                JsonCodec.asString(caps, "runtime", "?"),
                operationCount,
                JsonCodec.asInt(caps, "maxInputLength", 4 * 1024 * 1024),
                JsonCodec.asInt(caps, "maxOutputLength", 16 * 1024 * 1024),
                JsonCodec.asInt(caps, "maxSteps", 128),
                JsonCodec.asBoolean(caps, "cryptography", false),
                JsonCodec.asBoolean(caps, "secureRandom", false),
                bundle != null ? bundle.sourceKind() : ActiveSdkSourceKind.HOSTED,
                bundle != null ? bundle.location() : "",
                bundle != null ? bundle.sha256() : "",
                bundle != null && bundle.loadedFromCache(),
                bundle != null ? bundle.integrityMethod() : "");
    }

    public String getApiVersion() {
        return apiVersion;
    }

    public String getEngineVersion() {
        return engineVersion;
    }

    public String getRuntimeName() {
        return runtimeName;
    }

    public int getOperationCount() {
        return operationCount;
    }

    public int getMaxInputLength() {
        return maxInputLength;
    }

    public int getMaxOutputLength() {
        return maxOutputLength;
    }

    public int getMaxSteps() {
        return maxSteps;
    }

    public boolean isCryptography() {
        return cryptography;
    }

    public boolean isSecureRandom() {
        return secureRandom;
    }

    public ActiveSdkSourceKind getSourceKind() {
        return sourceKind;
    }

    public String getSourceLocation() {
        return sourceLocation;
    }

    public String getSha256() {
        return sha256;
    }

    public boolean isLoadedFromCache() {
        return loadedFromCache;
    }

    public String getIntegrityMethod() {
        return integrityMethod;
    }
}
