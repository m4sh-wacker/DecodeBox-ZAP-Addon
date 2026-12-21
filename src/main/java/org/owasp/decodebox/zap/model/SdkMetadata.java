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

import java.util.Map;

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
    private final String sha256;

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
            String sha256) {
        this.apiVersion = apiVersion;
        this.engineVersion = engineVersion;
        this.runtimeName = runtimeName;
        this.operationCount = operationCount;
        this.maxInputLength = maxInputLength;
        this.maxOutputLength = maxOutputLength;
        this.maxSteps = maxSteps;
        this.cryptography = cryptography;
        this.secureRandom = secureRandom;
        this.sha256 = sha256;
    }

    public static SdkMetadata fromInitPayload(
            Map<String, Object> root, int operationCount, String sha256) {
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
                sha256);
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

    public String getSha256() {
        return sha256;
    }
}
