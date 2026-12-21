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
package org.owasp.decodebox.zap.sdk;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

/** Checks applied to the bundled SDK before any JavaScript is evaluated. */
public final class SdkSecurityPolicy {

    public static final String SDK_SHA256 =
            "a9270ab3bd025ccc344e269869efcae831aeaeb5a5103cdc1d2563098832266c";
    public static final int SUPPORTED_API_MAJOR = 1;
    public static final int MAX_SDK_BYTES = 10 * 1024 * 1024;

    private SdkSecurityPolicy() {}

    public static String validateAndDecodeBundleBytes(byte[] bytes, String sourceLabel)
            throws DecodeBoxSdkException {
        if (bytes == null || bytes.length == 0) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_JS_BUNDLE,
                    DecodeBoxMessages.get("decodebox.sdk.empty", sourceLabel));
        }
        if (bytes.length > MAX_SDK_BYTES) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.SIZE_LIMIT_EXCEEDED,
                    DecodeBoxMessages.get(
                            "decodebox.sdk.sizeLimit", MAX_SDK_BYTES / (1024 * 1024), sourceLabel));
        }

        String script;
        try {
            script = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException ex) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_JS_BUNDLE,
                    DecodeBoxMessages.get("decodebox.sdk.invalidUtf8", sourceLabel),
                    ex);
        }
        String content = script.stripLeading();
        if (content.startsWith("\ufeff")) {
            content = content.substring(1).stripLeading();
        }
        if (content.isEmpty() || content.startsWith("<") || script.indexOf('\0') >= 0) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_JS_BUNDLE,
                    DecodeBoxMessages.get("decodebox.sdk.expectedJs", sourceLabel));
        }
        if (!MessageDigest.isEqual(HexFormat.of().parseHex(SDK_SHA256), sha256(bytes))) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.CHECKSUM_MISMATCH,
                    DecodeBoxMessages.get("decodebox.sdk.verificationFailed", sourceLabel));
        }
        return script;
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return md.digest(bytes);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable in JVM", ex);
        }
    }

    public static boolean isApiVersionCompatible(String apiVersion) {
        if (apiVersion == null || apiVersion.isBlank()) {
            return false;
        }
        return apiVersion.trim().startsWith(SUPPORTED_API_MAJOR + ".")
                && apiVersion.trim().matches("\\d+\\.\\d+\\.\\d+");
    }
}
