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

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;
import org.owasp.decodebox.zap.model.JsonCodec;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

/**
 * Verifies cryptographically signed Ed25519 SDK release manifests containing a pinned SHA-256.
 *
 * <p>Canonical signed payload format: {@code url + "\n" + version + "\n" + apiVersion + "\n" +
 * sha256}.
 */
public final class SignedManifestVerifier {

    public record VerifiedManifest(
            String url, String version, String apiVersion, String sha256, String signatureBase64) {}

    private final PublicKey publicKey;

    public SignedManifestVerifier(PublicKey publicKey) {
        this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
    }

    public static SignedManifestVerifier fromBase64X509PublicKey(String base64Der)
            throws DecodeBoxSdkException {
        try {
            byte[] der = Base64.getDecoder().decode(base64Der.trim());
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            return new SignedManifestVerifier(kf.generatePublic(new X509EncodedKeySpec(der)));
        } catch (IllegalArgumentException | GeneralSecurityException ex) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_INPUT,
                    "Invalid Ed25519 manifest verification public key: " + ex.getMessage(),
                    ex);
        }
    }

    public static byte[] canonicalPayload(
            String url, String version, String apiVersion, String sha256) {
        String text = url + "\n" + version + "\n" + apiVersion + "\n" + sha256;
        return text.getBytes(StandardCharsets.UTF_8);
    }

    public VerifiedManifest verify(String manifestJson, String expectedUrl)
            throws DecodeBoxSdkException {
        if (manifestJson == null || manifestJson.isBlank()) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.CHECKSUM_MISMATCH, "Release manifest is empty.");
        }
        Map<String, Object> map = JsonCodec.parseObject(manifestJson);
        String url = JsonCodec.asString(map, "url");
        String version = JsonCodec.asString(map, "version");
        String apiVersion = JsonCodec.asString(map, "apiVersion");
        String sha256Raw = JsonCodec.asString(map, "sha256");
        String sigB64 = JsonCodec.asString(map, "signature");

        if (url == null
                || version == null
                || apiVersion == null
                || sha256Raw == null
                || sigB64 == null) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.CHECKSUM_MISMATCH,
                    "Release manifest is missing required fields (url, version, apiVersion, sha256, signature).");
        }

        String sha256 = SdkSecurityPolicy.normalizeSha256(sha256Raw);
        if (expectedUrl != null && !expectedUrl.equals(url)) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.CHECKSUM_MISMATCH,
                    "Release manifest URL '"
                            + url
                            + "' does not match target '"
                            + expectedUrl
                            + "'.");
        }
        if (!SdkSecurityPolicy.isApiVersionCompatible(apiVersion)) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INCOMPATIBLE_API_VERSION,
                    "Release manifest specifies incompatible SDK API version: " + apiVersion);
        }

        byte[] sigBytes;
        try {
            sigBytes = Base64.getDecoder().decode(sigB64.trim());
        } catch (IllegalArgumentException ex) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.CHECKSUM_MISMATCH,
                    "Release manifest signature is not valid Base64.",
                    ex);
        }

        try {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(publicKey);
            sig.update(canonicalPayload(url, version, apiVersion, sha256));
            if (!sig.verify(sigBytes)) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.CHECKSUM_MISMATCH,
                        "Release manifest cryptographic Ed25519 signature verification failed.");
            }
        } catch (DecodeBoxSdkException ex) {
            throw ex;
        } catch (GeneralSecurityException ex) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.CHECKSUM_MISMATCH,
                    "Failed to verify release manifest signature: " + ex.getMessage(),
                    ex);
        }

        return new VerifiedManifest(url, version, apiVersion, sha256, sigB64);
    }
}
