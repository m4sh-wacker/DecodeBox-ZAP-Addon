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

import java.io.IOException;
import java.io.InputStream;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

/** The official classic SDK, shipped and verified as part of this add-on. */
final class BundledSdkSource implements SdkSource {

    static final String RESOURCE = "/org/owasp/decodebox/zap/sdk/0.3.4/decodebox.js";
    static final String LOCATION = "classpath:" + RESOURCE;
    static final String SHA256 = "99be8b8056f242cba389cb3538001e3817d23940de1a0d656c6bcf1987770135";

    @Override
    public ActiveSdkSourceKind getKind() {
        return ActiveSdkSourceKind.BUNDLED;
    }

    @Override
    public String getLocationDisplay() {
        return LOCATION;
    }

    @Override
    public SdkBundle load(SdkLoadRequest request) throws DecodeBoxSdkException {
        return readBundle(BundledSdkSource.class.getResourceAsStream(RESOURCE));
    }

    static SdkBundle readBundle(InputStream resource) throws DecodeBoxSdkException {
        if (resource == null) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_JS_BUNDLE,
                    "Bundled SDK resource is missing: " + RESOURCE);
        }
        byte[] bytes;
        try (resource) {
            bytes = resource.readNBytes(SdkSecurityPolicy.MAX_SDK_BYTES + 1);
        } catch (IOException ex) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_JS_BUNDLE,
                    "Unable to read bundled SDK: " + RESOURCE,
                    ex);
        }
        String js = SdkSecurityPolicy.validateAndDecodeBundleBytes(bytes, LOCATION);
        String digest = SdkSecurityPolicy.sha256Hex(bytes);
        if (!SdkSecurityPolicy.checksumEquals(digest, SHA256)) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.CHECKSUM_MISMATCH,
                    "Bundled SDK failed SHA-256 verification: " + RESOURCE);
        }
        return new SdkBundle(
                ActiveSdkSourceKind.BUNDLED, LOCATION, js, digest, false, "Packaged SHA-256");
    }
}
