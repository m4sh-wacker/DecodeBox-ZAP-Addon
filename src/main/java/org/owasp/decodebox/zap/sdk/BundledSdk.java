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

import java.io.IOException;
import java.io.InputStream;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

/** The only SDK input is the classic script shipped in this add-on. */
public final class BundledSdk {
    public static final String RESOURCE = "/decodebox/decodebox.js";

    private BundledSdk() {}

    public static String load() throws DecodeBoxSdkException {
        try (InputStream input = BundledSdk.class.getResourceAsStream(RESOURCE)) {
            return read(input);
        } catch (IOException ex) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_JS_BUNDLE,
                    DecodeBoxMessages.get("decodebox.sdk.read", RESOURCE),
                    ex);
        }
    }

    static String read(InputStream input) throws IOException, DecodeBoxSdkException {
        if (input == null) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_JS_BUNDLE,
                    DecodeBoxMessages.get("decodebox.sdk.missing", RESOURCE));
        }
        byte[] bytes = input.readNBytes(SdkSecurityPolicy.MAX_SDK_BYTES + 1);
        return SdkSecurityPolicy.validateAndDecodeBundleBytes(bytes, RESOURCE);
    }
}
