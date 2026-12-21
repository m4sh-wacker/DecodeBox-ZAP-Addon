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

import java.util.Arrays;

/** Represents an operation or bake output preserving both exact bytes and display views. */
public final class DecodedPayload {

    private final byte[] rawBytes;
    private final String text;
    private final boolean binary;
    private final String fallbackText;

    public DecodedPayload(byte[] rawBytes, String text, boolean binary, String fallbackText) {
        this.rawBytes = rawBytes.clone();
        this.text = text;
        this.binary = binary;
        this.fallbackText = fallbackText;
    }

    public byte[] getRawBytes() {
        return rawBytes.clone();
    }

    public int getByteLength() {
        return rawBytes.length;
    }

    public boolean isBinary() {
        return binary;
    }

    public String getText() {
        return text;
    }

    public String getPreviewText() {
        return text != null ? text : fallbackText;
    }

    public String render(OutputViewMode viewMode) {
        return switch (viewMode) {
            case AUTO -> binary ? PayloadCodec.formatHexdump(rawBytes) : text;
            case TEXT -> text != null ? text : fallbackText;
            case HEXDUMP -> PayloadCodec.formatHexdump(rawBytes);
            case HEX -> PayloadCodec.formatHex(rawBytes, true);
            case BASE64 -> PayloadCodec.formatBase64(rawBytes);
        };
    }

    public boolean isJsonText() {
        if (binary || text == null) {
            return false;
        }
        String trimmed = text.trim();
        return (trimmed.startsWith("{") && trimmed.endsWith("}"))
                || (trimmed.startsWith("[") && trimmed.endsWith("]"));
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof DecodedPayload other)) {
            return false;
        }
        return binary == other.binary && Arrays.equals(rawBytes, other.rawBytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(rawBytes);
    }
}
