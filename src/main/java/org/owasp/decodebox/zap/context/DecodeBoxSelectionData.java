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
package org.owasp.decodebox.zap.context;

import java.nio.charset.StandardCharsets;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.DecodedPayload;
import org.owasp.decodebox.zap.model.InputEncoding;
import org.owasp.decodebox.zap.model.PayloadCodec;

/**
 * Immutable payload extracted from a ZAP editor selection, table cell, or HTTP message section.
 *
 * <p>Text selections preserve exact characters without trimming or normalization. Raw binary byte
 * arrays automatically select {@link InputEncoding#HEX} via {@link PayloadCodec} so arbitrary
 * octets pass into the DecodeBox workbench without corruption.
 */
public record DecodeBoxSelectionData(
        String sourceLabel,
        String textPayload,
        byte[] rawBytes,
        InputEncoding encoding,
        boolean exactBinaryPreserved,
        String noticeMessage) {

    public DecodeBoxSelectionData {
        rawBytes = rawBytes == null ? new byte[0] : rawBytes.clone();
        encoding = encoding == null ? InputEncoding.UTF8 : encoding;
    }

    /** Creates exact-character text transfer data without trimming or normalizing whitespace. */
    public static DecodeBoxSelectionData fromExactText(String sourceLabel, String exactText) {
        if (exactText == null || exactText.isEmpty()) {
            return new DecodeBoxSelectionData(
                    sourceLabel, "", new byte[0], InputEncoding.UTF8, true, null);
        }
        boolean hasReplacementChar = exactText.indexOf('\uFFFD') >= 0;
        String notice =
                hasReplacementChar
                        ? DecodeBoxMessages.get("decodebox.context.notice.textBinaryLimitation")
                        : null;
        return new DecodeBoxSelectionData(
                sourceLabel,
                exactText,
                new byte[0],
                InputEncoding.UTF8,
                !hasReplacementChar,
                notice);
    }

    /**
     * Creates lossless transfer data from raw HTTP bytes. Valid displayable UTF-8 uses {@link
     * InputEncoding#UTF8}; binary or control-byte payloads use {@link InputEncoding#HEX}.
     */
    public static DecodeBoxSelectionData fromRawBytes(String sourceLabel, byte[] rawBytes) {
        if (rawBytes == null || rawBytes.length == 0) {
            return new DecodeBoxSelectionData(
                    sourceLabel, "", new byte[0], InputEncoding.UTF8, true, null);
        }
        String latin1 = new String(rawBytes, StandardCharsets.ISO_8859_1);
        DecodedPayload decoded = PayloadCodec.fromSdkByteString(latin1);
        if (!decoded.isBinary() && decoded.getText() != null) {
            // Note: Swing JTextArea normalizes CRLF -> LF; if rawBytes contain CRLF in a body
            // and exact byte preservation matters (binary), callers can still switch views,
            // whereas textual HTTP messages remain readable UTF-8 for immediate inspect().
            return new DecodeBoxSelectionData(
                    sourceLabel, decoded.getText(), rawBytes, InputEncoding.UTF8, true, null);
        }
        return new DecodeBoxSelectionData(
                sourceLabel,
                null,
                rawBytes,
                InputEncoding.HEX,
                true,
                DecodeBoxMessages.get(
                        "decodebox.context.notice.binaryHex",
                        PayloadCodec.formatByteSize(rawBytes.length)));
    }

    public boolean isEmpty() {
        return (textPayload == null || textPayload.isEmpty()) && rawBytes.length == 0;
    }

    public String displayTextForInput() {
        if (encoding == InputEncoding.HEX && rawBytes.length > 0) {
            return PayloadCodec.formatHex(rawBytes, true);
        }
        return textPayload != null ? textPayload : "";
    }

    public byte[] rawBytes() {
        return rawBytes.clone();
    }
}
