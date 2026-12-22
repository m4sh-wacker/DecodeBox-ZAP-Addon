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

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import org.owasp.decodebox.zap.DecodeBoxMessages;

/**
 * Lossless conversion between Java text/bytes and DecodeBox's byte-string representation.
 *
 * <p>In DecodeBox, binary outputs are returned as JS strings whose code units in U+0000..U+00FF
 * represent raw unsigned bytes, while valid UTF-8 sequences inside those bytes represent Unicode
 * text. This codec preserves raw bytes for binary payloads so Swing text components cannot corrupt
 * control bytes, NUL bytes, or CRLF sequences.
 */
public final class PayloadCodec {

    private static final HexFormat SPACED_HEX = HexFormat.ofDelimiter(" ");
    private static final HexFormat COMPACT_HEX = HexFormat.of();

    private PayloadCodec() {}

    /** Encodes user-entered input text into exact bytes according to the selected input mode. */
    public static byte[] encodeInput(String text, InputEncoding encoding) {
        if (text == null || text.isEmpty()) {
            return new byte[0];
        }
        return switch (encoding) {
            case UTF8 -> text.getBytes(StandardCharsets.UTF_8);
            case RAW_BYTES -> encodeLatin1(text);
            case HEX -> decodeHex(text);
            case BASE64 -> decodeBase64(text);
        };
    }

    /** Interprets a raw SDK output string using DecodeBox's byte-string rules. */
    public static DecodedPayload fromSdkByteString(String rawByteString) {
        if (rawByteString == null || rawByteString.isEmpty()) {
            return new DecodedPayload(new byte[0], "", false, "");
        }

        byte[] rawBytes = extractBytes(rawByteString);
        String utf8 = tryDecodeUtf8(rawBytes);
        if (utf8 != null && isDisplayableText(utf8)) {
            return new DecodedPayload(rawBytes, utf8, false, utf8);
        }

        String lossyText =
                utf8 != null
                        ? escapeNonPrintableText(utf8)
                        : new String(rawBytes, StandardCharsets.ISO_8859_1);
        return new DecodedPayload(rawBytes, null, true, lossyText);
    }

    /** Extracts raw bytes from an SDK byte-string (Latin-1 if all <= 0xFF, else UTF-8). */
    public static byte[] extractBytes(String byteString) {
        for (int i = 0; i < byteString.length(); i++) {
            if (byteString.charAt(i) > 0xFF) {
                return byteString.getBytes(StandardCharsets.UTF_8);
            }
        }
        byte[] out = new byte[byteString.length()];
        for (int i = 0; i < byteString.length(); i++) {
            out[i] = (byte) byteString.charAt(i);
        }
        return out;
    }

    /** Formats bytes as a standard 16-byte-per-line hexdump matching DecodeBox's Hexdump view. */
    public static String formatHexdump(byte[] bytes) {
        if (bytes.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int offset = 0; offset < bytes.length; offset += 16) {
            if (offset > 0) {
                sb.append('\n');
            }
            sb.append(HexFormat.of().toHexDigits(offset)).append("  ");
            StringBuilder ascii = new StringBuilder(16);
            for (int i = 0; i < 16; i++) {
                if (offset + i < bytes.length) {
                    int b = bytes[offset + i] & 0xFF;
                    HexFormat.of().toHexDigits(sb, (byte) b);
                    ascii.append((b >= 0x20 && b <= 0x7E) ? (char) b : '.');
                } else {
                    sb.append("  ");
                }
                if (i < 15) {
                    sb.append(' ');
                }
            }
            sb.append("  |").append(ascii).append('|');
        }
        return sb.toString();
    }

    public static String formatHex(byte[] bytes, boolean spaced) {
        if (bytes.length == 0) {
            return "";
        }
        return spaced ? SPACED_HEX.formatHex(bytes) : COMPACT_HEX.formatHex(bytes);
    }

    public static String formatBase64(byte[] bytes) {
        if (bytes.length == 0) {
            return "";
        }
        return Base64.getEncoder().encodeToString(bytes);
    }

    public static String formatByteSize(long n) {
        if (n < 1024) {
            return DecodeBoxMessages.get(
                    n == 1 ? "decodebox.size.byte" : "decodebox.size.bytes", String.valueOf(n));
        }
        if (n < 1024L * 1024L) {
            return DecodeBoxMessages.get("decodebox.size.kb", String.format("%.1f", n / 1024.0));
        }
        return DecodeBoxMessages.get(
                "decodebox.size.mb", String.format("%.1f", n / (1024.0 * 1024.0)));
    }

    public static int countLines(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        int lines = 1;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == '\n') {
                lines++;
            }
        }
        return lines;
    }

    /** Collapses line breaks/runs of whitespace into single spaces and truncates cleanly. */
    public static String abbreviateSingleLine(String text, int maxChars) {
        if (text == null || text.isEmpty() || maxChars <= 0) {
            return "";
        }
        String single = text.replaceAll("[\\r\\n\\t]+", " ").trim();
        if (single.length() <= maxChars) {
            return single;
        }
        int end = maxChars <= 3 ? maxChars : maxChars - 1;
        return single.substring(0, end) + "\u2026";
    }

    private static byte[] encodeLatin1(String text) {
        byte[] out = new byte[text.length()];
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c > 0xFF) {
                throw new IllegalArgumentException(
                        DecodeBoxMessages.get(
                                "decodebox.input.invalidLatin1",
                                String.format("%04X", (int) c),
                                String.valueOf(i)));
            }
            out[i] = (byte) c;
        }
        return out;
    }

    private static byte[] decodeHex(String text) {
        StringBuilder cleaned = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isWhitespace(c)) {
                if ((c == '0'
                                && i + 1 < text.length()
                                && (text.charAt(i + 1) == 'x' || text.charAt(i + 1) == 'X'))
                        && (i == 0 || Character.isWhitespace(text.charAt(i - 1)))) {
                    i++; // skip optional 0x prefix
                    continue;
                }
                if (Character.digit(c, 16) < 0) {
                    throw new IllegalArgumentException(
                            DecodeBoxMessages.get("decodebox.input.invalidHex", c));
                }
                cleaned.append(c);
            }
        }
        if (cleaned.length() % 2 != 0) {
            throw new IllegalArgumentException(DecodeBoxMessages.get("decodebox.input.oddHex"));
        }
        return COMPACT_HEX.parseHex(cleaned.toString());
    }

    private static byte[] decodeBase64(String text) {
        StringBuilder cleaned = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isWhitespace(c)) {
                cleaned.append(c);
            }
        }
        String normalized = cleaned.toString().replace('-', '+').replace('_', '/');
        try {
            return Base64.getDecoder().decode(normalized);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(
                    DecodeBoxMessages.get("decodebox.input.invalidBase64", ex.getMessage()), ex);
        }
    }

    private static String tryDecodeUtf8(byte[] bytes) {
        try {
            CharBuffer decoded =
                    StandardCharsets.UTF_8
                            .newDecoder()
                            .onMalformedInput(CodingErrorAction.REPORT)
                            .onUnmappableCharacter(CodingErrorAction.REPORT)
                            .decode(ByteBuffer.wrap(bytes));
            return decoded.toString();
        } catch (CharacterCodingException ex) {
            return null;
        }
    }

    private static boolean isDisplayableText(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\r') {
                // Lone CR (not part of CRLF) would be mangled by Swing Document.
                if (i + 1 >= text.length() || text.charAt(i + 1) != '\n') {
                    return false;
                }
            } else if ((c < 0x20 && c != '\t' && c != '\n') || c == 0x7F) {
                return false;
            }
        }
        return true;
    }

    private static String escapeNonPrintableText(String text) {
        StringBuilder sb = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
                sb.append(String.format("\\x%02x", (int) c));
            } else if (c == 0x7F) {
                sb.append("\\x7f");
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
