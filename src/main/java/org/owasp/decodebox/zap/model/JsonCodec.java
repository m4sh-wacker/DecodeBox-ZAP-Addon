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

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.owasp.decodebox.zap.DecodeBoxMessages;

/**
 * Minimal self-contained RFC-8259 JSON parser and serializer.
 *
 * <p>Avoids external library quirks such as auto-coercing string values that begin with {@code '{'}
 * or {@code '['}.
 */
public final class JsonCodec {

    private JsonCodec() {}

    public static Object parse(String json) {
        if (json == null) {
            throw new IllegalArgumentException(DecodeBoxMessages.get("decodebox.json.null"));
        }
        Parser parser = new Parser(json);
        Object value = parser.parseValue();
        parser.skipWhitespace();
        if (!parser.atEnd()) {
            throw new IllegalArgumentException(
                    DecodeBoxMessages.get("decodebox.json.trailing", String.valueOf(parser.pos)));
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String json) {
        Object parsed = parse(json);
        if (!(parsed instanceof Map<?, ?>)) {
            throw new IllegalArgumentException(DecodeBoxMessages.get("decodebox.json.object"));
        }
        return (Map<String, Object>) parsed;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> parseArray(String json) {
        Object parsed = parse(json);
        if (!(parsed instanceof List<?>)) {
            throw new IllegalArgumentException(DecodeBoxMessages.get("decodebox.json.array"));
        }
        return (List<Object>) parsed;
    }

    public static String stringify(Object value) {
        StringBuilder sb = new StringBuilder();
        writeValue(sb, value);
        return sb.toString();
    }

    /**
     * Serializes {@code value} with 2-space JSON indentation matching {@code JSON.stringify(...,
     * null, 2)}.
     */
    public static String stringifyPretty(Object value) {
        StringBuilder sb = new StringBuilder();
        writeValuePretty(sb, value, 0);
        return sb.toString();
    }

    private static void writeValuePretty(StringBuilder sb, Object value, int indent) {
        if (value instanceof Map<?, ?> map) {
            if (map.isEmpty()) {
                sb.append("{}");
                return;
            }
            sb.append("{\n");
            int nextIndent = indent + 2;
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!first) {
                    sb.append(",\n");
                }
                first = false;
                sb.append(" ".repeat(nextIndent));
                writeString(sb, String.valueOf(entry.getKey()));
                sb.append(": ");
                writeValuePretty(sb, entry.getValue(), nextIndent);
            }
            sb.append('\n').append(" ".repeat(indent)).append('}');
        } else if (value instanceof Iterable<?> iterable) {
            List<Object> items = new ArrayList<>();
            for (Object item : iterable) {
                items.add(item);
            }
            if (items.isEmpty()) {
                sb.append("[]");
                return;
            }
            sb.append("[\n");
            int nextIndent = indent + 2;
            for (int i = 0; i < items.size(); i++) {
                if (i > 0) {
                    sb.append(",\n");
                }
                sb.append(" ".repeat(nextIndent));
                writeValuePretty(sb, items.get(i), nextIndent);
            }
            sb.append('\n').append(" ".repeat(indent)).append(']');
        } else {
            writeValue(sb, value);
        }
    }

    private static void writeValue(StringBuilder sb, Object value) {
        if (value == null) {
            sb.append("null");
        } else if (value instanceof Boolean b) {
            sb.append(b ? "true" : "false");
        } else if (value instanceof Number n) {
            double d = n.doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                throw new IllegalArgumentException(DecodeBoxMessages.get("decodebox.json.number"));
            }
            if (value instanceof Integer || value instanceof Long) {
                sb.append(n);
            } else if (d == Math.rint(d) && Math.abs(d) <= 9007199254740991.0) {
                sb.append((long) d);
            } else {
                sb.append(n);
            }
        } else if (value instanceof String s) {
            writeString(sb, s);
        } else if (value instanceof Map<?, ?> map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                writeString(sb, String.valueOf(entry.getKey()));
                sb.append(':');
                writeValue(sb, entry.getValue());
            }
            sb.append('}');
        } else if (value instanceof Iterable<?> iterable) {
            sb.append('[');
            boolean first = true;
            for (Object item : iterable) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                writeValue(sb, item);
            }
            sb.append(']');
        } else {
            writeString(sb, String.valueOf(value));
        }
    }

    private static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20 || c == 0x2028 || c == 0x2029) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    public static String asString(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    public static String asString(Map<String, Object> map, String key) {
        return asString(map, key, null);
    }

    public static String asString(Map<String, Object> map, String key, String fallback) {
        Object v = map.get(key);
        return v == null ? fallback : String.valueOf(v);
    }

    public static boolean asBoolean(Map<String, Object> map, String key, boolean fallback) {
        Object v = map.get(key);
        if (v instanceof Boolean b) {
            return b;
        }
        return fallback;
    }

    public static double asDouble(Map<String, Object> map, String key, double fallback) {
        Object v = map.get(key);
        if (v instanceof Number n) {
            return n.doubleValue();
        }
        return fallback;
    }

    public static Double asNullableDouble(Map<String, Object> map, String key) {
        Object v = map.get(key);
        if (v instanceof Number n) {
            return n.doubleValue();
        }
        return null;
    }

    public static int asInt(Map<String, Object> map, String key, int fallback) {
        Object v = map.get(key);
        if (v instanceof Number n) {
            return n.intValue();
        }
        return fallback;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> asMap(Object value) {
        if (value instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        return Collections.emptyMap();
    }

    @SuppressWarnings("unchecked")
    public static List<Object> asList(Object value) {
        if (value instanceof List<?> list) {
            return (List<Object>) list;
        }
        return Collections.emptyList();
    }

    private static final class Parser {
        private final String src;
        private int pos;

        Parser(String src) {
            this.src = src;
        }

        boolean atEnd() {
            return pos >= src.length();
        }

        void skipWhitespace() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        Object parseValue() {
            skipWhitespace();
            if (atEnd()) {
                throw error(DecodeBoxMessages.get("decodebox.json.end"));
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> parseObject();
                case '[' -> parseArray();
                case '"' -> parseString();
                case 't' -> parseLiteral("true", Boolean.TRUE);
                case 'f' -> parseLiteral("false", Boolean.FALSE);
                case 'n' -> parseLiteral("null", null);
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield parseNumber();
                    }
                    throw error(DecodeBoxMessages.get("decodebox.json.character", c));
                }
            };
        }

        private Map<String, Object> parseObject() {
            expect('{');
            Map<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (peek('}')) {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                String key = parseString();
                skipWhitespace();
                expect(':');
                Object val = parseValue();
                map.put(key, val);
                skipWhitespace();
                if (peek('}')) {
                    pos++;
                    return map;
                }
                expect(',');
            }
        }

        private List<Object> parseArray() {
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (peek(']')) {
                pos++;
                return list;
            }
            while (true) {
                list.add(parseValue());
                skipWhitespace();
                if (peek(']')) {
                    pos++;
                    return list;
                }
                expect(',');
            }
        }

        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw error(DecodeBoxMessages.get("decodebox.json.escape"));
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> sb.append(parseUnicodeEscape());
                        default ->
                                throw error(
                                        DecodeBoxMessages.get(
                                                "decodebox.json.invalidEscape", "\\" + esc));
                    }
                } else {
                    sb.append(c);
                }
            }
            throw error(DecodeBoxMessages.get("decodebox.json.string"));
        }

        private char parseUnicodeEscape() {
            if (pos + 4 > src.length()) {
                throw error(DecodeBoxMessages.get("decodebox.json.unicode"));
            }
            int code = 0;
            for (int i = 0; i < 4; i++) {
                char hex = src.charAt(pos++);
                int digit = Character.digit(hex, 16);
                if (digit < 0) {
                    throw error(DecodeBoxMessages.get("decodebox.json.invalidUnicode", hex));
                }
                code = (code << 4) | digit;
            }
            return (char) code;
        }

        private Object parseLiteral(String literal, Object value) {
            if (!src.startsWith(literal, pos)) {
                throw error(DecodeBoxMessages.get("decodebox.json.expected", literal));
            }
            pos += literal.length();
            return value;
        }

        private Number parseNumber() {
            int start = pos;
            if (peek('-')) {
                pos++;
            }
            consumeDigits();
            boolean isFloat = false;
            if (peek('.')) {
                isFloat = true;
                pos++;
                consumeDigits();
            }
            if (peek('e') || peek('E')) {
                isFloat = true;
                pos++;
                if (peek('+') || peek('-')) {
                    pos++;
                }
                consumeDigits();
            }
            String token = src.substring(start, pos);
            if (!isFloat) {
                try {
                    return Long.parseLong(token);
                } catch (NumberFormatException ignored) {
                    // Fall through to double if out of Long range.
                }
            }
            return Double.parseDouble(token);
        }

        private void consumeDigits() {
            int start = pos;
            while (pos < src.length() && Character.isDigit(src.charAt(pos))) {
                pos++;
            }
            if (pos == start) {
                throw error(DecodeBoxMessages.get("decodebox.json.digit"));
            }
        }

        private boolean peek(char expected) {
            return pos < src.length() && src.charAt(pos) == expected;
        }

        private void expect(char expected) {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw error(DecodeBoxMessages.get("decodebox.json.expected", expected));
            }
            pos++;
        }

        private IllegalArgumentException error(String message) {
            return new IllegalArgumentException(
                    DecodeBoxMessages.get("decodebox.json.position", message, String.valueOf(pos)));
        }
    }
}
