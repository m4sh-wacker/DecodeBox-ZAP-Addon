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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JsonCodecTest {

    @Test
    void shouldPreserveStringsStartingWithBracketsOrBraces() {
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("brace", "{\"a\":1}");
        input.put("bracket", "[1, 2, 3]");
        input.put("literal", "null");
        input.put("unicode", "café ☕ سلام");
        input.put("controls", "line1\nline2\t\u0000\u001f");

        String json = JsonCodec.stringify(input);
        Map<String, Object> parsed = JsonCodec.parseObject(json);

        assertEquals("{\"a\":1}", parsed.get("brace"));
        assertEquals("[1, 2, 3]", parsed.get("bracket"));
        assertEquals("null", parsed.get("literal"));
        assertEquals("café ☕ سلام", parsed.get("unicode"));
        assertEquals("line1\nline2\t\u0000\u001f", parsed.get("controls"));
    }

    @Test
    void shouldRoundTripPrimitivesArraysAndNestedObjects() {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("ok", true);
        root.put("count", 504L);
        root.put("ratio", 0.95);
        root.put("empty", null);
        root.put("items", List.of("a", 2L, false));

        Map<String, Object> parsed = JsonCodec.parseObject(JsonCodec.stringify(root));
        assertEquals(Boolean.TRUE, parsed.get("ok"));
        assertEquals(504L, parsed.get("count"));
        assertEquals(0.95, (Double) parsed.get("ratio"), 1e-9);
        assertNull(parsed.get("empty"));
        assertInstanceOf(List.class, parsed.get("items"));
        assertEquals(List.of("a", 2L, false), parsed.get("items"));
    }

    @Test
    void shouldRejectMalformedJson() {
        assertThrows(IllegalArgumentException.class, () -> JsonCodec.parse("{bad"));
        assertThrows(IllegalArgumentException.class, () -> JsonCodec.parse("{\"a\":1} trailing"));
    }
}
