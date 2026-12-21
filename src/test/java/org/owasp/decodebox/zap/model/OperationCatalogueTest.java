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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class OperationCatalogueTest {

    private static OperationCatalogue sampleCatalogue() {
        return new OperationCatalogue(
                List.of(
                        new OperationInfo(
                                "to-base64",
                                "To Base64",
                                "Data format",
                                "Encodes data as Base64.",
                                List.of("btoa", "base64 encode"),
                                List.of(
                                        new OperationArgInfo(
                                                "Alphabet",
                                                ArgType.OPTION,
                                                "A-Za-z0-9+/=",
                                                List.of("A-Za-z0-9+/=", "A-Za-z0-9-_"),
                                                Map.of(
                                                        "A-Za-z0-9+/=",
                                                        "Standard (RFC 4648)",
                                                        "A-Za-z0-9-_",
                                                        "URL safe (RFC 4648 §5)"),
                                                null,
                                                null,
                                                null,
                                                null,
                                                null)),
                                false),
                        new OperationInfo(
                                "from-base64",
                                "From Base64",
                                "Data format",
                                "Decodes Base64-encoded data.",
                                List.of("atob", "b64"),
                                List.of(),
                                false),
                        new OperationInfo(
                                "sha-256",
                                "SHA-256",
                                "Hashing",
                                "Computes the SHA-256 message digest.",
                                List.of("sha256"),
                                List.of(),
                                false),
                        new OperationInfo(
                                "fork",
                                "Fork",
                                "Flow control",
                                "Splits input across branches.",
                                List.of("split and map"),
                                List.of(),
                                true)));
    }

    @Test
    void shouldSearchCaseInsensitivelyAcrossNameIdAliasesAndCategory() {
        OperationCatalogue cat = sampleCatalogue();

        Map<String, List<OperationInfo>> byAlias = cat.searchGrouped("ATOB");
        assertEquals(
                List.of("from-base64"),
                byAlias.get("Data format").stream().map(OperationInfo::getId).toList());

        Map<String, List<OperationInfo>> byCategory = cat.searchGrouped("HASHING");
        assertEquals(
                List.of("sha-256"),
                byCategory.get("Hashing").stream().map(OperationInfo::getId).toList());

        Map<String, List<OperationInfo>> byId = cat.searchGrouped("sha-256");
        assertEquals("sha-256", byId.get("Hashing").get(0).getId());

        Map<String, List<OperationInfo>> flow = cat.searchGrouped("fork");
        assertTrue(flow.get("Flow control").get(0).isFlowControl());
    }

    @Test
    void shouldFormatOptionLabelsWithoutLosingRawValue() {
        OperationArgInfo arg =
                sampleCatalogue().findById("to-base64").orElseThrow().getArgs().get(0);
        assertEquals("Standard (RFC 4648): A-Za-z0-9+/=", arg.formatOptionDisplay("A-Za-z0-9+/="));
    }
}
