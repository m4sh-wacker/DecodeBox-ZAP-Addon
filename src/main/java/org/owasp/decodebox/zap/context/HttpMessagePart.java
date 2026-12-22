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

import org.owasp.decodebox.zap.DecodeBoxMessages;

/** Explicit HTTP message sections offered when sending from History or Sites entries. */
public enum HttpMessagePart {
    FULL_REQUEST("decodebox.context.part.request"),
    REQUEST_BODY("decodebox.context.part.requestBody"),
    FULL_RESPONSE("decodebox.context.part.response"),
    RESPONSE_BODY("decodebox.context.part.responseBody");

    private final String labelKey;

    HttpMessagePart(String labelKey) {
        this.labelKey = labelKey;
    }

    public String getLabel() {
        return DecodeBoxMessages.get(labelKey);
    }
}
