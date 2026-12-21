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
import java.util.List;
import java.util.Map;
import org.owasp.decodebox.zap.DecodeBoxMessages;

/** Immutable metadata for a single DecodeBox SDK operation. */
public final class OperationInfo {

    private final String id;
    private final String name;
    private final String category;
    private final String description;
    private final List<String> aliases;
    private final List<OperationArgInfo> args;
    private final boolean flowControl;

    public OperationInfo(
            String id,
            String name,
            String category,
            String description,
            List<String> aliases,
            List<OperationArgInfo> args,
            boolean flowControl) {
        this.id = id;
        this.name = name;
        this.category = category;
        this.description = description;
        this.aliases =
                aliases == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(aliases));
        this.args =
                args == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(args));
        this.flowControl = flowControl;
    }

    public static OperationInfo fromMap(Map<String, Object> map) {
        String id = JsonCodec.asString(map, "id", "");
        String name = JsonCodec.asString(map, "name", id);
        String category =
                JsonCodec.asString(map, "category", DecodeBoxMessages.get("decodebox.ops.other"));
        String description = JsonCodec.asString(map, "description", "");
        boolean flowControl = JsonCodec.asBoolean(map, "isFlowControl", false);

        List<String> aliases = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("aliases"))) {
            aliases.add(JsonCodec.asString(item));
        }

        List<OperationArgInfo> args = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("args"))) {
            args.add(OperationArgInfo.fromMap(JsonCodec.asMap(item)));
        }

        return new OperationInfo(id, name, category, description, aliases, args, flowControl);
    }

    public String getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getCategory() {
        return category;
    }

    public String getDescription() {
        return description;
    }

    public List<String> getAliases() {
        return aliases;
    }

    public List<OperationArgInfo> getArgs() {
        return args;
    }

    public boolean isFlowControl() {
        return flowControl;
    }

    @Override
    public String toString() {
        return name;
    }
}
