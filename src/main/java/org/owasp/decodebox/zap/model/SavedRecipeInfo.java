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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.owasp.decodebox.zap.DecodeBoxMessages;

/** Persistent named user recipe containing SDK {@link RecipeStepInfo} steps. */
public record SavedRecipeInfo(
        String id, String name, List<RecipeStepInfo> steps, long savedAtEpochMs) {

    public SavedRecipeInfo {
        id = id == null ? "" : id;
        name =
                (name == null || name.isBlank())
                        ? DecodeBoxMessages.get("decodebox.library.untitled")
                        : name.trim();
        steps = steps == null ? List.of() : List.copyOf(steps);
    }

    public static SavedRecipeInfo fromMap(Map<String, Object> map) {
        return new SavedRecipeInfo(
                JsonCodec.asString(map, "id", ""),
                JsonCodec.asString(map, "name", ""),
                RecipeStepInfo.listFromRaw(map.get("steps")),
                (long) JsonCodec.asDouble(map, "savedAt", 0.0));
    }

    public Map<String, Object> toMap() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", id);
        out.put("name", name);
        out.put("savedAt", savedAtEpochMs);
        List<Map<String, Object>> serializedSteps = new ArrayList<>(steps.size());
        for (RecipeStepInfo step : steps) {
            serializedSteps.add(step.toStepMap());
        }
        out.put("steps", serializedSteps);
        return out;
    }
}
