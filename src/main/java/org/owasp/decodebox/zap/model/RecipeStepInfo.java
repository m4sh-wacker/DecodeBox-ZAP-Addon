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

/** Immutable representation of an SDK {@code RecipeStep} returned by detection or auto-decode. */
public final class RecipeStepInfo {

    private final String uid;
    private final String opId;
    private final List<OperationArgInfo> args;
    private final boolean disabled;

    public RecipeStepInfo(String uid, String opId, List<OperationArgInfo> args, boolean disabled) {
        this.uid = uid;
        this.opId = opId;
        this.args =
                args == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(args));
        this.disabled = disabled;
    }

    public static RecipeStepInfo fromMap(Map<String, Object> map) {
        String uid = JsonCodec.asString(map, "uid", "");
        String opId = JsonCodec.asString(map, "opId", "");
        boolean disabled = JsonCodec.asBoolean(map, "disabled", false);
        List<OperationArgInfo> args = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("args"))) {
            args.add(OperationArgInfo.fromMap(JsonCodec.asMap(item)));
        }
        return new RecipeStepInfo(uid, opId, args, disabled);
    }

    public static List<RecipeStepInfo> listFromRaw(Object rawSteps) {
        List<RecipeStepInfo> steps = new ArrayList<>();
        for (Object item : JsonCodec.asList(rawSteps)) {
            steps.add(fromMap(JsonCodec.asMap(item)));
        }
        return steps;
    }

    public String getUid() {
        return uid;
    }

    public String getOpId() {
        return opId;
    }

    public List<OperationArgInfo> getArgs() {
        return args;
    }

    public boolean isDisabled() {
        return disabled;
    }

    public Map<String, Object> toStepMap() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("uid", uid);
        out.put("opId", opId);
        out.put("disabled", disabled);
        List<Map<String, Object>> rawArgs = new ArrayList<>(args.size());
        for (OperationArgInfo arg : args) {
            rawArgs.add(arg.toStepArgMap());
        }
        out.put("args", rawArgs);
        return out;
    }
}
