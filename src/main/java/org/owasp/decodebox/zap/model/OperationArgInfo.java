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

/** Immutable metadata for a single DecodeBox operation argument. */
public final class OperationArgInfo {

    private final String name;
    private final ArgType type;
    private final Object value;
    private final List<String> options;
    private final Map<String, String> optionLabels;
    private final List<String> toggleValues;
    private final String toggleValue;
    private final String hint;
    private final Double min;
    private final Double max;

    public OperationArgInfo(
            String name,
            ArgType type,
            Object value,
            List<String> options,
            Map<String, String> optionLabels,
            List<String> toggleValues,
            String toggleValue,
            String hint,
            Double min,
            Double max) {
        this.name = name;
        this.type = type;
        this.value = value;
        this.options =
                options == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(options));
        this.optionLabels =
                optionLabels == null
                        ? Collections.emptyMap()
                        : Collections.unmodifiableMap(new LinkedHashMap<>(optionLabels));
        this.toggleValues =
                toggleValues == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(toggleValues));
        this.toggleValue = toggleValue;
        this.hint = hint;
        this.min = min;
        this.max = max;
    }

    public static OperationArgInfo fromMap(Map<String, Object> map) {
        String name = JsonCodec.asString(map, "name", "");
        ArgType type = ArgType.fromWire(JsonCodec.asString(map, "type", "string"));
        Object rawValue = map.get("value");

        List<String> options = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("options"))) {
            options.add(JsonCodec.asString(item));
        }

        Map<String, String> optionLabels = new LinkedHashMap<>();
        for (Map.Entry<String, Object> entry :
                JsonCodec.asMap(map.get("optionLabels")).entrySet()) {
            optionLabels.put(entry.getKey(), JsonCodec.asString(entry.getValue()));
        }

        List<String> toggleValues = new ArrayList<>();
        for (Object item : JsonCodec.asList(map.get("toggleValues"))) {
            toggleValues.add(JsonCodec.asString(item));
        }

        String toggleValue = JsonCodec.asString(map.get("toggleValue"));
        String hint = JsonCodec.asString(map.get("hint"));
        Double min = JsonCodec.asNullableDouble(map, "min");
        Double max = JsonCodec.asNullableDouble(map, "max");

        return new OperationArgInfo(
                name,
                type,
                rawValue,
                options,
                optionLabels,
                toggleValues,
                toggleValue,
                hint,
                min,
                max);
    }

    public String getName() {
        return name;
    }

    public ArgType getType() {
        return type;
    }

    public Object getValue() {
        return value;
    }

    public List<String> getOptions() {
        return options;
    }

    public Map<String, String> getOptionLabels() {
        return optionLabels;
    }

    public List<String> getToggleValues() {
        return toggleValues;
    }

    public String getToggleValue() {
        return toggleValue;
    }

    public String getHint() {
        return hint;
    }

    public Double getMin() {
        return min;
    }

    public Double getMax() {
        return max;
    }

    /** Formats an option using SDK {@code optionLabels} semantics ({@code Label: option}). */
    public String formatOptionDisplay(String option) {
        String label = optionLabels.get(option);
        return (label != null && !label.isEmpty()) ? label + ": " + option : option;
    }

    /** Validate against the installed catalogue, never the options or bounds in an import. */
    public boolean acceptsValue(Object candidate) {
        return switch (type) {
            case STRING, TEXTAREA, TOGGLE_STRING -> candidate instanceof String;
            case OPTION ->
                    candidate instanceof String s && (options.isEmpty() || options.contains(s));
            case NUMBER ->
                    candidate instanceof Number n
                            && Double.isFinite(n.doubleValue())
                            && (min == null || n.doubleValue() >= min)
                            && (max == null || n.doubleValue() <= max);
            case BOOLEAN -> candidate instanceof Boolean;
        };
    }

    public OperationArgInfo withValue(Object nextValue) {
        return new OperationArgInfo(
                name,
                type,
                nextValue,
                options,
                optionLabels,
                toggleValues,
                toggleValue,
                hint,
                min,
                max);
    }

    public OperationArgInfo withToggle(String nextToggleValue, Object nextValue) {
        return new OperationArgInfo(
                name,
                type,
                nextValue,
                options,
                optionLabels,
                toggleValues,
                nextToggleValue,
                hint,
                min,
                max);
    }

    public Map<String, Object> toStepArgMap() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("name", name);
        out.put("type", type.wireName());
        out.put("value", value);
        if (!options.isEmpty()) {
            out.put("options", options);
        }
        if (!optionLabels.isEmpty()) {
            out.put("optionLabels", optionLabels);
        }
        if (!toggleValues.isEmpty()) {
            out.put("toggleValues", toggleValues);
        }
        if (toggleValue != null) {
            out.put("toggleValue", toggleValue);
        }
        if (hint != null) {
            out.put("hint", hint);
        }
        if (min != null) {
            out.put("min", min);
        }
        if (max != null) {
            out.put("max", max);
        }
        return out;
    }
}
