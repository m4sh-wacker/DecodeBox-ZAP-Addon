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
package org.owasp.decodebox.zap.ui;

import java.awt.Component;
import java.awt.Dimension;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JPanel;

/** Keeps related controls together, lining up text baselines even across different Swing UIs. */
final class ResponsiveBar extends JPanel {
    private static final long serialVersionUID = 1L;
    private final List<List<Component>> groups;
    private final int gap;
    private int lastHeight;

    @SafeVarargs
    ResponsiveBar(int gap, List<Component>... groups) {
        super(null);
        this.gap = gap;
        this.groups = new ArrayList<>();
        for (var group : groups) {
            this.groups.add(group);
            group.forEach(this::add);
        }
    }

    @Override
    public Dimension getPreferredSize() {
        int width = getWidth();
        if (width == 0 && getParent() != null) {
            width = getParent().getWidth();
        }
        return arrange(width, false);
    }

    @Override
    public void doLayout() {
        Dimension preferred = arrange(getWidth(), true);
        if (lastHeight != preferred.height) {
            lastHeight = preferred.height;
            // Width changes can alter the row count after the parent measured this bar.
            revalidate();
        }
    }

    private Dimension arrange(int width, boolean layout) {
        Insets in = getInsets();
        int available = width <= 0 ? Integer.MAX_VALUE : Math.max(1, width - in.left - in.right);
        int y = in.top;
        int naturalWidth = 0;
        Row row = new Row();
        for (int i = 0; i < groups.size(); i++) {
            List<Item> items =
                    groups.get(i).stream().filter(Component::isVisible).map(Item::new).toList();
            if (items.isEmpty()) continue;
            int groupWidth =
                    items.stream().mapToInt(item -> item.size.width).sum()
                            + (items.size() - 1) * gap;
            naturalWidth += (naturalWidth == 0 ? 0 : gap) + groupWidth;
            // Wrap before a whole group. Split it only when it cannot fit on a row by itself.
            if (!row.items.isEmpty() && row.width + gap + groupWidth > available) {
                y += row.finish(in.left, y, available, layout) + 4;
                row = new Row();
            }
            for (Item item : items) {
                if (!row.items.isEmpty() && row.width + gap + item.size.width > available) {
                    y += row.finish(in.left, y, available, layout) + 4;
                    row = new Row();
                }
                row.add(item, i > 0);
            }
        }
        y += row.finish(in.left, y, available, layout);
        return new Dimension(naturalWidth + in.left + in.right, y + in.bottom);
    }

    private record Item(Component component, Dimension size, int baseline) {
        Item(Component component) {
            this(component, component.getPreferredSize());
        }

        Item(Component component, Dimension size) {
            this(component, size, component.getBaseline(size.width, size.height));
        }
    }

    private final class Row {
        final List<Item> items = new ArrayList<>();
        int width, ascent, descent, height;
        Item trailing;

        void add(Item item, boolean end) {
            if (end && trailing == null) trailing = item;
            width += (items.isEmpty() ? 0 : gap) + item.size.width;
            items.add(item);
            int baseline = item.baseline();
            if (baseline >= 0) {
                ascent = Math.max(ascent, baseline);
                descent = Math.max(descent, item.size.height - baseline);
            }
            height = Math.max(height, Math.max(item.size.height, ascent + descent));
        }

        int finish(int x, int y, int available, boolean layout) {
            if (layout) {
                for (var item : items) {
                    if (item == trailing) x += Math.max(0, available - width);
                    int baseline = item.baseline();
                    int offset =
                            baseline < 0
                                    ? (height - item.size.height) / 2
                                    : (height - ascent - descent) / 2 + ascent - baseline;
                    item.component.setBounds(
                            x, y + offset, Math.min(available, item.size.width), item.size.height);
                    x += item.size.width + gap;
                }
            }
            return height;
        }
    }
}
