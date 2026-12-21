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

import java.awt.Container;
import java.awt.Dimension;
import java.awt.Insets;
import javax.swing.JTextArea;
import javax.swing.text.View;

/** Measure wrapped help text without resizing the component during a layout query. */
final class WrappedLabel extends JTextArea {
    private static final long serialVersionUID = 1L;

    WrappedLabel(String text) {
        super(text);
    }

    @Override
    public Dimension getPreferredSize() {
        Container parent = getParent();
        int width = 120;
        if (parent != null) {
            Insets padding = parent.getInsets();
            width = Math.max(width, parent.getWidth() - padding.left - padding.right);
        }
        Insets border = getInsets();
        View view = getUI().getRootView(this);
        view.setSize(width - border.left - border.right, Short.MAX_VALUE);
        return new Dimension(
                width,
                (int) Math.ceil(view.getPreferredSpan(View.Y_AXIS)) + border.top + border.bottom);
    }

    @Override
    public Dimension getMaximumSize() {
        return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
    }
}
