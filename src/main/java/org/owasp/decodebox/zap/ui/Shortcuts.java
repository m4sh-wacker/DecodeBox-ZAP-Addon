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

import java.awt.GraphicsEnvironment;
import java.awt.Toolkit;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import javax.swing.KeyStroke;

/** Key strokes shared by the workbench input maps and their labels. */
final class Shortcuts {
    private static final int MENU_MASK =
            GraphicsEnvironment.isHeadless()
                    ? InputEvent.CTRL_DOWN_MASK
                    : Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();

    static final KeyStroke FIND = KeyStroke.getKeyStroke(KeyEvent.VK_K, MENU_MASK);
    static final KeyStroke RUN = KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, MENU_MASK);
    static final KeyStroke SIDEBAR = KeyStroke.getKeyStroke(KeyEvent.VK_B, MENU_MASK);
    static final KeyStroke HINTS = KeyStroke.getKeyStroke(KeyEvent.VK_2, InputEvent.ALT_DOWN_MASK);
    static final KeyStroke COPY = KeyStroke.getKeyStroke(KeyEvent.VK_C, InputEvent.ALT_DOWN_MASK);
    static final KeyStroke UNDO = KeyStroke.getKeyStroke(KeyEvent.VK_Z, MENU_MASK);
    static final KeyStroke REDO = KeyStroke.getKeyStroke(KeyEvent.VK_Y, MENU_MASK);

    private Shortcuts() {}

    static String text(KeyStroke stroke) {
        String modifiers = InputEvent.getModifiersExText(stroke.getModifiers());
        String key = KeyEvent.getKeyText(stroke.getKeyCode());
        return modifiers.isEmpty() ? key : modifiers + "+" + key;
    }
}
