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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.awt.GraphicsEnvironment;
import java.awt.Toolkit;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import javax.swing.KeyStroke;
import org.junit.jupiter.api.Test;

class ShortcutsTest {
    @Test
    void formatsLocalizedKeysAndModifiersOnce() {
        for (int mask :
                new int[] {
                    InputEvent.CTRL_DOWN_MASK,
                    InputEvent.META_DOWN_MASK,
                    InputEvent.META_DOWN_MASK
                            | InputEvent.SHIFT_DOWN_MASK
                            | InputEvent.ALT_DOWN_MASK
                }) {
            assertEquals(
                    InputEvent.getModifiersExText(mask)
                            + "+"
                            + KeyEvent.getKeyText(KeyEvent.VK_ENTER),
                    Shortcuts.text(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, mask)));
        }
        assertEquals(
                KeyEvent.getKeyText(KeyEvent.VK_ESCAPE),
                Shortcuts.text(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0)));
    }

    @Test
    void usesPlatformMenuKeyOrHeadlessFallback() {
        int mask =
                GraphicsEnvironment.isHeadless()
                        ? InputEvent.CTRL_DOWN_MASK
                        : Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        assertEquals(KeyStroke.getKeyStroke(KeyEvent.VK_K, mask), Shortcuts.FIND);
        assertEquals(KeyStroke.getKeyStroke(KeyEvent.VK_B, mask), Shortcuts.SIDEBAR);
        assertEquals(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, mask), Shortcuts.RUN);
        assertEquals(KeyStroke.getKeyStroke(KeyEvent.VK_Z, mask), Shortcuts.UNDO);
        assertEquals(KeyStroke.getKeyStroke(KeyEvent.VK_Y, mask), Shortcuts.REDO);
        assertEquals(
                KeyStroke.getKeyStroke(KeyEvent.VK_C, InputEvent.ALT_DOWN_MASK), Shortcuts.COPY);
        assertEquals(
                KeyStroke.getKeyStroke(KeyEvent.VK_2, InputEvent.ALT_DOWN_MASK), Shortcuts.HINTS);
    }
}
