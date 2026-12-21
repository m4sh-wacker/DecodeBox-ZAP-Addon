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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Component;
import java.awt.Container;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.Rectangle;
import java.awt.event.KeyEvent;
import java.awt.event.KeyListener;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.util.List;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.plaf.basic.BasicHTML;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;

class OperationSelectorPanelTest {

    private static final String SPECIAL_NAME = "<html>A & B</html>";

    private static OperationSelectorPanel panel() {
        OperationSelectorPanel panel = new OperationSelectorPanel();
        panel.setThemeSupplier(() -> DecodeBoxTheme.LIGHT);
        OperationInfo encode =
                new OperationInfo(
                        "encode", "To Base64", "Format", "", List.of("btoa"), List.of(), false);
        OperationInfo special =
                new OperationInfo(
                        "special", SPECIAL_NAME, "Format", "", List.of(), List.of(), false);
        panel.setCatalogue(new OperationCatalogue(List.of(encode, special)));
        return panel;
    }

    @Test
    void doubleClickUsesOriginalOperationWhenTheFirstClickReordersRecentRows() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    OperationSelectorPanel panel = panel();
                    panel.getSearchField().setText("b");
                    JList<?> list = panel.getExplorerList();
                    list.setSize(300, 240);
                    labelAt(list, 2, SPECIAL_NAME);
                    Rectangle row = list.getCellBounds(2, 2);
                    var activations = new java.util.ArrayList<String>();
                    panel.addOperationActivatedListener(op -> activations.add(op.getId()));
                    panel.addSelectionListener(
                            op -> panel.setPersonalLists(List.of(), List.of(op.getId())));
                    for (int click = 1; click <= 2; click++) {
                        list.dispatchEvent(
                                new MouseEvent(
                                        list,
                                        MouseEvent.MOUSE_CLICKED,
                                        1000L + click,
                                        0,
                                        row.x + 40,
                                        row.y + row.height / 2,
                                        click,
                                        false,
                                        MouseEvent.BUTTON1));
                        if (click == 1) {
                            labelAt(list, 2, "Format");
                            assertTrue(activations.isEmpty());
                        }
                    }
                    assertEquals(List.of("special"), activations);
                    assertEquals("special", panel.getSelectedOperation().getId());
                });
    }

    @ParameterizedTest
    @CsvSource({
        "base64, To Base64, Base64",
        "bAsE64, To Base64, Base64",
        "Se6, To Base64, se6",
        "A & B, " + SPECIAL_NAME + ", A & B"
    })
    void shouldPaintOnlyTheMatchingCharactersInTheAccentColor(
            String query, String name, String expectedMatch) throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    OperationSelectorPanel panel = panel();
                    panel.getSearchField().setText(query);
                    assertEquals(1, panel.getMatchedOperationCount());
                    JList<?> list = panel.getExplorerList();
                    JLabel title = labelAt(list, list.getSelectedIndex(), name);
                    assertNull(title.getClientProperty(BasicHTML.propertyKey));
                    Rectangle accent = accentBounds(title);
                    assertTrue(accent.width > 0);
                    int start = name.indexOf(expectedMatch);
                    Font font = title.getFont();
                    int left = title.getFontMetrics(font).stringWidth(name.substring(0, start));
                    int width =
                            title.getFontMetrics(font.deriveFont(Font.BOLD))
                                    .stringWidth(expectedMatch);
                    // Allow for glyph bearings and pixel rounding across platforms.
                    assertEquals(left, accent.x, 3);
                    assertEquals(left + width, accent.x + accent.width, 3);
                });
    }

    @Test
    void shouldClearHighlightWhenTheRendererIsReusedForCategoriesAliasesOrEmptySearch()
            throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    OperationSelectorPanel panel = panel();
                    panel.selectOperationById("special");
                    JList<?> list = panel.getExplorerList();
                    panel.getSearchField().setText("base64");
                    JLabel title = labelAt(list, 1, "To Base64");
                    assertTrue(accentBounds(title).width > 0);
                    assertSame(title, labelAt(list, 0, "Format"));
                    assertTrue(accentBounds(title).isEmpty());

                    panel.getSearchField().setText("btoa");
                    assertSame(title, labelAt(list, 1, "To Base64"));
                    assertEquals("btoa", labelAt(list, 1, "btoa").getText());
                    assertTrue(accentBounds(title).isEmpty());

                    panel.getSearchField().setText("absent");
                    assertEquals(0, panel.getMatchedOperationCount());
                    assertEquals(0, list.getModel().getSize());
                    panel.getSearchField().setText("");
                    assertEquals(2, panel.getMatchedOperationCount());
                    assertSame(title, labelAt(list, 2, SPECIAL_NAME));
                    assertNull(title.getClientProperty(BasicHTML.propertyKey));
                    assertTrue(accentBounds(title).isEmpty());
                });
    }

    @Test
    void shouldHighlightPersonalAndRankedRowsWhileNavigatingSearchResults() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    OperationSelectorPanel panel = panel();
                    panel.setPersonalLists(List.of("special"), List.of("encode"));
                    JTextField search = panel.getSearchField();
                    search.setText("b");
                    JList<?> list = panel.getExplorerList();
                    assertEquals(2, panel.getMatchedOperationCount());
                    labelAt(list, 0, "Recent");
                    assertTrue(accentBounds(labelAt(list, 1, "To Base64")).width > 0);
                    labelAt(list, 2, "Favourites");
                    assertTrue(accentBounds(labelAt(list, 3, SPECIAL_NAME)).width > 0);
                    labelAt(list, 4, "Format");
                    // The "btoa" alias prefix ranks ahead of the substring in the other title.
                    labelAt(list, 5, "To Base64");
                    labelAt(list, 6, SPECIAL_NAME);
                    assertEquals(1, list.getSelectedIndex());
                    pressKey(search, KeyEvent.VK_DOWN);
                    assertEquals(3, list.getSelectedIndex());
                    pressKey(search, KeyEvent.VK_ENTER);
                    assertEquals("special", panel.getSelectedOperation().getId());
                });
    }

    private static void pressKey(JTextField search, int keyCode) {
        KeyEvent event =
                new KeyEvent(search, KeyEvent.KEY_PRESSED, 0, 0, keyCode, KeyEvent.CHAR_UNDEFINED);
        for (KeyListener listener : search.getKeyListeners()) {
            listener.keyPressed(event);
        }
    }

    private static <T> JLabel labelAt(JList<T> list, int row, String text) {
        Component cell =
                list.getCellRenderer()
                        .getListCellRendererComponent(
                                list,
                                list.getModel().getElementAt(row),
                                row,
                                list.isSelectedIndex(row),
                                false);
        JLabel label = findLabel(cell, text);
        if (label == null) {
            throw new AssertionError("Missing plain label for " + text + " in row " + row);
        }
        return label;
    }

    private static JLabel findLabel(Component component, String text) {
        if (component instanceof JLabel label && text.equals(label.getText())) {
            return label;
        }
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                JLabel found = findLabel(child, text);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    private static Rectangle accentBounds(JLabel label) {
        label.setSize(label.getPreferredSize());
        BufferedImage image =
                new BufferedImage(label.getWidth(), label.getHeight(), BufferedImage.TYPE_INT_ARGB);
        Graphics2D graphics = image.createGraphics();
        try {
            label.paint(graphics);
        } finally {
            graphics.dispose();
        }
        Rectangle bounds = new Rectangle();
        for (int y = 0; y < image.getHeight(); y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                if (image.getRGB(x, y) == DecodeBoxTheme.LIGHT.accentText().getRGB()) {
                    Rectangle pixel = new Rectangle(x, y, 1, 1);
                    bounds = bounds.isEmpty() ? pixel : bounds.union(pixel);
                }
            }
        }
        return bounds;
    }
}
