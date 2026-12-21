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
package org.owasp.decodebox.zap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.ResourceBundle;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.zaproxy.zap.extension.script.ExtensionScript;

class ExtensionDecodeBoxI18nTest {

    @Test
    void shouldExposeMatchingI18nPrefixAndDependencies() {
        ExtensionDecodeBox ext = new ExtensionDecodeBox();
        assertEquals("decodebox", ext.getI18nPrefix());
        assertTrue(ext.getDependencies().contains(ExtensionScript.class));
        assertTrue(ext.canUnload());
    }

    @Test
    void shouldResolveAllMessageKeysWithDecodeBoxPrefix() {
        ResourceBundle bundle =
                ResourceBundle.getBundle("org.owasp.decodebox.zap.resources.Messages", Locale.ROOT);
        assertNotNull(bundle);
        assertEquals("DecodeBox", bundle.getString("decodebox.panel.title"));
        assertEquals("Run", bundle.getString("decodebox.action.execute"));
        assertEquals("Detect", bundle.getString("decodebox.action.detect"));

        for (String key : bundle.keySet()) {
            assertTrue(
                    key.startsWith("decodebox."),
                    "All message keys must start with 'decodebox.': " + key);
            String val = DecodeBoxMessages.get(key);
            assertFalse(val.startsWith("!") && val.endsWith("!"), "Unresolved key: " + key);
        }
    }

    @Test
    void shouldBundleOfficialOwaspLogoAssetsAtRequiredResolutions() throws Exception {
        try (InputStream svgStream =
                ExtensionDecodeBox.class.getResourceAsStream(
                        "/org/owasp/decodebox/zap/resources/decodebox.svg")) {
            assertNotNull(svgStream, "Official SVG emblem must be bundled");
            String svg = new String(svgStream.readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(svg.contains("<svg"), "Valid SVG header expected");
            assertTrue(svg.contains("M15.897 20.503"), "Official OWASP hornet path expected");
            assertTrue(svg.contains("#9D4EDD"), "Official OWASP accent color expected");
        }

        String[] pngPaths = {
            "/org/owasp/decodebox/zap/resources/decodebox.png",
            "/org/owasp/decodebox/zap/resources/decodebox-32.png",
            "/org/owasp/decodebox/zap/resources/decodebox-64.png",
            "/org/owasp/decodebox/zap/resources/decodebox-mask.png"
        };
        int[] expectedSizes = {16, 32, 64, 256};
        for (int i = 0; i < pngPaths.length; i++) {
            try (InputStream is = ExtensionDecodeBox.class.getResourceAsStream(pngPaths[i])) {
                assertNotNull(is, "Missing logo resource: " + pngPaths[i]);
                BufferedImage img = ImageIO.read(is);
                assertNotNull(img, "Unreadable logo image: " + pngPaths[i]);
                assertEquals(expectedSizes[i], img.getWidth());
                assertEquals(expectedSizes[i], img.getHeight());
                assertEquals(0, (img.getRGB(0, 0) >>> 24), "Transparent corners required");
            }
        }

        assertEquals(3, DecodeBoxIcons.officialLogoImages().size());

        for (int size : new int[] {16, 20, 28, 72}) {
            javax.swing.Icon darkIcon = DecodeBoxIcons.owaspMark(size, DecodeBoxTheme.DARK::accent);
            javax.swing.Icon lightIcon =
                    DecodeBoxIcons.owaspMark(size, DecodeBoxTheme.LIGHT::faintText);
            BufferedImage canvas = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
            Graphics2D g = canvas.createGraphics();
            darkIcon.paintIcon(null, g, 0, 0);
            lightIcon.paintIcon(null, g, 0, 0);
            g.dispose();

            int nonTransparent = 0;
            for (int y = 0; y < size; y++) {
                for (int x = 0; x < size; x++) {
                    if ((canvas.getRGB(x, y) >>> 24) > 0) {
                        nonTransparent++;
                    }
                }
            }
            assertTrue(nonTransparent > size, "Rendered OWASP logo must draw visible pixels");
        }
    }
}
