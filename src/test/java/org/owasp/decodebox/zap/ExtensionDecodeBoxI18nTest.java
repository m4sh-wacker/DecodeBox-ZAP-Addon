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
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.MessageFormat;
import java.util.ListResourceBundle;
import java.util.Locale;
import java.util.Properties;
import java.util.ResourceBundle;
import java.util.regex.Pattern;
import javax.imageio.ImageIO;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;
import org.owasp.decodebox.zap.model.InputEncoding;
import org.owasp.decodebox.zap.model.OutputViewMode;
import org.owasp.decodebox.zap.ui.OperationSelectorPanel;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.extension.script.ExtensionScript;
import org.zaproxy.zap.utils.I18N;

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
    void usesSingularOnlyForOneItem() {
        assertEquals("1 byte", org.owasp.decodebox.zap.model.PayloadCodec.formatByteSize(1));
        assertEquals("2 bytes", org.owasp.decodebox.zap.model.PayloadCodec.formatByteSize(2));
        for (int n : new int[] {0, 1, 2}) {
            String suffix = n == 1 ? "" : "s";
            assertEquals(
                    "size · " + n + " line" + suffix,
                    DecodeBoxMessages.get("decodebox.input.meta", "size", n));
            assertEquals(
                    n + " layer" + suffix,
                    DecodeBoxMessages.get("decodebox.detect.layersCount", n));
            assertEquals(
                    "SDK (" + n + " operation" + suffix + ")",
                    DecodeBoxMessages.get("decodebox.header.sdk.operations", "SDK", n));
            assertEquals(
                    n + " candidate" + suffix, DecodeBoxMessages.get("decodebox.detect.count", n));
            assertEquals(
                    "Exported " + n + " recipe" + suffix + " to test.",
                    DecodeBoxMessages.get("decodebox.library.exported", n, "test"));
        }
    }

    @Test
    void everyMessageReferenceHasOneNonEmptyDefaultAndValidFormatting() throws Exception {
        Properties defaults =
                new Properties() {
                    @Override
                    public synchronized Object put(Object key, Object value) {
                        assertFalse(containsKey(key), "Duplicate message: " + key);
                        return super.put(key, value);
                    }
                };
        try (var stream =
                ExtensionDecodeBox.class.getResourceAsStream("resources/Messages.properties")) {
            assertNotNull(stream);
            defaults.load(new InputStreamReader(stream, StandardCharsets.UTF_8));
        }
        for (String key : defaults.stringPropertyNames()) {
            String value = defaults.getProperty(key);
            assertFalse(value.isBlank(), key);
            if (value.contains("{")) {
                var format = new MessageFormat(value, Locale.ROOT);
                for (int n : new int[] {1, 2, 13}) {
                    // Include arguments nested in choice patterns as well as top-level ones.
                    String rendered = format.format(new Object[] {n, n, n, n});
                    assertFalse(rendered.matches(".*\\{\\d.*"), key);
                }
            }
        }
        // Includes keys passed indirectly through enums and UI helpers. Swing
        // client properties use a single suffix without a section name.
        var keyPattern = Pattern.compile("\"(decodebox\\.(?:name|desc|[\\w]+\\.[\\w.]+))\"");
        try (var paths = Files.walk(Path.of("src/main/java"))) {
            for (var file : paths.filter(path -> path.toString().endsWith(".java")).toList()) {
                var matcher = keyPattern.matcher(Files.readString(file));
                while (matcher.find()) {
                    assertTrue(
                            defaults.containsKey(matcher.group(1)), file + " " + matcher.group(1));
                }
            }
        }
        for (String key :
                java.util.List.of("decodebox.name", "decodebox.desc", "decodebox.panel.title")) {
            assertTrue(defaults.containsKey(key), key);
        }
    }

    @Test
    void standaloneMessagesPreserveQuotesUnicodeAndLayerCounts() {
        var original = Constant.messages;
        try {
            Constant.messages = null;
            assertEquals(
                    "Step 2: unknown SDK operation 'a'b{0}Ω'.",
                    DecodeBoxMessages.get("decodebox.recipe.unknownOp", 2, "a'b{0}Ω"));
            assertEquals(
                    "Invalid hexadecimal character '?' in input.",
                    DecodeBoxMessages.get("decodebox.input.invalidHex", '?'));
            assertEquals(
                    "one layer of Base64",
                    DecodeBoxMessages.get("decodebox.detect.wrapping", 1, "one", "Base64"));
            assertEquals(
                    "two layers of Base64",
                    DecodeBoxMessages.get(
                            "decodebox.detect.wrapping",
                            2,
                            DecodeBoxMessages.get("decodebox.detect.countWord", 2),
                            "Base64"));
            assertEquals("13", DecodeBoxMessages.get("decodebox.detect.countWord", 13));
            assertEquals(
                    "two URLs", DecodeBoxMessages.get("decodebox.detect.indicator.url", 2, "two"));
        } finally {
            Constant.messages = original;
        }
    }

    @Test
    void usesZapOverridesForControlsAndAccessibilityWithoutChangingStoredValues() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var original = Constant.messages;
                    try {
                        Constant.messages = new I18N(Locale.ENGLISH);
                        Constant.messages.addMessageBundle(
                                "decodebox",
                                new ListResourceBundle() {
                                    {
                                        setParent(
                                                ResourceBundle.getBundle(
                                                        "org.owasp.decodebox.zap.resources.Messages",
                                                        Locale.ROOT));
                                    }

                                    @Override
                                    protected Object[][] getContents() {
                                        return new Object[][] {
                                            {"decodebox.header.quickSearch", "Search Ω"},
                                            {"decodebox.ops.search.tooltip", "Ω {0}"},
                                            {"decodebox.input.raw", "Raw Ω"},
                                            {"decodebox.output.mode.text", "Text Ω"},
                                            {"decodebox.settings.theme.dark", "Dark Ω"}
                                        };
                                    }
                                });
                        var search = new OperationSelectorPanel().getSearchField();
                        assertEquals("Search Ω", search.getAccessibleContext().getAccessibleName());
                        assertTrue(search.getToolTipText().startsWith("Ω "));
                        assertFalse(search.getToolTipText().contains("{0}"));
                        assertEquals("Raw Ω", InputEncoding.RAW_BYTES.toString());
                        assertEquals("Text Ω", OutputViewMode.TEXT.toString());
                        assertEquals("Dark Ω", DecodeBoxThemeMode.DARK.toString());
                        assertEquals("DARK", DecodeBoxThemeMode.DARK.name());
                        assertEquals("DecodeBox", DecodeBoxMessages.get("decodebox.panel.title"));
                    } finally {
                        Constant.messages = original;
                    }
                });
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
