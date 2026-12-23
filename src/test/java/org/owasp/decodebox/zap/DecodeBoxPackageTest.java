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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipFile;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.Test;
import org.owasp.decodebox.zap.sdk.BundledSdk;
import org.owasp.decodebox.zap.sdk.SdkSecurityPolicy;
import org.w3c.dom.Element;
import org.zaproxy.zap.control.AddOn;

class DecodeBoxPackageTest {
    private static final String HOME = "addon.decodebox";
    private static final String HELP = "org/owasp/decodebox/zap/resources/help/";

    @Test
    void zapCanReadTheManifestAndTheArchiveContainsTheVerifiedSdk() throws Exception {
        Path path = Path.of(System.getProperty("decodebox.archive"));
        AddOn addon = new AddOn(path);
        assertEquals("decodebox", addon.getId());
        assertEquals("DecodeBox", addon.getName());
        assertEquals(System.getProperty("decodebox.version"), addon.getVersion().toString());
        assertEquals(System.getProperty("decodebox.zapVersion"), addon.getNotBeforeVersion());
        assertTrue(addon.getExtensions().contains(ExtensionDecodeBox.class.getName()));
        assertTrue(addon.getIdsAddOnDependencies().contains("graaljs"));

        try (ZipFile zip = new ZipFile(path.toFile())) {
            byte[] packaged = read(zip, BundledSdk.RESOURCE.substring(1));
            assertEquals(1_185_621, packaged.length);
            assertArrayEquals(
                    java.nio.file.Files.readAllBytes(
                            Path.of("src/main/resources/decodebox/decodebox.js")),
                    packaged);
            assertEquals(
                    "234011aae90d5aaeaa194e3ddb9b9e4e2cab0ea137ce7df69a5d2e1ad9e08d8d",
                    SdkSecurityPolicy.SDK_SHA256);
            String sdk = SdkSecurityPolicy.validateAndDecodeBundleBytes(packaged, path.toString());
            assertEquals(BundledSdk.load(), sdk);
            assertTrue(sdk.contains("The OWASP Foundation and the OWASP DecodeBox contributors"));
            assertTrue(sdk.contains("Apache License"));
            assertTrue(sdk.contains("## @exodus/bytes"));
            assertTrue(sdk.contains("## whatwg-url"));
            String notice = new String(read(zip, "decodebox/SDK-NOTICE.txt"), UTF_8);
            assertTrue(notice.contains(SdkSecurityPolicy.SDK_SHA256));
            assertTrue(notice.contains("44cd2128bccbd742f5bc4f6446ad25671939bbe2"));
            assertTrue(notice.contains("v0.4.0"));
            try (var bridge =
                    ExtensionDecodeBox.class.getResourceAsStream("/decodebox/zap-bridge.js")) {
                assertNotNull(bridge);
                assertArrayEquals(bridge.readAllBytes(), read(zip, "decodebox/zap-bridge.js"));
            }
        }
    }

    @Test
    void defaultHelpSetResolvesTheOptionsTopicAndNavigation() throws Exception {
        try (ZipFile zip = new ZipFile(System.getProperty("decodebox.archive"))) {
            assertEquals(1, zip.stream().filter(entry -> entry.getName().endsWith(".hs")).count());
            var set = xml(zip, HELP + "helpset.hs");
            String home = set.getElementsByTagName("homeID").item(0).getTextContent();
            assertEquals(HOME, home);
            var mapRef = (Element) set.getElementsByTagName("mapref").item(0);
            assertEquals("map.jhm", mapRef.getAttribute("location"));
            var data = set.getElementsByTagName("data");
            assertEquals(3, data.getLength());
            var views = new HashSet<String>();
            for (int i = 0; i < data.getLength(); i++) {
                views.add(data.item(i).getTextContent());
            }
            assertEquals(Set.of("toc.xml", "index.xml", "JavaHelpSearch"), views);
            assertTrue(read(zip, HELP + "JavaHelpSearch/DOCS").length > 0);
        }
    }

    @Test
    void allHelpTargetsAreNamespacedAndNavigationResolvesToPackagedTopics() throws Exception {
        try (ZipFile zip = new ZipFile(System.getProperty("decodebox.archive"))) {
            var topics = xml(zip, HELP + "map.jhm").getElementsByTagName("mapID");
            var targets = new HashSet<String>();
            for (int i = 0; i < topics.getLength(); i++) {
                var topic = (Element) topics.item(i);
                String target = topic.getAttribute("target");
                assertTrue(target.equals(HOME) || target.startsWith(HOME + "."), target);
                assertTrue(targets.add(target), target);
                byte[] page = read(zip, HELP + topic.getAttribute("url"));
                assertTrue(page.length > 0, target);
                if (target.equals(HOME)) {
                    assertTrue(new String(page, UTF_8).contains("<h1>OWASP DecodeBox</h1>"));
                }
            }
            assertTrue(targets.contains(HOME));
            for (String file : Set.of("toc.xml", "index.xml")) {
                var navigation = xml(zip, HELP + file);
                var items = navigation.getElementsByTagName(navigation.getTagName() + "item");
                assertTrue(items.getLength() > 0, file);
                var navTargets = new java.util.ArrayList<String>();
                for (int i = 0; i < items.getLength(); i++) {
                    // Parent items (User Guide, Add Ons) only group entries and have no target.
                    String target = ((Element) items.item(i)).getAttribute("target");
                    if (!target.isEmpty()) {
                        navTargets.add(target);
                    }
                }
                assertEquals(HOME, navTargets.get(0));
                for (String target : navTargets) {
                    assertTrue(targets.contains(target), target);
                }
            }
        }
    }

    private static Element xml(ZipFile zip, String path) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        return factory.newDocumentBuilder()
                .parse(new ByteArrayInputStream(read(zip, path)))
                .getDocumentElement();
    }

    private static byte[] read(ZipFile zip, String name) throws IOException {
        var entry = zip.getEntry(name);
        assertNotNull(entry, name);
        try (var stream = zip.getInputStream(entry)) {
            return stream.readAllBytes();
        }
    }
}
