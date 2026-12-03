/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
package org.owasp.decodebox.zap.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

class DecodeBoxParamPersistenceTest {

    private static final String LEGACY_TEST_HOSTED_URL = "https://decodebox.m4sh.ir/api";

    @Test
    void shouldDefaultToBundledAndPersistAllFieldsAcrossZapRestarts(@TempDir Path tempDir)
            throws Exception {
        assertEquals("https://decodebox.owasp.org/api", SdkSecurityPolicy.DEFAULT_HOSTED_URL);
        assertEquals("https://decodebox.owasp.org/api", SdkSourceConfig.defaults().hostedUrl());

        Path configFile = tempDir.resolve("config.xml");

        ZapXmlConfiguration initialXml = new ZapXmlConfiguration();
        DecodeBoxParam firstParam = new DecodeBoxParam();
        firstParam.load(initialXml);

        // Fresh installs load the packaged SDK.
        SdkSourceConfig initial = firstParam.toSnapshot();
        assertEquals(SdkSourceMode.BUNDLED, initial.sourceMode());
        assertEquals("https://decodebox.owasp.org/api", initial.hostedUrl());
        assertEquals(SdkSecurityPolicy.DEFAULT_SELF_HOSTED_URL, initial.selfHostedUrl());

        // Persist custom settings, approvals (with colons/slashes/backslashes), and pin.
        SdkSourceConfig custom =
                new SdkSourceConfig(
                        SdkSourceMode.SELF_HOSTED,
                        SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                        "http://127.0.0.1:3000/api",
                        "a".repeat(64),
                        Map.of("url:http://127.0.0.1:3000/api", "b".repeat(64)));
        firstParam.applyFrom(custom);
        initialXml.save(configFile.toFile());

        // Simulate ZAP restart: new ZapXmlConfiguration loaded from disk + fresh DecodeBoxParam.
        ZapXmlConfiguration reloadedXml = new ZapXmlConfiguration(configFile.toFile());
        DecodeBoxParam secondParam = new DecodeBoxParam();
        secondParam.load(reloadedXml);
        SdkSourceConfig restored = secondParam.toSnapshot();

        assertEquals(SdkSourceMode.SELF_HOSTED, restored.sourceMode());
        assertEquals("https://decodebox.owasp.org/api", restored.hostedUrl());
        assertEquals("http://127.0.0.1:3000/api", restored.selfHostedUrl());
        assertEquals("a".repeat(64), restored.pinnedChecksum());
        assertEquals(
                "b".repeat(64), restored.approvedChecksums().get("url:http://127.0.0.1:3000/api"));

        secondParam.resetToDefaults();
        SdkSourceConfig afterReset = secondParam.toSnapshot();
        assertEquals(SdkSourceMode.BUNDLED, afterReset.sourceMode());
        assertEquals("https://decodebox.owasp.org/api", afterReset.hostedUrl());
        assertEquals("", afterReset.pinnedChecksum());
        assertTrue(afterReset.approvedChecksums().isEmpty());
    }

    @Test
    void shouldMigrateLegacyDefaultHostedUrlWithoutOverwritingOtherSettings(@TempDir Path tempDir)
            throws Exception {
        Path v1Config = tempDir.resolve("legacy-v1-config.xml");
        ZapXmlConfiguration legacyXml = new ZapXmlConfiguration();
        legacyXml.setProperty("decodebox[@version]", 1);
        legacyXml.setProperty("decodebox.sdk.sourceMode", SdkSourceMode.SELF_HOSTED.name());
        legacyXml.setProperty("decodebox.sdk.hostedUrl", LEGACY_TEST_HOSTED_URL);
        legacyXml.setProperty("decodebox.sdk.selfHostedUrl", "http://127.0.0.1:4000/api");
        legacyXml.setProperty("decodebox.sdk.embeddedOption", "LOCAL_FILE");
        legacyXml.setProperty("decodebox.sdk.localFilePath", "C:\\custom\\decodebox.js");
        legacyXml.setProperty("decodebox.sdk.pinnedChecksum", "d".repeat(64));
        legacyXml.setProperty("decodebox.ui.themeMode", DecodeBoxThemeMode.DARK.name());
        legacyXml.setProperty("decodebox.ui.editorFontSize", 16);
        legacyXml.setProperty("decodebox.ui.showLineNumbers", false);
        legacyXml.setProperty("decodebox.ui.inputWordWrap", true);
        legacyXml.setProperty("decodebox.ui.outputWordWrap", false);
        legacyXml.setProperty("decodebox.behavior.autoBake", false);
        legacyXml.setProperty("decodebox.behavior.liveDetection", false);
        legacyXml.setProperty("decodebox.behavior.decodeDepth", 32);
        legacyXml.save(v1Config.toFile());

        ZapXmlConfiguration migratedXml = new ZapXmlConfiguration(v1Config.toFile());
        DecodeBoxParam migratedParam = new DecodeBoxParam();
        migratedParam.load(migratedXml);

        assertEquals("https://decodebox.owasp.org/api", migratedParam.getHostedUrl());
        assertEquals(4, migratedXml.getInt("decodebox[@version]", -1));

        // Existing settings & user preferences must remain completely intact.
        assertEquals(SdkSourceMode.SELF_HOSTED, migratedParam.getSourceMode());
        assertEquals("http://127.0.0.1:4000/api", migratedParam.getSelfHostedUrl());
        assertEquals("d".repeat(64), migratedParam.getPinnedChecksum());
        assertEquals(DecodeBoxThemeMode.DARK, migratedParam.getThemeMode());
        assertEquals(16, migratedParam.getEditorFontSize());
        assertFalse(migratedParam.isShowLineNumbers());
        assertTrue(migratedParam.isInputWordWrap());
        assertFalse(migratedParam.isOutputWordWrap());
        assertFalse(migratedParam.isAutoBakeEnabled());
        assertFalse(migratedParam.isLiveDetectionEnabled());
        assertEquals(32, migratedParam.getDefaultDecodeDepth());

        // Saving and reloading preserves migrated official URL.
        migratedXml.save(v1Config.toFile());
        DecodeBoxParam afterRestart = new DecodeBoxParam();
        afterRestart.load(new ZapXmlConfiguration(v1Config.toFile()));
        assertEquals("https://decodebox.owasp.org/api", afterRestart.getHostedUrl());

        // Legacy EMBEDDED v2 XML must cleanly migrate to official HOSTED SDK.
        Path legacyEmbeddedFile = tempDir.resolve("legacy-embedded-v2.xml");
        ZapXmlConfiguration embeddedXml = new ZapXmlConfiguration();
        embeddedXml.setProperty("decodebox[@version]", 2);
        embeddedXml.setProperty("decodebox.sdk.sourceMode", "EMBEDDED");
        embeddedXml.setProperty("decodebox.sdk.embeddedOption", "BUNDLED");
        embeddedXml.setProperty("decodebox.sdk.hostedUrl", "https://decodebox.owasp.org/api");
        embeddedXml.save(legacyEmbeddedFile.toFile());

        ZapXmlConfiguration migratedEmbeddedXml =
                new ZapXmlConfiguration(legacyEmbeddedFile.toFile());
        DecodeBoxParam migratedEmbeddedParam = new DecodeBoxParam();
        migratedEmbeddedParam.load(migratedEmbeddedXml);
        assertEquals(SdkSourceMode.HOSTED, migratedEmbeddedParam.getSourceMode());
        assertEquals("https://decodebox.owasp.org/api", migratedEmbeddedParam.getHostedUrl());
        assertEquals(4, migratedEmbeddedXml.getInt("decodebox[@version]", -1));

        // Unversioned XML without @version attribute must also migrate exact legacy default.
        Path unversionedConfig = tempDir.resolve("legacy-unversioned.xml");
        ZapXmlConfiguration unversionedXml = new ZapXmlConfiguration();
        unversionedXml.setProperty("decodebox.sdk.sourceMode", SdkSourceMode.HOSTED.name());
        unversionedXml.setProperty("decodebox.sdk.hostedUrl", "  " + LEGACY_TEST_HOSTED_URL + "  ");
        unversionedXml.save(unversionedConfig.toFile());

        ZapXmlConfiguration loadedUnversioned = new ZapXmlConfiguration(unversionedConfig.toFile());
        DecodeBoxParam unversionedParam = new DecodeBoxParam();
        unversionedParam.load(loadedUnversioned);
        assertEquals(SdkSourceMode.HOSTED, unversionedParam.getSourceMode());
        assertEquals("https://decodebox.owasp.org/api", unversionedParam.getHostedUrl());
        assertEquals(4, loadedUnversioned.getInt("decodebox[@version]", -1));
    }

    @Test
    void shouldPreserveRemoteSelectionsAndTrustAcrossV3Upgrade() {
        for (SdkSourceMode mode : List.of(SdkSourceMode.HOSTED, SdkSourceMode.SELF_HOSTED)) {
            ZapXmlConfiguration xml = new ZapXmlConfiguration();
            DecodeBoxParam before = new DecodeBoxParam();
            before.load(xml);
            SdkSourceConfig existing =
                    new SdkSourceConfig(
                            mode,
                            "https://hosted.example/sdk",
                            "https://private.example/sdk",
                            "a".repeat(64),
                            Map.of("url:https://private.example/sdk", "b".repeat(64)));
            before.applyFrom(existing);
            xml.setProperty("decodebox[@version]", 3);
            DecodeBoxParam after = new DecodeBoxParam();
            after.load(xml);
            assertEquals(existing, after.toSnapshot());
            assertEquals(4, xml.getInt("decodebox[@version]"));
        }
    }

    @Test
    void shouldPreserveImplicitHostedForAnExistingProfileOnly() {
        ZapXmlConfiguration existing = new ZapXmlConfiguration();
        existing.setProperty("decodebox[@version]", 3);
        DecodeBoxParam param = new DecodeBoxParam();
        param.load(existing);
        assertEquals(SdkSourceMode.HOSTED, param.getSourceMode());

        ZapXmlConfiguration unversioned = new ZapXmlConfiguration();
        unversioned.setProperty("decodebox.sdk.hostedUrl", "https://old.example/sdk");
        param.load(unversioned);
        assertEquals(SdkSourceMode.HOSTED, param.getSourceMode());
        assertEquals("https://old.example/sdk", param.getHostedUrl());

        ZapXmlConfiguration fresh = new ZapXmlConfiguration();
        param.load(fresh);
        param.load(fresh);
        assertEquals(SdkSourceMode.BUNDLED, param.getSourceMode());
    }

    @Test
    void shouldPreserveCustomHostedEndpointsAcrossMigrationAndResetDefaultsRestoresOwasp(
            @TempDir Path tempDir) throws Exception {
        Path configFile = tempDir.resolve("custom-hosted-v1.xml");
        ZapXmlConfiguration xml = new ZapXmlConfiguration();
        xml.setProperty("decodebox[@version]", 1);
        xml.setProperty("decodebox.sdk.sourceMode", SdkSourceMode.HOSTED.name());
        xml.setProperty("decodebox.sdk.hostedUrl", "https://custom.decodebox.corp/custom/api");
        xml.setProperty("decodebox.behavior.autoBake", false);
        xml.save(configFile.toFile());

        ZapXmlConfiguration loadedXml = new ZapXmlConfiguration(configFile.toFile());
        DecodeBoxParam param = new DecodeBoxParam();
        param.load(loadedXml);

        assertEquals("https://custom.decodebox.corp/custom/api", param.getHostedUrl());
        assertFalse(param.isAutoBakeEnabled());
        assertEquals(4, loadedXml.getInt("decodebox[@version]", -1));

        loadedXml.save(configFile.toFile());
        DecodeBoxParam restarted = new DecodeBoxParam();
        restarted.load(new ZapXmlConfiguration(configFile.toFile()));
        assertEquals("https://custom.decodebox.corp/custom/api", restarted.getHostedUrl());

        restarted.resetToDefaults();
        assertEquals("https://decodebox.owasp.org/api", restarted.getHostedUrl());
        assertTrue(restarted.isAutoBakeEnabled());
    }

    @Test
    void shouldDefaultSelfHostedToPort3000WhilePreservingCustomConfiguredSelfHostedUrl(
            @TempDir Path tempDir) throws Exception {
        ZapXmlConfiguration freshXml = new ZapXmlConfiguration();
        DecodeBoxParam freshParam = new DecodeBoxParam();
        freshParam.load(freshXml);
        assertEquals("http://127.0.0.1:3000/api", freshParam.getSelfHostedUrl());
        assertEquals("http://127.0.0.1:3000/api", SdkSourceConfig.defaults().selfHostedUrl());

        Path configFile = tempDir.resolve("custom-selfhosted.xml");
        ZapXmlConfiguration xml = new ZapXmlConfiguration();
        xml.setFile(configFile.toFile());
        DecodeBoxParam param = new DecodeBoxParam();
        param.load(xml);
        param.setSourceMode(SdkSourceMode.SELF_HOSTED);
        param.setSelfHostedUrl("http://127.0.0.1:8080/api");
        param.saveImmediately();

        DecodeBoxParam reloaded = new DecodeBoxParam();
        reloaded.load(new ZapXmlConfiguration(configFile.toFile()));
        assertEquals(SdkSourceMode.SELF_HOSTED, reloaded.getSourceMode());
        assertEquals("http://127.0.0.1:8080/api", reloaded.getSelfHostedUrl());
    }
}
