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
package org.owasp.decodebox.zap.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

class DecodeBoxParamPersistenceTest {

    @Test
    void ignoresLegacySdkKeysAndPreservesPreferencesAcrossRestarts(@TempDir Path tempDir)
            throws Exception {
        Path v1Config = tempDir.resolve("config.xml");
        ZapXmlConfiguration legacyXml = new ZapXmlConfiguration();
        legacyXml.setProperty("decodebox[@version]", 1);
        legacyXml.setProperty("decodebox.sdk.sourceMode", "SELF_HOSTED");
        legacyXml.setProperty("decodebox.sdk.hostedUrl", "not a URL");
        legacyXml.setProperty("decodebox.sdk.selfHostedUrl", "http://127.0.0.1:4000/api");
        legacyXml.setProperty("decodebox.sdk.embeddedOption", "LOCAL_FILE");
        legacyXml.setProperty("decodebox.sdk.localFilePath", "missing.js");
        legacyXml.setProperty("decodebox.sdk.pinnedChecksum", "invalid");
        legacyXml.setProperty("decodebox.sdk.approvedChecksumsB64", "%%%");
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

        assertEquals(DecodeBoxThemeMode.DARK, migratedParam.getThemeMode());
        assertEquals(16, migratedParam.getEditorFontSize());
        assertFalse(migratedParam.isShowLineNumbers());
        assertTrue(migratedParam.isInputWordWrap());
        assertFalse(migratedParam.isOutputWordWrap());
        assertFalse(migratedParam.isAutoBakeEnabled());
        assertFalse(migratedParam.isLiveDetectionEnabled());
        assertEquals(32, migratedParam.getDefaultDecodeDepth());

        migratedParam.toggleFavourite("from-base64");
        migratedXml.save(v1Config.toFile());
        DecodeBoxParam afterRestart = new DecodeBoxParam();
        afterRestart.load(new ZapXmlConfiguration(v1Config.toFile()));
        assertEquals(
                migratedParam.toUiPreferencesSnapshot(), afterRestart.toUiPreferencesSnapshot());
        assertTrue(afterRestart.getFavourites().contains("from-base64"));
        afterRestart.resetToDefaults();
        assertEquals(DecodeBoxUiPreferences.defaults(), afterRestart.toUiPreferencesSnapshot());
        assertTrue(afterRestart.getFavourites().contains("from-base64"));
    }
}
