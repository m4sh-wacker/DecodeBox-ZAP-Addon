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

import java.awt.Component;
import java.nio.file.Path;
import java.util.List;
import java.util.ResourceBundle;
import java.util.concurrent.CompletableFuture;
import javax.swing.JButton;
import javax.swing.SwingUtilities;
import org.apache.commons.configuration.FileConfiguration;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.ui.DecodeBoxPanel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.extension.option.OptionsParamView;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.view.WorkbenchPanel;
import org.zaproxy.zap.utils.ZapXmlConfiguration;
import org.zaproxy.zap.view.TabbedPanel2;
import org.zaproxy.zap.view.TabbedPanelTab;

/**
 * Verifies DecodeBox's native ZAP {@link AbstractPanel} + {@link WorkbenchPanel} + {@link
 * TabbedPanel2} visibility and pin behavior across clean and existing ZAP user profiles.
 */
class ZapTabVisibilityAndPinningTest {

    private static final String PIN_CONFIG_KEY = "view.tab.pin.DecodeBox";

    @BeforeAll
    static void initZap(@TempDir Path tempZapHome) {
        Constant.setZapHome(tempZapHome.toAbsolutePath().toString());
        Constant.getInstance();
        Constant.messages.addMessageBundle(
                ExtensionDecodeBox.PREFIX,
                ResourceBundle.getBundle("org.owasp.decodebox.zap.resources.Messages"));
    }

    @AfterAll
    static void shutdownLogs() {
        LogManager.shutdown();
    }

    @Test
    void cleanProfileShowsAndPinsDecodeBoxByDefaultWithWorkingPinButton(@TempDir Path tempDir)
            throws Exception {
        ZapXmlConfiguration xml = new ZapXmlConfiguration();
        xml.setFile(tempDir.resolve("config.xml").toFile());
        Model.getSingleton().getOptionsParam().load(xml);
        OptionsParamView viewParam = Model.getSingleton().getOptionsParam().getViewParam();

        NoopStubEngine engine = new NoopStubEngine();
        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];
        WorkbenchPanel[] wbRef = new WorkbenchPanel[1];

        try {
            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxParam param = new DecodeBoxParam();
                        DecodeBoxSdkController ctrl = new DecodeBoxSdkController(param, engine);
                        DecodeBoxPanel panel = new DecodeBoxPanel(ctrl, null, null);
                        panelRef[0] = panel;

                        assertTrue(panel.isShowByDefault(), "DecodeBox should show by default");
                        assertTrue(panel.isHideable(), "DecodeBox must remain hideable/pinnable");
                        assertFalse(panel.isLocked(), "DecodeBox must never be locked");

                        AbstractPanel req = new AbstractPanel();
                        req.setName("Request");
                        AbstractPanel resp = new AbstractPanel();
                        resp.setName("Response");
                        WorkbenchPanel wb = new WorkbenchPanel(viewParam, req, resp);
                        wbRef[0] = wb;

                        AbstractPanel history = new AbstractPanel();
                        history.setName("History");
                        history.setShowByDefault(true);
                        wb.addPanel(history, WorkbenchPanel.PanelType.WORK);
                        wb.addPanel(panel, WorkbenchPanel.PanelType.WORK);

                        TabbedPanel2 workTabs = wb.getTabbedWork();
                        assertTrue(
                                workTabs.isTabVisible(panel),
                                "DecodeBox tab must be visible by default on clean profile");
                        assertTrue(
                                panel.isPinned(),
                                "DecodeBox tab must default to pinned when no prior user setting exists");

                        panel.setTabFocus();
                        int idx = workTabs.indexOfComponent(panel);
                        assertTrue(idx >= 0);
                        Component tabComp = workTabs.getTabComponentAt(idx);
                        assertTrue(tabComp instanceof TabbedPanelTab);
                        TabbedPanelTab tab = (TabbedPanelTab) tabComp;
                        JButton pinBtn = findPinButton(tab);
                        JButton closeBtn = findCloseButton(tab);
                        assertNotNull(pinBtn);
                        assertTrue(pinBtn.isVisible(), "Pin button must be visible when selected");
                        assertTrue(pinBtn.isEnabled(), "Pin button must be enabled when selected");
                        assertFalse(
                                closeBtn.isVisible(),
                                "Close button is hidden while pinned on selected tab");

                        // Unpin via native ZAP pin button -> persists false in config.xml
                        pinBtn.doClick();
                        assertFalse(panel.isPinned());
                        assertTrue(closeBtn.isVisible(), "Close button shows once unpinned");
                        FileConfiguration savedCfg =
                                Model.getSingleton().getOptionsParam().getConfig();
                        assertFalse(savedCfg.getBoolean(PIN_CONFIG_KEY, true));

                        // Pin back -> persists true in config.xml
                        pinBtn.doClick();
                        assertTrue(panel.isPinned());
                        assertTrue(savedCfg.getBoolean(PIN_CONFIG_KEY, false));
                    });
        } finally {
            disposeQuietly(panelRef[0]);
        }
    }

    @Test
    void existingProfilePreferenceUnpinnedIsRespectedAndFocusReopensWithPinButton(
            @TempDir Path tempDir) throws Exception {
        ZapXmlConfiguration xml = new ZapXmlConfiguration();
        xml.setFile(tempDir.resolve("config.xml").toFile());
        xml.setProperty(PIN_CONFIG_KEY, Boolean.FALSE);
        Model.getSingleton().getOptionsParam().load(xml);
        OptionsParamView viewParam = Model.getSingleton().getOptionsParam().getViewParam();

        NoopStubEngine engine = new NoopStubEngine();
        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];

        try {
            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxParam param = new DecodeBoxParam();
                        DecodeBoxSdkController ctrl = new DecodeBoxSdkController(param, engine);
                        DecodeBoxPanel panel = new DecodeBoxPanel(ctrl, null, null);
                        panelRef[0] = panel;

                        AbstractPanel req = new AbstractPanel();
                        req.setName("Request");
                        AbstractPanel resp = new AbstractPanel();
                        resp.setName("Response");
                        WorkbenchPanel wb = new WorkbenchPanel(viewParam, req, resp);
                        wb.addPanel(panel, WorkbenchPanel.PanelType.WORK);

                        TabbedPanel2 workTabs = wb.getTabbedWork();
                        assertFalse(
                                workTabs.isTabVisible(panel),
                                "Existing user preference view.tab.pin.DecodeBox=false must be respected");
                        assertFalse(panel.isPinned());

                        // User activates DecodeBox via '+' / Context Menu / Show -> becomes visible
                        // & focuses
                        wb.showPanel(panel);
                        panel.setTabFocus();
                        assertTrue(workTabs.isTabVisible(panel));
                        assertEquals(panel, workTabs.getSelectedComponent());

                        int idx = workTabs.indexOfComponent(panel);
                        TabbedPanelTab tab = (TabbedPanelTab) workTabs.getTabComponentAt(idx);
                        JButton pinBtn = findPinButton(tab);
                        assertTrue(pinBtn.isVisible());
                        assertTrue(pinBtn.isEnabled());
                        assertFalse(
                                Model.getSingleton()
                                        .getOptionsParam()
                                        .getConfig()
                                        .getBoolean(PIN_CONFIG_KEY, true));
                    });
        } finally {
            disposeQuietly(panelRef[0]);
        }
    }

    @Test
    void existingProfilePreferencePinnedIsVisibleAndPinnedOnStartup(@TempDir Path tempDir)
            throws Exception {
        ZapXmlConfiguration xml = new ZapXmlConfiguration();
        xml.setFile(tempDir.resolve("config.xml").toFile());
        xml.setProperty(PIN_CONFIG_KEY, Boolean.TRUE);
        Model.getSingleton().getOptionsParam().load(xml);
        OptionsParamView viewParam = Model.getSingleton().getOptionsParam().getViewParam();

        NoopStubEngine engine = new NoopStubEngine();
        DecodeBoxPanel[] panelRef = new DecodeBoxPanel[1];

        try {
            SwingUtilities.invokeAndWait(
                    () -> {
                        DecodeBoxParam param = new DecodeBoxParam();
                        DecodeBoxSdkController ctrl = new DecodeBoxSdkController(param, engine);
                        DecodeBoxPanel panel = new DecodeBoxPanel(ctrl, null, null);
                        panelRef[0] = panel;

                        AbstractPanel req = new AbstractPanel();
                        req.setName("Request");
                        AbstractPanel resp = new AbstractPanel();
                        resp.setName("Response");
                        WorkbenchPanel wb = new WorkbenchPanel(viewParam, req, resp);
                        wb.addPanel(panel, WorkbenchPanel.PanelType.WORK);

                        assertTrue(wb.getTabbedWork().isTabVisible(panel));
                        assertTrue(panel.isPinned());
                    });
        } finally {
            disposeQuietly(panelRef[0]);
        }
    }

    private static JButton findPinButton(TabbedPanelTab tab) {
        int buttonIdx = 0;
        for (int i = 0; i < tab.getComponentCount(); i++) {
            if (tab.getComponent(i) instanceof JButton btn) {
                if (buttonIdx == 0) {
                    return btn;
                }
                buttonIdx++;
            }
        }
        throw new AssertionError("Pin button not found inside TabbedPanelTab");
    }

    private static JButton findCloseButton(TabbedPanelTab tab) {
        int buttonIdx = 0;
        for (int i = 0; i < tab.getComponentCount(); i++) {
            if (tab.getComponent(i) instanceof JButton btn) {
                if (buttonIdx == 1) {
                    return btn;
                }
                buttonIdx++;
            }
        }
        throw new AssertionError("Close button not found inside TabbedPanelTab");
    }

    private static void disposeQuietly(DecodeBoxPanel panel) throws Exception {
        if (panel != null) {
            SwingUtilities.invokeAndWait(panel::dispose);
        }
    }

    private static final class NoopStubEngine implements DecodeBoxEngine {

        @Override
        public CompletableFuture<SdkInitResult> initialize() {
            return new CompletableFuture<>();
        }

        @Override
        public CompletableFuture<BakeResultInfo> executeOperation(
                String opId, byte[] inputBytes, java.util.Map<String, Object> args) {
            return CompletableFuture.completedFuture(BakeResultInfo.fromOperationOutput("", 0.0));
        }

        @Override
        public CompletableFuture<BakeResultInfo> bake(
                byte[] inputBytes, List<RecipeStepInfo> steps) {
            return CompletableFuture.completedFuture(BakeResultInfo.fromOperationOutput("", 0.0));
        }

        @Override
        public CompletableFuture<List<DetectionCandidate>> detect(byte[] inputBytes) {
            return CompletableFuture.completedFuture(List.of());
        }

        @Override
        public CompletableFuture<DetectionLayer> autoDecode(byte[] inputBytes) {
            return CompletableFuture.completedFuture(null);
        }

        @Override
        public void close() {}
    }
}
