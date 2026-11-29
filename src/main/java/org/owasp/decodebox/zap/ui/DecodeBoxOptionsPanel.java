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
package org.owasp.decodebox.zap.ui;

import java.awt.BorderLayout;
import java.util.Objects;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.view.AbstractParamPanel;

/** Native ZAP Options panel registered under {@code Tools > Options > DecodeBox}. */
public class DecodeBoxOptionsPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final transient DecodeBoxSdkController controller;
    private final DecodeBoxSettingsPanel settingsPanel;

    @SuppressWarnings("this-escape")
    public DecodeBoxOptionsPanel(DecodeBoxSdkController controller) {
        super();
        this.controller = Objects.requireNonNull(controller, "controller");
        setName(DecodeBoxMessages.get("decodebox.options.title"));
        setLayout(new BorderLayout());

        this.settingsPanel = new DecodeBoxSettingsPanel(controller);
        add(settingsPanel, BorderLayout.CENTER);
    }

    @Override
    public void initParam(Object obj) {
        DecodeBoxParam param = resolveParam(obj);
        settingsPanel.loadFromConfig(param.toSnapshot());
        settingsPanel.applyPreferencesSnapshot(param.toUiPreferencesSnapshot());
        settingsPanel.applySnapshot(controller.getRuntimeSnapshot());
    }

    @Override
    public void validateParam(Object obj) throws Exception {
        settingsPanel.validateDraftSyntaxOrThrow();
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        DecodeBoxParam param = resolveParam(obj);
        param.applyFrom(settingsPanel.buildDraftConfig());
        param.applyUiPreferences(settingsPanel.buildDraftPreferences());
    }

    @Override
    public void reset() {
        settingsPanel.resetToDefaults();
    }

    @Override
    public String getHelpIndex() {
        return "decodebox";
    }

    public DecodeBoxSettingsPanel getSettingsPanel() {
        return settingsPanel;
    }

    public void dispose() {
        settingsPanel.dispose();
    }

    private DecodeBoxParam resolveParam(Object obj) {
        if (obj instanceof OptionsParam options) {
            DecodeBoxParam p = options.getParamSet(DecodeBoxParam.class);
            if (p != null) {
                return p;
            }
        }
        return controller.getParam();
    }
}
