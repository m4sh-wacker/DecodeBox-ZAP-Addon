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
package org.owasp.decodebox.zap;

import java.net.URL;
import java.util.List;
import javax.swing.Icon;
import javax.swing.ImageIcon;
import javax.swing.SwingUtilities;
import org.owasp.decodebox.zap.context.DecodeBoxContextMenu;
import org.owasp.decodebox.zap.context.DecodeBoxMessageContainerMenu;
import org.owasp.decodebox.zap.context.DecodeBoxTransferService;
import org.owasp.decodebox.zap.runtime.GraalJsDecodeBoxEngine;
import org.owasp.decodebox.zap.sdk.DecodeBoxParam;
import org.owasp.decodebox.zap.sdk.DecodeBoxSdkController;
import org.owasp.decodebox.zap.ui.DecodeBoxOptionsPanel;
import org.owasp.decodebox.zap.ui.DecodeBoxPanel;
import org.owasp.decodebox.zap.ui.SwingSdkApprovalHandler;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxIcons;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.OptionsChangedListener;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.extension.script.ExtensionScript;
import org.zaproxy.zap.utils.DisplayUtils;

/**
 * OWASP DecodeBox ZAP extension.
 *
 * <p>Registers {@link DecodeBoxPanel} in ZAP's main Work Panel, {@link DecodeBoxParam} in ZAP
 * persistent options, {@link DecodeBoxOptionsPanel} under {@code Tools > Options > DecodeBox}, and
 * manages the verified DecodeBox JavaScript SDK lifecycle running in ZAP's GraalJS engine.
 */
public class ExtensionDecodeBox extends ExtensionAdaptor implements OptionsChangedListener {

    public static final String NAME = "ExtensionDecodeBox";
    public static final String PREFIX = "decodebox";

    private static final List<Class<? extends Extension>> EXTENSION_DEPENDENCIES =
            List.of(ExtensionScript.class);

    private DecodeBoxParam decodeBoxParam;
    private GraalJsDecodeBoxEngine sdkEngine;
    private DecodeBoxSdkController sdkController;
    private DecodeBoxPanel decodeBoxPanel;
    private DecodeBoxOptionsPanel decodeBoxOptionsPanel;
    private DecodeBoxTransferService transferService;
    private DecodeBoxContextMenu contextMenu;
    private DecodeBoxMessageContainerMenu messageContainerMenu;

    @SuppressWarnings("this-escape")
    public ExtensionDecodeBox() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    @Override
    public String getI18nPrefix() {
        return PREFIX;
    }

    @Override
    public String getUIName() {
        return DecodeBoxMessages.get(PREFIX + ".name");
    }

    @Override
    public String getDescription() {
        return DecodeBoxMessages.get(PREFIX + ".desc");
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return EXTENSION_DEPENDENCIES;
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        decodeBoxParam = new DecodeBoxParam();
        extensionHook.addOptionsParamSet(decodeBoxParam);
        extensionHook.addOptionsChangedListener(this);

        if (hasView()) {
            sdkEngine = new GraalJsDecodeBoxEngine(decodeBoxParam::toSnapshot);
            sdkController = new DecodeBoxSdkController(decodeBoxParam, sdkEngine);
            decodeBoxPanel =
                    new DecodeBoxPanel(
                            sdkController,
                            loadIcon("resources/decodebox.png"),
                            loadIcon("resources/settings.png"));
            decodeBoxOptionsPanel = new DecodeBoxOptionsPanel(sdkController);

            extensionHook.getHookView().addWorkPanel(decodeBoxPanel);
            extensionHook.getHookView().addOptionPanel(decodeBoxOptionsPanel);

            Icon menuIcon = createContextMenuIcon();
            transferService = new DecodeBoxTransferService(() -> decodeBoxPanel);
            contextMenu = new DecodeBoxContextMenu(transferService, menuIcon);
            messageContainerMenu = new DecodeBoxMessageContainerMenu(transferService, menuIcon);

            extensionHook.getHookMenu().addPopupMenuItem(contextMenu);
            extensionHook.getHookMenu().addPopupMenuItem(messageContainerMenu);
        }
    }

    @Override
    public void postInit() {
        super.postInit();
        if (hasView() && decodeBoxPanel != null) {
            decodeBoxPanel.startSdkInitialization();
        }
    }

    @Override
    public void optionsChanged(OptionsParam optionsParam) {
        if (sdkController != null) {
            sdkController.onExternalOptionsChanged(new SwingSdkApprovalHandler(decodeBoxPanel));
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        unregisterContextMenus();
        if (decodeBoxOptionsPanel != null) {
            SwingUtilities.invokeLater(decodeBoxOptionsPanel::dispose);
            decodeBoxOptionsPanel = null;
        }
        if (decodeBoxPanel != null) {
            decodeBoxPanel.dispose();
            decodeBoxPanel = null;
        }
        if (sdkEngine != null) {
            sdkEngine.close();
            sdkEngine = null;
        }
        transferService = null;
        sdkController = null;
        super.unload();
    }

    public DecodeBoxPanel getDecodeBoxPanel() {
        return decodeBoxPanel;
    }

    public DecodeBoxTransferService getTransferService() {
        return transferService;
    }

    public DecodeBoxContextMenu getContextMenu() {
        return contextMenu;
    }

    public DecodeBoxMessageContainerMenu getMessageContainerMenu() {
        return messageContainerMenu;
    }

    private void unregisterContextMenus() {
        DecodeBoxContextMenu ctx = this.contextMenu;
        DecodeBoxMessageContainerMenu msgMenu = this.messageContainerMenu;
        this.contextMenu = null;
        this.messageContainerMenu = null;

        if (ctx != null) {
            ctx.dismissed(ctx);
        }
        if (msgMenu != null) {
            msgMenu.dismissed(msgMenu);
        }

        if (View.isInitialised()) {
            View view = View.getSingleton();
            if (ctx != null) {
                view.getPopupList().remove(ctx);
                if (view.getPopupMenu() != null) {
                    view.getPopupMenu().removeMenu(ctx);
                }
            }
            if (msgMenu != null) {
                view.getPopupList().remove(msgMenu);
                if (view.getPopupMenu() != null) {
                    view.getPopupMenu().removeMenu(msgMenu);
                }
            }
        }
    }

    private static Icon createContextMenuIcon() {
        URL url = ExtensionDecodeBox.class.getResource("resources/decodebox.png");
        if (url != null) {
            return View.isInitialised() ? DisplayUtils.getScaledIcon(url) : new ImageIcon(url);
        }
        return DecodeBoxIcons.owaspMark(
                16,
                () ->
                        DecodeBoxTheme.isZapDark()
                                ? DecodeBoxTheme.DARK.accentText()
                                : DecodeBoxTheme.LIGHT.accent());
    }

    private static ImageIcon loadIcon(String resourcePath) {
        if (!View.isInitialised()) {
            return null;
        }
        URL url = ExtensionDecodeBox.class.getResource(resourcePath);
        return url == null ? null : DisplayUtils.getScaledIcon(url);
    }
}
