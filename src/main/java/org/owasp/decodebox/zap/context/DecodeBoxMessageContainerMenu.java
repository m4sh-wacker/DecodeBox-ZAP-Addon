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
package org.owasp.decodebox.zap.context;

import java.awt.Component;
import java.util.Objects;
import javax.swing.Icon;
import javax.swing.text.JTextComponent;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.view.messagecontainer.MessageContainer;
import org.zaproxy.zap.view.messagecontainer.http.HttpMessageContainer;
import org.zaproxy.zap.view.popup.ExtensionPopupMenuComponent;
import org.zaproxy.zap.view.popup.ExtensionPopupMenuMessageContainer;
import org.zaproxy.zap.view.popup.MenuWeights;
import org.zaproxy.zap.view.popup.PopupMenuItemHttpMessageContainer;

/**
 * Native ZAP context submenu ({@code Send to DecodeBox}) for History, Sites, Search, Alerts, and
 * message list containers, giving an explicit choice between {@code Full Request}, {@code Request
 * Body}, {@code Full Response}, and {@code Response Body}.
 *
 * <p>Never intercepts right-clicks inside text editors ({@link JTextComponent}), where {@link
 * DecodeBoxContextMenu} handles exact text selections without accidentally sending whole messages.
 */
public class DecodeBoxMessageContainerMenu extends ExtensionPopupMenuMessageContainer {

    private static final long serialVersionUID = 1L;

    @SuppressWarnings("this-escape")
    public DecodeBoxMessageContainerMenu(DecodeBoxTransferService transferService, Icon icon) {
        super(DecodeBoxMessages.get("decodebox.context.send"));
        Objects.requireNonNull(transferService, "transferService");
        if (icon != null) {
            setIcon(icon);
        }
        setWeight(MenuWeights.MENU_ENCODE_WEIGHT);

        add(new HttpMessagePartMenuItem(transferService, HttpMessagePart.FULL_REQUEST));
        add(new HttpMessagePartMenuItem(transferService, HttpMessagePart.REQUEST_BODY));
        add(new HttpMessagePartMenuItem(transferService, HttpMessagePart.FULL_RESPONSE));
        add(new HttpMessagePartMenuItem(transferService, HttpMessagePart.RESPONSE_BODY));
    }

    @Override
    public boolean isEnableForComponent(Component component) {
        return false;
    }

    @Override
    public boolean isEnableForMessageContainer(MessageContainer<?> container) {
        if (container == null || !(container instanceof HttpMessageContainer)) {
            return false;
        }
        Component comp = container.getComponent();
        if (comp instanceof JTextComponent
                || DecodeBoxSelectionExtractor.isInsideDecodeBoxWorkbench(comp)) {
            return false;
        }
        if (Control.getSingleton() == null) {
            boolean anyVisible = false;
            for (int i = 0; i < getMenuComponentCount(); i++) {
                Component child = getMenuComponent(i);
                if (child instanceof ExtensionPopupMenuComponent menuComp) {
                    boolean show = menuComp.isEnableForMessageContainer(container);
                    child.setVisible(show);
                    anyVisible |= show;
                }
            }
            return anyVisible;
        }
        return super.isEnableForMessageContainer(container);
    }

    @Override
    public boolean isSafe() {
        return true;
    }

    @Override
    public int getWeight() {
        return MenuWeights.MENU_ENCODE_WEIGHT;
    }

    @Override
    public void dismissed(ExtensionPopupMenuComponent selectedMenuComponent) {
        for (int i = 0; i < getMenuComponentCount(); i++) {
            Component child = getMenuComponent(i);
            if (child instanceof ExtensionPopupMenuComponent menuComp) {
                menuComp.dismissed(selectedMenuComponent);
            }
        }
        super.dismissed(selectedMenuComponent);
    }

    /** Child action transferring one explicit part of a selected HTTP message to DecodeBox. */
    private static final class HttpMessagePartMenuItem extends PopupMenuItemHttpMessageContainer {

        private static final long serialVersionUID = 1L;

        private final transient DecodeBoxTransferService transferService;
        private final HttpMessagePart part;

        HttpMessagePartMenuItem(DecodeBoxTransferService transferService, HttpMessagePart part) {
            super(part.getLabel(), false);
            this.transferService = transferService;
            this.part = part;
        }

        @Override
        protected boolean isEnableForInvoker(
                Invoker invoker, HttpMessageContainer httpMessageContainer) {
            return httpMessageContainer != null
                    && !(httpMessageContainer.getComponent() instanceof JTextComponent)
                    && !DecodeBoxSelectionExtractor.isInsideDecodeBoxWorkbench(
                            httpMessageContainer.getComponent());
        }

        @Override
        protected boolean isButtonEnabledForSelectedHttpMessage(HttpMessage httpMessage) {
            return DecodeBoxSelectionExtractor.hasHttpMessagePart(httpMessage, part);
        }

        @Override
        protected void performAction(HttpMessage httpMessage) {
            DecodeBoxSelectionExtractor.extractFromHttpMessage(httpMessage, part)
                    .ifPresent(transferService::transfer);
        }

        @Override
        public boolean isSafe() {
            return true;
        }
    }
}
