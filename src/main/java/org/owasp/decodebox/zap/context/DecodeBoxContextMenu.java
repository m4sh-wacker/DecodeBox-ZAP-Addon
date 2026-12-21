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
import java.util.Optional;
import javax.swing.Icon;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.parosproxy.paros.extension.ExtensionPopupMenuItem;
import org.zaproxy.zap.view.messagecontainer.MessageContainer;
import org.zaproxy.zap.view.messagecontainer.http.HttpMessageContainer;
import org.zaproxy.zap.view.popup.ExtensionPopupMenuComponent;
import org.zaproxy.zap.view.popup.MenuWeights;

/**
 * Native ZAP context menu item ({@code Send to DecodeBox}) for selected text inside Request,
 * Response, Requester, header, body, raw text editors, and selectable cell tables.
 *
 * <p>Follows ZAP's {@link ExtensionPopupMenuItem} lifecycle without global listeners or clipboard
 * interception, disabling itself when no text is selected so an unselected editor never triggers an
 * accidental full-message transfer.
 */
public class DecodeBoxContextMenu extends ExtensionPopupMenuItem {

    private static final long serialVersionUID = 1L;

    private final transient DecodeBoxTransferService transferService;
    private transient DecodeBoxSelectionData pendingSelection;
    private transient Component lastInvoker;
    private transient long popupGeneration;

    @SuppressWarnings("this-escape")
    public DecodeBoxContextMenu(DecodeBoxTransferService transferService, Icon icon) {
        super(DecodeBoxMessages.get("decodebox.context.send"), icon);
        this.transferService = Objects.requireNonNull(transferService, "transferService");
        setWeight(MenuWeights.MENU_ENCODE_WEIGHT);
        addActionListener(
                e -> {
                    DecodeBoxSelectionData data = this.pendingSelection;
                    Component invoker = this.lastInvoker;
                    clearPendingSelection();
                    if ((data == null || data.isEmpty())
                            && invoker != null
                            && !DecodeBoxSelectionExtractor.isInsideDecodeBoxWorkbench(invoker)) {
                        data =
                                DecodeBoxSelectionExtractor.extractFromComponent(invoker)
                                        .orElse(null);
                    }
                    if (data != null && !data.isEmpty()) {
                        this.transferService.transfer(data);
                    }
                });
    }

    @Override
    public boolean isEnableForMessageContainer(MessageContainer<?> container) {
        if (container == null) {
            clearPendingSelection();
            return false;
        }
        Component comp = container.getComponent();
        if (comp instanceof JTextComponent) {
            return isEnableForComponent(comp);
        }
        // History / Sites / Alerts / Search non-editor message containers are served by
        // DecodeBoxMessageContainerMenu so users get explicit Request/Response part choices
        // without duplicate "Send to DecodeBox" entries.
        if (container instanceof HttpMessageContainer) {
            clearPendingSelection();
            return false;
        }
        return isEnableForComponent(comp);
    }

    @Override
    public boolean isEnableForComponent(Component invoker) {
        clearPendingSelection();
        if (invoker == null || DecodeBoxSelectionExtractor.isInsideDecodeBoxWorkbench(invoker)) {
            return false;
        }
        if (DecodeBoxSelectionExtractor.isTextSelectionInvoker(invoker)
                || DecodeBoxSelectionExtractor.isSelectableTableInvoker(invoker)) {
            Optional<DecodeBoxSelectionData> extracted =
                    DecodeBoxSelectionExtractor.extractFromComponent(invoker);
            pendingSelection = extracted.orElse(null);
            lastInvoker = extracted.isPresent() ? invoker : null;
            setEnabled(extracted.isPresent());
            return true;
        }
        return false;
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
        // ZAP's MainPopupMenu.setVisible(false) invokes dismissed(...) synchronously from
        // MenuSelectionManager.clearSelectedPath() BEFORE Swing fires ActionListener.
        // Clearing synchronously when this item (or an unspecified item) was clicked wipes
        // pendingSelection before actionPerformed runs. Clear immediately only when another
        // explicit component was selected; otherwise release any leftover secret/token bytes
        // cleanly at the end of the current EDT event dispatch.
        if (selectedMenuComponent != null && selectedMenuComponent != this) {
            clearPendingSelection();
        } else if (pendingSelection != null || lastInvoker != null) {
            long expectedGeneration = this.popupGeneration;
            SwingUtilities.invokeLater(() -> clearPendingSelectionIfGeneration(expectedGeneration));
        }
        super.dismissed(selectedMenuComponent);
    }

    private void clearPendingSelection() {
        popupGeneration++;
        pendingSelection = null;
        lastInvoker = null;
    }

    private void clearPendingSelectionIfGeneration(long expectedGeneration) {
        if (popupGeneration == expectedGeneration) {
            clearPendingSelection();
        }
    }

    DecodeBoxSelectionData getPendingSelection() {
        return pendingSelection;
    }
}
