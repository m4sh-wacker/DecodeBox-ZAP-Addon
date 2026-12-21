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

import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.ui.DecodeBoxPanel;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.view.View;
import org.parosproxy.paros.view.WorkbenchPanel;

/**
 * Coordinates safe local transfers from ZAP components into the single existing {@link
 * DecodeBoxPanel} work panel, reopening/focusing the tab and scheduling debounced live analysis.
 *
 * <p>Never logs transferred sensitive payloads, never modifies source HTTP messages, and never
 * sends requests to external servers.
 */
public final class DecodeBoxTransferService {

    public record TransferResult(boolean transferred, String failureReason) {
        public static TransferResult ok() {
            return new TransferResult(true, null);
        }

        public static TransferResult failed(String reason) {
            return new TransferResult(false, reason);
        }
    }

    private static final Logger LOGGER = LogManager.getLogger(DecodeBoxTransferService.class);

    private final Supplier<DecodeBoxPanel> panelSupplier;
    private final Consumer<AbstractPanel> panelActivator;
    private final Consumer<String> errorReporter;

    public DecodeBoxTransferService(Supplier<DecodeBoxPanel> panelSupplier) {
        this(
                panelSupplier,
                DecodeBoxTransferService::activateZapWorkPanel,
                DecodeBoxTransferService::showZapWarningDialog);
    }

    public DecodeBoxTransferService(
            Supplier<DecodeBoxPanel> panelSupplier,
            Consumer<AbstractPanel> panelActivator,
            Consumer<String> errorReporter) {
        this.panelSupplier = Objects.requireNonNull(panelSupplier, "panelSupplier");
        this.panelActivator = Objects.requireNonNull(panelActivator, "panelActivator");
        this.errorReporter = Objects.requireNonNull(errorReporter, "errorReporter");
    }

    /**
     * Transfers extracted data into the existing DecodeBox workbench on the EDT, activating the
     * DecodeBox tab (reopening it if hidden) and triggering single debounced live analysis.
     */
    public TransferResult transfer(DecodeBoxSelectionData data) {
        if (data == null || data.isEmpty()) {
            String msg = DecodeBoxMessages.get("decodebox.context.error.emptySelection");
            reportError(msg);
            return TransferResult.failed(msg);
        }

        DecodeBoxPanel panel = panelSupplier.get();
        if (panel == null || panel.isDisposed()) {
            String msg = DecodeBoxMessages.get("decodebox.context.error.panelUnavailable");
            LOGGER.warn("Send to DecodeBox failed: workbench panel unavailable.");
            reportError(msg);
            return TransferResult.failed(msg);
        }

        Runnable task = () -> executeOnEdt(panel, data);
        if (SwingUtilities.isEventDispatchThread()) {
            task.run();
        } else {
            SwingUtilities.invokeLater(task);
        }
        return TransferResult.ok();
    }

    private void executeOnEdt(DecodeBoxPanel panel, DecodeBoxSelectionData data) {
        if (panel.isDisposed()) {
            reportError(DecodeBoxMessages.get("decodebox.context.error.panelUnavailable"));
            return;
        }
        try {
            panelActivator.accept(panel);
            panel.importExternalData(data);
            panel.getInputArea().requestFocusInWindow();
        } catch (RuntimeException ex) {
            LOGGER.warn("Failed to activate DecodeBox workbench during context menu transfer", ex);
            reportError(
                    DecodeBoxMessages.get(
                            "decodebox.context.error.activationFailed", ex.getMessage()));
        }
    }

    private void reportError(String message) {
        if (SwingUtilities.isEventDispatchThread()) {
            errorReporter.accept(message);
        } else {
            SwingUtilities.invokeLater(() -> errorReporter.accept(message));
        }
    }

    private static void activateZapWorkPanel(AbstractPanel panel) {
        if (View.isInitialised()) {
            WorkbenchPanel workbench = View.getSingleton().getWorkbench();
            if (workbench != null) {
                workbench.showPanel(panel);
            }
        }
        panel.setTabFocus();
    }

    private static void showZapWarningDialog(String message) {
        if (View.isInitialised()) {
            View.getSingleton().showWarningDialog(message);
        } else if (!java.awt.GraphicsEnvironment.isHeadless()) {
            JOptionPane.showMessageDialog(
                    null,
                    message,
                    DecodeBoxMessages.get("decodebox.panel.title"),
                    JOptionPane.WARNING_MESSAGE);
        }
    }
}
