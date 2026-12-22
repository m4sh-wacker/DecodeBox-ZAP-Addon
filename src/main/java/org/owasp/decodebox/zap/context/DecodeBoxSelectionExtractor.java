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
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.ui.DecodeBoxPanel;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Extracts exact selected data or explicit HTTP message parts from supported ZAP UI components and
 * message containers without reflection or clipboard use.
 */
public final class DecodeBoxSelectionExtractor {

    private DecodeBoxSelectionExtractor() {}

    /** Returns true if {@code component} is inside the DecodeBox workbench itself. */
    public static boolean isInsideDecodeBoxWorkbench(Component component) {
        if (component == null) {
            return false;
        }
        return component instanceof DecodeBoxPanel
                || SwingUtilities.getAncestorOfClass(DecodeBoxPanel.class, component) != null;
    }

    /** Returns true if {@code component} is a supported text editor invoker outside DecodeBox. */
    public static boolean isTextSelectionInvoker(Component component) {
        return component instanceof JTextComponent && !isInsideDecodeBoxWorkbench(component);
    }

    /**
     * Returns true if {@code component} is a non-DecodeBox {@link JTable} exposing selectable cell
     * values (such as Parameter tables).
     */
    public static boolean isSelectableTableInvoker(Component component) {
        return component instanceof JTable && !isInsideDecodeBoxWorkbench(component);
    }

    /**
     * Extracts exact selected text from a {@link JTextComponent} or selected cell value from a
     * {@link JTable}. Never falls back to reading entire unselected editor contents.
     */
    public static Optional<DecodeBoxSelectionData> extractFromComponent(Component component) {
        if (component == null || isInsideDecodeBoxWorkbench(component)) {
            return Optional.empty();
        }
        if (component instanceof JTextComponent textComp) {
            String selected = textComp.getSelectedText();
            if (selected == null || selected.isEmpty()) {
                return Optional.empty();
            }
            return Optional.of(
                    DecodeBoxSelectionData.fromExactText(
                            DecodeBoxMessages.get("decodebox.context.editor"), selected));
        }
        if (component instanceof JTable table) {
            String value = extractSelectedTableValue(table);
            if (value == null || value.isEmpty()) {
                return Optional.empty();
            }
            return Optional.of(
                    DecodeBoxSelectionData.fromExactText(
                            DecodeBoxMessages.get("decodebox.context.table"), value));
        }
        return Optional.empty();
    }

    /** Checks whether the given HTTP message part exists and has non-empty content. */
    public static boolean hasHttpMessagePart(HttpMessage message, HttpMessagePart part) {
        if (message == null || part == null) {
            return false;
        }
        return switch (part) {
            case FULL_REQUEST ->
                    (message.getRequestHeader() != null && !message.getRequestHeader().isEmpty())
                            || (message.getRequestBody() != null
                                    && message.getRequestBody().length() > 0);
            case REQUEST_BODY ->
                    message.getRequestBody() != null && message.getRequestBody().length() > 0;
            case FULL_RESPONSE ->
                    (message.getResponseHeader() != null && !message.getResponseHeader().isEmpty())
                            || (message.getResponseBody() != null
                                    && message.getResponseBody().length() > 0);
            case RESPONSE_BODY ->
                    message.getResponseBody() != null && message.getResponseBody().length() > 0;
        };
    }

    /** Extracts exact bytes or text for an explicit {@link HttpMessagePart}. */
    public static Optional<DecodeBoxSelectionData> extractFromHttpMessage(
            HttpMessage message, HttpMessagePart part) {
        if (!hasHttpMessagePart(message, part)) {
            return Optional.empty();
        }
        return switch (part) {
            case REQUEST_BODY -> {
                byte[] bytes = message.getRequestBody().getBytes();
                yield bytes.length == 0
                        ? Optional.empty()
                        : Optional.of(DecodeBoxSelectionData.fromRawBytes(part.getLabel(), bytes));
            }
            case RESPONSE_BODY -> {
                byte[] bytes = message.getResponseBody().getBytes();
                yield bytes.length == 0
                        ? Optional.empty()
                        : Optional.of(DecodeBoxSelectionData.fromRawBytes(part.getLabel(), bytes));
            }
            case FULL_REQUEST -> {
                byte[] headerBytes =
                        message.getRequestHeader() != null && !message.getRequestHeader().isEmpty()
                                ? message.getRequestHeader()
                                        .toString()
                                        .getBytes(StandardCharsets.ISO_8859_1)
                                : new byte[0];
                byte[] bodyBytes =
                        message.getRequestBody() != null
                                ? message.getRequestBody().getBytes()
                                : new byte[0];
                byte[] combined = combineBytes(headerBytes, bodyBytes);
                yield combined.length == 0
                        ? Optional.empty()
                        : Optional.of(
                                DecodeBoxSelectionData.fromRawBytes(part.getLabel(), combined));
            }
            case FULL_RESPONSE -> {
                byte[] headerBytes =
                        message.getResponseHeader() != null
                                        && !message.getResponseHeader().isEmpty()
                                ? message.getResponseHeader()
                                        .toString()
                                        .getBytes(StandardCharsets.ISO_8859_1)
                                : new byte[0];
                byte[] bodyBytes =
                        message.getResponseBody() != null
                                ? message.getResponseBody().getBytes()
                                : new byte[0];
                byte[] combined = combineBytes(headerBytes, bodyBytes);
                yield combined.length == 0
                        ? Optional.empty()
                        : Optional.of(
                                DecodeBoxSelectionData.fromRawBytes(part.getLabel(), combined));
            }
        };
    }

    private static String extractSelectedTableValue(JTable table) {
        int row = table.getSelectedRow();
        if (row < 0 || row >= table.getRowCount()) {
            return null;
        }
        int col = table.getSelectedColumn();
        int colCount = table.getColumnCount();
        if (colCount <= 0) {
            return null;
        }
        // In ZAP parameter/header tables ([Type, Name, Value]), prefer Value column when an entire
        // row is highlighted with no single column focus; otherwise extract the exact focused cell.
        int targetCol;
        if (col >= 0 && col < colCount) {
            targetCol = col;
        } else if (colCount >= 3) {
            targetCol = 2;
        } else {
            targetCol = colCount - 1;
        }
        Object rawVal = table.getValueAt(row, targetCol);
        return rawVal == null ? null : Objects.toString(rawVal, null);
    }

    private static byte[] combineBytes(byte[] headerBytes, byte[] bodyBytes) {
        ByteArrayOutputStream out =
                new ByteArrayOutputStream(headerBytes.length + bodyBytes.length);
        out.writeBytes(headerBytes);
        out.writeBytes(bodyBytes);
        return out.toByteArray();
    }
}
