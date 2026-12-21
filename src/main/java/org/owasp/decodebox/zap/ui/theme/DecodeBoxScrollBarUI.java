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
package org.owasp.decodebox.zap.ui.theme;

import java.awt.Dimension;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.util.function.Supplier;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.plaf.basic.BasicScrollBarUI;

/**
 * Slim custom scrollbar UI matching DecodeBox {@code theme.css} ({@code 10px}, rounded content pill
 * thumb, transparent track), applied only to DecodeBox scroll panes.
 */
public final class DecodeBoxScrollBarUI extends BasicScrollBarUI {

    private final Supplier<DecodeBoxTheme> themeSupplier;

    private DecodeBoxScrollBarUI(Supplier<DecodeBoxTheme> themeSupplier) {
        this.themeSupplier = themeSupplier;
    }

    public static void apply(JScrollPane scrollPane, Supplier<DecodeBoxTheme> themeSupplier) {
        if (scrollPane == null) {
            return;
        }
        JScrollBar v = scrollPane.getVerticalScrollBar();
        if (v != null) {
            v.setUI(new DecodeBoxScrollBarUI(themeSupplier));
            v.setUnitIncrement(16);
            v.setOpaque(false);
        }
        JScrollBar h = scrollPane.getHorizontalScrollBar();
        if (h != null) {
            h.setUI(new DecodeBoxScrollBarUI(themeSupplier));
            h.setUnitIncrement(16);
            h.setOpaque(false);
        }
    }

    @Override
    protected JButton createDecreaseButton(int orientation) {
        return zeroButton();
    }

    @Override
    protected JButton createIncreaseButton(int orientation) {
        return zeroButton();
    }

    @Override
    protected void paintTrack(Graphics g, JComponent c, Rectangle trackBounds) {
        DecodeBoxTheme t = themeSupplier.get();
        java.awt.Color bg = t.surface();
        if (scrollbar != null
                && scrollbar.getParent() instanceof JScrollPane sp
                && sp.getViewport() != null) {
            bg = sp.getViewport().getBackground();
        }
        g.setColor(bg);
        g.fillRect(trackBounds.x, trackBounds.y, trackBounds.width, trackBounds.height);
    }

    @Override
    protected void paintThumb(Graphics g, JComponent c, Rectangle thumbBounds) {
        if (thumbBounds.isEmpty() || !scrollbar.isEnabled()) {
            return;
        }
        DecodeBoxTheme t = themeSupplier.get();
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(isThumbRollover() ? t.faintText() : t.borderStrong());
            int pad = 2;
            int w = Math.max(4, thumbBounds.width - pad * 2);
            int h = Math.max(4, thumbBounds.height - pad * 2);
            int arc = Math.min(w, h);
            g2.fillRoundRect(thumbBounds.x + pad, thumbBounds.y + pad, w, h, arc, arc);
        } finally {
            g2.dispose();
        }
    }

    @Override
    public Dimension getPreferredSize(JComponent c) {
        if (scrollbar != null && scrollbar.getOrientation() == JScrollBar.VERTICAL) {
            return new Dimension(10, super.getPreferredSize(c).height);
        }
        return new Dimension(super.getPreferredSize(c).width, 10);
    }

    private static JButton zeroButton() {
        JButton btn = new JButton();
        Dimension zero = new Dimension(0, 0);
        btn.setPreferredSize(zero);
        btn.setMinimumSize(zero);
        btn.setMaximumSize(zero);
        return btn;
    }
}
