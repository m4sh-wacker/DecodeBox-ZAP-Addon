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

import java.awt.AlphaComposite;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Image;
import java.awt.RenderingHints;
import java.awt.geom.Arc2D;
import java.awt.geom.Ellipse2D;
import java.awt.geom.GeneralPath;
import java.awt.geom.Line2D;
import java.awt.geom.Rectangle2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import javax.imageio.ImageIO;
import javax.swing.Icon;

/**
 * Crisp vector-drawn Lucide-style icons & official OWASP DecodeBox emblem dynamically colored per
 * theme.
 */
public final class DecodeBoxIcons {

    private static final String OFFICIAL_MASK_RESOURCE =
            "/org/owasp/decodebox/zap/resources/decodebox-mask.png";
    private static final String[] OFFICIAL_LOGO_RESOURCES = {
        "/org/owasp/decodebox/zap/resources/decodebox.png",
        "/org/owasp/decodebox/zap/resources/decodebox-32.png",
        "/org/owasp/decodebox/zap/resources/decodebox-64.png"
    };

    private static final BufferedImage OFFICIAL_SEAL_MASK = loadOfficialMask();
    private static final Map<String, BufferedImage> TINTED_SEAL_CACHE = new ConcurrentHashMap<>();

    @FunctionalInterface
    private interface Painter {
        void paint(Graphics2D g, int size, Color color);
    }

    private DecodeBoxIcons() {}

    /**
     * Renders the exact official OWASP DecodeBox logo ({@code favicon.svg} / {@code OwaspMark})
     * dynamically tinted with the active theme color at any Swing UI size.
     */
    public static Icon owaspMark(int size, Supplier<Color> color) {
        return create(
                size,
                color,
                (g, s, c) -> {
                    BufferedImage scaledTinted = getTintedSeal(s, c);
                    if (scaledTinted != null) {
                        g.drawImage(scaledTinted, 0, 0, s, s, null);
                    }
                });
    }

    /** Multi-resolution official OWASP DecodeBox PNGs for Swing window/dialog icon bars. */
    public static List<Image> officialLogoImages() {
        List<Image> images = new ArrayList<>(OFFICIAL_LOGO_RESOURCES.length);
        for (String res : OFFICIAL_LOGO_RESOURCES) {
            try (InputStream is = DecodeBoxIcons.class.getResourceAsStream(res)) {
                if (is != null) {
                    BufferedImage img = ImageIO.read(is);
                    if (img != null) {
                        images.add(img);
                    }
                }
            } catch (IOException ignored) {
            }
        }
        return images;
    }

    private static BufferedImage loadOfficialMask() {
        try (InputStream is = DecodeBoxIcons.class.getResourceAsStream(OFFICIAL_MASK_RESOURCE)) {
            return is == null ? null : ImageIO.read(is);
        } catch (IOException ex) {
            return null;
        }
    }

    private static BufferedImage getTintedSeal(int size, Color color) {
        if (OFFICIAL_SEAL_MASK == null || size <= 0 || color == null) {
            return null;
        }
        String key = size + ":" + color.getRGB();
        return TINTED_SEAL_CACHE.computeIfAbsent(
                key,
                ignored -> {
                    // Supersample at 2x if small, then downsample bicubically for crisp edges.
                    int workSize = size <= 32 ? size * 2 : size;
                    BufferedImage step = OFFICIAL_SEAL_MASK;
                    int curW = step.getWidth();
                    while (curW > workSize * 2) {
                        int nextW = Math.max(workSize, curW / 2);
                        BufferedImage half =
                                new BufferedImage(nextW, nextW, BufferedImage.TYPE_INT_ARGB);
                        Graphics2D g2 = half.createGraphics();
                        g2.setRenderingHint(
                                RenderingHints.KEY_INTERPOLATION,
                                RenderingHints.VALUE_INTERPOLATION_BICUBIC);
                        g2.setRenderingHint(
                                RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
                        g2.drawImage(step, 0, 0, nextW, nextW, null);
                        g2.dispose();
                        step = half;
                        curW = nextW;
                    }
                    BufferedImage target =
                            new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
                    Graphics2D g = target.createGraphics();
                    g.setRenderingHint(
                            RenderingHints.KEY_INTERPOLATION,
                            RenderingHints.VALUE_INTERPOLATION_BICUBIC);
                    g.setRenderingHint(
                            RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
                    g.setRenderingHint(
                            RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g.drawImage(step, 0, 0, size, size, null);
                    g.setComposite(AlphaComposite.SrcIn);
                    g.setColor(color);
                    g.fillRect(0, 0, size, size);
                    g.dispose();
                    return target;
                });
    }

    public static Icon search(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Ellipse2D.Float(3f * f, 3f * f, 13f * f, 13f * f));
                    g.draw(new Line2D.Float(14.5f * f, 14.5f * f, 21f * f, 21f * f));
                });
    }

    public static Icon scanSearch(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Arc2D.Float(2f * f, 2f * f, 6f * f, 6f * f, 90, 90, Arc2D.OPEN));
                    g.draw(new Arc2D.Float(16f * f, 2f * f, 6f * f, 6f * f, 0, 90, Arc2D.OPEN));
                    g.draw(new Arc2D.Float(2f * f, 16f * f, 6f * f, 6f * f, 180, 90, Arc2D.OPEN));
                    g.draw(new Ellipse2D.Float(7f * f, 7f * f, 9f * f, 9f * f));
                    g.draw(new Line2D.Float(15f * f, 15f * f, 21f * f, 21f * f));
                });
    }

    public static Icon settingsGear(int size, Supplier<Color> color) {
        return create(
                size,
                color,
                (g, s, c) -> {
                    float cx = s / 2f;
                    float cy = s / 2f;
                    g.setColor(c);
                    float stroke = Math.max(1.3f, s * 0.11f);
                    g.setStroke(
                            new BasicStroke(stroke, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    float rOuter = s * 0.36f;
                    float rTooth = s * 0.45f;
                    for (int i = 0; i < 8; i++) {
                        double a = Math.toRadians(i * 45.0);
                        g.draw(
                                new Line2D.Double(
                                        cx + Math.cos(a) * rOuter * 0.78,
                                        cy + Math.sin(a) * rOuter * 0.78,
                                        cx + Math.cos(a) * rTooth,
                                        cy + Math.sin(a) * rTooth));
                    }
                    g.draw(new Ellipse2D.Float(cx - rOuter, cy - rOuter, rOuter * 2, rOuter * 2));
                    float rInner = s * 0.14f;
                    g.draw(new Ellipse2D.Float(cx - rInner, cy - rInner, rInner * 2, rInner * 2));
                });
    }

    public static Icon sun(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Ellipse2D.Float(7.5f * f, 7.5f * f, 9f * f, 9f * f));
                    for (int i = 0; i < 8; i++) {
                        double a = Math.toRadians(i * 45.0);
                        g.draw(
                                new Line2D.Double(
                                        12 * f + Math.cos(a) * 7.2 * f,
                                        12 * f + Math.sin(a) * 7.2 * f,
                                        12 * f + Math.cos(a) * 9.8 * f,
                                        12 * f + Math.sin(a) * 9.8 * f));
                    }
                });
    }

    public static Icon moon(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath p = new GeneralPath();
                    p.moveTo(19f * f, 14.5f * f);
                    p.curveTo(16.5f * f, 15.2f * f, 13.2f * f, 14.0f * f, 11.4f * f, 11.4f * f);
                    p.curveTo(9.8f * f, 9.0f * f, 9.8f * f, 6.0f * f, 11.0f * f, 3.8f * f);
                    p.curveTo(6.8f * f, 4.4f * f, 3.8f * f, 8.1f * f, 4.0f * f, 12.6f * f);
                    p.curveTo(4.2f * f, 17.3f * f, 8.2f * f, 20.6f * f, 12.9f * f, 20.0f * f);
                    p.curveTo(15.9f * f, 19.6f * f, 18.0f * f, 17.5f * f, 19.0f * f, 14.5f * f);
                    p.closePath();
                    g.draw(p);
                });
    }

    public static Icon play(int size, Supplier<Color> color) {
        return create(
                size,
                color,
                (g, s, c) -> {
                    float f = s / 24f;
                    g.setColor(c);
                    GeneralPath p = new GeneralPath();
                    p.moveTo(6f * f, 4.5f * f);
                    p.lineTo(19.5f * f, 12f * f);
                    p.lineTo(6f * f, 19.5f * f);
                    p.closePath();
                    g.fill(p);
                });
    }

    public static Icon zap(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath p = new GeneralPath();
                    p.moveTo(13f * f, 2.5f * f);
                    p.lineTo(4.5f * f, 13.5f * f);
                    p.lineTo(11.5f * f, 13.5f * f);
                    p.lineTo(10.5f * f, 21.5f * f);
                    p.lineTo(19.5f * f, 10.5f * f);
                    p.lineTo(12.5f * f, 10.5f * f);
                    p.closePath();
                    g.draw(p);
                });
    }

    /** Monochrome ZAP mark: a ring with a lightning bolt inside. */
    public static Icon zapCircle(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Ellipse2D.Float(2f * f, 2f * f, 20f * f, 20f * f));
                    GeneralPath p = new GeneralPath();
                    p.moveTo(13.2f * f, 5.5f * f);
                    p.lineTo(7.6f * f, 13.2f * f);
                    p.lineTo(11.6f * f, 13.2f * f);
                    p.lineTo(10.8f * f, 18.5f * f);
                    p.lineTo(16.4f * f, 10.8f * f);
                    p.lineTo(12.4f * f, 10.8f * f);
                    p.closePath();
                    g.fill(p);
                    g.draw(p);
                });
    }

    public static Icon copy(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(
                            new RoundRectangle2D.Float(
                                    8f * f, 8f * f, 12f * f, 13f * f, 2f * f, 2f * f));
                    g.draw(new Line2D.Float(4f * f, 15f * f, 4f * f, 5f * f));
                    g.draw(new Line2D.Float(4f * f, 5f * f, 14f * f, 5f * f));
                });
    }

    public static Icon check(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath p = new GeneralPath();
                    p.moveTo(4.5f * f, 12.5f * f);
                    p.lineTo(9.5f * f, 17.5f * f);
                    p.lineTo(19.5f * f, 6.5f * f);
                    g.draw(p);
                });
    }

    public static Icon paste(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(
                            new RoundRectangle2D.Float(
                                    5f * f, 4f * f, 14f * f, 17f * f, 2f * f, 2f * f));
                    g.draw(
                            new RoundRectangle2D.Float(
                                    8.5f * f, 2f * f, 7f * f, 3.5f * f, 1f * f, 1f * f));
                });
    }

    public static Icon close(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(5.5f * f, 5.5f * f, 18.5f * f, 18.5f * f));
                    g.draw(new Line2D.Float(18.5f * f, 5.5f * f, 5.5f * f, 18.5f * f));
                });
    }

    public static Icon arrowUp(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(12f * f, 19f * f, 12f * f, 5f * f));
                    g.draw(new Line2D.Float(6f * f, 11f * f, 12f * f, 5f * f));
                    g.draw(new Line2D.Float(18f * f, 11f * f, 12f * f, 5f * f));
                });
    }

    public static Icon wrapText(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(3f * f, 6f * f, 21f * f, 6f * f));
                    g.draw(new Line2D.Float(3f * f, 12f * f, 18f * f, 12f * f));
                    g.draw(
                            new Arc2D.Float(
                                    15f * f, 12f * f, 5.5f * f, 6f * f, -90, 180, Arc2D.OPEN));
                    g.draw(new Line2D.Float(3f * f, 18f * f, 10f * f, 18f * f));
                });
    }

    public static Icon folder(int size, Supplier<Color> color, boolean open) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath p = new GeneralPath();
                    p.moveTo(3f * f, 6f * f);
                    p.lineTo(9.5f * f, 6f * f);
                    p.lineTo(11.5f * f, 8.5f * f);
                    p.lineTo(20.5f * f, 8.5f * f);
                    p.lineTo(open ? 19.5f * f : 20.5f * f, 19f * f);
                    p.lineTo(3f * f, 19f * f);
                    p.closePath();
                    g.draw(p);
                });
    }

    public static Icon fileCode(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath p = new GeneralPath();
                    p.moveTo(5f * f, 3f * f);
                    p.lineTo(14.5f * f, 3f * f);
                    p.lineTo(19f * f, 7.5f * f);
                    p.lineTo(19f * f, 21f * f);
                    p.lineTo(5f * f, 21f * f);
                    p.closePath();
                    g.draw(p);
                    g.draw(new Line2D.Float(10f * f, 12.5f * f, 8f * f, 14.5f * f));
                    g.draw(new Line2D.Float(8f * f, 14.5f * f, 10f * f, 16.5f * f));
                    g.draw(new Line2D.Float(14f * f, 12.5f * f, 16f * f, 14.5f * f));
                    g.draw(new Line2D.Float(16f * f, 14.5f * f, 14f * f, 16.5f * f));
                });
    }

    public static Icon layers(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath top = new GeneralPath();
                    top.moveTo(12f * f, 3f * f);
                    top.lineTo(21f * f, 8f * f);
                    top.lineTo(12f * f, 13f * f);
                    top.lineTo(3f * f, 8f * f);
                    top.closePath();
                    g.draw(top);
                    g.draw(new Line2D.Float(3f * f, 13.5f * f, 12f * f, 18.5f * f));
                    g.draw(new Line2D.Float(12f * f, 18.5f * f, 21f * f, 13.5f * f));
                });
    }

    public static Icon chevron(int size, Supplier<Color> color, boolean down) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    if (down) {
                        g.draw(new Line2D.Float(6f * f, 9f * f, 12f * f, 15f * f));
                        g.draw(new Line2D.Float(18f * f, 9f * f, 12f * f, 15f * f));
                    } else {
                        g.draw(new Line2D.Float(9f * f, 6f * f, 15f * f, 12f * f));
                        g.draw(new Line2D.Float(9f * f, 18f * f, 15f * f, 12f * f));
                    }
                });
    }

    public static Icon refresh(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Arc2D.Float(4f * f, 4f * f, 16f * f, 16f * f, 40, 290, Arc2D.OPEN));
                    g.draw(new Line2D.Float(16f * f, 4f * f, 20f * f, 4f * f));
                    g.draw(new Line2D.Float(20f * f, 4f * f, 20f * f, 8f * f));
                });
    }

    public static Icon fingerprint(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Arc2D.Float(4f * f, 4f * f, 16f * f, 16f * f, 20, 140, Arc2D.OPEN));
                    g.draw(new Arc2D.Float(7f * f, 7f * f, 10f * f, 12f * f, -10, 210, Arc2D.OPEN));
                    g.draw(new Line2D.Float(12f * f, 10f * f, 12f * f, 20f * f));
                });
    }

    public static Icon fileUp(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Rectangle2D.Float(5f * f, 3f * f, 14f * f, 18f * f));
                    g.draw(new Line2D.Float(12f * f, 16f * f, 12f * f, 9f * f));
                    g.draw(new Line2D.Float(9f * f, 12f * f, 12f * f, 9f * f));
                    g.draw(new Line2D.Float(15f * f, 12f * f, 12f * f, 9f * f));
                });
    }

    public static Icon triangleAlert(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath tri = new GeneralPath();
                    tri.moveTo(12f * f, 3.2f * f);
                    tri.lineTo(21.2f * f, 19.5f * f);
                    tri.lineTo(2.8f * f, 19.5f * f);
                    tri.closePath();
                    g.draw(tri);
                    g.draw(new Line2D.Float(12f * f, 9.2f * f, 12f * f, 13.8f * f));
                    g.draw(new Line2D.Float(12f * f, 16.8f * f, 12f * f, 17.0f * f));
                });
    }

    public static Icon checkCircle(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Ellipse2D.Float(2.5f * f, 2.5f * f, 19f * f, 19f * f));
                    g.draw(new Line2D.Float(8.2f * f, 12.2f * f, 10.8f * f, 14.8f * f));
                    g.draw(new Line2D.Float(10.8f * f, 14.8f * f, 16.2f * f, 9.2f * f));
                });
    }

    public static Icon alertCircle(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Ellipse2D.Float(2.5f * f, 2.5f * f, 19f * f, 19f * f));
                    g.draw(new Line2D.Float(12f * f, 7.5f * f, 12f * f, 13.0f * f));
                    g.draw(new Line2D.Float(12f * f, 16.2f * f, 12f * f, 16.4f * f));
                });
    }

    public static Icon maximize(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(15f * f, 3f * f, 21f * f, 3f * f));
                    g.draw(new Line2D.Float(21f * f, 3f * f, 21f * f, 9f * f));
                    g.draw(new Line2D.Float(21f * f, 3f * f, 14f * f, 10f * f));
                    g.draw(new Line2D.Float(9f * f, 21f * f, 3f * f, 21f * f));
                    g.draw(new Line2D.Float(3f * f, 21f * f, 3f * f, 15f * f));
                    g.draw(new Line2D.Float(3f * f, 21f * f, 10f * f, 14f * f));
                });
    }

    public static Icon minimize(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(14f * f, 4f * f, 14f * f, 10f * f));
                    g.draw(new Line2D.Float(14f * f, 10f * f, 20f * f, 10f * f));
                    g.draw(new Line2D.Float(14f * f, 10f * f, 21f * f, 3f * f));
                    g.draw(new Line2D.Float(10f * f, 20f * f, 10f * f, 14f * f));
                    g.draw(new Line2D.Float(10f * f, 14f * f, 4f * f, 14f * f));
                    g.draw(new Line2D.Float(10f * f, 14f * f, 3f * f, 21f * f));
                });
    }

    public static Icon plus(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(12f * f, 5f * f, 12f * f, 19f * f));
                    g.draw(new Line2D.Float(5f * f, 12f * f, 19f * f, 12f * f));
                });
    }

    public static Icon trash(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(4f * f, 6f * f, 20f * f, 6f * f));
                    g.draw(new Line2D.Float(9f * f, 3.5f * f, 15f * f, 3.5f * f));
                    g.draw(new Line2D.Float(6f * f, 6f * f, 7.2f * f, 20f * f));
                    g.draw(new Line2D.Float(18f * f, 6f * f, 16.8f * f, 20f * f));
                    g.draw(new Line2D.Float(7.2f * f, 20f * f, 16.8f * f, 20f * f));
                    g.draw(new Line2D.Float(10f * f, 10f * f, 10f * f, 16.5f * f));
                    g.draw(new Line2D.Float(14f * f, 10f * f, 14f * f, 16.5f * f));
                });
    }

    public static Icon eye(int size, Supplier<Color> color, boolean open) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath p = new GeneralPath();
                    p.moveTo(2.5f * f, 12f * f);
                    p.quadTo(12f * f, 4.5f * f, 21.5f * f, 12f * f);
                    p.quadTo(12f * f, 19.5f * f, 2.5f * f, 12f * f);
                    g.draw(p);
                    g.draw(new Ellipse2D.Float(9.5f * f, 9.5f * f, 5f * f, 5f * f));
                    if (!open) {
                        g.draw(new Line2D.Float(3.5f * f, 3.5f * f, 20.5f * f, 20.5f * f));
                    }
                });
    }

    public static Icon star(int size, Supplier<Color> color, boolean filled) {
        return create(
                size,
                color,
                (g, s, c) -> {
                    float f = s / 24f;
                    GeneralPath star = new GeneralPath();
                    star.moveTo(12f * f, 2.6f * f);
                    star.lineTo(14.9f * f, 8.6f * f);
                    star.lineTo(21.4f * f, 9.5f * f);
                    star.lineTo(16.7f * f, 14.1f * f);
                    star.lineTo(17.8f * f, 20.6f * f);
                    star.lineTo(12f * f, 17.5f * f);
                    star.lineTo(6.2f * f, 20.6f * f);
                    star.lineTo(7.3f * f, 14.1f * f);
                    star.lineTo(2.6f * f, 9.5f * f);
                    star.lineTo(9.1f * f, 8.6f * f);
                    star.closePath();
                    g.setColor(c);
                    if (filled) {
                        g.fill(star);
                    }
                    g.setStroke(
                            new BasicStroke(
                                    Math.max(1.2f, 1.7f * f),
                                    BasicStroke.CAP_ROUND,
                                    BasicStroke.JOIN_ROUND));
                    g.draw(star);
                });
    }

    public static Icon arrowDown(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(12f * f, 5f * f, 12f * f, 19f * f));
                    g.draw(new Line2D.Float(6f * f, 13f * f, 12f * f, 19f * f));
                    g.draw(new Line2D.Float(18f * f, 13f * f, 12f * f, 19f * f));
                });
    }

    public static Icon skipForward(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath tri = new GeneralPath();
                    tri.moveTo(5f * f, 5f * f);
                    tri.lineTo(14.5f * f, 12f * f);
                    tri.lineTo(5f * f, 19f * f);
                    tri.closePath();
                    g.draw(tri);
                    g.draw(new Line2D.Float(18.5f * f, 5.5f * f, 18.5f * f, 18.5f * f));
                });
    }

    public static Icon undo(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(4f * f, 9f * f, 9f * f, 4f * f));
                    g.draw(new Line2D.Float(4f * f, 9f * f, 9f * f, 14f * f));
                    g.draw(
                            new Arc2D.Float(
                                    4f * f, 9f * f, 15f * f, 11f * f, 90f, -180f, Arc2D.OPEN));
                });
    }

    public static Icon redo(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(20f * f, 9f * f, 15f * f, 4f * f));
                    g.draw(new Line2D.Float(20f * f, 9f * f, 15f * f, 14f * f));
                    g.draw(
                            new Arc2D.Float(
                                    5f * f, 9f * f, 15f * f, 11f * f, 90f, 180f, Arc2D.OPEN));
                });
    }

    public static Icon bookmark(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath p = new GeneralPath();
                    p.moveTo(6f * f, 3.5f * f);
                    p.lineTo(18f * f, 3.5f * f);
                    p.lineTo(18f * f, 20.5f * f);
                    p.lineTo(12f * f, 16f * f);
                    p.lineTo(6f * f, 20.5f * f);
                    p.closePath();
                    g.draw(p);
                });
    }

    public static Icon helpCircle(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Ellipse2D.Float(2.5f * f, 2.5f * f, 19f * f, 19f * f));
                    g.draw(
                            new Arc2D.Float(
                                    9.2f * f, 7f * f, 5.6f * f, 5.2f * f, 160f, -210f, Arc2D.OPEN));
                    g.draw(new Line2D.Float(12f * f, 12.2f * f, 12f * f, 14f * f));
                    g.draw(new Line2D.Float(12f * f, 17f * f, 12f * f, 17.2f * f));
                });
    }

    public static Icon folderTree(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(4f * f, 4f * f, 4f * f, 18f * f));
                    g.draw(new Line2D.Float(4f * f, 8f * f, 9f * f, 8f * f));
                    g.draw(
                            new RoundRectangle2D.Float(
                                    9f * f, 4.5f * f, 11f * f, 6f * f, 2f * f, 2f * f));
                    g.draw(new Line2D.Float(4f * f, 17f * f, 9f * f, 17f * f));
                    g.draw(
                            new RoundRectangle2D.Float(
                                    9f * f, 13.5f * f, 11f * f, 6f * f, 2f * f, 2f * f));
                });
    }

    public static Icon codeBraces(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(9f * f, 6f * f, 4.5f * f, 12f * f));
                    g.draw(new Line2D.Float(4.5f * f, 12f * f, 9f * f, 18f * f));
                    g.draw(new Line2D.Float(15f * f, 6f * f, 19.5f * f, 12f * f));
                    g.draw(new Line2D.Float(19.5f * f, 12f * f, 15f * f, 18f * f));
                });
    }

    public static Icon breakpointDot(int size, Supplier<Color> color, boolean active) {
        return create(
                size,
                color,
                (g, s, c) -> {
                    float f = s / 24f;
                    Ellipse2D circle = new Ellipse2D.Float(6f * f, 6f * f, 12f * f, 12f * f);
                    g.setColor(c);
                    if (active) {
                        g.fill(circle);
                    } else {
                        g.setStroke(new BasicStroke(Math.max(1.2f, 1.8f * f)));
                        g.draw(circle);
                    }
                });
    }

    public static Icon flag(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(5f * f, 4f * f, 5f * f, 20f * f));
                    GeneralPath p = new GeneralPath();
                    p.moveTo(5f * f, 4.5f * f);
                    p.lineTo(19f * f, 4.5f * f);
                    p.lineTo(16f * f, 9f * f);
                    p.lineTo(19f * f, 13.5f * f);
                    p.lineTo(5f * f, 13.5f * f);
                    g.draw(p);
                });
    }

    public static Icon target(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Ellipse2D.Float(3f * f, 3f * f, 18f * f, 18f * f));
                    g.draw(new Ellipse2D.Float(7.5f * f, 7.5f * f, 9f * f, 9f * f));
                    g.draw(new Ellipse2D.Float(11f * f, 11f * f, 2f * f, 2f * f));
                });
    }

    public static Icon sliders(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(new Line2D.Float(4f * f, 7f * f, 10f * f, 7f * f));
                    g.draw(new Line2D.Float(14f * f, 7f * f, 20f * f, 7f * f));
                    g.draw(new Ellipse2D.Float(10f * f, 5f * f, 4f * f, 4f * f));
                    g.draw(new Line2D.Float(4f * f, 12f * f, 7f * f, 12f * f));
                    g.draw(new Line2D.Float(11f * f, 12f * f, 20f * f, 12f * f));
                    g.draw(new Ellipse2D.Float(7f * f, 10f * f, 4f * f, 4f * f));
                    g.draw(new Line2D.Float(4f * f, 17f * f, 14f * f, 17f * f));
                    g.draw(new Line2D.Float(18f * f, 17f * f, 20f * f, 17f * f));
                    g.draw(new Ellipse2D.Float(14f * f, 15f * f, 4f * f, 4f * f));
                });
    }

    public static Icon panelLeft(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(
                            new RoundRectangle2D.Float(
                                    3f * f, 3.5f * f, 18f * f, 17f * f, 2.5f * f, 2.5f * f));
                    g.draw(new Line2D.Float(9.5f * f, 3.5f * f, 9.5f * f, 20.5f * f));
                });
    }

    public static Icon panelRight(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    g.draw(
                            new RoundRectangle2D.Float(
                                    3f * f, 3.5f * f, 18f * f, 17f * f, 2.5f * f, 2.5f * f));
                    g.draw(new Line2D.Float(14.5f * f, 3.5f * f, 14.5f * f, 20.5f * f));
                });
    }

    public static Icon folderOpen(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath p = new GeneralPath();
                    p.moveTo(3f * f, 7f * f);
                    p.lineTo(3f * f, 19f * f);
                    p.lineTo(18.5f * f, 19f * f);
                    p.lineTo(21f * f, 11f * f);
                    p.lineTo(7f * f, 11f * f);
                    p.lineTo(4.5f * f, 18.5f * f);
                    g.draw(p);
                    GeneralPath top = new GeneralPath();
                    top.moveTo(3f * f, 7f * f);
                    top.lineTo(9.2f * f, 7f * f);
                    top.lineTo(11f * f, 9f * f);
                    top.lineTo(18.5f * f, 9f * f);
                    top.lineTo(18.5f * f, 11f * f);
                    g.draw(top);
                });
    }

    public static Icon sparkles(int size, Supplier<Color> color) {
        return strokeIcon(
                size,
                color,
                (g, f) -> {
                    GeneralPath star = new GeneralPath();
                    star.moveTo(12f * f, 3f * f);
                    star.lineTo(13.8f * f, 9.2f * f);
                    star.lineTo(20f * f, 11f * f);
                    star.lineTo(13.8f * f, 12.8f * f);
                    star.lineTo(12f * f, 19f * f);
                    star.lineTo(10.2f * f, 12.8f * f);
                    star.lineTo(4f * f, 11f * f);
                    star.lineTo(10.2f * f, 9.2f * f);
                    star.closePath();
                    g.draw(star);
                    g.draw(new Line2D.Float(18.5f * f, 3.5f * f, 18.5f * f, 6.5f * f));
                    g.draw(new Line2D.Float(17f * f, 5f * f, 20f * f, 5f * f));
                });
    }

    public static Icon statusDot(int size, Supplier<Color> color) {
        return create(
                size,
                color,
                (g, s, c) -> {
                    float pad = Math.max(0.5f, s * 0.14f);
                    g.setColor(c);
                    g.fill(new Ellipse2D.Float(pad, pad, s - pad * 2f, s - pad * 2f));
                });
    }

    @FunctionalInterface
    private interface NormalizedPainter {
        void draw(Graphics2D g, float scale);
    }

    private static Icon strokeIcon(int size, Supplier<Color> color, NormalizedPainter np) {
        return create(
                size,
                color,
                (g, s, c) -> {
                    float f = s / 24f;
                    g.setColor(c);
                    g.setStroke(
                            new BasicStroke(
                                    Math.max(1.25f, 1.8f * f),
                                    BasicStroke.CAP_ROUND,
                                    BasicStroke.JOIN_ROUND));
                    np.draw(g, f);
                });
    }

    private static Icon create(int size, Supplier<Color> colorSupplier, Painter painter) {
        return new Icon() {
            @Override
            public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                try {
                    g2.setRenderingHint(
                            RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setRenderingHint(
                            RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                    g2.translate(x, y);
                    painter.paint(g2, size, colorSupplier.get());
                } finally {
                    g2.dispose();
                }
            }

            @Override
            public int getIconWidth() {
                return size;
            }

            @Override
            public int getIconHeight() {
                return size;
            }
        };
    }
}
