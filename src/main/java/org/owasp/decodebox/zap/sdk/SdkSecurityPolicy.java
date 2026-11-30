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
package org.owasp.decodebox.zap.sdk;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

/**
 * Centralized security defaults and pure verification checks for DecodeBox SDK URLs, headers,
 * payload limits, HTML sniffing, SHA-256 digests, and API compatibility.
 */
public final class SdkSecurityPolicy {

    public static final String DEFAULT_HOSTED_URL = "https://decodebox.owasp.org/api";
    public static final String OFFICIAL_HOSTED_HOST = "decodebox.owasp.org";
    public static final int OFFICIAL_HOSTED_PORT = 443;
    public static final String DEFAULT_SELF_HOSTED_URL = "http://127.0.0.1:3000/api";
    public static final String LOCAL_HOSTING_HINT =
            "You can also host your own DecodeBox SDK locally using http://127.0.0.1:3000/api.";

    /**
     * Legacy release SHA-256 reference retained for manifest tests/diagnostics. SHA-256
     * verification is bypassed only for the exact official HTTPS origin ({@code
     * https://decodebox.owasp.org:443}).
     */
    public static final String DEFAULT_HOSTED_SHA256 =
            "b548bc53cdb7bb35d4dab4fcf01d326b80d78d9f3b9154a14f01d70daaca671e";

    public static final int SUPPORTED_API_MAJOR = 1;
    public static final int MAX_SDK_BYTES = 10 * 1024 * 1024;
    public static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration READ_TIMEOUT = Duration.ofSeconds(15);
    public static final int MAX_REDIRECTS = 5;

    private static final Pattern SHA256_HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{64}$");
    private static final Pattern LOOPBACK_127_PATTERN =
            Pattern.compile(
                    "^127\\.(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$");

    private static final Set<String> ALLOWED_MIME_TYPES =
            Set.of(
                    "application/javascript",
                    "text/javascript",
                    "application/x-javascript",
                    "application/ecmascript",
                    "text/ecmascript",
                    "application/octet-stream",
                    "text/plain");

    private SdkSecurityPolicy() {}

    /**
     * Validates a remote SDK URL according to transport rules: Hosted requires HTTPS; Self-hosted
     * allows HTTPS anywhere and HTTP strictly for loopback literals.
     */
    public static URI validateRemoteUri(String rawUrl, boolean requireHttpsOnly)
            throws DecodeBoxSdkException {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_URL, "SDK URL must not be empty.");
        }
        String trimmed = rawUrl.trim();
        URI parsed;
        try {
            parsed = new URI(trimmed);
        } catch (URISyntaxException ex) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_URL,
                    "Invalid SDK URL syntax: " + ex.getMessage(),
                    ex);
        }

        String scheme =
                parsed.getScheme() == null ? "" : parsed.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_URL,
                    "Unsupported SDK URL scheme '"
                            + scheme
                            + "'. Use https:// (or http:// on loopback for local self-hosted servers).");
        }
        if (parsed.getRawUserInfo() != null) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_URL,
                    "SDK URL must not contain embedded user credentials.");
        }
        String host = parsed.getHost();
        if (host == null || host.isBlank()) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_URL, "SDK URL must specify a host name.");
        }
        if (parsed.getFragment() != null) {
            try {
                parsed =
                        new URI(
                                scheme,
                                null,
                                host,
                                parsed.getPort(),
                                parsed.getRawPath(),
                                parsed.getRawQuery(),
                                null);
            } catch (URISyntaxException ex) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.INVALID_URL, "Invalid SDK URL: " + rawUrl, ex);
            }
        }

        if ("http".equals(scheme)) {
            if (requireHttpsOnly) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.TLS_REQUIRED,
                        "Hosted SDK endpoints must use HTTPS (TLS). Rejected URL: " + parsed);
            }
            if (!isLoopbackHost(host)) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.TLS_REQUIRED,
                        "Plain HTTP is permitted only for loopback development endpoints "
                                + "(127.0.0.1, localhost, ::1). Use HTTPS for remote host '"
                                + host
                                + "'.");
            }
        }
        return parsed;
    }

    public static boolean isLoopbackHost(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String lower = host.trim().toLowerCase(Locale.ROOT);
        if ("localhost".equals(lower) || "::1".equals(lower) || "[::1]".equals(lower)) {
            return true;
        }
        return LOOPBACK_127_PATTERN.matcher(lower).matches();
    }

    /**
     * Returns {@code true} strictly when {@code uri} uses HTTPS, has no embedded userinfo, matches
     * the exact official host {@code decodebox.owasp.org} (no wildcards or substring matching), and
     * targets port {@code 443} (explicit or default).
     */
    public static boolean isOfficialHostedOrigin(URI uri) {
        if (uri == null || uri.getRawUserInfo() != null || uri.getUserInfo() != null) {
            return false;
        }
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (scheme == null || host == null) {
            return false;
        }
        if (!"https".equals(scheme.toLowerCase(Locale.ROOT))) {
            return false;
        }
        if (!OFFICIAL_HOSTED_HOST.equals(host.toLowerCase(Locale.ROOT))) {
            return false;
        }
        return effectivePort(uri) == OFFICIAL_HOSTED_PORT;
    }

    public static int effectivePort(URI uri) {
        if (uri == null) {
            return -1;
        }
        int port = uri.getPort();
        if (port != -1) {
            return port;
        }
        String scheme = uri.getScheme();
        if (scheme == null) {
            return -1;
        }
        return switch (scheme.toLowerCase(Locale.ROOT)) {
            case "https" -> 443;
            case "http" -> 80;
            default -> -1;
        };
    }

    public static boolean isSameOrigin(URI a, URI b) {
        if (a == null || b == null) {
            return false;
        }
        if (a.getRawUserInfo() != null
                || a.getUserInfo() != null
                || b.getRawUserInfo() != null
                || b.getUserInfo() != null) {
            return false;
        }
        String schemeA = a.getScheme();
        String schemeB = b.getScheme();
        String hostA = a.getHost();
        String hostB = b.getHost();
        if (schemeA == null || schemeB == null || hostA == null || hostB == null) {
            return false;
        }
        return schemeA.toLowerCase(Locale.ROOT).equals(schemeB.toLowerCase(Locale.ROOT))
                && hostA.toLowerCase(Locale.ROOT).equals(hostB.toLowerCase(Locale.ROOT))
                && effectivePort(a) == effectivePort(b);
    }

    public static String describeTransport(URI uri) {
        if (uri == null) {
            return "Unknown transport";
        }
        if ("https".equalsIgnoreCase(uri.getScheme())) {
            return "HTTPS with system TLS certificate & hostname verification";
        }
        return "HTTP loopback endpoint (" + uri.getHost() + ")";
    }

    public static void validateContentType(String contentTypeHeader, URI sourceUri)
            throws DecodeBoxSdkException {
        if (contentTypeHeader == null || contentTypeHeader.isBlank()) {
            return;
        }
        String mime = contentTypeHeader.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        if (mime.isEmpty()) {
            return;
        }
        if ("text/html".equals(mime) || "application/xhtml+xml".equals(mime)) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.HTML_RESPONSE,
                    "HTML returned instead of JavaScript SDK from "
                            + sourceUri
                            + " (Content-Type: "
                            + mime
                            + ").");
        }
        if (!ALLOWED_MIME_TYPES.contains(mime)) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_CONTENT_TYPE,
                    "Unexpected Content-Type '"
                            + mime
                            + "' from "
                            + sourceUri
                            + ". Expected JavaScript or application/octet-stream.");
        }
    }

    public static String validateAndDecodeBundleBytes(byte[] bytes, String sourceLabel)
            throws DecodeBoxSdkException {
        if (bytes == null || bytes.length == 0) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_JS_BUNDLE, "SDK bundle is empty: " + sourceLabel);
        }
        if (bytes.length > MAX_SDK_BYTES) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.SIZE_LIMIT_EXCEEDED,
                    "SDK bundle exceeds maximum allowed size of "
                            + (MAX_SDK_BYTES / (1024 * 1024))
                            + " MiB: "
                            + sourceLabel);
        }

        // Check leading bytes for HTML/XML markup before parsing or evaluating JS.
        int prefixLen = Math.min(bytes.length, 512);
        String prefix =
                new String(bytes, 0, prefixLen, StandardCharsets.UTF_8)
                        .stripLeading()
                        .toLowerCase(Locale.ROOT);
        if (prefix.startsWith("\ufeff")) {
            prefix = prefix.substring(1).stripLeading();
        }
        if (prefix.startsWith("<!doctype")
                || prefix.startsWith("<html")
                || prefix.startsWith("<head")
                || prefix.startsWith("<body")
                || prefix.startsWith("<script")
                || prefix.startsWith("<?xml")
                || (prefix.startsWith("<") && prefix.contains("</html>"))) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.HTML_RESPONSE,
                    "HTML/XML document returned instead of JavaScript SDK bundle from "
                            + sourceLabel);
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }

    public static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable in JVM", ex);
        }
    }

    public static String normalizeSha256(String raw) throws DecodeBoxSdkException {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String trimmed = raw.trim().toLowerCase(Locale.ROOT);
        if (trimmed.startsWith("sha256:")) {
            trimmed = trimmed.substring("sha256:".length()).trim();
        }
        if (!SHA256_HEX_PATTERN.matcher(trimmed).matches()) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_INPUT,
                    "Pinned SHA-256 checksum must be 64 hexadecimal characters.");
        }
        return trimmed;
    }

    public static boolean checksumEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        byte[] ba = a.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        byte[] bb = b.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(ba, bb);
    }

    public static boolean isApiVersionCompatible(String apiVersion) {
        if (apiVersion == null || apiVersion.isBlank()) {
            return false;
        }
        String[] parts = apiVersion.trim().split("\\.");
        try {
            int major = Integer.parseInt(parts[0]);
            return major == SUPPORTED_API_MAJOR;
        } catch (NumberFormatException ex) {
            return false;
        }
    }

    /**
     * Compares numeric dot-separated semantic versions (e.g. {@code 0.2.0} vs {@code 0.3.0}).
     * Returns {@code < 0} if {@code a < b}, {@code 0} if equal, {@code > 0} if {@code a > b}.
     */
    public static int compareSemver(String a, String b) {
        int[] pa = parseVersionParts(a);
        int[] pb = parseVersionParts(b);
        for (int i = 0; i < 3; i++) {
            int cmp = Integer.compare(pa[i], pb[i]);
            if (cmp != 0) {
                return cmp;
            }
        }
        return 0;
    }

    private static int[] parseVersionParts(String version) {
        int[] out = new int[] {0, 0, 0};
        if (version == null || version.isBlank()) {
            return out;
        }
        String core = version.trim().split("[-+]", 2)[0];
        String[] raw = core.split("\\.");
        for (int i = 0; i < Math.min(3, raw.length); i++) {
            try {
                out[i] = Integer.parseInt(raw[i].trim());
            } catch (NumberFormatException ignored) {
                out[i] = 0;
            }
        }
        return out;
    }
}
