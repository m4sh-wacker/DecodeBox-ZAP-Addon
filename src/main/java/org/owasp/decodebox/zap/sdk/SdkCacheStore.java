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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;

/**
 * Integrity-verified local cache for downloaded DecodeBox JS SDK bundles.
 *
 * <p>Every cached bundle stores its expected SHA-256 and HTTP validators ({@code ETag} / {@code
 * Last-Modified}). On read (such as HTTP {@code 304 Not Modified}), bytes are re-hashed and
 * rejected/purged unless they match both stored metadata and the caller's expected trusted digest.
 */
public final class SdkCacheStore {

    public record CachedEntry(
            byte[] bytes, String sha256, String etag, String lastModified, String url) {}

    private static final Logger LOGGER = LogManager.getLogger(SdkCacheStore.class);

    private final Path cacheDir;

    public SdkCacheStore() {
        this(resolveDefaultCacheDir());
    }

    public SdkCacheStore(Path cacheDir) {
        this.cacheDir = cacheDir;
    }

    public CachedEntry readVerified(String normalizedUrl, String expectedSha256) {
        if (cacheDir == null
                || normalizedUrl == null
                || expectedSha256 == null
                || expectedSha256.isBlank()) {
            return null;
        }
        String key = SdkSecurityPolicy.sha256Hex(normalizedUrl.getBytes(StandardCharsets.UTF_8));
        Path bundlePath = cacheDir.resolve(key + ".js");
        Path metaPath = cacheDir.resolve(key + ".properties");
        if (!Files.isRegularFile(bundlePath) || !Files.isRegularFile(metaPath)) {
            return null;
        }
        try {
            Properties props = new Properties();
            try (InputStream in = Files.newInputStream(metaPath)) {
                props.load(in);
            }
            String storedUrl = props.getProperty("url", "");
            String storedSha = props.getProperty("sha256", "");
            if (!normalizedUrl.equals(storedUrl)
                    || !SdkSecurityPolicy.checksumEquals(storedSha, expectedSha256)) {
                return null;
            }
            byte[] bytes = Files.readAllBytes(bundlePath);
            if (bytes.length == 0 || bytes.length > SdkSecurityPolicy.MAX_SDK_BYTES) {
                deleteQuietly(bundlePath, metaPath);
                return null;
            }
            String actualSha = SdkSecurityPolicy.sha256Hex(bytes);
            if (!SdkSecurityPolicy.checksumEquals(actualSha, expectedSha256)) {
                LOGGER.warn(
                        "Cached SDK bundle for {} failed SHA-256 verification and was purged.",
                        normalizedUrl);
                deleteQuietly(bundlePath, metaPath);
                return null;
            }
            return new CachedEntry(
                    bytes,
                    actualSha,
                    props.getProperty("etag", ""),
                    props.getProperty("lastModified", ""),
                    storedUrl);
        } catch (IOException ex) {
            LOGGER.debug("Failed to read SDK cache entry for {}", normalizedUrl, ex);
            return null;
        }
    }

    public Properties readValidatorHeaders(String normalizedUrl) {
        Properties props = new Properties();
        if (cacheDir == null || normalizedUrl == null) {
            return props;
        }
        String key = SdkSecurityPolicy.sha256Hex(normalizedUrl.getBytes(StandardCharsets.UTF_8));
        Path metaPath = cacheDir.resolve(key + ".properties");
        if (!Files.isRegularFile(metaPath)) {
            return props;
        }
        try (InputStream in = Files.newInputStream(metaPath)) {
            props.load(in);
        } catch (IOException ex) {
            LOGGER.debug("Failed to read SDK cache metadata for {}", normalizedUrl, ex);
        }
        return props;
    }

    public void writeVerified(
            String normalizedUrl, byte[] bytes, String sha256, String etag, String lastModified) {
        if (cacheDir == null || normalizedUrl == null || bytes == null || sha256 == null) {
            return;
        }
        String key = SdkSecurityPolicy.sha256Hex(normalizedUrl.getBytes(StandardCharsets.UTF_8));
        Path bundlePath = cacheDir.resolve(key + ".js");
        Path metaPath = cacheDir.resolve(key + ".properties");
        try {
            Files.createDirectories(cacheDir);
            Files.write(bundlePath, bytes);
            Properties props = new Properties();
            props.setProperty("url", normalizedUrl);
            props.setProperty("sha256", sha256);
            if (etag != null && !etag.isBlank()) {
                props.setProperty("etag", etag);
            }
            if (lastModified != null && !lastModified.isBlank()) {
                props.setProperty("lastModified", lastModified);
            }
            try (OutputStream out = Files.newOutputStream(metaPath)) {
                props.store(out, "DecodeBox verified SDK cache metadata");
            }
        } catch (IOException ex) {
            LOGGER.warn("Failed to write verified SDK cache entry for {}", normalizedUrl, ex);
        }
    }

    private static void deleteQuietly(Path... paths) {
        for (Path p : paths) {
            try {
                Files.deleteIfExists(p);
            } catch (IOException ignored) {
            }
        }
    }

    private static Path resolveDefaultCacheDir() {
        try {
            String zapHome = Constant.getZapHome();
            if (zapHome != null && !zapHome.isBlank()) {
                return Paths.get(zapHome, "decodebox", "sdk-cache");
            }
        } catch (Throwable ignored) {
        }
        return Paths.get(System.getProperty("java.io.tmpdir"), "decodebox-zap-cache");
    }
}
