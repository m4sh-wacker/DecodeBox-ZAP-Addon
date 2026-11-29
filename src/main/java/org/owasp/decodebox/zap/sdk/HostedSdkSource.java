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

import java.net.http.HttpClient;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

/**
 * Loads and integrity-checks the DecodeBox JavaScript SDK from the default or configured HTTPS
 * hosted distribution endpoint ({@code https://decodebox.owasp.org/api}).
 */
public final class HostedSdkSource implements SdkSource {

    private final String url;
    private final RemoteSdkFetcher fetcher;
    private final String defaultPinOverride;

    public HostedSdkSource(String url) {
        this(url, new RemoteSdkFetcher(), null);
    }

    HostedSdkSource(String url, HttpClient customClient) {
        this(url, new RemoteSdkFetcher(customClient), null);
    }

    HostedSdkSource(String url, HttpClient customClient, String defaultPinOverride) {
        this(url, new RemoteSdkFetcher(customClient), defaultPinOverride);
    }

    private HostedSdkSource(String url, RemoteSdkFetcher fetcher, String defaultPinOverride) {
        this.url = url == null || url.isBlank() ? SdkSecurityPolicy.DEFAULT_HOSTED_URL : url.trim();
        this.fetcher = fetcher;
        this.defaultPinOverride = defaultPinOverride;
    }

    @Override
    public ActiveSdkSourceKind getKind() {
        return ActiveSdkSourceKind.HOSTED;
    }

    @Override
    public String getLocationDisplay() {
        return url;
    }

    @Override
    public SdkBundle load(SdkLoadRequest request) throws DecodeBoxSdkException {
        String defaultPin =
                defaultPinOverride != null
                        ? defaultPinOverride
                        : (SdkSecurityPolicy.DEFAULT_HOSTED_URL.equals(url)
                                ? SdkSecurityPolicy.DEFAULT_HOSTED_SHA256
                                : null);
        return fetcher.fetchAndVerify(ActiveSdkSourceKind.HOSTED, url, true, defaultPin, request);
    }
}
