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
 * Loads and verifies the DecodeBox JavaScript SDK from a user-configured self-hosted HTTP
 * (loopback-only) or HTTPS endpoint.
 */
public final class SelfHostedSdkSource implements SdkSource {

    private final String url;
    private final RemoteSdkFetcher fetcher;

    public SelfHostedSdkSource(String url) {
        this(url, new RemoteSdkFetcher());
    }

    SelfHostedSdkSource(String url, HttpClient customClient) {
        this(url, new RemoteSdkFetcher(customClient));
    }

    private SelfHostedSdkSource(String url, RemoteSdkFetcher fetcher) {
        this.url =
                url == null || url.isBlank()
                        ? SdkSecurityPolicy.DEFAULT_SELF_HOSTED_URL
                        : url.trim();
        this.fetcher = fetcher;
    }

    @Override
    public ActiveSdkSourceKind getKind() {
        return ActiveSdkSourceKind.SELF_HOSTED;
    }

    @Override
    public String getLocationDisplay() {
        return url;
    }

    @Override
    public SdkBundle load(SdkLoadRequest request) throws DecodeBoxSdkException {
        return fetcher.fetchAndVerify(ActiveSdkSourceKind.SELF_HOSTED, url, false, null, request);
    }
}
