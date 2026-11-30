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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

class SdkSourcesAndSecurityIntegrationTest {

    @Test
    void shouldEnforceHttpSecurityCachingChecksumAndErrorHandling(@TempDir Path tempDir)
            throws Exception {
        byte[] validJs = "/* ok */ globalThis.DecodeBox = {};".getBytes(StandardCharsets.UTF_8);
        String validSha = SdkSecurityPolicy.sha256Hex(validJs);
        List<String> observedHeaders = new CopyOnWriteArrayList<>();

        HttpServer server =
                HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        int port = server.getAddress().getPort();

        server.createContext(
                "/api",
                ex -> {
                    observedHeaders.add(
                            ex.getRequestMethod()
                                    + "|ifNoneMatch="
                                    + ex.getRequestHeaders().getFirst("If-None-Match")
                                    + "|cookie="
                                    + ex.getRequestHeaders().getFirst("Cookie")
                                    + "|auth="
                                    + ex.getRequestHeaders().getFirst("Authorization"));
                    String inm = ex.getRequestHeaders().getFirst("If-None-Match");
                    if ("\"v1\"".equals(inm)) {
                        ex.sendResponseHeaders(304, -1);
                        ex.close();
                        return;
                    }
                    ex.getResponseHeaders().set("Content-Type", "application/octet-stream");
                    ex.getResponseHeaders().set("ETag", "\"v1\"");
                    ex.sendResponseHeaders(200, validJs.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(validJs);
                    }
                });

        server.createContext(
                "/notfound",
                ex -> {
                    byte[] body = "Not Found".getBytes(StandardCharsets.UTF_8);
                    ex.sendResponseHeaders(404, body.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(body);
                    }
                });

        server.createContext(
                "/html",
                ex -> {
                    byte[] body =
                            "<!DOCTYPE html><html><body>Oops</body></html>"
                                    .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().set("Content-Type", "text/html");
                    ex.sendResponseHeaders(200, body.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(body);
                    }
                });

        server.createContext(
                "/redirect-unsafe",
                ex -> {
                    ex.getResponseHeaders().set("Location", "http://example.com/evil.js");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                });

        server.start();
        try {
            SdkCacheStore cacheStore = new SdkCacheStore(tempDir.resolve("cache"));
            String apiUrl = "http://127.0.0.1:" + port + "/api";
            SelfHostedSdkSource selfSource = new SelfHostedSdkSource(apiUrl);
            SdkSourceConfig unapprovedCfg =
                    new SdkSourceConfig(
                            SdkSourceMode.SELF_HOSTED,
                            SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                            apiUrl,
                            "",
                            Map.of());

            // 1. New self-hosted endpoint requires explicit user approval BEFORE loading.
            DecodeBoxSdkException unapproved =
                    assertThrows(
                            DecodeBoxSdkException.class,
                            () ->
                                    selfSource.load(
                                            SdkSource.SdkLoadRequest.background(
                                                    unapprovedCfg, cacheStore)));
            assertEquals(DecodeBoxSdkException.APPROVAL_REQUIRED, unapproved.getErrorCode());

            // 2. Approved request succeeds, sends zero cookies/auth, and populates verified cache.
            SdkSourceConfig approvedCfg =
                    unapprovedCfg.withApprovedChecksum("url:" + apiUrl, validSha);
            SdkBundle first =
                    selfSource.load(SdkSource.SdkLoadRequest.background(approvedCfg, cacheStore));
            assertFalse(first.loadedFromCache());
            assertEquals(validSha, first.sha256());
            assertTrue(
                    observedHeaders.get(0).contains("GET|ifNoneMatch=null|cookie=null|auth=null"));

            // 3. Second request hits 304 Not Modified and verifies cached SHA-256 cleanly.
            SdkBundle cached =
                    selfSource.load(SdkSource.SdkLoadRequest.background(approvedCfg, cacheStore));
            assertTrue(cached.loadedFromCache());
            assertEquals(validSha, cached.sha256());

            // 4. Corrupting cache file forces re-verification / purge.
            String urlKey = SdkSecurityPolicy.sha256Hex(apiUrl.getBytes(StandardCharsets.UTF_8));
            Files.writeString(tempDir.resolve("cache").resolve(urlKey + ".js"), "CORRUPTED");
            assertNull(cacheStore.readVerified(apiUrl, validSha));

            // 5. Wrong explicit SHA-256 pin rejected cleanly.
            SdkSourceConfig wrongPinCfg =
                    new SdkSourceConfig(
                            SdkSourceMode.SELF_HOSTED,
                            SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                            apiUrl,
                            "f".repeat(64),
                            Map.of());
            DecodeBoxSdkException badChecksum =
                    assertThrows(
                            DecodeBoxSdkException.class,
                            () ->
                                    selfSource.load(
                                            SdkSource.SdkLoadRequest.interactive(
                                                    wrongPinCfg, req -> true, cacheStore)));
            assertEquals(DecodeBoxSdkException.CHECKSUM_MISMATCH, badChecksum.getErrorCode());

            // 6. 404, HTML response, and insecure redirect handling.
            assertEquals(
                    DecodeBoxSdkException.HTTP_ERROR,
                    assertThrows(
                                    DecodeBoxSdkException.class,
                                    () ->
                                            new SelfHostedSdkSource(
                                                            "http://127.0.0.1:"
                                                                    + port
                                                                    + "/notfound")
                                                    .load(
                                                            SdkSource.SdkLoadRequest.background(
                                                                    approvedCfg, null)))
                            .getErrorCode());
            assertEquals(
                    DecodeBoxSdkException.HTML_RESPONSE,
                    assertThrows(
                                    DecodeBoxSdkException.class,
                                    () ->
                                            new SelfHostedSdkSource(
                                                            "http://127.0.0.1:" + port + "/html")
                                                    .load(
                                                            SdkSource.SdkLoadRequest.background(
                                                                    approvedCfg, null)))
                            .getErrorCode());
            assertEquals(
                    DecodeBoxSdkException.TLS_REQUIRED,
                    assertThrows(
                                    DecodeBoxSdkException.class,
                                    () ->
                                            new SelfHostedSdkSource(
                                                            "http://127.0.0.1:"
                                                                    + port
                                                                    + "/redirect-unsafe")
                                                    .load(
                                                            SdkSource.SdkLoadRequest.background(
                                                                    approvedCfg, null)))
                            .getErrorCode());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void shouldFetchHostedSdkFromOfficialOwaspEndpointWithoutDuplicatingApiPathAndSupportCache(
            @TempDir Path tempDir) throws Exception {
        byte[] realSdkBytes =
                "/* official-sdk */ globalThis.DecodeBox = { apiVersion: '1.0.0' };"
                        .getBytes(StandardCharsets.UTF_8);
        String expectedPin = SdkSecurityPolicy.sha256Hex(realSdkBytes);

        List<URI> requestedUris = new CopyOnWriteArrayList<>();
        AtomicInteger responseMode = new AtomicInteger(0); // 0=200/304, 1=404 HTML, 2=tampered

        HttpClient fakeHttpsClient =
                new HttpClient() {
                    @Override
                    public Optional<CookieHandler> cookieHandler() {
                        return Optional.empty();
                    }

                    @Override
                    public Optional<Duration> connectTimeout() {
                        return Optional.of(SdkSecurityPolicy.CONNECT_TIMEOUT);
                    }

                    @Override
                    public Redirect followRedirects() {
                        return Redirect.NEVER;
                    }

                    @Override
                    public Optional<ProxySelector> proxy() {
                        return Optional.empty();
                    }

                    @Override
                    public SSLContext sslContext() {
                        try {
                            return SSLContext.getDefault();
                        } catch (Exception ex) {
                            throw new IllegalStateException(ex);
                        }
                    }

                    @Override
                    public SSLParameters sslParameters() {
                        return new SSLParameters();
                    }

                    @Override
                    public Optional<Authenticator> authenticator() {
                        return Optional.empty();
                    }

                    @Override
                    public Version version() {
                        return Version.HTTP_1_1;
                    }

                    @Override
                    public Optional<Executor> executor() {
                        return Optional.empty();
                    }

                    @Override
                    @SuppressWarnings("unchecked")
                    public <T> HttpResponse<T> send(
                            HttpRequest request, HttpResponse.BodyHandler<T> responseBodyHandler) {
                        requestedUris.add(request.uri());
                        assertTrue(request.headers().firstValue("Cookie").isEmpty());
                        assertTrue(request.headers().firstValue("Authorization").isEmpty());

                        int mode = responseMode.get();
                        int status;
                        Map<String, List<String>> hdrs;
                        byte[] body;
                        if (mode == 1) {
                            status = 404;
                            hdrs = Map.of("Content-Type", List.of("text/html; charset=utf-8"));
                            body =
                                    "<!doctype html><html><body>Not Found</body></html>"
                                            .getBytes(StandardCharsets.UTF_8);
                        } else if (mode == 2) {
                            status = 200;
                            hdrs =
                                    Map.of(
                                            "Content-Type",
                                            List.of("application/javascript; charset=utf-8"));
                            body =
                                    "globalThis.DecodeBox = { tampered: true };"
                                            .getBytes(StandardCharsets.UTF_8);
                        } else if ("\"owasp-v1\""
                                .equals(request.headers().firstValue("If-None-Match").orElse(""))) {
                            status = 304;
                            hdrs = Map.of("ETag", List.of("\"owasp-v1\""));
                            body = new byte[0];
                        } else {
                            status = 200;
                            hdrs =
                                    Map.of(
                                            "Content-Type",
                                            List.of("application/javascript; charset=utf-8"),
                                            "ETag",
                                            List.of("\"owasp-v1\""));
                            body = realSdkBytes;
                        }

                        HttpHeaders responseHeaders = HttpHeaders.of(hdrs, (k, v) -> true);
                        return (HttpResponse<T>)
                                new HttpResponse<InputStream>() {
                                    @Override
                                    public int statusCode() {
                                        return status;
                                    }

                                    @Override
                                    public HttpRequest request() {
                                        return request;
                                    }

                                    @Override
                                    public Optional<HttpResponse<InputStream>> previousResponse() {
                                        return Optional.empty();
                                    }

                                    @Override
                                    public HttpHeaders headers() {
                                        return responseHeaders;
                                    }

                                    @Override
                                    public InputStream body() {
                                        return new ByteArrayInputStream(body);
                                    }

                                    @Override
                                    public Optional<SSLSession> sslSession() {
                                        return Optional.empty();
                                    }

                                    @Override
                                    public URI uri() {
                                        return request.uri();
                                    }

                                    @Override
                                    public Version version() {
                                        return Version.HTTP_1_1;
                                    }
                                };
                    }

                    @Override
                    public <T> CompletableFuture<HttpResponse<T>> sendAsync(
                            HttpRequest request, HttpResponse.BodyHandler<T> responseBodyHandler) {
                        return CompletableFuture.completedFuture(
                                send(request, responseBodyHandler));
                    }

                    @Override
                    public <T> CompletableFuture<HttpResponse<T>> sendAsync(
                            HttpRequest request,
                            HttpResponse.BodyHandler<T> responseBodyHandler,
                            HttpResponse.PushPromiseHandler<T> pushPromiseHandler) {
                        return sendAsync(request, responseBodyHandler);
                    }
                };

        HostedSdkSource hosted =
                new HostedSdkSource(SdkSecurityPolicy.DEFAULT_HOSTED_URL, fakeHttpsClient);
        assertEquals("https://decodebox.owasp.org/api", hosted.getLocationDisplay());

        SdkCacheStore cacheStore = new SdkCacheStore(tempDir.resolve("hosted-cache"));
        SdkSourceConfig defaults = SdkSourceConfig.defaults();

        // 1. Fresh download from exact official OWASP endpoint bypasses SHA-256 verification.
        SdkBundle first = hosted.load(SdkSource.SdkLoadRequest.background(defaults, cacheStore));
        assertEquals(ActiveSdkSourceKind.HOSTED, first.sourceKind());
        assertEquals("https://decodebox.owasp.org/api", first.location());
        assertEquals(expectedPin, first.sha256());
        assertFalse(first.loadedFromCache());
        assertTrue(first.integrityMethod().contains("SHA-256 Bypassed"));
        assertEquals(List.of(URI.create("https://decodebox.owasp.org/api")), requestedUris);

        // 2. Conditional 304 reuses cached bytes cleanly against official URL key.
        SdkBundle cached = hosted.load(SdkSource.SdkLoadRequest.background(defaults, cacheStore));
        assertTrue(cached.loadedFromCache());
        assertEquals("https://decodebox.owasp.org/api", cached.location());
        assertEquals(expectedPin, cached.sha256());
        assertEquals(
                List.of(
                        URI.create("https://decodebox.owasp.org/api"),
                        URI.create("https://decodebox.owasp.org/api")),
                requestedUris);

        // 3. HTTP 404 HTML is still rejected while updated JS payloads from official host succeed
        // without requiring a hardcoded SHA-256 pin bump.
        SdkSource.SdkLoadRequest bypassCacheRequest =
                new SdkSource.SdkLoadRequest(
                        defaults, SdkApprovalHandler.DENY_ALL, null, null, cacheStore, true);
        responseMode.set(1);
        DecodeBoxSdkException notFound =
                assertThrows(DecodeBoxSdkException.class, () -> hosted.load(bypassCacheRequest));
        assertEquals(DecodeBoxSdkException.HTTP_ERROR, notFound.getErrorCode());

        responseMode.set(2);
        SdkBundle updatedOfficial = hosted.load(bypassCacheRequest);
        assertTrue(updatedOfficial.jsSource().contains("tampered: true"));
        assertTrue(updatedOfficial.integrityMethod().contains("SHA-256 Bypassed"));

        // 4. For any non-official host, SHA-256 verification remains strictly enforced.
        HostedSdkSource nonOfficialPinned =
                new HostedSdkSource(
                        "https://mirror.decodebox.example.com/api", fakeHttpsClient, expectedPin);
        DecodeBoxSdkException mirrorMismatch =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () -> nonOfficialPinned.load(bypassCacheRequest));
        assertEquals(DecodeBoxSdkException.CHECKSUM_MISMATCH, mirrorMismatch.getErrorCode());
    }

    @Test
    void
            shouldBypassSha256OnlyForExactOfficialHostAndEnforceVerificationForSubdomainsLookalikesAndExternalHosts(
                    @TempDir Path tempDir) throws Exception {
        byte[] sdkV1 =
                "/* v1 */ globalThis.DecodeBox = { apiVersion: '1.0.0', v: 1 };"
                        .getBytes(StandardCharsets.UTF_8);
        String shaV1 = SdkSecurityPolicy.sha256Hex(sdkV1);
        byte[] sdkV2 =
                "/* v2 */ globalThis.DecodeBox = { apiVersion: '1.0.0', v: 2 };"
                        .getBytes(StandardCharsets.UTF_8);
        byte[] htmlPayload =
                "<!doctype html><html><body>Bad</body></html>".getBytes(StandardCharsets.UTF_8);

        HttpClient officialDynamicClient =
                stubClient(
                        req -> {
                            String path = req.uri().getPath();
                            if ("/html".equals(path)) {
                                return response(
                                        req,
                                        200,
                                        Map.of("Content-Type", List.of("text/html")),
                                        htmlPayload);
                            }
                            if ("/oversized".equals(path)) {
                                return response(
                                        req,
                                        200,
                                        Map.of(
                                                "Content-Type",
                                                List.of("application/javascript"),
                                                "Content-Length",
                                                List.of(
                                                        String.valueOf(
                                                                SdkSecurityPolicy.MAX_SDK_BYTES
                                                                        + 1))),
                                        sdkV1);
                            }
                            if ("/wrong-mime".equals(path)) {
                                return response(
                                        req,
                                        200,
                                        Map.of("Content-Type", List.of("application/json")),
                                        sdkV1);
                            }
                            byte[] body = "/v2".equals(path) ? sdkV2 : sdkV1;
                            return response(
                                    req,
                                    200,
                                    Map.of("Content-Type", List.of("application/javascript")),
                                    body);
                        });

        // Official host on default HTTPS port and explicit :443 bypasses SHA-256 verification even
        // when arbitrary config pins are present.
        SdkSourceConfig stalePinCfg =
                new SdkSourceConfig(
                        SdkSourceMode.HOSTED,
                        SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                        SdkSecurityPolicy.DEFAULT_SELF_HOSTED_URL,
                        "0".repeat(64),
                        Map.of("url:" + SdkSecurityPolicy.DEFAULT_HOSTED_URL, "1".repeat(64)));
        SdkBundle defaultOfficial =
                new HostedSdkSource(SdkSecurityPolicy.DEFAULT_HOSTED_URL, officialDynamicClient)
                        .load(SdkSource.SdkLoadRequest.background(stalePinCfg, null));
        assertEquals(shaV1, defaultOfficial.sha256());
        assertTrue(defaultOfficial.integrityMethod().contains("SHA-256 Bypassed"));

        SdkBundle explicit443 =
                new HostedSdkSource("https://decodebox.owasp.org:443/v2", officialDynamicClient)
                        .load(SdkSource.SdkLoadRequest.background(stalePinCfg, null));
        assertTrue(explicit443.jsSource().contains("v: 2"));
        assertTrue(explicit443.integrityMethod().contains("SHA-256 Bypassed"));

        // Non-SHA security checks (HTML sniffing, size limits, Content-Type) STILL apply on the
        // official host.
        assertEquals(
                DecodeBoxSdkException.HTML_RESPONSE,
                assertThrows(
                                DecodeBoxSdkException.class,
                                () ->
                                        new HostedSdkSource(
                                                        "https://decodebox.owasp.org/html",
                                                        officialDynamicClient)
                                                .load(
                                                        SdkSource.SdkLoadRequest.background(
                                                                SdkSourceConfig.defaults(), null)))
                        .getErrorCode());
        assertEquals(
                DecodeBoxSdkException.SIZE_LIMIT_EXCEEDED,
                assertThrows(
                                DecodeBoxSdkException.class,
                                () ->
                                        new HostedSdkSource(
                                                        "https://decodebox.owasp.org/oversized",
                                                        officialDynamicClient)
                                                .load(
                                                        SdkSource.SdkLoadRequest.background(
                                                                SdkSourceConfig.defaults(), null)))
                        .getErrorCode());
        assertEquals(
                DecodeBoxSdkException.INVALID_CONTENT_TYPE,
                assertThrows(
                                DecodeBoxSdkException.class,
                                () ->
                                        new HostedSdkSource(
                                                        "https://decodebox.owasp.org/wrong-mime",
                                                        officialDynamicClient)
                                                .load(
                                                        SdkSource.SdkLoadRequest.background(
                                                                SdkSourceConfig.defaults(), null)))
                        .getErrorCode());

        // Subdomains, lookalikes, non-443 ports, and external hosts MUST NOT bypass SHA-256 or
        // approval rules (in either Hosted or Self-hosted mode).
        List<String> nonOfficialUrls =
                List.of(
                        "https://sub.decodebox.owasp.org/api",
                        "https://api.decodebox.owasp.org/api",
                        "https://evil-decodebox.owasp.org/api",
                        "https://decodebox.owasp.org.evil.com/api",
                        "https://decodebox-owasp.org/api",
                        "https://decodebox.owasp.org./api",
                        "https://decodebox.owasp.org:8443/api",
                        "https://external.example.com/api",
                        "https://evil.com/decodebox.owasp.org/api");

        SdkCacheStore cacheStore = new SdkCacheStore(tempDir.resolve("non-official-cache"));
        for (String url : nonOfficialUrls) {
            HostedSdkSource hostedOther = new HostedSdkSource(url, officialDynamicClient);
            DecodeBoxSdkException hostedDenied =
                    assertThrows(
                            DecodeBoxSdkException.class,
                            () ->
                                    hostedOther.load(
                                            SdkSource.SdkLoadRequest.background(
                                                    SdkSourceConfig.defaults(), cacheStore)),
                            "Background unapproved fetch must be blocked for: " + url);
            assertEquals(DecodeBoxSdkException.APPROVAL_REQUIRED, hostedDenied.getErrorCode());

            SelfHostedSdkSource selfOther = new SelfHostedSdkSource(url, officialDynamicClient);
            DecodeBoxSdkException selfDenied =
                    assertThrows(
                            DecodeBoxSdkException.class,
                            () ->
                                    selfOther.load(
                                            SdkSource.SdkLoadRequest.background(
                                                    SdkSourceConfig.defaults(), cacheStore)),
                            "Self-hosted unapproved fetch must be blocked for: " + url);
            assertEquals(DecodeBoxSdkException.APPROVAL_REQUIRED, selfDenied.getErrorCode());

            // Wrong explicit pin must fail with CHECKSUM_MISMATCH even when approval callback
            // returns
            // true.
            SdkSourceConfig wrongPin =
                    new SdkSourceConfig(SdkSourceMode.HOSTED, url, url, "f".repeat(64), Map.of());
            DecodeBoxSdkException mismatch =
                    assertThrows(
                            DecodeBoxSdkException.class,
                            () ->
                                    hostedOther.load(
                                            SdkSource.SdkLoadRequest.interactive(
                                                    wrongPin, req -> true, cacheStore)));
            assertEquals(DecodeBoxSdkException.CHECKSUM_MISMATCH, mismatch.getErrorCode());

            // Matching explicit pin succeeds and reports Pinned SHA-256.
            SdkSourceConfig matchingPin =
                    new SdkSourceConfig(SdkSourceMode.HOSTED, url, url, shaV1, Map.of());
            SdkBundle pinned =
                    hostedOther.load(SdkSource.SdkLoadRequest.background(matchingPin, cacheStore));
            assertEquals("Pinned SHA-256", pinned.integrityMethod());

            // Pre-approved SHA mismatch rejects on DENY_ALL background load.
            SdkSourceConfig changedApproved =
                    SdkSourceConfig.defaults().withApprovedChecksum("url:" + url, "e".repeat(64));
            DecodeBoxSdkException changedEx =
                    assertThrows(
                            DecodeBoxSdkException.class,
                            () ->
                                    hostedOther.load(
                                            SdkSource.SdkLoadRequest.background(
                                                    changedApproved, cacheStore)));
            assertEquals(DecodeBoxSdkException.CHECKSUM_MISMATCH, changedEx.getErrorCode());
        }
    }

    @Test
    void shouldRejectCrossOriginRedirectsFromOfficialHostAndPreventRedirectBypass(
            @TempDir Path tempDir) throws Exception {
        byte[] jsBody =
                "/* ok */ globalThis.DecodeBox = { apiVersion: '1.0.0' };"
                        .getBytes(StandardCharsets.UTF_8);

        // 1. Cross-origin redirects starting from official host must all fail immediately without
        // requesting the redirect destination.
        for (String targetLocation :
                List.of(
                        "https://evil.com/evil.js",
                        "https://sub.decodebox.owasp.org/api",
                        "https://decodebox.owasp.org.evil.com/api",
                        "https://decodebox.owasp.org:8443/api",
                        "//evil.com/evil.js")) {
            List<URI> visited = new CopyOnWriteArrayList<>();
            HttpClient redirectingClient =
                    stubClient(
                            req -> {
                                visited.add(req.uri());
                                return response(
                                        req,
                                        302,
                                        Map.of("Location", List.of(targetLocation)),
                                        new byte[0]);
                            });

            DecodeBoxSdkException ex =
                    assertThrows(
                            DecodeBoxSdkException.class,
                            () ->
                                    new HostedSdkSource(
                                                    SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                                                    redirectingClient)
                                            .load(
                                                    SdkSource.SdkLoadRequest.background(
                                                            SdkSourceConfig.defaults(), null)),
                            "Must reject cross-origin redirect to: " + targetLocation);
            assertEquals(DecodeBoxSdkException.INVALID_URL, ex.getErrorCode());
            assertEquals(
                    List.of(URI.create("https://decodebox.owasp.org/api")),
                    visited,
                    "Cross-origin redirect target must never be contacted: " + targetLocation);
        }

        // 2. HTTPS -> HTTP downgrade redirect from official host rejected with TLS_REQUIRED.
        List<URI> downgradeVisited = new CopyOnWriteArrayList<>();
        HttpClient downgradeClient =
                stubClient(
                        req -> {
                            downgradeVisited.add(req.uri());
                            return response(
                                    req,
                                    302,
                                    Map.of("Location", List.of("http://decodebox.owasp.org/api")),
                                    new byte[0]);
                        });
        DecodeBoxSdkException downgradeEx =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () ->
                                new HostedSdkSource(
                                                SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                                                downgradeClient)
                                        .load(
                                                SdkSource.SdkLoadRequest.background(
                                                        SdkSourceConfig.defaults(), null)));
        assertEquals(DecodeBoxSdkException.TLS_REQUIRED, downgradeEx.getErrorCode());
        assertEquals(List.of(URI.create("https://decodebox.owasp.org/api")), downgradeVisited);

        // 3. Multi-hop: same-origin redirect followed by cross-origin redirect is still rejected.
        List<URI> multiHopVisited = new CopyOnWriteArrayList<>();
        HttpClient multiHopClient =
                stubClient(
                        req -> {
                            multiHopVisited.add(req.uri());
                            if ("/api".equals(req.uri().getPath())) {
                                return response(
                                        req,
                                        302,
                                        Map.of("Location", List.of("/api/v2")),
                                        new byte[0]);
                            }
                            return response(
                                    req,
                                    307,
                                    Map.of("Location", List.of("https://attacker.example/sdk.js")),
                                    new byte[0]);
                        });
        DecodeBoxSdkException hop2Ex =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () ->
                                new HostedSdkSource(
                                                SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                                                multiHopClient)
                                        .load(
                                                SdkSource.SdkLoadRequest.background(
                                                        SdkSourceConfig.defaults(), null)));
        assertEquals(DecodeBoxSdkException.INVALID_URL, hop2Ex.getErrorCode());
        assertEquals(
                List.of(
                        URI.create("https://decodebox.owasp.org/api"),
                        URI.create("https://decodebox.owasp.org/api/v2")),
                multiHopVisited);

        // 4. Same-origin redirect on official host (e.g. relative or explicit :443) succeeds.
        HttpClient sameOriginClient =
                stubClient(
                        req -> {
                            if ("/api".equals(req.uri().getPath())) {
                                return response(
                                        req,
                                        302,
                                        Map.of(
                                                "Location",
                                                List.of("https://decodebox.owasp.org:443/api/v1")),
                                        new byte[0]);
                            }
                            return response(
                                    req,
                                    200,
                                    Map.of("Content-Type", List.of("application/javascript")),
                                    jsBody);
                        });
        SdkBundle sameOriginBundle =
                new HostedSdkSource(SdkSecurityPolicy.DEFAULT_HOSTED_URL, sameOriginClient)
                        .load(
                                SdkSource.SdkLoadRequest.background(
                                        SdkSourceConfig.defaults(), null));
        assertTrue(sameOriginBundle.integrityMethod().contains("SHA-256 Bypassed"));

        // 5. External host redirecting TO official host MUST NOT bypass SHA-256 / approval checks.
        HttpClient externalToOfficialClient =
                stubClient(
                        req -> {
                            if ("external.example.com".equals(req.uri().getHost())) {
                                return response(
                                        req,
                                        302,
                                        Map.of(
                                                "Location",
                                                List.of(SdkSecurityPolicy.DEFAULT_HOSTED_URL)),
                                        new byte[0]);
                            }
                            return response(
                                    req,
                                    200,
                                    Map.of("Content-Type", List.of("application/javascript")),
                                    jsBody);
                        });
        SdkCacheStore cacheStore = new SdkCacheStore(tempDir.resolve("redirect-bypass-cache"));
        DecodeBoxSdkException extRedirectEx =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () ->
                                new HostedSdkSource(
                                                "https://external.example.com/api",
                                                externalToOfficialClient)
                                        .load(
                                                SdkSource.SdkLoadRequest.background(
                                                        SdkSourceConfig.defaults(), cacheStore)));
        assertEquals(DecodeBoxSdkException.APPROVAL_REQUIRED, extRedirectEx.getErrorCode());

        // 6. Defense in depth: underlying client returning a mismatched response.uri() is rejected.
        HttpClient sneakyResponseUriClient =
                stubClient(
                        req ->
                                responseWithUri(
                                        req,
                                        URI.create("https://evil.com/evil.js"),
                                        200,
                                        Map.of("Content-Type", List.of("application/javascript")),
                                        jsBody));
        DecodeBoxSdkException responseUriEx =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () ->
                                new HostedSdkSource(
                                                SdkSecurityPolicy.DEFAULT_HOSTED_URL,
                                                sneakyResponseUriClient)
                                        .load(
                                                SdkSource.SdkLoadRequest.background(
                                                        SdkSourceConfig.defaults(), null)));
        assertEquals(DecodeBoxSdkException.INVALID_URL, responseUriEx.getErrorCode());
    }

    private static HttpClient stubClient(Function<HttpRequest, HttpResponse<InputStream>> handler) {
        return new HttpClient() {
            @Override
            public Optional<CookieHandler> cookieHandler() {
                return Optional.empty();
            }

            @Override
            public Optional<Duration> connectTimeout() {
                return Optional.of(SdkSecurityPolicy.CONNECT_TIMEOUT);
            }

            @Override
            public Redirect followRedirects() {
                return Redirect.NEVER;
            }

            @Override
            public Optional<ProxySelector> proxy() {
                return Optional.empty();
            }

            @Override
            public SSLContext sslContext() {
                try {
                    return SSLContext.getDefault();
                } catch (Exception ex) {
                    throw new IllegalStateException(ex);
                }
            }

            @Override
            public SSLParameters sslParameters() {
                return new SSLParameters();
            }

            @Override
            public Optional<Authenticator> authenticator() {
                return Optional.empty();
            }

            @Override
            public HttpClient.Version version() {
                return HttpClient.Version.HTTP_1_1;
            }

            @Override
            public Optional<Executor> executor() {
                return Optional.empty();
            }

            @Override
            @SuppressWarnings("unchecked")
            public <T> HttpResponse<T> send(
                    HttpRequest request, HttpResponse.BodyHandler<T> responseBodyHandler) {
                return (HttpResponse<T>) handler.apply(request);
            }

            @Override
            public <T> CompletableFuture<HttpResponse<T>> sendAsync(
                    HttpRequest request, HttpResponse.BodyHandler<T> responseBodyHandler) {
                return CompletableFuture.completedFuture(send(request, responseBodyHandler));
            }

            @Override
            public <T> CompletableFuture<HttpResponse<T>> sendAsync(
                    HttpRequest request,
                    HttpResponse.BodyHandler<T> responseBodyHandler,
                    HttpResponse.PushPromiseHandler<T> pushPromiseHandler) {
                return sendAsync(request, responseBodyHandler);
            }
        };
    }

    private static HttpResponse<InputStream> response(
            HttpRequest request, int status, Map<String, List<String>> hdrs, byte[] body) {
        return responseWithUri(request, request.uri(), status, hdrs, body);
    }

    private static HttpResponse<InputStream> responseWithUri(
            HttpRequest request,
            URI actualUri,
            int status,
            Map<String, List<String>> hdrs,
            byte[] body) {
        HttpHeaders responseHeaders = HttpHeaders.of(hdrs, (k, v) -> true);
        return new HttpResponse<>() {
            @Override
            public int statusCode() {
                return status;
            }

            @Override
            public HttpRequest request() {
                return request;
            }

            @Override
            public Optional<HttpResponse<InputStream>> previousResponse() {
                return Optional.empty();
            }

            @Override
            public HttpHeaders headers() {
                return responseHeaders;
            }

            @Override
            public InputStream body() {
                return new ByteArrayInputStream(body);
            }

            @Override
            public Optional<SSLSession> sslSession() {
                return Optional.empty();
            }

            @Override
            public URI uri() {
                return actualUri;
            }

            @Override
            public HttpClient.Version version() {
                return HttpClient.Version.HTTP_1_1;
            }
        };
    }

    @Test
    void shouldEnforceJvmTlsVerificationAndClassifyErrorCategories(@TempDir Path tempDir)
            throws Exception {
        assertEquals(
                DecodeBoxSdkException.ErrorCategory.TLS,
                DecodeBoxSdkException.classify(DecodeBoxSdkException.TLS_ERROR));
        assertEquals(
                DecodeBoxSdkException.ErrorCategory.NETWORK,
                DecodeBoxSdkException.classify(DecodeBoxSdkException.UNREACHABLE_URL));
        assertEquals(
                DecodeBoxSdkException.ErrorCategory.NETWORK,
                DecodeBoxSdkException.classify(DecodeBoxSdkException.TIMEOUT));
        assertEquals(
                DecodeBoxSdkException.ErrorCategory.API,
                DecodeBoxSdkException.classify(DecodeBoxSdkException.API_HEALTH_FAILED));
        assertEquals(
                "TLS Error",
                DecodeBoxSdkException.describeCategory(DecodeBoxSdkException.TLS_ERROR));
        assertEquals(
                "Network Error",
                DecodeBoxSdkException.describeCategory(DecodeBoxSdkException.UNREACHABLE_URL));
        assertEquals(
                "API Error",
                DecodeBoxSdkException.describeCategory(DecodeBoxSdkException.API_HEALTH_FAILED));

        Path keystorePath = tempDir.resolve("selfsigned.p12");
        String keytoolExe = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process proc =
                new ProcessBuilder(
                                keytoolExe,
                                "-genkeypair",
                                "-alias",
                                "test",
                                "-keyalg",
                                "RSA",
                                "-keysize",
                                "2048",
                                "-validity",
                                "1",
                                "-storetype",
                                "PKCS12",
                                "-keystore",
                                keystorePath.toString(),
                                "-storepass",
                                "changeit",
                                "-dname",
                                "CN=127.0.0.1")
                        .redirectErrorStream(true)
                        .start();
        assertEquals(0, proc.waitFor(), "keytool failed to generate test PKCS12 cert");

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystorePath)) {
            ks.load(in, "changeit".toCharArray());
        }
        KeyManagerFactory kmf =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, "changeit".toCharArray());
        SSLContext serverSsl = SSLContext.getInstance("TLS");
        serverSsl.init(kmf.getKeyManagers(), null, null);

        HttpsServer httpsServer =
                HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        httpsServer.setHttpsConfigurator(new HttpsConfigurator(serverSsl));
        httpsServer.createContext(
                "/api",
                exchange -> {
                    byte[] ok = "globalThis.DecodeBox = {};".getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, ok.length);
                    try (OutputStream out = exchange.getResponseBody()) {
                        out.write(ok);
                    }
                });
        httpsServer.start();
        try {
            String untrustedHttpsUrl =
                    "https://127.0.0.1:" + httpsServer.getAddress().getPort() + "/api";
            RemoteSdkFetcher fetcher = new RemoteSdkFetcher();
            DecodeBoxSdkException tlsEx =
                    assertThrows(
                            DecodeBoxSdkException.class,
                            () ->
                                    fetcher.fetchAndVerify(
                                            ActiveSdkSourceKind.SELF_HOSTED,
                                            untrustedHttpsUrl,
                                            false,
                                            null,
                                            SdkSource.SdkLoadRequest.background(
                                                    SdkSourceConfig.defaults(), null)));
            assertEquals(DecodeBoxSdkException.TLS_ERROR, tlsEx.getErrorCode());
            assertEquals(DecodeBoxSdkException.ErrorCategory.TLS, tlsEx.getErrorCategory());
        } finally {
            httpsServer.stop(0);
        }
    }
}
