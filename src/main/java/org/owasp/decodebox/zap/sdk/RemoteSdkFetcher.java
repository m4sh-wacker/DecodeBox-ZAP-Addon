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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.util.HashSet;
import java.util.Properties;
import java.util.Set;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

/**
 * Shared HTTP(S) client used by {@link HostedSdkSource} and {@link SelfHostedSdkSource}.
 *
 * <p>Uses standard JVM/OS TLS certificate and hostname verification (never trusting self-signed
 * certificates blindly), forbids automatic insecure redirects, enforces size limits and timeouts,
 * validates non-HTML JS payloads, performs SHA-256 pinning/approval checks BEFORE any GraalJS
 * evaluation, and never sends workbench inputs, cookies, or tokens.
 */
final class RemoteSdkFetcher {

    private static final class DefaultClientHolder {
        private static final HttpClient INSTANCE = createDefaultHttpClient();

        private static HttpClient createDefaultHttpClient() {
            try {
                SSLContext defaultContext = SSLContext.getDefault();
                SSLParameters sslParams = defaultContext.getDefaultSSLParameters();
                sslParams.setEndpointIdentificationAlgorithm("HTTPS");
                return HttpClient.newBuilder()
                        .sslContext(defaultContext)
                        .sslParameters(sslParams)
                        .connectTimeout(SdkSecurityPolicy.CONNECT_TIMEOUT)
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build();
            } catch (Exception ex) {
                throw new IllegalStateException("Failed to create default TLS HttpClient", ex);
            }
        }
    }

    private static final String OFFICIAL_HOST_BYPASS_METHOD =
            "Official HTTPS Host (TLS-Verified; SHA-256 Bypassed)";

    private final HttpClient httpClient;

    RemoteSdkFetcher() {
        this(DefaultClientHolder.INSTANCE);
    }

    RemoteSdkFetcher(HttpClient httpClient) {
        this.httpClient = httpClient;
    }

    SdkBundle fetchAndVerify(
            ActiveSdkSourceKind kind,
            String rawUrl,
            boolean requireHttpsOnly,
            String defaultPinnedSha256,
            SdkSource.SdkLoadRequest request)
            throws DecodeBoxSdkException {

        URI initialUri = SdkSecurityPolicy.validateRemoteUri(rawUrl, requireHttpsOnly);
        boolean isOfficialInitial = SdkSecurityPolicy.isOfficialHostedOrigin(initialUri);
        String approvalKey = "url:" + initialUri.toString();

        SdkSourceConfig config =
                request != null && request.config() != null
                        ? request.config()
                        : SdkSourceConfig.defaults();
        String explicitPin =
                isOfficialInitial ? "" : SdkSecurityPolicy.normalizeSha256(config.pinnedChecksum());
        String approvedPin = isOfficialInitial ? null : config.approvedChecksums().get(approvalKey);
        String effectiveDefaultPin = isOfficialInitial ? null : defaultPinnedSha256;
        String trustedExpectedPin =
                !explicitPin.isBlank()
                        ? explicitPin
                        : (approvedPin != null && !approvedPin.isBlank()
                                ? approvedPin
                                : effectiveDefaultPin);

        SdkCacheStore cacheStore = request != null ? request.cacheStore() : null;
        boolean bypassCache = request != null && request.bypassCache();

        Properties cachedMeta =
                (cacheStore != null
                                && !bypassCache
                                && (isOfficialInitial || trustedExpectedPin != null))
                        ? cacheStore.readValidatorHeaders(initialUri.toString())
                        : new Properties();

        HttpResult httpResult =
                executeWithValidatedRedirects(
                        initialUri, requireHttpsOnly, cachedMeta, bypassCache);

        if (httpResult.statusCode == 304) {
            boolean bypassCacheSha256 =
                    isOfficialInitial
                            && SdkSecurityPolicy.isOfficialHostedOrigin(httpResult.finalUri);
            String expectedCacheSha =
                    bypassCacheSha256 ? cachedMeta.getProperty("sha256") : trustedExpectedPin;
            SdkCacheStore.CachedEntry entry =
                    (cacheStore == null || expectedCacheSha == null || expectedCacheSha.isBlank())
                            ? null
                            : cacheStore.readVerified(initialUri.toString(), expectedCacheSha);
            if (entry != null) {
                String jsSource =
                        SdkSecurityPolicy.validateAndDecodeBundleBytes(
                                entry.bytes(), initialUri.toString());
                String method;
                if (bypassCacheSha256) {
                    method = OFFICIAL_HOST_BYPASS_METHOD;
                } else {
                    method =
                            (!explicitPin.isBlank() || effectiveDefaultPin != null)
                                    ? "Verified Cache (Pinned SHA-256)"
                                    : "Verified Cache (Approved SHA-256)";
                }
                return new SdkBundle(
                        kind, initialUri.toString(), jsSource, entry.sha256(), true, method);
            }
            // Cache miss or corrupt/changed pin: retry cleanly without conditional headers.
            httpResult =
                    executeWithValidatedRedirects(
                            initialUri, requireHttpsOnly, new Properties(), true);
        }

        byte[] bodyBytes = httpResult.bodyBytes;
        String jsSource =
                SdkSecurityPolicy.validateAndDecodeBundleBytes(
                        bodyBytes, httpResult.finalUri.toString());
        String actualSha256 = SdkSecurityPolicy.sha256Hex(bodyBytes);

        // Bypass SHA-256 verification strictly for the exact official HTTPS origin
        // (decodebox.owasp.org:443); cross-origin redirects away from or into the official host
        // never qualify.
        boolean bypassSha256 =
                isOfficialInitial && SdkSecurityPolicy.isOfficialHostedOrigin(httpResult.finalUri);
        String integrityMethod =
                bypassSha256
                        ? OFFICIAL_HOST_BYPASS_METHOD
                        : verifyIntegrityBeforeEval(
                                kind,
                                approvalKey,
                                httpResult.finalUri,
                                actualSha256,
                                bodyBytes.length,
                                explicitPin,
                                approvedPin,
                                effectiveDefaultPin,
                                request);

        if (cacheStore != null) {
            cacheStore.writeVerified(
                    initialUri.toString(),
                    bodyBytes,
                    actualSha256,
                    httpResult.etag,
                    httpResult.lastModified);
        }

        return new SdkBundle(
                kind, initialUri.toString(), jsSource, actualSha256, false, integrityMethod);
    }

    private String verifyIntegrityBeforeEval(
            ActiveSdkSourceKind kind,
            String approvalKey,
            URI finalUri,
            String actualSha256,
            int byteSize,
            String explicitPin,
            String approvedPin,
            String defaultPinnedSha256,
            SdkSource.SdkLoadRequest request)
            throws DecodeBoxSdkException {

        // 1. User supplied an explicit pinned SHA-256 in settings: enforce strictly with no
        // override.
        if (!explicitPin.isBlank()) {
            if (!SdkSecurityPolicy.checksumEquals(actualSha256, explicitPin)) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.CHECKSUM_MISMATCH,
                        "SHA-256 checksum mismatch for "
                                + finalUri
                                + ". Expected pinned "
                                + explicitPin
                                + ", got "
                                + actualSha256
                                + ".");
            }
            return "Pinned SHA-256";
        }

        // 1b. Optional cryptographically signed Ed25519 release manifest verification.
        if (request != null
                && request.manifestVerifier() != null
                && request.signedManifestJson() != null) {
            SignedManifestVerifier.VerifiedManifest verified =
                    request.manifestVerifier()
                            .verify(request.signedManifestJson(), finalUri.toString());
            if (!SdkSecurityPolicy.checksumEquals(actualSha256, verified.sha256())) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.CHECKSUM_MISMATCH,
                        "SDK SHA-256 mismatch against cryptographically signed manifest for "
                                + finalUri
                                + ". Manifest expected "
                                + verified.sha256()
                                + ", received "
                                + actualSha256
                                + ".");
            }
            return "Signed Manifest (Ed25519)";
        }

        // 2. Matches already-approved checksum for this URL.
        if (approvedPin != null && !approvedPin.isBlank()) {
            if (SdkSecurityPolicy.checksumEquals(actualSha256, approvedPin)) {
                return "User-Approved SHA-256";
            }
            return requestExplicitApproval(
                    kind,
                    approvalKey,
                    finalUri,
                    actualSha256,
                    approvedPin,
                    byteSize,
                    request,
                    DecodeBoxSdkException.CHECKSUM_MISMATCH,
                    "SDK checksum changed for approved endpoint "
                            + finalUri
                            + ". Expected "
                            + approvedPin
                            + ", received "
                            + actualSha256
                            + ".");
        }

        // 3. Matches built-in release pin (for default Hosted URL).
        if (defaultPinnedSha256 != null && !defaultPinnedSha256.isBlank()) {
            if (SdkSecurityPolicy.checksumEquals(actualSha256, defaultPinnedSha256)) {
                return "Release-Pinned SHA-256";
            }
            return requestExplicitApproval(
                    kind,
                    approvalKey,
                    finalUri,
                    actualSha256,
                    defaultPinnedSha256,
                    byteSize,
                    request,
                    DecodeBoxSdkException.CHECKSUM_MISMATCH,
                    "Hosted SDK checksum mismatch for "
                            + finalUri
                            + ". Expected release pin "
                            + defaultPinnedSha256
                            + ", received "
                            + actualSha256
                            + ".");
        }

        // 4. First time connecting to a custom endpoint with no pre-pinned SHA-256: require
        // explicit approval.
        return requestExplicitApproval(
                kind,
                approvalKey,
                finalUri,
                actualSha256,
                null,
                byteSize,
                request,
                DecodeBoxSdkException.APPROVAL_REQUIRED,
                "Explicit user approval is required before executing newly fetched SDK from "
                        + finalUri
                        + " (SHA-256: "
                        + actualSha256
                        + ").");
    }

    private static String requestExplicitApproval(
            ActiveSdkSourceKind kind,
            String approvalKey,
            URI uri,
            String actualSha256,
            String previousSha256,
            int byteSize,
            SdkSource.SdkLoadRequest request,
            String failureCode,
            String failureMessage)
            throws DecodeBoxSdkException {
        SdkApprovalHandler handler =
                request != null && request.approvalHandler() != null
                        ? request.approvalHandler()
                        : SdkApprovalHandler.DENY_ALL;
        boolean approved =
                handler.requestApproval(
                        new SdkApprovalHandler.ApprovalRequest(
                                kind,
                                approvalKey,
                                uri.toString(),
                                actualSha256,
                                previousSha256,
                                byteSize,
                                SdkSecurityPolicy.describeTransport(uri)));
        if (!approved) {
            throw new DecodeBoxSdkException(failureCode, failureMessage);
        }
        return "Explicitly Approved SHA-256";
    }

    private record HttpResult(
            URI finalUri, int statusCode, byte[] bodyBytes, String etag, String lastModified) {}

    private HttpResult executeWithValidatedRedirects(
            URI initialUri, boolean requireHttpsOnly, Properties cachedMeta, boolean bypassCache)
            throws DecodeBoxSdkException {

        URI current = initialUri;
        Set<URI> visited = new HashSet<>();

        for (int hop = 0; hop <= SdkSecurityPolicy.MAX_REDIRECTS; hop++) {
            if (!visited.add(current)) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.INVALID_URL,
                        "Redirect loop detected while fetching SDK from " + current);
            }

            HttpRequest.Builder reqBuilder =
                    HttpRequest.newBuilder(current)
                            .GET()
                            .timeout(SdkSecurityPolicy.READ_TIMEOUT)
                            .header(
                                    "Accept",
                                    "application/javascript, text/javascript, application/octet-stream")
                            .header("User-Agent", "OWASP-DecodeBox-ZAP-Addon/0.1.1");

            if (!bypassCache && hop == 0) {
                String etag = cachedMeta.getProperty("etag", "");
                String lastModified = cachedMeta.getProperty("lastModified", "");
                if (!etag.isBlank()) {
                    reqBuilder.header("If-None-Match", etag);
                } else if (!lastModified.isBlank()) {
                    reqBuilder.header("If-Modified-Since", lastModified);
                }
            }

            HttpResponse<InputStream> response;
            try {
                response =
                        httpClient.send(
                                reqBuilder.build(), HttpResponse.BodyHandlers.ofInputStream());
            } catch (HttpTimeoutException ex) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.TIMEOUT,
                        "Connection or read timed out while fetching SDK from " + current,
                        ex);
            } catch (SSLException ex) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.TLS_ERROR,
                        "TLS certificate or hostname verification failed for "
                                + current
                                + ": "
                                + ex.getMessage(),
                        ex);
            } catch (UnknownHostException | ConnectException ex) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.UNREACHABLE_URL,
                        "Unable to reach SDK URL " + current + ": " + ex.getMessage(),
                        ex);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.UNREACHABLE_URL,
                        "SDK download interrupted for " + current,
                        ex);
            } catch (IOException ex) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.UNREACHABLE_URL,
                        "Network error fetching SDK from " + current + ": " + ex.getMessage(),
                        ex);
            }

            URI responseUri = response.uri() != null ? response.uri() : current;
            if (SdkSecurityPolicy.isOfficialHostedOrigin(initialUri)
                    && !SdkSecurityPolicy.isSameOrigin(initialUri, responseUri)) {
                drainQuietly(response.body());
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.INVALID_URL,
                        "Cross-origin redirect from official DecodeBox host is not permitted: "
                                + responseUri);
            }

            int status = response.statusCode();
            if (isRedirect(status)) {
                drainQuietly(response.body());
                if (hop == SdkSecurityPolicy.MAX_REDIRECTS) {
                    throw new DecodeBoxSdkException(
                            DecodeBoxSdkException.HTTP_ERROR,
                            "Exceeded maximum redirects ("
                                    + SdkSecurityPolicy.MAX_REDIRECTS
                                    + ") for "
                                    + initialUri);
                }
                String location = response.headers().firstValue("Location").orElse("");
                if (location.isBlank()) {
                    throw new DecodeBoxSdkException(
                            DecodeBoxSdkException.HTTP_ERROR,
                            "Redirect HTTP "
                                    + status
                                    + " from "
                                    + current
                                    + " missing Location header.");
                }
                URI nextUri;
                try {
                    nextUri = current.resolve(location.trim());
                } catch (IllegalArgumentException ex) {
                    throw new DecodeBoxSdkException(
                            DecodeBoxSdkException.INVALID_URL,
                            "Invalid redirect Location '" + location + "' from " + current,
                            ex);
                }
                boolean mustStayHttps =
                        requireHttpsOnly || "https".equalsIgnoreCase(current.getScheme());
                URI validatedNext =
                        SdkSecurityPolicy.validateRemoteUri(nextUri.toString(), mustStayHttps);
                if (SdkSecurityPolicy.isOfficialHostedOrigin(initialUri)
                        && !SdkSecurityPolicy.isSameOrigin(initialUri, validatedNext)) {
                    throw new DecodeBoxSdkException(
                            DecodeBoxSdkException.INVALID_URL,
                            "Cross-origin redirect from official DecodeBox host is not permitted: "
                                    + validatedNext);
                }
                current = validatedNext;
                continue;
            }

            if (status == 304) {
                drainQuietly(response.body());
                return new HttpResult(responseUri, 304, new byte[0], "", "");
            }

            String contentType = response.headers().firstValue("Content-Type").orElse(null);
            if (status < 200 || status >= 300) {
                drainQuietly(response.body());
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.HTTP_ERROR,
                        "HTTP " + status + " returned by SDK URL " + current);
            }

            SdkSecurityPolicy.validateContentType(contentType, current);

            long declaredLength = response.headers().firstValueAsLong("Content-Length").orElse(-1L);
            if (declaredLength > SdkSecurityPolicy.MAX_SDK_BYTES) {
                drainQuietly(response.body());
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.SIZE_LIMIT_EXCEEDED,
                        "Remote SDK Content-Length ("
                                + declaredLength
                                + " bytes) exceeds maximum limit of "
                                + SdkSecurityPolicy.MAX_SDK_BYTES
                                + " bytes.");
            }

            byte[] bytes = readBounded(response.body(), current);
            String etag = response.headers().firstValue("ETag").orElse("");
            String lastModified = response.headers().firstValue("Last-Modified").orElse("");
            return new HttpResult(responseUri, status, bytes, etag, lastModified);
        }

        throw new DecodeBoxSdkException(
                DecodeBoxSdkException.HTTP_ERROR,
                "Failed to fetch SDK from " + initialUri + " after redirects.");
    }

    private static byte[] readBounded(InputStream body, URI uri) throws DecodeBoxSdkException {
        try (InputStream in = body) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int total = 0;
            int read;
            while ((read = in.read(buf)) != -1) {
                total += read;
                if (total > SdkSecurityPolicy.MAX_SDK_BYTES) {
                    throw new DecodeBoxSdkException(
                            DecodeBoxSdkException.SIZE_LIMIT_EXCEEDED,
                            "Downloaded SDK from "
                                    + uri
                                    + " exceeds maximum size limit of "
                                    + SdkSecurityPolicy.MAX_SDK_BYTES
                                    + " bytes.");
                }
                out.write(buf, 0, read);
            }
            return out.toByteArray();
        } catch (DecodeBoxSdkException ex) {
            throw ex;
        } catch (IOException ex) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.UNREACHABLE_URL,
                    "Failed reading SDK stream from " + uri + ": " + ex.getMessage(),
                    ex);
        }
    }

    private static boolean isRedirect(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    private static void drainQuietly(InputStream body) {
        if (body == null) {
            return;
        }
        try {
            body.close();
        } catch (IOException ignored) {
        }
    }
}
