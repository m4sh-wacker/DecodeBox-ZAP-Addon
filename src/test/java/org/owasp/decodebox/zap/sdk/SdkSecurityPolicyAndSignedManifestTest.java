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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.owasp.decodebox.zap.model.JsonCodec;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;

class SdkSecurityPolicyAndSignedManifestTest {

    @Test
    void shouldEnforceHttpsAndLoopbackHttpRulesStrictly() throws Exception {
        URI hosted =
                SdkSecurityPolicy.validateRemoteUri(SdkSecurityPolicy.DEFAULT_HOSTED_URL, true);
        assertEquals("https", hosted.getScheme());

        DecodeBoxSdkException hostedHttp =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () ->
                                SdkSecurityPolicy.validateRemoteUri(
                                        "http://decodebox.owasp.org/api", true));
        assertEquals(DecodeBoxSdkException.TLS_REQUIRED, hostedHttp.getErrorCode());

        assertDoesNotThrow(
                () -> SdkSecurityPolicy.validateRemoteUri("http://127.0.0.1/api", false));
        assertDoesNotThrow(
                () -> SdkSecurityPolicy.validateRemoteUri("http://127.0.0.1:3000/api", false));
        assertDoesNotThrow(
                () -> SdkSecurityPolicy.validateRemoteUri("http://localhost:8080/sdk.js", false));
        assertDoesNotThrow(
                () -> SdkSecurityPolicy.validateRemoteUri("http://[::1]:8443/api", false));
        assertDoesNotThrow(
                () ->
                        SdkSecurityPolicy.validateRemoteUri(
                                "https://decodebox.example.com/api", false));

        for (String rejected :
                new String[] {
                    "http://127.0.0.1.evil.com/api",
                    "http://192.168.1.25/api",
                    "http://decodebox.example.com/api",
                    "https://user:pass@decodebox.example.com/api",
                    "file:///etc/passwd"
                }) {
            assertThrows(
                    DecodeBoxSdkException.class,
                    () -> SdkSecurityPolicy.validateRemoteUri(rejected, false),
                    "Should reject unsafe URL: " + rejected);
        }
    }

    @Test
    void shouldRejectHtmlXmlInvalidMimeAndOversizedPayloads() throws Exception {
        URI dummyUri = URI.create("http://127.0.0.1/api");

        DecodeBoxSdkException htmlMime =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () ->
                                SdkSecurityPolicy.validateContentType(
                                        "text/html; charset=utf-8", dummyUri));
        assertEquals(DecodeBoxSdkException.HTML_RESPONSE, htmlMime.getErrorCode());

        DecodeBoxSdkException badMime =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () -> SdkSecurityPolicy.validateContentType("application/json", dummyUri));
        assertEquals(DecodeBoxSdkException.INVALID_CONTENT_TYPE, badMime.getErrorCode());

        assertDoesNotThrow(
                () -> SdkSecurityPolicy.validateContentType("application/octet-stream", dummyUri));
        assertDoesNotThrow(
                () ->
                        SdkSecurityPolicy.validateContentType(
                                "application/javascript; charset=utf-8", dummyUri));

        DecodeBoxSdkException htmlBody =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () ->
                                SdkSecurityPolicy.validateAndDecodeBundleBytes(
                                        "  <!DOCTYPE html><html><body>404</body></html>"
                                                .getBytes(StandardCharsets.UTF_8),
                                        "test"));
        assertEquals(DecodeBoxSdkException.HTML_RESPONSE, htmlBody.getErrorCode());

        byte[] oversized = new byte[SdkSecurityPolicy.MAX_SDK_BYTES + 1];
        DecodeBoxSdkException tooLarge =
                assertThrows(
                        DecodeBoxSdkException.class,
                        () -> SdkSecurityPolicy.validateAndDecodeBundleBytes(oversized, "test"));
        assertEquals(DecodeBoxSdkException.SIZE_LIMIT_EXCEEDED, tooLarge.getErrorCode());
    }

    @Test
    void shouldCheckApiCompatibilityAndSignedEd25519Manifest() throws Exception {
        assertTrue(SdkSecurityPolicy.isApiVersionCompatible("1.0.0"));
        assertTrue(SdkSecurityPolicy.isApiVersionCompatible("1.2.3"));
        assertFalse(SdkSecurityPolicy.isApiVersionCompatible("2.0.0"));
        assertFalse(SdkSecurityPolicy.isApiVersionCompatible("0.9.0"));
        assertFalse(SdkSecurityPolicy.isApiVersionCompatible(""));

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
        KeyPair kp = kpg.generateKeyPair();
        String pubB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        SignedManifestVerifier verifier = SignedManifestVerifier.fromBase64X509PublicKey(pubB64);

        String url = "https://decodebox.example.com/api";
        String version = "0.2.0";
        String apiVersion = "1.0.0";
        String sha256 = SdkSecurityPolicy.DEFAULT_HOSTED_SHA256;

        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(kp.getPrivate());
        sig.update(SignedManifestVerifier.canonicalPayload(url, version, apiVersion, sha256));
        String sigB64 = Base64.getEncoder().encodeToString(sig.sign());

        String validManifest =
                JsonCodec.stringify(
                        Map.of(
                                "url",
                                url,
                                "version",
                                version,
                                "apiVersion",
                                apiVersion,
                                "sha256",
                                sha256,
                                "signature",
                                sigB64));
        SignedManifestVerifier.VerifiedManifest verified = verifier.verify(validManifest, url);
        assertEquals(sha256, verified.sha256());

        String tamperedManifest =
                JsonCodec.stringify(
                        Map.of(
                                "url",
                                url,
                                "version",
                                version,
                                "apiVersion",
                                apiVersion,
                                "sha256",
                                "0".repeat(64),
                                "signature",
                                sigB64));
        DecodeBoxSdkException badSig =
                assertThrows(
                        DecodeBoxSdkException.class, () -> verifier.verify(tamperedManifest, url));
        assertEquals(DecodeBoxSdkException.CHECKSUM_MISMATCH, badSig.getErrorCode());
    }

    @Test
    void shouldCompareSemverAccuratelyAndProvideValidDefaultHostedSha256() {
        assertEquals(64, SdkSecurityPolicy.DEFAULT_HOSTED_SHA256.length());
        assertEquals(0, SdkSecurityPolicy.compareSemver("0.2.0", "0.2.0"));
        assertTrue(SdkSecurityPolicy.compareSemver("0.2.0", "0.3.0") < 0);
        assertTrue(SdkSecurityPolicy.compareSemver("1.10.0", "1.2.0") > 0);
        assertTrue(SdkSecurityPolicy.compareSemver("v0.2.1", "0.2.0") > 0);
        assertEquals(0, SdkSecurityPolicy.compareSemver("", "0.0.0"));
        assertEquals(0, SdkSecurityPolicy.compareSemver(null, null));
    }

    @Test
    void shouldMatchOnlyExactOfficialHostedOriginWithoutSubstringsOrWildcards() {
        for (String official :
                new String[] {
                    "https://decodebox.owasp.org/api",
                    "https://decodebox.owasp.org:443/api",
                    "https://decodebox.owasp.org",
                    "https://DECODEBOX.OWASP.ORG/api",
                    "https://DecodeBox.Owasp.Org/api?v=1"
                }) {
            assertTrue(
                    SdkSecurityPolicy.isOfficialHostedOrigin(URI.create(official)),
                    "Expected exact official HTTPS host match for: " + official);
        }

        for (String nonOfficial :
                new String[] {
                    // Wrong port on official hostname
                    "https://decodebox.owasp.org:8443/api",
                    "https://decodebox.owasp.org:80/api",
                    "https://decodebox.owasp.org:3000/api",
                    // Plain HTTP
                    "http://decodebox.owasp.org/api",
                    "http://decodebox.owasp.org:443/api",
                    // Subdomains
                    "https://sub.decodebox.owasp.org/api",
                    "https://api.decodebox.owasp.org/api",
                    "https://www.decodebox.owasp.org/api",
                    // Lookalike / prefix / suffix / trailing dot / punycode domains
                    "https://evil-decodebox.owasp.org/api",
                    "https://evildecodebox.owasp.org/api",
                    "https://decodebox.owasp.org.evil.com/api",
                    "https://decodebox-owasp.org/api",
                    "https://decodebox.owasp.org./api",
                    "https://decodebox.owasp.com/api",
                    "https://xn--dcodebox-e1a.owasp.org/api",
                    // Substring in path/query
                    "https://evil.com/decodebox.owasp.org/api",
                    "https://evil.com/api?host=decodebox.owasp.org",
                    // Userinfo spoofing
                    "https://decodebox.owasp.org@evil.com/api",
                    "https://user@decodebox.owasp.org/api",
                    // External and loopback hosts
                    "https://example.com/api",
                    "https://127.0.0.1/api",
                    "http://127.0.0.1:3000/api"
                }) {
            assertFalse(
                    SdkSecurityPolicy.isOfficialHostedOrigin(URI.create(nonOfficial)),
                    "Must NOT bypass SHA-256 verification for: " + nonOfficial);
        }

        assertFalse(SdkSecurityPolicy.isOfficialHostedOrigin(null));

        assertTrue(
                SdkSecurityPolicy.isSameOrigin(
                        URI.create("https://decodebox.owasp.org/api"),
                        URI.create("https://decodebox.owasp.org:443/v2/sdk.js")));
        assertFalse(
                SdkSecurityPolicy.isSameOrigin(
                        URI.create("https://decodebox.owasp.org/api"),
                        URI.create("https://decodebox.owasp.org:8443/api")));
        assertFalse(
                SdkSecurityPolicy.isSameOrigin(
                        URI.create("https://decodebox.owasp.org/api"),
                        URI.create("https://sub.decodebox.owasp.org/api")));
        assertFalse(
                SdkSecurityPolicy.isSameOrigin(
                        URI.create("https://decodebox.owasp.org/api"),
                        URI.create("http://decodebox.owasp.org/api")));
    }
}
