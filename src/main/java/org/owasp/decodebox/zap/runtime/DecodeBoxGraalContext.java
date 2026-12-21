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
package org.owasp.decodebox.zap.runtime;

import com.oracle.truffle.js.scriptengine.GraalJSScriptEngine;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.zone.ZoneRules;
import java.util.Base64;
import java.util.Collection;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import org.graalvm.polyglot.Context;
import org.graalvm.polyglot.HostAccess;

/**
 * Uses ZAP's GraalJS libraries with a dedicated context. The general-purpose ZAP script console
 * grants full access to the host. DecodeBox only needs its Java provider and callback.
 */
final class DecodeBoxGraalContext {
    private DecodeBoxGraalContext() {}

    // Java.type and Java.to calls in src/engine/runtime/{graal,java-*}.js of the pinned SDK.
    private static final Set<Class<?>> CONSTRUCTIBLE =
            Set.of(
                    ByteArrayInputStream.class,
                    ByteArrayOutputStream.class,
                    GZIPInputStream.class,
                    GZIPOutputStream.class,
                    Deflater.class,
                    Inflater.class,
                    DeflaterOutputStream.class,
                    InflaterInputStream.class,
                    SecureRandom.class,
                    SecretKeySpec.class,
                    PBEKeySpec.class,
                    MGF1ParameterSpec.class,
                    PSSParameterSpec.class,
                    OAEPParameterSpec.class,
                    PSource.PSpecified.class,
                    GCMParameterSpec.class,
                    IvParameterSpec.class,
                    BigInteger.class,
                    RSAKeyGenParameterSpec.class,
                    RSAPublicKeySpec.class,
                    RSAPrivateCrtKeySpec.class,
                    ECGenParameterSpec.class,
                    ECPrivateKeySpec.class,
                    ECPublicKeySpec.class,
                    ECPoint.class,
                    PKCS8EncodedKeySpec.class,
                    X509EncodedKeySpec.class);

    private static final Set<String> LOOKUP =
            Stream.concat(
                            CONSTRUCTIBLE.stream(),
                            Stream.of(
                                    byte.class,
                                    char.class,
                                    byte[].class,
                                    char[].class,
                                    Base64.class,
                                    UUID.class,
                                    System.class,
                                    Thread.class,
                                    ZoneId.class,
                                    Instant.class,
                                    DateTimeFormatter.class,
                                    Locale.class,
                                    MessageDigest.class,
                                    Mac.class,
                                    SecretKeyFactory.class,
                                    Signature.class,
                                    Cipher.class,
                                    KeyPairGenerator.class,
                                    AlgorithmParameters.class,
                                    ECParameterSpec.class,
                                    KeyFactory.class))
                    .map(Class::getTypeName)
                    .collect(Collectors.toUnmodifiableSet());

    static GraalJSScriptEngine createEngine() {
        // Leave I/O, native access, process/thread creation and class loading disabled.
        Context.Builder context =
                Context.newBuilder("js")
                        .allowHostAccess(providerAccess())
                        .allowHostClassLookup(LOOKUP::contains);
        return GraalJSScriptEngine.create(null, context);
    }

    static void close(GraalJSScriptEngine script) {
        // ScriptEngine.close() releases the context only. Each SDK instance owns its engine.
        var engine = script.getPolyglotEngine();
        try {
            script.close();
        } finally {
            engine.close();
        }
    }

    private static HostAccess providerAccess() {
        HostAccess.Builder access =
                HostAccess.newBuilder().allowAccessInheritance(true).allowArrayAccess(true);
        // Only these two static methods are needed from otherwise privileged classes.
        methods(access, System.class, "nanoTime");
        methods(access, Thread.class, "sleep");
        methods(access, GraalJsDecodeBoxEngine.PromiseSettlement.class, "resolve");
        methods(access, Collection.class, "toArray");
        methods(access, ZoneRules.class, "getOffset");
        methods(access, ZoneOffset.class, "getTotalSeconds");
        methods(access, Base64.Encoder.class, "withoutPadding", "encodeToString");
        methods(access, Base64.Decoder.class, "decode");
        methods(access, Key.class, "getEncoded");
        methods(access, KeyPair.class, "getPublic", "getPrivate");
        methods(access, ECPrivateKey.class, "getS", "getParams");
        methods(access, ECPublicKey.class, "getW", "getParams");
        methods(access, RSAPublicKey.class, "getModulus", "getPublicExponent");
        methods(
                access,
                RSAPrivateCrtKey.class,
                "getModulus",
                "getPublicExponent",
                "getPrivateExponent",
                "getPrimeP",
                "getPrimeQ",
                "getPrimeExponentP",
                "getPrimeExponentQ",
                "getCrtCoefficient");

        methods(access, ZoneId.class, "getAvailableZoneIds", "of", "getRules");
        methods(access, Instant.class, "ofEpochMilli", "atZone");
        methods(access, DateTimeFormatter.class, "ofPattern", "format");
        methods(access, Base64.class, "getEncoder", "getDecoder", "getUrlEncoder", "getUrlDecoder");
        methods(access, UUID.class, "randomUUID");
        methods(access, SecureRandom.class, "nextBytes");
        methods(access, ByteArrayInputStream.class, "transferTo");
        methods(access, ByteArrayOutputStream.class, "size", "write", "toByteArray");
        methods(access, Deflater.class, "end");
        methods(access, Inflater.class, "end", "finished");
        methods(access, DeflaterOutputStream.class, "finish", "close");
        methods(access, InflaterInputStream.class, "read", "close");
        methods(access, MessageDigest.class, "getInstance", "digest", "isEqual");
        methods(access, Mac.class, "getInstance", "init", "update", "doFinal");
        methods(access, SecretKeyFactory.class, "getInstance", "generateSecret");
        methods(access, PBEKeySpec.class, "clearPassword");
        methods(
                access,
                Signature.class,
                "getInstance",
                "setParameter",
                "update",
                "initSign",
                "sign",
                "initVerify",
                "verify");
        methods(access, Cipher.class, "getInstance", "init", "updateAAD", "doFinal");
        methods(access, IvParameterSpec.class, "getIV");
        methods(
                access,
                BigInteger.class,
                "toByteArray",
                "testBit",
                "bitLength",
                "compareTo",
                "multiply",
                "subtract",
                "mod",
                "isProbablePrime",
                "equals",
                "toString");
        methods(access, KeyPairGenerator.class, "getInstance", "initialize", "generateKeyPair");
        methods(access, AlgorithmParameters.class, "getInstance", "init", "getParameterSpec");
        methods(access, KeyFactory.class, "getInstance", "generatePrivate", "generatePublic");
        methods(access, ECParameterSpec.class, "getOrder");
        methods(access, ECPoint.class, "getAffineX", "getAffineY");

        for (Class<?> type : CONSTRUCTIBLE) {
            for (var constructor : type.getConstructors()) {
                access.allowAccess(constructor);
            }
        }
        try {
            access.allowAccess(Locale.class.getField("US"));
            access.allowAccess(BigInteger.class.getField("ONE"));
            access.allowAccess(PSource.PSpecified.class.getField("DEFAULT"));
            access.allowAccess(Cipher.class.getField("ENCRYPT_MODE"));
            access.allowAccess(Cipher.class.getField("DECRYPT_MODE"));
        } catch (NoSuchFieldException ex) {
            throw new IllegalStateException(
                    "Missing JDK field required by the DecodeBox provider", ex);
        }
        return access.build();
    }

    private static void methods(HostAccess.Builder access, Class<?> type, String... names) {
        Set<String> allowed = Set.of(names);
        for (var method : type.getMethods()) {
            if (allowed.contains(method.getName())) {
                access.allowAccess(method);
            }
        }
    }
}
