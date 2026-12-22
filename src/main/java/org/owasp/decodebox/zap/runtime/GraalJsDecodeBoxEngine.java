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
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import javax.script.Invocable;
import javax.script.ScriptEngine;
import javax.script.ScriptException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.owasp.decodebox.zap.DecodeBoxMessages;
import org.owasp.decodebox.zap.model.BakeResultInfo;
import org.owasp.decodebox.zap.model.CtfReportInfo;
import org.owasp.decodebox.zap.model.DetectionCandidate;
import org.owasp.decodebox.zap.model.DetectionLayer;
import org.owasp.decodebox.zap.model.InspectResultInfo;
import org.owasp.decodebox.zap.model.JsonCodec;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.OperationInfo;
import org.owasp.decodebox.zap.model.RecipeStepInfo;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.sdk.BundledSdk;
import org.owasp.decodebox.zap.sdk.DecodeBoxUiPreferences;
import org.owasp.decodebox.zap.sdk.SdkSecurityPolicy;

/**
 * Serialized, thread-confined GraalJS runtime wrapper for the DecodeBox JavaScript SDK.
 *
 * <p>The verified SDK and bridge share a single worker. Live analysis and Auto Bake each coalesce
 * pending work so rapid typing does not queue unbounded work.
 */
public final class GraalJsDecodeBoxEngine implements DecodeBoxEngine {

    /** Factory supplying a fresh GraalJS {@link ScriptEngine}. */
    @FunctionalInterface
    interface ScriptEngineSupplier {
        ScriptEngine createEngine() throws DecodeBoxSdkException;
    }

    /** Callback passed across the GraalJS boundary to settle JS Promises synchronously. */
    public static final class PromiseSettlement {
        private final CompletableFuture<String> future = new CompletableFuture<>();

        public void resolve(String json) {
            future.complete(json);
        }

        String awaitSettled() throws DecodeBoxSdkException {
            if (!future.isDone()) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.GRAALJS_INIT_FAILED,
                        DecodeBoxMessages.get("decodebox.sdk.promise"));
            }
            return future.join();
        }
    }

    private record StagedRuntime(
            ScriptEngine engine, Invocable invocable, Object bridge, SdkInitResult initResult) {}

    /** Single-slot latest-wins pending task buffer preventing unbounded worker queues. */
    private final class CoalescedSlot<T> {
        private final Object lock = new Object();
        private PendingTask<T> pending;

        CompletableFuture<T> submit(long submittedGeneration, Callable<T> task) {
            if (closed.get()) {
                return CompletableFuture.failedFuture(
                        new DecodeBoxSdkException(DecodeBoxMessages.get("decodebox.sdk.closed")));
            }
            CompletableFuture<T> future = new CompletableFuture<>();
            boolean needSchedule;
            synchronized (lock) {
                if (pending != null) {
                    pending.future.cancel(false);
                }
                needSchedule = (pending == null);
                pending = new PendingTask<>(future, task, submittedGeneration);
            }
            if (needSchedule) {
                try {
                    worker.execute(this::drainLatest);
                } catch (RuntimeException rejected) {
                    PendingTask<T> failed;
                    synchronized (lock) {
                        failed = pending;
                        pending = null;
                    }
                    if (failed != null) {
                        failed.future.completeExceptionally(
                                new DecodeBoxSdkException(
                                        DecodeBoxMessages.get("decodebox.sdk.runtimeUnavailable"),
                                        rejected));
                    }
                }
            }
            return future;
        }

        void cancelPending() {
            synchronized (lock) {
                if (pending != null) {
                    pending.future.cancel(false);
                    pending = null;
                }
            }
        }

        private void drainLatest() {
            PendingTask<T> entry;
            synchronized (lock) {
                entry = pending;
                pending = null;
            }
            if (entry == null) {
                return;
            }
            if (closed.get() || entry.future.isCancelled()) {
                entry.future.cancel(false);
                return;
            }
            if (entry.submittedGeneration != runtimeGeneration.get()) {
                entry.future.cancel(false);
                return;
            }
            try {
                T result = entry.task.call();
                if (entry.submittedGeneration != runtimeGeneration.get()
                        || entry.future.isCancelled()) {
                    entry.future.cancel(false);
                    return;
                }
                entry.future.complete(result);
            } catch (Throwable ex) {
                if (entry.future.isCancelled()) {
                    return;
                }
                entry.future.completeExceptionally(wrapThrowable(ex));
            }
        }
    }

    private record PendingTask<T>(
            CompletableFuture<T> future, Callable<T> task, long submittedGeneration) {}

    private static final Logger LOGGER = LogManager.getLogger(GraalJsDecodeBoxEngine.class);

    private static final String BRIDGE_RESOURCE = "/decodebox/zap-bridge.js";

    private final ScriptEngineSupplier engineSupplier;
    private final ExecutorService worker;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final AtomicLong runtimeGeneration = new AtomicLong(0);

    private final CoalescedSlot<InspectResultInfo> liveInspectSlot = new CoalescedSlot<>();
    private final CoalescedSlot<BakeResultInfo> liveBakeSlot = new CoalescedSlot<>();

    // Accessed strictly on the single worker thread.
    private ScriptEngine scriptEngine;
    private Invocable invocable;
    private Object bridgeObject;
    private SdkInitResult cachedInit;

    public GraalJsDecodeBoxEngine() {
        this(DecodeBoxGraalContext::createEngine);
    }

    GraalJsDecodeBoxEngine(ScriptEngineSupplier engineSupplier) {
        this.engineSupplier = Objects.requireNonNull(engineSupplier, "engineSupplier");
        this.worker =
                Executors.newSingleThreadExecutor(
                        runnable -> {
                            Thread thread = new Thread(runnable, "DecodeBox-GraalJS-Worker");
                            thread.setDaemon(true);
                            return thread;
                        });
    }

    @Override
    public CompletableFuture<SdkInitResult> initialize() {
        return submitTask(this::ensureActiveInitialized);
    }

    public long getRuntimeGeneration() {
        return runtimeGeneration.get();
    }

    @Override
    public CompletableFuture<BakeResultInfo> executeOperation(
            String operationId, byte[] inputBytes, Map<String, Object> args) {
        Callable<BakeResultInfo> task = buildExecuteOperationTask(operationId, inputBytes, args);
        if (task == null) {
            return CompletableFuture.failedFuture(
                    new DecodeBoxSdkException(
                            DecodeBoxSdkException.INVALID_INPUT,
                            DecodeBoxMessages.get("decodebox.sdk.blankOperation")));
        }
        return submitTask(task);
    }

    @Override
    public CompletableFuture<BakeResultInfo> submitLiveBake(
            String operationId, byte[] inputBytes, Map<String, Object> args) {
        Callable<BakeResultInfo> task = buildExecuteOperationTask(operationId, inputBytes, args);
        if (task == null) {
            return CompletableFuture.failedFuture(
                    new DecodeBoxSdkException(
                            DecodeBoxSdkException.INVALID_INPUT,
                            DecodeBoxMessages.get("decodebox.sdk.blankOperation")));
        }
        return liveBakeSlot.submit(runtimeGeneration.get(), task);
    }

    @Override
    public CompletableFuture<BakeResultInfo> bake(byte[] inputBytes, List<RecipeStepInfo> steps) {
        Callable<BakeResultInfo> task = buildBakeTask(inputBytes, steps);
        if (task == null) {
            return CompletableFuture.failedFuture(
                    new DecodeBoxSdkException(
                            DecodeBoxSdkException.INVALID_INPUT,
                            DecodeBoxMessages.get("decodebox.sdk.noSteps")));
        }
        return submitTask(task);
    }

    @Override
    public CompletableFuture<BakeResultInfo> submitLiveBake(
            byte[] inputBytes, List<RecipeStepInfo> steps) {
        Callable<BakeResultInfo> task = buildBakeTask(inputBytes, steps);
        if (task == null) {
            return CompletableFuture.failedFuture(
                    new DecodeBoxSdkException(
                            DecodeBoxSdkException.INVALID_INPUT,
                            DecodeBoxMessages.get("decodebox.sdk.noSteps")));
        }
        return liveBakeSlot.submit(runtimeGeneration.get(), task);
    }

    @Override
    public CompletableFuture<List<DetectionCandidate>> detect(byte[] inputBytes) {
        String input = snapshotInput(inputBytes);
        return submitTask(
                () -> {
                    ensureActiveInitialized();
                    String responseJson = invokeBridgeOn(invocable, bridgeObject, "detect", input);
                    return DetectionCandidate.listFromRaw(unwrapBridgeData(responseJson));
                });
    }

    @Override
    public CompletableFuture<DetectionLayer> autoDecode(byte[] inputBytes) {
        String input = snapshotInput(inputBytes);
        return submitTask(
                () -> {
                    ensureActiveInitialized();
                    String responseJson =
                            invokeBridgeOn(invocable, bridgeObject, "autoDecode", input);
                    return DetectionLayer.fromMap(JsonCodec.asMap(unwrapBridgeData(responseJson)));
                });
    }

    @Override
    public CompletableFuture<InspectResultInfo> inspect(byte[] inputBytes, int maxDepth) {
        Callable<InspectResultInfo> task = buildInspectTask(inputBytes, maxDepth);
        return submitTask(task);
    }

    @Override
    public CompletableFuture<InspectResultInfo> submitLiveInspect(byte[] inputBytes, int maxDepth) {
        Callable<InspectResultInfo> task = buildInspectTask(inputBytes, maxDepth);
        return liveInspectSlot.submit(runtimeGeneration.get(), task);
    }

    @Override
    public CompletableFuture<CtfReportInfo> hints(byte[] inputBytes, String formatPrefix) {
        String input = snapshotInput(inputBytes);
        String fmt = formatPrefix == null ? "" : formatPrefix.trim();
        String optsJson =
                JsonCodec.stringify(
                        Map.of("format", fmt, "maxDepth", DecodeBoxUiPreferences.MAX_DECODE_DEPTH));
        return submitTask(
                () -> {
                    ensureActiveInitialized();
                    String responseJson =
                            invokeBridgeOn(invocable, bridgeObject, "hints", input, optsJson);
                    Map<String, Object> reportMap = JsonCodec.asMap(unwrapBridgeData(responseJson));
                    return CtfReportInfo.fromMap(reportMap);
                });
    }

    // Transport one character per byte to avoid boxed host array access. The bridge restores
    // Uint8Array for operations and recipes, where the SDK distinguishes text from bytes.
    private static String snapshotInput(byte[] bytes) {
        return bytes == null ? "" : new String(bytes, StandardCharsets.ISO_8859_1);
    }

    private Callable<BakeResultInfo> buildBakeTask(byte[] inputBytes, List<RecipeStepInfo> steps) {
        if (steps == null || steps.isEmpty()) {
            return null;
        }
        String input = snapshotInput(inputBytes);
        List<Map<String, Object>> stepMaps = new ArrayList<>(steps.size());
        for (RecipeStepInfo step : steps) {
            stepMaps.add(step.toStepMap());
        }
        String stepsJson = JsonCodec.stringify(stepMaps);

        return () -> {
            ensureActiveInitialized();
            String responseJson = invokeBridgeOn(invocable, bridgeObject, "bake", input, stepsJson);
            Map<String, Object> bakeMap = JsonCodec.asMap(unwrapBridgeData(responseJson));
            return BakeResultInfo.fromBakeMap(bakeMap);
        };
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        liveInspectSlot.cancelPending();
        liveBakeSlot.cancelPending();
        try {
            worker.submit(this::disposeActiveEngineOnWorker).get(2, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        } catch (Exception ex) {
            LOGGER.warn("Error during DecodeBox GraalJS cleanup", ex);
        } finally {
            worker.shutdown();
            try {
                if (!worker.awaitTermination(1, TimeUnit.SECONDS)) {
                    worker.shutdownNow();
                }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                worker.shutdownNow();
            }
        }
    }

    private Callable<BakeResultInfo> buildExecuteOperationTask(
            String operationId, byte[] inputBytes, Map<String, Object> args) {
        if (operationId == null || operationId.isBlank()) {
            return null;
        }
        String input = snapshotInput(inputBytes);
        String argsJson = (args == null || args.isEmpty()) ? null : JsonCodec.stringify(args);

        return () -> {
            ensureActiveInitialized();
            long startedNs = System.nanoTime();
            String responseJson =
                    invokeBridgeOn(
                            invocable,
                            bridgeObject,
                            "executeOperation",
                            operationId,
                            input,
                            argsJson);
            double elapsedMs = (System.nanoTime() - startedNs) / 1_000_000.0;
            Object data = unwrapBridgeData(responseJson);
            String rawOutput = data == null ? "" : String.valueOf(data);
            return BakeResultInfo.fromOperationOutput(rawOutput, elapsedMs);
        };
    }

    private Callable<InspectResultInfo> buildInspectTask(byte[] inputBytes, int maxDepth) {
        String input = snapshotInput(inputBytes);
        int boundedDepth = Math.max(1, Math.min(DecodeBoxUiPreferences.MAX_DECODE_DEPTH, maxDepth));
        String optsJson = JsonCodec.stringify(Map.of("decode", Map.of("maxDepth", boundedDepth)));

        return () -> {
            ensureActiveInitialized();
            String responseJson =
                    invokeBridgeOn(invocable, bridgeObject, "inspect", input, optsJson);
            Map<String, Object> inspectMap = JsonCodec.asMap(unwrapBridgeData(responseJson));
            return InspectResultInfo.fromMap(inspectMap, boundedDepth);
        };
    }

    private <T> CompletableFuture<T> submitTask(Callable<T> task) {
        if (closed.get()) {
            return CompletableFuture.failedFuture(
                    new DecodeBoxSdkException(DecodeBoxMessages.get("decodebox.sdk.closed")));
        }
        CompletableFuture<T> future = new CompletableFuture<>();
        try {
            worker.execute(
                    () -> {
                        if (closed.get() || future.isCancelled()) {
                            future.cancel(false);
                            return;
                        }
                        try {
                            future.complete(task.call());
                        } catch (Throwable ex) {
                            future.completeExceptionally(wrapThrowable(ex));
                        }
                    });
        } catch (RuntimeException rejected) {
            future.completeExceptionally(
                    new DecodeBoxSdkException(
                            DecodeBoxMessages.get("decodebox.sdk.runtimeUnavailable"), rejected));
        }
        return future;
    }

    private SdkInitResult ensureActiveInitialized() throws DecodeBoxSdkException {
        if (closed.get()) {
            throw new DecodeBoxSdkException(DecodeBoxMessages.get("decodebox.sdk.closed"));
        }
        if (cachedInit != null) {
            return cachedInit;
        }

        StagedRuntime staged = stageBundleOnWorker(BundledSdk.load());
        if (closed.get()) {
            closeQuietly(staged.engine());
            throw new DecodeBoxSdkException(DecodeBoxMessages.get("decodebox.sdk.closed"));
        }
        this.scriptEngine = staged.engine();
        this.invocable = staged.invocable();
        this.bridgeObject = staged.bridge();
        this.cachedInit = staged.initResult();

        SdkMetadata metadata = cachedInit.metadata();
        LOGGER.info(
                "Bundled DecodeBox SDK active: API {}, Engine {}, runtime {}, {} operations, SHA-256 {}",
                metadata.getApiVersion(),
                metadata.getEngineVersion(),
                metadata.getRuntimeName(),
                metadata.getOperationCount(),
                metadata.getSha256());
        return this.cachedInit;
    }

    private StagedRuntime stageBundleOnWorker(String script) throws DecodeBoxSdkException {
        if (closed.get()) {
            throw new DecodeBoxSdkException(DecodeBoxMessages.get("decodebox.sdk.closed"));
        }
        ScriptEngine engine = null;
        try {
            engine = engineSupplier.createEngine();
            if (!(engine instanceof Invocable inv)) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.GRAALJS_INIT_FAILED,
                        DecodeBoxMessages.get("decodebox.sdk.invocable"));
            }

            try {
                engine.eval(script);
            } catch (ScriptException ex) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.INVALID_JS_BUNDLE,
                        DecodeBoxMessages.get(
                                "decodebox.sdk.invalidBundle",
                                BundledSdk.RESOURCE,
                                ex.getMessage()),
                        ex);
            }

            String bridgeSource = readResource(BRIDGE_RESOURCE);
            try {
                engine.eval(bridgeSource);
            } catch (ScriptException ex) {
                throw classifyBridgeFailure(ex, BundledSdk.RESOURCE);
            }

            Object bridge = engine.eval("globalThis.__decodeboxZapBridge");
            if (bridge == null) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.INVALID_JS_BUNDLE,
                        DecodeBoxMessages.get(
                                "decodebox.sdk.bridgeRegistration", BundledSdk.RESOURCE));
            }

            String initResponse = invokeBridgeOn(inv, bridge, "initialize");
            Map<String, Object> initMap = JsonCodec.asMap(unwrapBridgeData(initResponse));

            String apiVersion = JsonCodec.asString(initMap, "apiVersion", "").trim();
            if (!SdkSecurityPolicy.isApiVersionCompatible(apiVersion)) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.INCOMPATIBLE_API_VERSION,
                        DecodeBoxMessages.get(
                                "decodebox.sdk.incompatible",
                                apiVersion,
                                SdkSecurityPolicy.SUPPORTED_API_MAJOR));
            }
            String engineVersion = JsonCodec.asString(initMap, "engineVersion", "").trim();
            if (engineVersion.isEmpty() || !(initMap.get("capabilities") instanceof Map<?, ?>)) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.API_HEALTH_FAILED,
                        DecodeBoxMessages.get("decodebox.sdk.health", BundledSdk.RESOURCE));
            }

            List<OperationInfo> ops = new ArrayList<>();
            for (Object item : JsonCodec.asList(initMap.get("operations"))) {
                OperationInfo parsedOp = OperationInfo.fromMap(JsonCodec.asMap(item));
                if (parsedOp.getId() != null && !parsedOp.getId().isBlank()) {
                    ops.add(parsedOp);
                }
            }
            if (ops.isEmpty()) {
                throw new DecodeBoxSdkException(
                        DecodeBoxSdkException.API_HEALTH_FAILED,
                        DecodeBoxMessages.get("decodebox.sdk.noOperations", BundledSdk.RESOURCE));
            }

            OperationCatalogue catalogue = new OperationCatalogue(ops);
            SdkMetadata metadata =
                    SdkMetadata.fromInitPayload(
                            initMap, catalogue.size(), SdkSecurityPolicy.SDK_SHA256);
            return new StagedRuntime(engine, inv, bridge, new SdkInitResult(metadata, catalogue));
        } catch (DecodeBoxSdkException ex) {
            closeQuietly(engine);
            throw ex;
        } catch (Exception ex) {
            closeQuietly(engine);
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.GRAALJS_INIT_FAILED,
                    DecodeBoxMessages.get("decodebox.sdk.initialization", ex.getMessage()),
                    ex);
        }
    }

    private static DecodeBoxSdkException classifyBridgeFailure(
            ScriptException ex, String location) {
        String msg = ex.getMessage() == null ? "" : ex.getMessage();
        if (msg.contains("DECODEBOX_INVALID_BUNDLE:")) {
            return new DecodeBoxSdkException(
                    DecodeBoxSdkException.INVALID_JS_BUNDLE,
                    DecodeBoxMessages.get("decodebox.sdk.invalidScript", location, msg),
                    ex);
        }
        if (msg.contains("DECODEBOX_MISSING_METHODS:")) {
            return new DecodeBoxSdkException(
                    DecodeBoxSdkException.MISSING_SDK_METHODS,
                    DecodeBoxMessages.get("decodebox.sdk.missingMethods", location, msg),
                    ex);
        }
        return new DecodeBoxSdkException(
                DecodeBoxSdkException.INVALID_JS_BUNDLE,
                DecodeBoxMessages.get("decodebox.sdk.bridgeLoad", location, msg),
                ex);
    }

    private String invokeBridgeOn(
            Invocable targetInv, Object targetBridge, String method, Object... args)
            throws DecodeBoxSdkException {
        PromiseSettlement settlement = new PromiseSettlement();
        Object[] callArgs = new Object[args.length + 1];
        System.arraycopy(args, 0, callArgs, 0, args.length);
        callArgs[args.length] = settlement;

        try {
            targetInv.invokeMethod(targetBridge, method, callArgs);
        } catch (ScriptException | NoSuchMethodException ex) {
            throw new DecodeBoxSdkException(
                    DecodeBoxSdkException.OPERATION_FAILED,
                    DecodeBoxMessages.get(
                            "decodebox.sdk.bridgeInvocation", method, ex.getMessage()),
                    ex);
        }
        return settlement.awaitSettled();
    }

    private static Object unwrapBridgeData(String responseJson) throws DecodeBoxSdkException {
        Map<String, Object> envelope = JsonCodec.parseObject(responseJson);
        boolean ok = JsonCodec.asBoolean(envelope, "ok", false);
        if (!ok) {
            String code = JsonCodec.asString(envelope, "code");
            String message =
                    JsonCodec.asString(
                            envelope,
                            "message",
                            DecodeBoxMessages.get("decodebox.sdk.unknownError"));
            throw new DecodeBoxSdkException(code, message);
        }
        return envelope.get("data");
    }

    private void disposeActiveEngineOnWorker() {
        cachedInit = null;
        bridgeObject = null;
        invocable = null;
        ScriptEngine engine = this.scriptEngine;
        this.scriptEngine = null;
        this.runtimeGeneration.incrementAndGet();
        closeQuietly(engine);
    }

    private static void closeQuietly(ScriptEngine engine) {
        if (engine instanceof AutoCloseable closeable) {
            try {
                if (engine instanceof GraalJSScriptEngine graal) {
                    DecodeBoxGraalContext.close(graal);
                } else {
                    closeable.close();
                }
            } catch (Exception ex) {
                LOGGER.warn("Failed to close GraalJS ScriptEngine cleanly", ex);
            }
        }
    }

    private static DecodeBoxSdkException wrapThrowable(Throwable t) {
        if (t instanceof DecodeBoxSdkException sdkEx) {
            return sdkEx;
        }
        String message = t.getMessage();
        return new DecodeBoxSdkException(
                message != null && !message.isBlank() ? message : t.getClass().getSimpleName(), t);
    }

    private static String readResource(String path) throws IOException {
        try (InputStream is = GraalJsDecodeBoxEngine.class.getResourceAsStream(path)) {
            if (is == null) {
                throw new IOException(DecodeBoxMessages.get("decodebox.sdk.missingBridge", path));
            }
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
