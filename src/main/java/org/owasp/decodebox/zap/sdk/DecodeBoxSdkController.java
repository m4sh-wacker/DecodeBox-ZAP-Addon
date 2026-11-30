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

import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import org.owasp.decodebox.zap.model.OperationCatalogue;
import org.owasp.decodebox.zap.model.SdkInitResult;
import org.owasp.decodebox.zap.model.SdkMetadata;
import org.owasp.decodebox.zap.runtime.DecodeBoxEngine;
import org.owasp.decodebox.zap.runtime.DecodeBoxSdkException;
import org.owasp.decodebox.zap.ui.theme.DecodeBoxThemeMode;

/**
 * Coordinates persistent {@link DecodeBoxParam} SDK settings & UI preferences with live {@link
 * DecodeBoxEngine} lifecycle, tracking both configured and actually active SDK provenance.
 */
public final class DecodeBoxSdkController {

    public enum Status {
        UNINITIALIZED,
        LOADING,
        READY,
        ERROR
    }

    /** Snapshot describing configured vs active SDK state for header & settings views. */
    public record RuntimeSnapshot(
            Status status,
            SdkSourceConfig configuredConfig,
            SdkMetadata activeMetadata,
            OperationCatalogue activeCatalogue,
            String errorCode,
            String errorMessage) {

        public boolean hasActiveSdk() {
            return activeMetadata != null && activeCatalogue != null;
        }

        public ActiveSdkSourceKind activeSourceKind() {
            return activeMetadata == null
                    ? ActiveSdkSourceKind.NONE
                    : activeMetadata.getSourceKind();
        }
    }

    private final DecodeBoxParam param;
    private final DecodeBoxEngine engine;
    private final List<Consumer<RuntimeSnapshot>> listeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<DecodeBoxUiPreferences>> prefListeners =
            new CopyOnWriteArrayList<>();
    private final AtomicReference<RuntimeSnapshot> currentSnapshot;

    public DecodeBoxSdkController(DecodeBoxParam param, DecodeBoxEngine engine) {
        this.param = Objects.requireNonNull(param, "param");
        this.engine = Objects.requireNonNull(engine, "engine");
        this.currentSnapshot =
                new AtomicReference<>(
                        new RuntimeSnapshot(
                                Status.UNINITIALIZED, param.toSnapshot(), null, null, null, null));
    }

    public DecodeBoxParam getParam() {
        return param;
    }

    public DecodeBoxEngine getEngine() {
        return engine;
    }

    public RuntimeSnapshot getRuntimeSnapshot() {
        return currentSnapshot.get();
    }

    public SdkSourceConfig getConfiguredConfig() {
        return param.toSnapshot();
    }

    public DecodeBoxUiPreferences getUiPreferences() {
        return param.toUiPreferencesSnapshot();
    }

    public void addStateListener(Consumer<RuntimeSnapshot> listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public void removeStateListener(Consumer<RuntimeSnapshot> listener) {
        listeners.remove(listener);
    }

    public void addPreferencesListener(Consumer<DecodeBoxUiPreferences> listener) {
        if (listener != null) {
            prefListeners.add(listener);
        }
    }

    public void removePreferencesListener(Consumer<DecodeBoxUiPreferences> listener) {
        prefListeners.remove(listener);
    }

    public void updateUiPreferences(DecodeBoxUiPreferences next, boolean persistImmediately) {
        if (next == null) {
            return;
        }
        synchronized (param) {
            param.applyUiPreferences(next);
            if (persistImmediately) {
                param.saveImmediately();
            }
        }
        notifyPrefListeners(param.toUiPreferencesSnapshot());
    }

    public void cycleThemeMode(boolean persistImmediately) {
        DecodeBoxUiPreferences current = getUiPreferences();
        DecodeBoxThemeMode next =
                switch (current.themeMode()) {
                    case FOLLOW_ZAP ->
                            org.owasp.decodebox.zap.ui.theme.DecodeBoxTheme.isZapDark()
                                    ? DecodeBoxThemeMode.LIGHT
                                    : DecodeBoxThemeMode.DARK;
                    case DARK -> DecodeBoxThemeMode.LIGHT;
                    case LIGHT -> DecodeBoxThemeMode.DARK;
                };
        updateUiPreferences(current.withThemeMode(next), persistImmediately);
    }

    private volatile CompletableFuture<SdkInitResult> inFlightStartup;

    public CompletableFuture<SdkInitResult> initializeStartup() {
        SdkSourceConfig config = param.toSnapshot();
        RuntimeSnapshot snap = currentSnapshot.get();
        CompletableFuture<SdkInitResult> activeStartup = this.inFlightStartup;
        if (snap.status() == Status.LOADING
                && activeStartup != null
                && !activeStartup.isDone()
                && Objects.equals(snap.configuredConfig(), config)) {
            return activeStartup;
        }
        publishLoading(config);
        CompletableFuture<SdkInitResult> fut =
                handleReloadFuture(engine.initialize(), config, false);
        this.inFlightStartup = fut;
        return fut;
    }

    public CompletableFuture<SdkInitResult> validateCandidate(
            SdkSourceConfig candidate, SdkApprovalHandler approvalHandler) {
        SdkSourceConfig effective = candidate == null ? param.toSnapshot() : candidate;
        return engine.validateCandidate(effective, approvalHandler);
    }

    public CompletableFuture<SdkInitResult> applyAndReload(
            SdkSourceConfig newConfig,
            SdkApprovalHandler approvalHandler,
            boolean persistImmediately) {
        SdkSourceConfig effective = newConfig == null ? param.toSnapshot() : newConfig;
        synchronized (param) {
            param.applyFrom(effective);
            if (persistImmediately) {
                param.saveImmediately();
            }
        }
        publishLoading(effective);
        return handleReloadFuture(engine.reload(effective, approvalHandler), effective, true);
    }

    public CompletableFuture<SdkInitResult> reloadCurrentConfig(
            SdkApprovalHandler approvalHandler) {
        SdkSourceConfig config = param.toSnapshot();
        publishLoading(config);
        return handleReloadFuture(engine.reload(config, approvalHandler), config, true);
    }

    public CompletableFuture<SdkInitResult> onExternalOptionsChanged(
            SdkApprovalHandler approvalHandler) {
        notifyPrefListeners(param.toUiPreferencesSnapshot());
        SdkSourceConfig updated = param.toSnapshot();
        RuntimeSnapshot snap = currentSnapshot.get();
        if (snap.hasActiveSdk() && Objects.equals(snap.configuredConfig(), updated)) {
            return CompletableFuture.completedFuture(
                    new SdkInitResult(snap.activeMetadata(), snap.activeCatalogue()));
        }
        CompletableFuture<SdkInitResult> activeStartup = this.inFlightStartup;
        if (snap.status() == Status.LOADING
                && activeStartup != null
                && !activeStartup.isDone()
                && Objects.equals(snap.configuredConfig(), updated)) {
            return activeStartup;
        }
        publishLoading(updated);
        return handleReloadFuture(engine.reload(updated, approvalHandler), updated, true);
    }

    private CompletableFuture<SdkInitResult> handleReloadFuture(
            CompletableFuture<SdkInitResult> future,
            SdkSourceConfig targetConfig,
            boolean persistApprovedIfSucceeded) {
        return future.whenComplete(
                (result, error) -> {
                    if (error != null) {
                        Throwable cause = unwrapCause(error);
                        String code =
                                cause instanceof DecodeBoxSdkException sdkEx
                                        ? sdkEx.getErrorCode()
                                        : null;
                        String message =
                                cause.getMessage() != null ? cause.getMessage() : cause.toString();

                        SdkInitResult preserved = engine.getActiveInitResult();
                        RuntimeSnapshot failedSnap =
                                new RuntimeSnapshot(
                                        Status.ERROR,
                                        param.toSnapshot(),
                                        preserved != null ? preserved.metadata() : null,
                                        preserved != null ? preserved.catalogue() : null,
                                        code,
                                        message);
                        currentSnapshot.set(failedSnap);
                        notifyListeners(failedSnap);
                        return;
                    }

                    SdkMetadata meta = result.metadata();
                    if (persistApprovedIfSucceeded
                            && meta.getSha256() != null
                            && !meta.getSha256().isBlank()
                            && !meta.getIntegrityMethod().contains("Bypassed")
                            && (meta.getSourceKind() == ActiveSdkSourceKind.SELF_HOSTED
                                    || (meta.getSourceKind() == ActiveSdkSourceKind.HOSTED
                                            && meta.getIntegrityMethod().contains("Approved")))) {
                        String key = "url:" + targetConfig.targetLocationDisplay();
                        param.recordApproval(key, meta.getSha256());
                        param.saveImmediately();
                    }

                    RuntimeSnapshot readySnap =
                            new RuntimeSnapshot(
                                    Status.READY,
                                    param.toSnapshot(),
                                    meta,
                                    result.catalogue(),
                                    null,
                                    null);
                    currentSnapshot.set(readySnap);
                    notifyListeners(readySnap);
                });
    }

    private void publishLoading(SdkSourceConfig configured) {
        SdkInitResult preserved = engine.getActiveInitResult();
        RuntimeSnapshot loadingSnap =
                new RuntimeSnapshot(
                        Status.LOADING,
                        configured,
                        preserved != null ? preserved.metadata() : null,
                        preserved != null ? preserved.catalogue() : null,
                        null,
                        null);
        currentSnapshot.set(loadingSnap);
        notifyListeners(loadingSnap);
    }

    private void notifyListeners(RuntimeSnapshot snapshot) {
        for (Consumer<RuntimeSnapshot> listener : listeners) {
            listener.accept(snapshot);
        }
    }

    private void notifyPrefListeners(DecodeBoxUiPreferences prefs) {
        for (Consumer<DecodeBoxUiPreferences> listener : prefListeners) {
            listener.accept(prefs);
        }
    }

    private static Throwable unwrapCause(Throwable throwable) {
        Throwable cur = throwable;
        while (cur instanceof CompletionException && cur.getCause() != null) {
            cur = cur.getCause();
        }
        return cur;
    }
}
