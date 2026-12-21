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

/** Coordinates the bundled SDK lifecycle and persistent workbench preferences. */
public final class DecodeBoxSdkController {

    public enum Status {
        UNINITIALIZED,
        LOADING,
        READY,
        ERROR
    }

    public record RuntimeSnapshot(
            Status status,
            SdkMetadata activeMetadata,
            OperationCatalogue activeCatalogue,
            String errorCode,
            String errorMessage) {

        public boolean hasActiveSdk() {
            return activeMetadata != null && activeCatalogue != null;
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
                        new RuntimeSnapshot(Status.UNINITIALIZED, null, null, null, null));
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

    public boolean updateUiPreferences(DecodeBoxUiPreferences next, boolean persistImmediately) {
        if (next == null) {
            return false;
        }
        boolean saved;
        synchronized (param) {
            param.applyUiPreferences(next);
            saved = !persistImmediately || param.saveImmediately();
        }
        notifyPrefListeners(param.toUiPreferencesSnapshot());
        return saved;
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

    private CompletableFuture<SdkInitResult> startup;

    public synchronized CompletableFuture<SdkInitResult> initializeStartup() {
        if (startup == null || startup.isCompletedExceptionally()) {
            publish(new RuntimeSnapshot(Status.LOADING, null, null, null, null));
            startup = engine.initialize().whenComplete(this::finishStartup);
        }
        return startup;
    }

    private void finishStartup(SdkInitResult result, Throwable error) {
        if (error == null) {
            publish(
                    new RuntimeSnapshot(
                            Status.READY, result.metadata(), result.catalogue(), null, null));
            return;
        }
        Throwable cause = unwrapCause(error);
        String code = cause instanceof DecodeBoxSdkException sdkEx ? sdkEx.getErrorCode() : null;
        String message = cause.getMessage() != null ? cause.getMessage() : cause.toString();
        publish(new RuntimeSnapshot(Status.ERROR, null, null, code, message));
    }

    public void onExternalOptionsChanged() {
        notifyPrefListeners(param.toUiPreferencesSnapshot());
    }

    private void publish(RuntimeSnapshot snapshot) {
        currentSnapshot.set(snapshot);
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
