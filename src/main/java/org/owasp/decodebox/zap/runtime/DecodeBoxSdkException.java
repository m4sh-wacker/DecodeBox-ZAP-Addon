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
package org.owasp.decodebox.zap.runtime;

/** Exception thrown when SDK source loading, verification, initialization, or execution fails. */
public class DecodeBoxSdkException extends Exception {

    public enum ErrorCategory {
        NONE("Ready"),
        TLS("TLS Error"),
        NETWORK("Network Error"),
        API("API Error"),
        TRUST("Trust / Verification Error"),
        POLICY("Security Policy Error"),
        RUNTIME("Runtime Error");

        private final String displayLabel;

        ErrorCategory(String displayLabel) {
            this.displayLabel = displayLabel;
        }

        public String displayLabel() {
            return displayLabel;
        }
    }

    public static final String INVALID_INPUT = "INVALID_INPUT";
    public static final String UNKNOWN_OPERATION = "UNKNOWN_OPERATION";
    public static final String LIMIT_EXCEEDED = "LIMIT_EXCEEDED";
    public static final String OPERATION_FAILED = "OPERATION_FAILED";

    public static final String INVALID_URL = "INVALID_URL";
    public static final String TLS_REQUIRED = "TLS_REQUIRED";
    public static final String TLS_ERROR = "TLS_ERROR";
    public static final String UNREACHABLE_URL = "UNREACHABLE_URL";
    public static final String TIMEOUT = "TIMEOUT";
    public static final String HTTP_ERROR = "HTTP_ERROR";
    public static final String INVALID_CONTENT_TYPE = "INVALID_CONTENT_TYPE";
    public static final String HTML_RESPONSE = "HTML_RESPONSE";
    public static final String SIZE_LIMIT_EXCEEDED = "SIZE_LIMIT_EXCEEDED";
    public static final String INVALID_JS_BUNDLE = "INVALID_JS_BUNDLE";
    public static final String CHECKSUM_MISMATCH = "CHECKSUM_MISMATCH";
    public static final String APPROVAL_REQUIRED = "APPROVAL_REQUIRED";
    public static final String INCOMPATIBLE_API_VERSION = "INCOMPATIBLE_API_VERSION";
    public static final String MISSING_SDK_METHODS = "MISSING_SDK_METHODS";
    public static final String API_HEALTH_FAILED = "API_HEALTH_FAILED";
    public static final String INVALID_LOCAL_FILE = "INVALID_LOCAL_FILE";
    public static final String GRAALJS_INIT_FAILED = "GRAALJS_INIT_FAILED";

    private static final long serialVersionUID = 1L;

    private final String errorCode;

    public DecodeBoxSdkException(String message) {
        this(null, message, null);
    }

    public DecodeBoxSdkException(String errorCode, String message) {
        this(errorCode, message, null);
    }

    public DecodeBoxSdkException(String message, Throwable cause) {
        this(null, message, cause);
    }

    public DecodeBoxSdkException(String errorCode, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public ErrorCategory getErrorCategory() {
        return classify(errorCode);
    }

    public static ErrorCategory classify(String errorCode) {
        if (errorCode == null || errorCode.isBlank()) {
            return ErrorCategory.RUNTIME;
        }
        return switch (errorCode) {
            case TLS_ERROR -> ErrorCategory.TLS;
            case TLS_REQUIRED, INVALID_URL -> ErrorCategory.POLICY;
            case UNREACHABLE_URL, TIMEOUT -> ErrorCategory.NETWORK;
            case CHECKSUM_MISMATCH, APPROVAL_REQUIRED -> ErrorCategory.TRUST;
            case HTTP_ERROR,
                    INVALID_CONTENT_TYPE,
                    HTML_RESPONSE,
                    SIZE_LIMIT_EXCEEDED,
                    INVALID_JS_BUNDLE,
                    INCOMPATIBLE_API_VERSION,
                    MISSING_SDK_METHODS,
                    API_HEALTH_FAILED ->
                    ErrorCategory.API;
            default -> ErrorCategory.RUNTIME;
        };
    }

    public static String describeCategory(String errorCode) {
        return classify(errorCode).displayLabel();
    }

    public String formatDisplayMessage() {
        if (errorCode != null && !errorCode.isBlank()) {
            return "[" + errorCode + "] " + getMessage();
        }
        return getMessage();
    }
}
