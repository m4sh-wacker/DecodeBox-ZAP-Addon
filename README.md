# OWASP DecodeBox ZAP Add-on

A native [OWASP ZAP](https://www.zaproxy.org/) workbench add-on integrating the official [OWASP DecodeBox](https://decodebox.owasp.org/) encoding, decoding, inspection, hashing, and identification SDK directly inside ZAP.

All payload processing executes locally inside ZAP's GraalJS runtime (`graaljs`) using the verified DecodeBox JavaScript SDK bundle—Workbench inputs and outputs are never sent to external servers.

## Features

- **Native OWASP DecodeBox Workbench**: Aligned with [https://decodebox.owasp.org/](https://decodebox.owasp.org/) (`#121314` Dark and `#ffffff` Light palettes with `#9d4edd` / `#5a189a` accent tokens, vector icons, line-numbered monospace editors, and status bar), independently themed from ZAP's global Look and Feel.
- **Hosted & Self-Hosted SDK Modes**:
  - **Hosted SDK (Default)**: `https://decodebox.owasp.org/api` with automatic startup health verification, HTTPS CA/hostname validation, and SHA-256 verification.
  - **Self-hosted SDK**: Configurable custom endpoint (default `http://127.0.0.1:3000/api`), HTTPS CA enforcement for remote origins, loopback-only HTTP, and explicit approval / SHA-256 pinning for custom bundles.
- **Operations Explorer & Recipe Builder (`Ctrl+K`)**: Category-grouped searchable operation selector, dynamic parameter controls, multi-step Recipe chaining with breakpoints/step-through execution, and Auto Bake with `STALE` indicator and `Ctrl+Enter` manual run.
- **Live Inspection & Contextual Suggestions**: Automatic 220 ms debounced analysis (`DecodeBox.inspect()` and `DecodeBox.identify()`) showing decoded layer trees, evidence chips, hashes, defanged indicators, *Look deeper* probing, and separate contextual next-step **Suggestions** (`DecodeBox.hints()`).
- **Saved Recipes Library (v1 JSON Import/Export)**: Persistent recipe storage inside ZAP's `config.xml` alongside upstream-compatible v1 JSON export/import (`decodebox-recipes.json`).
- **Send to DecodeBox Context Menu**: Transfer selected text or full HTTP Request/Response messages/bodies from ZAP editors, tables, History, or Sites directly into the Input editor while focusing the DecodeBox tab.

## Requirements

- OWASP ZAP `>= 2.16.0`
- `graaljs` ZAP add-on `>= 0.9.0`
- Java 17 (to build from source)

## Building and Installing Locally

Run formatting checks, unit/integration tests, and package the `.zap` add-on:

```bash
./gradlew check jarZapAddOn
```

The generated add-on package is written to `build/zapAddOn/bin/`.

To deploy directly into your local ZAP profile directory for testing:

```bash
./gradlew copyZapAddOn
```

## Links

- Official OWASP DecodeBox Web Workbench: https://decodebox.owasp.org/
- Upstream DecodeBox SDK Project: https://github.com/OWASP/DecodeBox
- License: Apache License 2.0
