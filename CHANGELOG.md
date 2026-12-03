# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]
### Added
- Bundled DecodeBox SDK 0.3.4 for offline use in new installations. Existing Hosted and Self-hosted settings are preserved.
- Native **Send to DecodeBox** context menu integration (`DecodeBoxContextMenu`, `DecodeBoxMessageContainerMenu`, `DecodeBoxSelectionExtractor`, `DecodeBoxTransferService`) across Request/Response/Requester editors, headers, bodies, raw text views, tables, and explicit History/Sites request & response choices, automatically reopening/focusing the DecodeBox Work Panel and triggering live analysis.
- Native OWASP DecodeBox design system (`DecodeBoxTheme`, `DecodeBoxTypography`, vector `DecodeBoxIcons`) porting exact Light and Dark CSS tokens, line-numbered monospace editors, and the accent status bar, with Follow ZAP / Dark / Light switching isolated from ZAP's global L&F.
- Automatic live inspection & multilayer detection (`DecodeBox.inspect()`, `DecodeBox.identify()`, 220 ms debounce, bounded single-slot latest-wins coalescing, Look deeper, confidence bars, evidence chips, findings, and defanged indicators) paired with contextual next-step **Suggestions** (`DecodeBox.hints()`).
- Auto Bake mode (enabled by default) with stale output badge when disabled and `Ctrl+Enter` manual execution.
- Unified Explorer-style searchable, category-grouped Operations selector (`Ctrl+K`) and multi-step Recipe workspace (`Ctrl+B` sidebar toggle) with saved recipes persistence and upstream-compatible v1 JSON export/import (`decodebox-recipes.json`).
- Hosted (`https://decodebox.owasp.org/api`) and Self-hosted (`http://127.0.0.1:3000/api`) SDK sources (`HostedSdkSource`, `SelfHostedSdkSource`) with automatic startup health/metadata validation, strict JVM TLS verification, pre-execution SHA-256 verification, verified cache, runtime preservation, and tabbed Settings shared with `Tools > Options > DecodeBox`.
- Tagged release GitHub Actions workflow packaging and attaching the `.zap` add-on artifact.

### Fixed
- Resolved ZAP internationalization prefix mismatch causing `!decodebox.*!` message keys to appear.
- Improved disabled button contrast (including `Save Current` in Saved Recipes and disabled toolbar buttons) across Dark and Light themes.
- Fixed Settings horizontal scrolling, clipped labels, and oversized dialog dimensions via tabbed layout with clear `Checking...` and categorized TLS/Network/API diagnostics.
- Reduced EDT stalls by deduplicating concurrent SDK startup checks, reusing a configured HTTP client, and asynchronously coalescing Explorer selection config saves.
