# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]
### Added
- Native **Send to DecodeBox** context menu integration (`DecodeBoxContextMenu`, `DecodeBoxMessageContainerMenu`, `DecodeBoxSelectionExtractor`, `DecodeBoxTransferService`) across Request/Response/Requester editors, headers, bodies, raw text views, tables, and explicit History/Sites request & response choices, automatically reopening/focusing the DecodeBox Work Panel and triggering live analysis.
- Native OWASP DecodeBox design system (`DecodeBoxTheme`, `DecodeBoxTypography`, vector `DecodeBoxIcons`) porting exact Light and Dark CSS tokens, line-numbered monospace editors, and the accent status bar, with Follow ZAP / Dark / Light switching isolated from ZAP's global L&F.
- Automatic live inspection & multilayer detection (`DecodeBox.inspect()`, `DecodeBox.identify()`, 220 ms debounce, bounded single-slot latest-wins coalescing, Look deeper, confidence bars, evidence chips, findings, and defanged indicators) paired with contextual next-step **Suggestions** (`DecodeBox.hints()`).
- Auto Bake mode (enabled by default) with stale output badge when disabled and `Ctrl+Enter` manual execution.
- Unified Explorer-style searchable, category-grouped Operations selector (`Ctrl+K`) and multi-step Recipe workspace (`Ctrl+B` sidebar toggle) with saved recipes persistence and upstream-compatible v1 JSON export/import (`decodebox-recipes.json`).
- Bundled the official DecodeBox v0.3.5 JavaScript SDK for offline startup and local processing inside ZAP’s GraalJS runtime. The add-on verifies size, SHA-256, API compatibility, and the operation catalogue before showing Ready. SDK updates ship with add-on releases.
- Added read-only SDK information to Settings and Tools → Options → DecodeBox. Startup ignores legacy SDK configuration and requires no SDK download or network connection.
- Tagged release GitHub Actions workflow packaging and attaching the `.zap` add-on artifact.

### Fixed
- Resolved ZAP internationalization prefix mismatch causing `!decodebox.*!` message keys to appear.
- Improved disabled button contrast (including `Save Current` in Saved Recipes and disabled toolbar buttons) across Dark and Light themes.
- Fixed Settings horizontal scrolling, clipped labels, and oversized dialog dimensions with a tabbed layout.
- Kept SDK initialization off the Swing event thread and coalesced Explorer selection preference saves.
