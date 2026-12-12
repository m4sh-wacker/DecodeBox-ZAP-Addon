# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]
### Changed
- DecodeBox 0.1.3 (alpha) bundles the official DecodeBox v0.3.5 JavaScript SDK for offline startup and local processing in ZAP’s GraalJS runtime. The add-on checks the script size, SHA-256, API compatibility and operation catalogue before showing Ready.
- Settings and Tools → Options → DecodeBox now show read-only SDK information. The add-on ignores legacy SDK settings and caches while preserving workbench preferences. SDK updates ship with future add-on releases.

## [0.1.2] - 2026-11-30
### Fixed
- Fixed raw HTML rendering when highlighting matches in Operations search results.

## [0.1.1] - 2026-11-30
### Changed
- Restricted the hosted SDK checksum exception to the exact official origin.

## [0.1.0] - 2026-11-30
### Added
- Native **Send to DecodeBox** context menu integration (`DecodeBoxContextMenu`, `DecodeBoxMessageContainerMenu`, `DecodeBoxSelectionExtractor`, `DecodeBoxTransferService`) across Request/Response/Requester editors, headers, bodies, raw text views, tables, and explicit History/Sites request & response choices, automatically reopening/focusing the DecodeBox Work Panel and triggering live analysis.
- Native OWASP DecodeBox design system (`DecodeBoxTheme`, `DecodeBoxTypography`, vector `DecodeBoxIcons`) porting exact Light and Dark CSS tokens, line-numbered monospace editors, and the accent status bar, with Follow ZAP / Dark / Light switching isolated from ZAP's global L&F.
- Automatic live inspection & multilayer detection (`DecodeBox.inspect()`, `DecodeBox.identify()`, 220 ms debounce, bounded single-slot latest-wins coalescing, Look deeper, confidence bars, evidence chips, findings, and defanged indicators) paired with contextual next-step **Suggestions** (`DecodeBox.hints()`).
- Auto Bake mode (enabled by default) with stale output badge when disabled and `Ctrl+Enter` manual execution.
- Unified Explorer-style searchable, category-grouped Operations selector (`Ctrl+K`) and multi-step Recipe workspace (`Ctrl+B` sidebar toggle) with saved recipes persistence and upstream-compatible v1 JSON export/import (`decodebox-recipes.json`).
- Tagged release GitHub Actions workflow packaging and attaching the `.zap` add-on artifact.

### Fixed
- Resolved ZAP internationalization prefix mismatch causing `!decodebox.*!` message keys to appear.
- Improved disabled button contrast (including `Save Current` in Saved Recipes and disabled toolbar buttons) across Dark and Light themes.
- Fixed Settings horizontal scrolling, clipped labels, and oversized dialog dimensions with a tabbed layout.
- Kept SDK initialization off the Swing event thread and coalesced Explorer selection preference saves.

[Unreleased]: https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/releases/tag/v0.1.0
