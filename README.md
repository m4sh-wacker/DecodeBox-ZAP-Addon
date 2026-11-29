# OWASP DecodeBox for ZAP

DecodeBox integration for OWASP ZAP.

OWASP DecodeBox brings a comprehensive data decoding, encoding, transformation, and analysis workbench directly into OWASP ZAP. It allows security researchers and penetration testers to inspect and transform application data without leaving their testing environment.

## Features

- **Operation Explorer**: Browse category-grouped DecodeBox operations and search across names, IDs, aliases, categories, and descriptions (`Ctrl+K`).
- **Encoding and Decoding**: Execute individual operations against input data with dynamic argument controls and inspect results immediately or with manual runs (`Ctrl+Enter`).
- **Multi-step Recipes**: Build, edit, reorder, disable, execute, step through, save, and reuse sequences of operations.
- **Automatic Detection**: Inspect input payloads (`DecodeBox.inspect()` and `DecodeBox.identify()`), view decoded layer chains, hashes, findings, and defanged indicators, and apply suggested workflows.
- **Contextual Suggestions**: Discover next-step operations based on the current input and analysis output via the separate Suggestions view (`DecodeBox.hints()`).
- **Input and Output Editors**: Work with text and binary payloads using configurable character encodings (UTF-8, Raw Bytes, Hex, Base64 input) and output views (Auto, Hexdump, Hex, Base64, JSON).
- **ZAP Integration**: Transfer selected text or HTTP Request/Response data directly from ZAP editors, tables, History, or Sites into the DecodeBox workbench via the **Send to DecodeBox** context menu.
- **Recipe Management**: Save recipes in ZAP configuration and import or export recipe libraries in DecodeBox v1 JSON format (`decodebox-recipes.json`).
- **Hosted and Self-hosted SDK**: Connect to the official DecodeBox API or configure a self-hosted endpoint, executing the JavaScript SDK locally inside ZAP's GraalJS runtime.

## Requirements

- OWASP ZAP `2.16.0` or later.
- ZAP `graaljs` add-on `0.9.0` or later.
- A compatible DecodeBox SDK endpoint.
- Java 17 (Temurin JDK 17 recommended) for building and testing the add-on.

## Installation

Download the latest `.zap` package (`decodebox-alpha-<version>.zap`) from the GitHub Releases page:

<https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/releases>

Install the downloaded `.zap` package in OWASP ZAP using **File > Load Add-on File...**, then manage installed add-ons through the OWASP ZAP Add-on Manager. Ensure the `graaljs` add-on (`>= 0.9.0`) is installed in ZAP.

## SDK Configuration

DecodeBox supports two SDK connection modes.

### Hosted SDK

The default configuration uses the official hosted API:

<https://decodebox.owasp.org/api>

The add-on checks the endpoint automatically during startup, validates API health and compatibility metadata, and verifies bundle integrity against its pinned SHA-256 checksum.

### Self-hosted SDK

For a locally hosted DecodeBox API, the default endpoint is:

`http://127.0.0.1:3000/api`

Custom endpoints can be configured through DecodeBox Settings or **Tools > Options > DecodeBox**. The add-on validates endpoints according to its security policy and reports TLS, network, API, trust, and policy errors separately.

## Usage

1. Open the **DecodeBox** tab in OWASP ZAP.
2. Select an operation from the **Operations** explorer or search with `Ctrl+K`.
3. Enter data in the input editor or right-click inside ZAP requests, responses, or tables and choose **Send to DecodeBox**.
4. Configure operation arguments when required.
5. View decoded output automatically with Auto Bake or run manually with `Ctrl+Enter`.
6. Add operations to a recipe to build a multi-step workflow.
7. Save, import, or export recipes for reuse.

## Recipes

Recipes allow multiple operations to be chained into a reusable workflow. The add-on supports:

- Creating and editing multi-step recipes.
- Reordering, toggling, stepping through, and removing steps.
- Running complete recipes or stopping at a breakpoint step.
- Saving recipes persistently inside ZAP configuration (`config.xml`).
- Importing and exporting recipes using the DecodeBox v1 JSON format (`decodebox-recipes.json`).

Recipe exports follow the v1 JSON schema so exported files remain compatible with the main DecodeBox application.

## Security

The add-on fetches the configured DecodeBox SDK JavaScript bundle over HTTPS (or loopback HTTP for local development) and executes all payload operations locally inside ZAP's GraalJS runtime. Workbench inputs and outputs are not transmitted to external DecodeBox endpoints.

For HTTPS connections, standard JVM certificate and hostname verification remain enabled. The add-on does not bypass TLS validation or automatically trust invalid certificates, and non-hosted custom bundles require explicit user approval or a matching SHA-256 pin before execution. Sensitive data should only be processed against SDK endpoints that you trust and control.

## Development

### Prerequisites

- JDK 17
- Git

### Build

Clone the repository:

```bash
git clone https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon.git
cd DecodeBox-ZAP-Addon
```

Run formatting verification, compilation, tests, and add-on packaging:

```bash
./gradlew --no-daemon clean spotlessCheck check build
```

On Windows:

```powershell
.\gradlew.bat --no-daemon clean spotlessCheck check build
```

To verify compilation, tests, and packaging against ZAP `2.17.0`:

```bash
./gradlew --no-daemon -PzapVersion=2.17.0 clean spotlessCheck check build
```

The generated ZAP add-on package is written to:

`build/zapAddOn/bin/`

To deploy the add-on directly into your local ZAP profile plugin directory for manual testing:

```bash
./gradlew copyZapAddOn
```

### Tests

Run the deterministic unit and integration test suite:

```bash
./gradlew test
```

Run formatting checks:

```bash
./gradlew spotlessCheck
```

## Contributing

Contributions, bug reports, and feature requests are welcome.

Before submitting a Pull Request:

- Run `./gradlew --no-daemon clean spotlessCheck check build`.
- Verify formatting with `./gradlew spotlessCheck`.
- Describe the changes and their impact clearly.
- Include relevant test coverage and verification results.

Use the repository issue tracker to report bugs or propose improvements:

<https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/issues>

## Project Links

- [DecodeBox Website](https://decodebox.owasp.org/)
- [DecodeBox Documentation](https://github.com/OWASP/DecodeBox/tree/main/docs)
- [DecodeBox Main Repository](https://github.com/OWASP/DecodeBox)
- [ZAP Add-on Repository](https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon)
- [GitHub Releases](https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/releases)

## License

See the [LICENSE](LICENSE) file for licensing information.
