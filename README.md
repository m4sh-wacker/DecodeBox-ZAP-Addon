# OWASP DecodeBox for ZAP

DecodeBox adds a workbench to ZAP for inspecting and transforming data from HTTP requests and responses.

[DecodeBox website](https://decodebox.owasp.org/) · [Main DecodeBox repository](https://github.com/OWASP/DecodeBox) · [ZAP add-on repository](https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon)

- **Detection.** Trace layers of encoding and inspect the evidence behind a suggested format.
- **Operations.** Search the catalogue to decode Base64, convert bytes to hexadecimal, or compute a hash.
- **Recipes.** Chain operations, adjust their arguments, and save the steps for use with another input.

## Installation

1. In ZAP 2.16.0 or later, open **Manage Add-ons** and install **GraalVM JavaScript** (`graaljs`) 0.9.0 or later.
2. Download the latest `.zap` package from [Releases](https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/releases).
3. Choose **File → Load Add-on File…** in ZAP and select the downloaded file.

## SDK integration

New installations use the bundled SDK offline. The add-on verifies its SHA-256 before loading it in ZAP’s GraalJS runtime. Existing Hosted and Self-hosted selections are preserved. To change the source, open **Tools → Options → DecodeBox** and choose **Bundled SDK**, **Hosted SDK** (the [official endpoint](https://decodebox.owasp.org/api)), or **Self-hosted SDK**.

The packaged classic SDK is version **0.3.4**, SHA-256 `99be8b8056f242cba389cb3538001e3817d23940de1a0d656c6bcf1987770135`. Its bytes and license notices come from the [pinned OWASP deployment](https://github.com/OWASP/DecodeBox/blob/2b4d20e6e84366de571bdbdf8d3fcfb8a42a71ef/sdk/decodebox.js), built from [upstream source](https://github.com/OWASP/DecodeBox/tree/d9183fc796534cd63ae1e0a3f89147a4eee9d27b).

[SDK source](https://github.com/OWASP/DecodeBox/tree/main/src/sdk) · [SDK documentation](https://github.com/OWASP/DecodeBox/tree/main/docs/sdk)

## Usage

Paste `dXNlcj00Mg==` into **Input** in the **DecodeBox** tab and select **From Base64** in **Operations**. With **Auto Bake** enabled, **Output** shows `user=42`.

To inspect a value directly from an HTTP request or response, select it in the ZAP editor, right-click, and choose **Send to DecodeBox**.

## License

[Apache License 2.0](LICENSE)
