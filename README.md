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

By default, the add-on downloads the JavaScript SDK from [decodebox.owasp.org/api](https://decodebox.owasp.org/api). The SDK processes input locally in ZAP’s GraalJS runtime. To use your own endpoint, choose **Self-hosted SDK** under **Tools → Options → DecodeBox**.

[SDK source](https://github.com/OWASP/DecodeBox/tree/main/src/sdk) · [SDK documentation](https://github.com/OWASP/DecodeBox/tree/main/docs/sdk)

## Usage

Paste `dXNlcj00Mg==` into **Input** in the **DecodeBox** tab and select **From Base64** in **Operations**. With **Auto Bake** enabled, **Output** shows `user=42`.

To inspect a value directly from an HTTP request or response, select it in the ZAP editor, right-click, and choose **Send to DecodeBox**.

## Project Leader

[Mohammad Hossein Sadeghian](https://github.com/m4sh-wacker)

## License

[Apache License 2.0](LICENSE)
