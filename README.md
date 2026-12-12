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

The add-on includes the official [DecodeBox v0.3.5 classic SDK](https://github.com/OWASP/DecodeBox/tree/v0.3.5/src/sdk) (API 1.0.0). Once the add-on and GraalVM JavaScript are installed, you can start ZAP and process data offline. DecodeBox verifies the bundled script against its pinned SHA-256 before running it locally in a restricted GraalJS context. It never downloads SDK code, checks for updates, or sends workbench data to an SDK server.

**Tools → Options → DecodeBox → Bundled SDK** shows the local runtime status, versions, operation count, and checksum. Older SDK settings and caches are ignored. SDK updates ship with future add-on releases.

The [SDK notice](src/main/resources/decodebox/SDK-NOTICE.txt) records the source commit, build steps, checksum, and licenses. Building this add-on with the Gradle wrapper uses the checked-in script and requires no Node.js installation.

## Usage

Paste `dXNlcj00Mg==` into **Input** in the **DecodeBox** tab and select **From Base64** in **Operations**. With **Auto Bake** enabled, **Output** shows `user=42`.

To inspect a value directly from an HTTP request or response, select it in the ZAP editor, right-click, and choose **Send to DecodeBox**.

## Project Leader

[Mohammad Hossein Sadeghian](https://github.com/m4sh-wacker)

## License

[Apache License 2.0](LICENSE)
