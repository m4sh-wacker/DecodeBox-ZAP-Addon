# OWASP DecodeBox for ZAP

OWASP DecodeBox is a workbench for identifying, inspecting, encoding, and decoding data.
You can now use it directly in OWASP ZAP as an add-on.

- **Detection.** Trace nested encodings and inspect the evidence for each suggested format.
- **Operations.** Convert data to and from Base64, hexadecimal, and URL-encoded text.
- **Recipes.** Combine operations, edit their arguments, and reorder steps. Save a recipe
  to reuse it with other inputs.
- **ZAP integration.** Select text in an HTTP request or response, right-click the selection,
  and choose **Send to DecodeBox**.

## Resources

- **Main project:** [https://github.com/OWASP/DecodeBox](https://github.com/OWASP/DecodeBox)
- **Official website:** [https://decodebox.owasp.org](https://decodebox.owasp.org)
- **ZAP Add-on Documentation:** [https://decodebox.owasp.org/docs/extensions/zap](https://decodebox.owasp.org/docs/extensions/zap)

## Installation

Use ZAP 2.16.0 or later with Java 17 or later.

1. In ZAP, open **Manage Add-ons** and install or update **GraalVM JavaScript** (`graaljs`).
2. Download the `.zap` file from the [latest release](https://github.com/m4sh-wacker/DecodeBox-ZAP-Addon/releases/latest).
3. Choose **File → Load Add-on File…** and select the downloaded file.

The add-on bundles the [official DecodeBox SDK v0.4.0](https://github.com/OWASP/DecodeBox/releases/tag/v0.4.0) and runs it locally through GraalJS.
Once installed, DecodeBox works offline. See the [SDK notice](src/main/resources/decodebox/SDK-NOTICE.txt) for the archive, checksum and licenses.

## Project Leader

[Mohammad Hossein Sadeghian](https://github.com/m4sh-wacker)

## License

[Apache License 2.0](LICENSE)
