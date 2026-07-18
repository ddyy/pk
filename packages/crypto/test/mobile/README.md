# Mobile release gate

This is a manual release gate, not a simulated mobile test. Build the package,
serve the repository over HTTPS or a trusted local-network origin, and open
`packages/crypto/test/mobile/` on each target device.

The build creates the ignored `runner.bundle.js` browser harness. Published
package entry points deliberately leave their declared `@noble/*` runtime
dependencies external so application lockfile updates affect executed code.

For both current iOS Safari and Android Chrome:

1. Select a representative file between 50 and 100 MB. The crypto and memory
   gate is content-type agnostic; separately test PDF and camera-image picking
   when integrating the package into an intake UI.
2. Run the harness once without interruption.
3. Run it again while backgrounding the browser during encryption, then return
   and let the operation complete.
4. Save the JSON report with the device model, OS/browser versions, and the
   observed outcome of the interrupted run.

The report records encryption/decryption duration and JavaScript heap use when
the browser exposes it. Safari normally does not expose `performance.memory`;
record that value as unavailable rather than estimating it. The fixed 1 MiB
chunk size and the fact that the harness never retains prior plaintext chunks
are still part of the result.

Do not publish 0.1.0 until both device reports show a successful byte count and
acceptable memory behavior. Commit reports only if they contain no private
filenames or user-agent details you do not want public.

## Recorded results

- Google Pixel 8, Android 16, Chrome 150.0.0.0: pass.
- iPhone 16 Pro, iOS 18.4, Safari 18.4: pass.

See `reports/` for the foreground and background-resume measurements. Chrome's
version is the reduced value exposed by its user agent. Safari does not expose
`performance.memory`.
