# ActionReady Report Viewer

Open a JSON report produced by ActionReady inside VS Code. This extension never executes the scanner or any workspace command. Generate a report separately with:

```sh
actionready . --format json --fail-on none > readiness.json
```

Run **ActionReady: Open JSON Report** from the Command Palette and select the file. Choose a finding to view its guidance. The extension treats all report content as plain text. It does not upload data, automatically open paths from a report, or certify that a workflow is safe.

Install a reviewed VSIX using Extensions > Install from VSIX. Marketplace publication requires an authorized publisher. To test locally, run `npm test` in this directory.
