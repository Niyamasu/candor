# Releasing Candor

How to build, sign, verify and publish a Candor release (PLAN.md "Distribution, signing and
security software" and the `release` job in "Continuous integration"). Everything here runs on
Windows. Candor itself never uses the network and has no updater; the build tools download
what they need (npm packages, crates, the NSIS tool set) during the release job.

## What a release contains

`cargo xtask release [--out DIR]` writes into a new or empty folder (default
`<cargo target dir>\candor-release-<version>`; a folder that already holds files is refused,
and nothing is deleted):

| File | What it is |
|---|---|
| `Candor_<version>_x64-setup.exe` | NSIS installer, current-user mode: installs under `%LOCALAPPDATA%`, no admin prompt. If WebView2 is missing, it downloads Microsoft's bootstrapper at install time (`downloadBootstrapper`). |
| `Candor-<version>-portable.zip` | One folder holding `candor.exe`, `candor-gui.exe`, `candor-elevated.exe`, `portable.marker` and `licenses\THIRD-PARTY-LICENSES.html`. Needs WebView2 already installed. |
| `Candor-<version>-portable\` | The same folder, unzipped (not published). |
| `THIRD-PARTY-LICENSES.html` | The license report: Candor's own license and every crate built into the three executables, with full texts (cargo-about, from `about.toml` and `about.hbs`). |
| `sbom\*.cdx.json` | CycloneDX JSON SBOMs, at least one per shipped package (candor-cli, candor-gui, candor-elevated). |
| `SHA256SUMS.txt` | SHA-256 of every published file above, in the `sha256sum` format. |

Portable mode: with `portable.marker` beside the executables, settings (`config.toml`), the
exclusion list, history, audit log, logs, plans and reports go to a `data` folder beside them;
without it they go to `%LOCALAPPDATA%\Candor`. The GUI's WebView2 data follows the same folder
(`<data folder>\webview`, `candor_gui::webview_data_dir`), so nothing goes to WebView2's default
`%LOCALAPPDATA%\local.candor.gui`. Quarantined files always stay in the store on their own
volume. Code: `candor_core::data_location`.

## Tools

`cargo xtask release` checks for all of these first and names every missing one; it installs
nothing.

| Tool | Used for | Notes |
|---|---|---|
| Rust toolchain | the build | pinned by `rust-toolchain.toml`; every cargo step uses `--locked` |
| Node.js and npm | the frontend and the Tauri CLI | `npm ci` from `crates/candor-gui/frontend/package-lock.json`; the Tauri CLI comes from the frontend's `@tauri-apps/cli` devDependency |
| cargo-about | the license report | 0.9.3 was used to check `about.toml` and `about.hbs`; runs `--frozen` (offline, license files from the crates on disk) after `cargo fetch --locked` |
| cargo-cyclonedx | the SBOMs | the plan names 0.5.10; `cargo install cargo-cyclonedx --locked --version 0.5.10` |
| `tar.exe`, `certutil.exe` | the zip and the hashes | built into Windows; taken from `%SystemRoot%\System32` so Git Bash's `tar` is never used |
| `signtool.exe` | signing and `verify /pa` | Windows SDK; only when signing. Set `CANDOR_SIGNTOOL` to its full path if it is not on the PATH |

The Tauri bundler downloads the NSIS tool set the first time it builds an installer (into
`%LOCALAPPDATA%\tauri`), so the first release build on a machine needs the network.

## Making a release

1. Update the version once in the workspace `Cargo.toml` (`[workspace.package] version`);
   every crate and `tauri.conf.json` (no `version` key, so Tauri uses the crate's) follow it.
2. Run the gates: `cargo xtask ci` must be green.
3. On a Windows machine with the tools above, from `Candor/`:

   ```powershell
   cargo xtask release --out D:\release\candor-0.1.0
   ```

   The steps, in order: `npm ci`, `npm run build` and `npm run check:dist` (no external URL in
   the built frontend); `tauri build --bundles nsis -- --locked` in `crates/candor-gui` (its
   `beforeBuildCommand` runs `npm run build` in `frontend`); `cargo build --release --locked
   -p candor-cli -p candor-elevated`; signing and `signtool verify /pa` (only with a signing
   command); `cargo fetch --locked` and the license report; the portable folder and zip; the
   SBOMs; `SHA256SUMS.txt`.
4. Run the clean-machine checks below on the release VM.
5. Publish the installer, the zip, `THIRD-PARTY-LICENSES.html`, the `sbom` folder and
   `SHA256SUMS.txt` together.

The release profile the plan asks for (workspace `Cargo.toml`): `codegen-units = 1`,
`lto = true`, `opt-level = "s"`, `strip = true`, `panic = "unwind"`.

To build the GUI alone by hand, from `crates/candor-gui` after `npm ci --prefix frontend`:
`npx --prefix frontend tauri build`.

## Signing

Signing runs only when the variable `CANDOR_SIGN_COMMAND` is set in the release job. It holds
the signing program and its arguments, with `%1` where the file path goes; double quotes group
words that contain spaces. It is read from the environment only and never written to a file
(Tauri receives it as a `--config` argument). Keep secrets out of it: the signing tool should
take its key from the certificate store, the hardware token or the signing service, never from
the command line.

What gets signed: Tauri signs `candor-gui.exe` and the installer through its `signCommand`;
`cargo xtask release` signs `candor.exe` and `candor-elevated.exe` with the same command; then
`signtool verify /pa` runs on all four. The zip and the hash list are made after signing, so
they hold the signed files.

The plan's signing form is `signtool sign /fd SHA256 /tr <RFC 3161 URL> /td SHA256` plus the
identity. Two shapes, depending on the route chosen (question 3 in PLAN.md):

```powershell
# Certificate on a hardware token or in the certificate store (OV), selected by thumbprint:
$env:CANDOR_SIGN_COMMAND = 'signtool sign /fd SHA256 /tr <timestamp URL of your CA> /td SHA256 /sha1 <certificate thumbprint> %1'

# Microsoft Artifact Signing: signtool with the provider's dlib and metadata file:
$env:CANDOR_SIGN_COMMAND = 'signtool sign /fd SHA256 /tr <timestamp URL from the provider> /td SHA256 /dlib "<path to the provider dlib>" /dmdf "<path to metadata.json>" %1'
```

Take the timestamp URL, the dlib and the metadata format from your provider's current
documentation. Without `CANDOR_SIGN_COMMAND` the release is built unsigned and says so; an
unsigned build is for development only (SmartScreen and Smart App Control treat it as unknown).

Signed files still start without SmartScreen reputation; it grows with downloads and carries
over to later versions signed by the same identity. Keep `publisher` in `tauri.conf.json`
matching the signing identity's name.

## Checking a download

Hashes (compare with the line for the file in `SHA256SUMS.txt`):

```powershell
Get-FileHash -Algorithm SHA256 .\Candor_0.1.0_x64-setup.exe
certutil -hashfile .\Candor_0.1.0_x64-setup.exe SHA256
```

```bash
sha256sum -c SHA256SUMS.txt
```

Signature: `signtool verify /pa /v <file>`, or the file's Properties > Digital Signatures tab.

## Release VM job (clean machine, never a developer's PC)

`cargo xtask release` lists these at the end; they need a throwaway VM:

- Silent install and uninstall of the NSIS installer as a standard user, with no admin prompt
  (the silent flag is unverified: check it on the VM and record it here).
- `signtool verify /pa` on every executable and the installer on the clean machine.
- VERSIONINFO strings (CompanyName, FileDescription, FileVersion, InternalName,
  OriginalFilename, ProductName, ProductVersion) on all three executables, for example
  `(Get-Item .\candor-gui.exe).VersionInfo | Format-List *`, and the manifest levels
  (`asInvoker` for candor and candor-gui; the plan's `requireAdministrator` for the helper).
- The portable zip on a clean profile: the `data` folder (with `data\webview` after the GUI
  starts) appears beside the executables, and nothing is written to `%LOCALAPPDATA%\Candor` or
  `%LOCALAPPDATA%\local.candor.gui`.
- No network request at GUI start-up: an outbound firewall rule that blocks and logs
  `candor-gui.exe`, then start it and confirm the log stays empty.

## Security software and false positives

Candor reads disks, lists processes and has an elevated helper, which can match antivirus
heuristics. What the release does against it: one signing identity for every file; raw-disk
and admin code only in `candor-elevated.exe`; no packers, obfuscation or bundled software;
full VERSIONINFO; published hashes, license report and SBOM; `--locked` builds with a pinned
toolchain.

If a release is flagged:

1. Microsoft Defender: submit the file at the Microsoft Security Intelligence portal
   (https://www.microsoft.com/en-us/wdsi/filesubmission), choosing the software developer
   option, with the version, the SHA-256 from `SHA256SUMS.txt` and a short description of
   what the program does and why it reads disks.
2. Other vendors: each has its own false-positive form; the list of forms is still to be
   gathered and checked (unverified) before the first public release.
3. Record each submission (date, vendor, file hash, outcome) in `PROGRESS.md`.

## Updates

There is no auto-updater and no update check (rule 9: an update check would tell a server
the tool is in use). The About page shows the version and the release location; users check
by hand.
