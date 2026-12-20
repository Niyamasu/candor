#Requires -Version 5.1
<#
.SYNOPSIS
    Automates a Candor release end to end on Windows.

.DESCRIPTION
    Wraps the manual steps in docs\RELEASE.md around the existing `cargo xtask release`
    pipeline so a maintainer can cut a release with one command:

      1. Sets the version in the workspace Cargo.toml ([workspace.package] version).
      2. Runs the gates: `cargo xtask ci` (skip with -SkipCi, not recommended).
      3. Builds and packages the release: `cargo xtask release --out <OutDir>`
         (frontend build, Tauri NSIS installer, CLI + elevated binaries, optional
         signing, license report, portable zip, SBOMs and SHA256SUMS.txt).

    Signing happens only when -SignCommand is given; it is exported as CANDOR_SIGN_COMMAND
    for the release run and cleared again afterwards. Without it the build is unsigned and
    is for development only.

    The script never commits, pushes or publishes anything. After a successful build it
    lists the artifacts and prints the clean-machine and publish checklist from
    docs\RELEASE.md (steps 4 and 5), which stay manual by design.

.PARAMETER Version
    The release version to set, e.g. 0.1.0 (semver). Required. When it already matches the
    current version, Cargo.toml is left unchanged.

.PARAMETER OutDir
    The output folder for the release artifacts. It must be new or empty (the same rule
    `cargo xtask release` enforces). Defaults to D:\release\candor-<Version>.

.PARAMETER SignCommand
    The signing command, with %1 where the file path goes (see docs\RELEASE.md "Signing").
    When omitted, the release is built unsigned.

.PARAMETER SkipCi
    Skip `cargo xtask ci`. Not recommended; a release should pass the gates first.

.EXAMPLE
    .\scripts\Release.ps1 -Version 0.1.0

.EXAMPLE
    .\scripts\Release.ps1 -Version 0.1.0 -OutDir D:\release\candor-0.1.0 -SignCommand 'signtool sign /fd SHA256 /tr <timestamp URL> /td SHA256 /sha1 <thumbprint> %1'

.NOTES
    Windows PowerShell 5.1+. Run it from anywhere; it locates the repo root from its own
    location. Requires the tools listed in docs\RELEASE.md (Rust toolchain, Node.js/npm,
    cargo-about, cargo-cyclonedx, and signtool when signing). `cargo xtask release` checks
    for the build tools itself and names any that are missing.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [string]$OutDir,

    [string]$SignCommand,

    [switch]$SkipCi
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Any terminating error aborts the release with a clear, non-zero exit.
trap {
    Write-Host ""
    Write-Error "Release aborted: $_"
    exit 1
} # End of trap.

# --- Helpers ------------------------------------------------------------------

function Write-Step {
    param([string]$Message)

    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
} # End of function Write-Step.

function Invoke-Checked {
    # Runs a native command and stops the script only when it returns a non-zero exit code. Native tools (cargo,
    # npm, tauri) write progress to stderr; under $ErrorActionPreference = 'Stop' with a redirected stream, Windows
    # PowerShell 5.1 wraps each stderr line as a terminating error and would abort a build that is actually
    # succeeding. Relax the preference around the call and judge success by the exit code alone.
    param(
        [string]$What,
        [scriptblock]$Command
    )

    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Command
    }
    finally {
        $ErrorActionPreference = $previousPreference
    } # End of TRY/FINALLY native command.
    $commandFailed = ($LASTEXITCODE -ne 0)
    if ($commandFailed) {
        throw "$What failed (exit code $LASTEXITCODE)."
    } # End of IF command failed.
} # End of function Invoke-Checked.

# --- Locate the repository ----------------------------------------------------

$repoRoot = Split-Path -Parent $PSScriptRoot
$workspaceManifest = Join-Path $repoRoot 'Cargo.toml'

$manifestMissing = -not (Test-Path -LiteralPath $workspaceManifest)
if ($manifestMissing) {
    throw "Cannot find Cargo.toml at $workspaceManifest. Keep this script in the repo's scripts\ folder."
} # End of IF manifest missing.

$manifestText = Get-Content -Raw -LiteralPath $workspaceManifest
$notAWorkspace = ($manifestText -notmatch '(?m)^\[workspace\]')
if ($notAWorkspace) {
    throw "$workspaceManifest is not the workspace root manifest ([workspace] not found)."
} # End of IF not a workspace.

Set-Location -LiteralPath $repoRoot

# --- Validate inputs ----------------------------------------------------------

$semverPattern = '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
$versionIsInvalid = ($Version -notmatch $semverPattern)
if ($versionIsInvalid) {
    throw "Version '$Version' is not valid semver (expected like 1.2.3)."
} # End of IF version invalid.

$cargoMissing = ($null -eq (Get-Command cargo -ErrorAction SilentlyContinue))
if ($cargoMissing) {
    throw "cargo was not found on PATH. Install the Rust toolchain (see rust-toolchain.toml)."
} # End of IF cargo missing.

$outDirNotGiven = [string]::IsNullOrWhiteSpace($OutDir)
if ($outDirNotGiven) {
    $OutDir = "D:\release\candor-$Version"
} # End of IF OutDir not given.

# --- Warn on a dirty tree -----------------------------------------------------

try {
    $gitStatus = & git status --porcelain
    $treeIsDirty = -not [string]::IsNullOrWhiteSpace(($gitStatus | Out-String))
    if ($treeIsDirty) {
        Write-Warning "The working tree has uncommitted changes. A release should be built from a clean, committed tree."
    } # End of IF tree is dirty.
}
catch {
    # git is unavailable or this is not a repository; the clean-tree check is skipped.
    Write-Verbose "Skipped the clean-tree check: $_"
} # End of TRY/CATCH git status.

# --- Step 1: set the version --------------------------------------------------

Write-Step "Setting [workspace.package] version to $Version"

$versionBlockPattern = '(?ms)(^\[workspace\.package\][^\[]*?^\s*version\s*=\s*")([^"]*)(")'
$versionMatches = [regex]::Matches($manifestText, $versionBlockPattern)

$wrongMatchCount = ($versionMatches.Count -ne 1)
if ($wrongMatchCount) {
    throw "Expected exactly one [workspace.package] version line in Cargo.toml, found $($versionMatches.Count)."
} # End of IF wrong match count.

$currentVersion = $versionMatches[0].Groups[2].Value
$versionUnchanged = ($currentVersion -eq $Version)
if ($versionUnchanged) {
    Write-Host "    Version is already $Version; leaving Cargo.toml unchanged."
}
else {
    $replacer = {
        param($match)
        $match.Groups[1].Value + $Version + $match.Groups[3].Value
    }
    $updatedText = [regex]::Replace($manifestText, $versionBlockPattern, $replacer)
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($workspaceManifest, $updatedText, $utf8NoBom)
    Write-Host "    $currentVersion -> $Version"
} # End of IF/ELSE version changed.

# --- Step 2: gates ------------------------------------------------------------

if ($SkipCi) {
    Write-Warning "Skipping 'cargo xtask ci' (-SkipCi). The gates will not be checked."
}
else {
    Write-Step "Running the gates: cargo xtask ci"
    Invoke-Checked -What 'cargo xtask ci' -Command { cargo xtask ci }
} # End of IF/ELSE skip ci.

# --- Step 3: build and package ------------------------------------------------

$outExists = Test-Path -LiteralPath $OutDir
if ($outExists) {
    $outHasChildren = (@(Get-ChildItem -LiteralPath $OutDir -Force).Count -gt 0)
    if ($outHasChildren) {
        throw "Output folder $OutDir is not empty. Give a new or empty folder with -OutDir ('cargo xtask release' refuses a non-empty folder)."
    } # End of IF out has children.
} # End of IF out exists.

$signingEnabled = -not [string]::IsNullOrWhiteSpace($SignCommand)
if ($signingEnabled) {
    Write-Step "Building the release (signed): cargo xtask release --out $OutDir"
    $env:CANDOR_SIGN_COMMAND = $SignCommand
}
else {
    Write-Step "Building the release (UNSIGNED - development only): cargo xtask release --out $OutDir"
    Write-Warning "No -SignCommand given; the build will be unsigned. SmartScreen and Smart App Control treat unsigned builds as unknown."
} # End of IF/ELSE signing.

try {
    Invoke-Checked -What 'cargo xtask release' -Command { cargo xtask release --out $OutDir }
}
finally {
    if ($signingEnabled) {
        Remove-Item Env:\CANDOR_SIGN_COMMAND -ErrorAction SilentlyContinue
    } # End of IF signing enabled.
} # End of TRY/FINALLY release.

# --- Report -------------------------------------------------------------------

$resolvedOut = (Resolve-Path -LiteralPath $OutDir).Path
Write-Step "Release built in $resolvedOut"

$artifacts = Get-ChildItem -LiteralPath $resolvedOut -Recurse -File | Sort-Object FullName
foreach ($artifact in $artifacts) {
    $relativePath = $artifact.FullName.Substring($resolvedOut.Length).TrimStart('\')
    Write-Host ("    {0}  ({1:N0} bytes)" -f $relativePath, $artifact.Length)
} # End of FOREACH artifact.

Write-Host ""
Write-Host "Next (manual by design - docs\RELEASE.md steps 4-5):" -ForegroundColor Yellow
Write-Host "  - Run the clean-machine checks on a throwaway VM: silent install/uninstall as a standard"
Write-Host "    user, 'signtool verify /pa' on every exe and the installer, VERSIONINFO and manifest"
Write-Host "    levels, the portable zip on a clean profile, and no network request at GUI start-up."
Write-Host "  - Publish together: the installer, the portable zip, THIRD-PARTY-LICENSES.html, the"
Write-Host "    sbom\ folder and SHA256SUMS.txt."
Write-Host "  - Verify downloads with Get-FileHash / certutil against SHA256SUMS.txt."
Write-Host ""
Write-Host "Done." -ForegroundColor Green
