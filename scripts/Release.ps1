#Requires -Version 5.1
<#
.SYNOPSIS
    Automates a Candor release end to end on Windows.

.DESCRIPTION
    Wraps the manual steps in docs\RELEASE.md around the existing `cargo xtask release`
    pipeline so a maintainer can cut a release with one command:

      1. Checks the inputs before touching anything: the version (x.y.z), cargo and npm on
         PATH, the cargo target folder (scripts\Install-Prerequisites.ps1 -Only target-dir:
         the drive of the committed .cargo\config.toml pin, or CARGO_TARGET_DIR), the tool
         versions against their pins (the same script, check mode: the Rust toolchain and
         host, Node.js, npm and the four cargo tools; -AllowToolMismatch makes a mismatch a
         warning), -SignTool when given, an empty output folder, and CANDOR_TEST_ROOT on an
         existing folder of a non-system drive.
      2. Sets the version everywhere it is written: [workspace.package] version in Cargo.toml,
         the workspace entries of Cargo.lock (`cargo update --workspace --offline`), the
         frontend package.json and package-lock.json (`npm version --no-git-tag-version`), and
         a `## [<Version>] - <date>` heading in CHANGELOG.md when there is none.
      3. Runs the gates strictly: `cargo xtask ci` with CI=true, so a missing tool (nextest,
         cargo-deny, npm) or an unset CANDOR_TEST_ROOT fails the release instead of being
         skipped. Skip the gates with -SkipCi (not recommended).
      4. Builds and packages the release: `cargo xtask release --out <OutDir>`
         (frontend build, Tauri NSIS installer, CLI + elevated binaries, optional
         signing, the licenses\ folder, portable zip, SBOMs and SHA256SUMS.txt).

    When any step fails, the files changed in step 2 are restored to their exact previous
    content, so a failed release leaves the tree as it found it. A partly written output
    folder is left in place for inspection.

    Releases are UNSIGNED by default. Signing happens only when -SignCommand is given (or
    CANDOR_SIGN_COMMAND is already set); the command and -SignTool are exported as
    CANDOR_SIGN_COMMAND and CANDOR_SIGNTOOL for the release run and restored afterwards.

    The script never commits, tags, pushes or publishes anything. After a successful build it
    lists the artifacts and prints the closing steps: commit the version files, tag
    candor-v<Version>, run scripts\Test-Release.ps1, then the publish checklist from
    docs\RELEASE.md, which stay manual by design.

.PARAMETER Version
    The release version to set, as x.y.z (for example 0.1.0). Required. Pre-release and
    build-metadata versions are refused until a pre-release build is verified: the
    executables would carry different FileVersion texts. Files that already hold the version
    are left unchanged.

.PARAMETER OutDir
    The output folder for the release artifacts. It must be new or empty (the same rule
    `cargo xtask release` enforces). Defaults to D:\release\candor-<Version>, or to
    <repo>\Candor\release\candor-<Version> on a PC without a D: drive.

.PARAMETER SignCommand
    The signing command, with %1 where the file path goes (see docs\RELEASE.md "Signing").
    When omitted and CANDOR_SIGN_COMMAND is not set, the release is built unsigned.

.PARAMETER SignTool
    The full path of signtool.exe when it is not on PATH. Exported as CANDOR_SIGNTOOL for the
    release run, and its folder is put first on PATH for that run, so a -SignCommand that names
    a bare `signtool` finds it too. Only used when signing.

.PARAMETER SkipCi
    Skip `cargo xtask ci` and its CANDOR_TEST_ROOT check. Not recommended; a release should
    pass the gates first.

.PARAMETER AllowToolMismatch
    For a PC that knowingly builds with other tool versions than the pins. Without it the
    release stops when scripts\Install-Prerequisites.ps1 -Only rust-toolchain, rust-host, node,
    npm and the four cargo tools (check mode) reports any of them not OK. With it that stop
    becomes a warning, npm_config_engine_strict is set to false for the run (so npm does not
    refuse a Node.js outside package.json "engines"; the previous value is restored at the
    end), and the closing summary says the build used other versions. toolchain.txt in the
    output folder records the versions that were actually used.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Release.ps1 -Version 0.1.0

    Run from the Candor folder on a fresh PC: the default execution policy (Restricted) blocks
    unsigned scripts, and -ExecutionPolicy Bypass applies to this one process only.

.EXAMPLE
    $env:CANDOR_TEST_ROOT = 'E:\CandorTestRoot'
    .\scripts\Release.ps1 -Version 0.2.0 -OutDir E:\release\candor-0.2.0

    The test root and the output folder are examples: any folder on a non-system drive.

.EXAMPLE
    .\scripts\Release.ps1 -Version 0.1.0 -AllowToolMismatch

    A local build on a PC whose Node.js (or another pinned tool) differs from the pin: the
    mismatch is a warning, and toolchain.txt in the output folder records what was used.

.EXAMPLE
    $signtool = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
    .\scripts\Release.ps1 -Version 0.1.0 -SignTool $signtool `
        -SignCommand "`"$signtool`" sign /fd SHA256 /tr <timestamp URL> /td SHA256 /sha1 <thumbprint> %1"

    Signs with an OV certificate from the certificate store (docs\RELEASE.md "Signing"). The
    SDK version folder is an example: list yours with
    Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe".

.NOTES
    Windows PowerShell 5.1+. Run it from anywhere; it locates the repo root from its own
    location and returns to the caller's folder when it ends. Requires the tools listed in
    docs\RELEASE.md (Rust toolchain, Node.js/npm, cargo-nextest, cargo-deny, cargo-about,
    cargo-cyclonedx, and signtool when signing). `cargo xtask release` checks for the build
    tools itself and names any that are missing.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [string]$OutDir,

    [string]$SignCommand,

    [string]$SignTool,

    [switch]$SkipCi,

    [switch]$AllowToolMismatch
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

function Invoke-WithEnvironment {
    # Sets environment variables for the duration of one script block and restores their previous values
    # (or removes them) afterwards, even when the block fails. A $null value leaves that variable untouched.
    param(
        [hashtable]$Variables,
        [scriptblock]$Command
    )

    $previousValues = @{}
    foreach ($name in $Variables.Keys) {
        $newValue = $Variables[$name]
        $hasNewValue = ($null -ne $newValue)
        if ($hasNewValue) {
            $previousValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
            [Environment]::SetEnvironmentVariable($name, [string]$newValue, 'Process')
        } # End of IF has new value.
    } # End of FOREACH variable set.

    try {
        & $Command
    }
    finally {
        foreach ($name in $previousValues.Keys) {
            # A $null previous value removes the variable again.
            [Environment]::SetEnvironmentVariable($name, $previousValues[$name], 'Process')
        } # End of FOREACH variable restored.
    } # End of TRY/FINALLY scoped environment.
} # End of function Invoke-WithEnvironment.

function Write-Utf8NoBom {
    param(
        [string]$Path,
        [string]$Text
    )

    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($Path, $Text, $utf8NoBom)
} # End of function Write-Utf8NoBom.

function Resolve-FullPath {
    # Turns a path given relative to the caller's folder into an absolute one, before the script moves.
    param([string]$Path)

    $isRooted = [System.IO.Path]::IsPathRooted($Path)
    if ($isRooted) {
        $fullPath = [System.IO.Path]::GetFullPath($Path)
    }
    else {
        $callerFolder = (Get-Location).ProviderPath
        $fullPath = [System.IO.Path]::GetFullPath((Join-Path $callerFolder $Path))
    } # End of IF/ELSE rooted.

    $fullPath
} # End of function Resolve-FullPath.

function Get-DefaultOutDir {
    # D:\release\candor-<Version> on this project's usual layout; <repo>\Candor\release\candor-<Version> on a
    # PC without a D: drive (that folder is ignored by git).
    param(
        [string]$CandorRoot,
        [string]$Version
    )

    $folderName = "candor-$Version"
    $hasDDrive = Test-Path -LiteralPath 'D:\'
    if ($hasDDrive) {
        $defaultOutDir = Join-Path 'D:\release' $folderName
    }
    else {
        $releaseRoot = Join-Path $CandorRoot 'release'
        $defaultOutDir = Join-Path $releaseRoot $folderName
        Write-Warning "No D: drive: the release goes to $defaultOutDir (pass -OutDir to choose another folder)."
    } # End of IF/ELSE D: drive.

    $defaultOutDir
} # End of function Get-DefaultOutDir.

function Assert-EmptyOutDir {
    param([string]$Path)

    $outExists = Test-Path -LiteralPath $Path
    if ($outExists) {
        $outHasChildren = (@(Get-ChildItem -LiteralPath $Path -Force).Count -gt 0)
        if ($outHasChildren) {
            throw "Output folder $Path is not empty. Give a new or empty folder with -OutDir ('cargo xtask release' refuses a non-empty folder)."
        } # End of IF out has children.
    } # End of IF out exists.
} # End of function Assert-EmptyOutDir.

function Get-SubstTarget {
    # Returns the folder a subst drive letter points to (for example 'C:\work' for X:), or $null when the
    # drive is not a subst drive or subst.exe cannot be read.
    param([string]$DriveLetter)

    $target = $null
    try {
        $substLines = @(& subst.exe)
        foreach ($line in $substLines) {
            $isSubstLine = ($line -match '^([A-Za-z]):\\: => (.+)$')
            if ($isSubstLine) {
                $isThisDrive = ($Matches[1] -eq $DriveLetter)
                if ($isThisDrive) {
                    $target = $Matches[2].Trim()
                } # End of IF this drive.
            } # End of IF subst line.
        } # End of FOREACH subst line.
    }
    catch {
        # subst.exe is part of Windows; when it cannot run, the sandbox still refuses a subst at test time.
        Write-Verbose "Skipped the subst check: $_"
    } # End of TRY/CATCH subst.

    $target
} # End of function Get-SubstTarget.

function Assert-TestRoot {
    # The temp-tree tests write only under CANDOR_TEST_ROOT, and the test sandbox
    # (crates\candor-testkit\src\sandbox.rs) refuses the system drive, UNC and relative paths.
    # Checking it here makes the release fail in seconds instead of after the build.
    $testRoot = $env:CANDOR_TEST_ROOT
    $systemDrive = $env:SystemDrive
    $systemDriveUnknown = [string]::IsNullOrWhiteSpace($systemDrive)
    if ($systemDriveUnknown) {
        $systemDrive = 'C:'
    } # End of IF system drive unknown.

    $testRootUnset = [string]::IsNullOrWhiteSpace($testRoot)
    if ($testRootUnset) {
        throw ("CANDOR_TEST_ROOT is not set. The temp-tree tests need a folder on a non-system drive, for example " +
            "`$env:CANDOR_TEST_ROOT = 'E:\CandorTestRoot' (see docs\getting-started.md). On a PC with only $systemDrive, " +
            "mount a VHDX as a second drive; subst does not count. -SkipCi skips the gates (not recommended).")
    } # End of IF test root unset.

    $isDrivePath = ($testRoot -match '^[A-Za-z]:[\\/]')
    if (-not $isDrivePath) {
        throw "CANDOR_TEST_ROOT '$testRoot' must be an absolute drive path such as E:\CandorTestRoot (the test sandbox refuses UNC and relative paths)."
    } # End of IF not a drive path.

    $rootDrive = $testRoot.Substring(0, 2)
    $isOnSystemDrive = ($rootDrive -ieq $systemDrive)
    if ($isOnSystemDrive) {
        throw "CANDOR_TEST_ROOT '$testRoot' is on the system drive $systemDrive, which the test sandbox refuses. Use a second disk, a partition or a mounted VHDX."
    } # End of IF on system drive.

    $substTarget = Get-SubstTarget -DriveLetter $rootDrive.Substring(0, 1)
    $isSubstDrive = ($null -ne $substTarget)
    if ($isSubstDrive) {
        $substOnSystemDrive = $substTarget.StartsWith($systemDrive, [StringComparison]::OrdinalIgnoreCase)
        if ($substOnSystemDrive) {
            throw "CANDOR_TEST_ROOT '$testRoot' is on $rootDrive, a subst of $substTarget on the system drive; the test sandbox resolves it and refuses it. Use a second disk, a partition or a mounted VHDX."
        } # End of IF subst on system drive.
    } # End of IF subst drive.

    # A VHDX test drive is not attached again after a restart: the drive, then the folder, must exist now.
    $reattachHint = ("If it is a VHDX, attach it again in an administrator terminal (Mount-DiskImage -ImagePath " +
        "<your .vhdx>); see docs\getting-started.md, `"A test drive on a PC with only C:`".")
    $driveMissing = -not (Test-Path -LiteralPath "$rootDrive\")
    if ($driveMissing) {
        throw "CANDOR_TEST_ROOT '$testRoot' is on $rootDrive, which does not exist on this PC. $reattachHint"
    } # End of IF drive missing.

    $folderMissing = -not (Test-Path -LiteralPath $testRoot -PathType Container)
    if ($folderMissing) {
        throw ("CANDOR_TEST_ROOT folder '$testRoot' does not exist. Create it (New-Item -ItemType Directory -Path " +
            "'$testRoot'), or check that the right drive is attached. $reattachHint")
    } # End of IF folder missing.

    Write-Host "    CANDOR_TEST_ROOT = $testRoot"
} # End of function Assert-TestRoot.

function Assert-CargoTargetDir {
    # The committed .cargo\config.toml pins target-dir to a folder on D: (the maintainer's PC). On a PC without that
    # drive and without CARGO_TARGET_DIR every cargo command fails, so the prerequisites script checks it first, in
    # check mode (it installs and changes nothing), and prints the override when it is not usable.
    param([string]$PrerequisitesScript)

    $scriptMissing = -not (Test-Path -LiteralPath $PrerequisitesScript -PathType Leaf)
    if ($scriptMissing) {
        throw "Cannot find $PrerequisitesScript. Keep it beside this script in the repo's scripts\ folder."
    } # End of IF script missing.

    & $PrerequisitesScript -Only 'target-dir'
    $targetDirUnusable = ($LASTEXITCODE -ne 0)
    if ($targetDirUnusable) {
        throw ("The cargo target folder is not usable on this PC (see the fix above). Set CARGO_TARGET_DIR to a " +
            "folder on an existing drive, for example `$env:CARGO_TARGET_DIR = 'E:\cargo-target\candor', or change " +
            "the one target-dir line in .cargo\config.toml.")
    } # End of IF target dir unusable.
} # End of function Assert-CargoTargetDir.

function Assert-ToolVersions {
    # The tools whose versions shape the release bytes or its gates must match the pins (ci\tools.toml,
    # rust-toolchain.toml, .nvmrc). The prerequisites script checks them in check mode (it installs and changes
    # nothing) and prints each mismatch with its fix. -AllowToolMismatch turns the stop into a warning.
    param(
        [string]$PrerequisitesScript,
        [bool]$AllowMismatch
    )

    $toolIds = @('rust-toolchain', 'rust-host', 'node', 'npm', 'cargo-nextest', 'cargo-deny', 'cargo-about', 'cargo-cyclonedx')
    & $PrerequisitesScript -Only $toolIds
    $toolsMismatch = ($LASTEXITCODE -ne 0)
    if ($toolsMismatch -and $AllowMismatch) {
        Write-Warning ("Tool versions differ from the pins (see above); continuing because of -AllowToolMismatch. " +
            "This release is not built with the pinned tools; toolchain.txt in the output folder records what was used.")
    }
    elseif ($toolsMismatch) {
        throw ("Tool versions differ from the pins (see the lines above and their fixes). Install the pinned versions " +
            "(scripts\Install-Prerequisites.ps1 -Install installs the ones that need no administrator rights), or pass " +
            "-AllowToolMismatch on a PC that knowingly builds with other versions.")
    } # End of IF tools mismatch.
} # End of function Assert-ToolVersions.

function Assert-SignTool {
    # Returns the absolute path of -SignTool, or throws when that file does not exist.
    param([string]$Path)

    $fullPath = Resolve-FullPath -Path $Path
    $signToolMissing = -not (Test-Path -LiteralPath $fullPath -PathType Leaf)
    if ($signToolMissing) {
        throw ("-SignTool '$fullPath' does not exist. Give the full path of signtool.exe; list the installed ones " +
            "with: Get-ChildItem `"`${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe`"")
    } # End of IF sign tool missing.

    Write-Host "    signtool = $fullPath"
    $fullPath
} # End of function Assert-SignTool.

function Save-FileSnapshot {
    # Reads the exact bytes of each file so a failed release can put them back. A missing file is recorded
    # as $null and deleted again on restore.
    param([string[]]$Paths)

    $snapshot = [ordered]@{}
    foreach ($path in $Paths) {
        $fileExists = Test-Path -LiteralPath $path -PathType Leaf
        if ($fileExists) {
            $snapshot[$path] = [System.IO.File]::ReadAllBytes($path)
        }
        else {
            $snapshot[$path] = $null
        } # End of IF/ELSE file exists.
    } # End of FOREACH path.

    $snapshot
} # End of function Save-FileSnapshot.

function Restore-FileSnapshot {
    param([System.Collections.Specialized.OrderedDictionary]$Snapshot)

    foreach ($path in $Snapshot.Keys) {
        $originalBytes = $Snapshot[$path]
        $wasMissing = ($null -eq $originalBytes)
        if ($wasMissing) {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        }
        else {
            [System.IO.File]::WriteAllBytes($path, $originalBytes)
        } # End of IF/ELSE was missing.
    } # End of FOREACH snapshot file.
} # End of function Restore-FileSnapshot.

function Set-WorkspaceVersion {
    param(
        [string]$ManifestPath,
        [string]$Version
    )

    $manifestText = [System.IO.File]::ReadAllText($ManifestPath)
    $versionBlockPattern = '(?ms)(^\[workspace\.package\][^\[]*?^\s*version\s*=\s*")([^"]*)(")'
    $versionMatches = [regex]::Matches($manifestText, $versionBlockPattern)

    $wrongMatchCount = ($versionMatches.Count -ne 1)
    if ($wrongMatchCount) {
        throw "Expected exactly one [workspace.package] version line in Cargo.toml, found $($versionMatches.Count)."
    } # End of IF wrong match count.

    $currentVersion = $versionMatches[0].Groups[2].Value
    $versionUnchanged = ($currentVersion -eq $Version)
    if ($versionUnchanged) {
        Write-Host "    Cargo.toml: already $Version."
    }
    else {
        $replacer = {
            param($match)
            $match.Groups[1].Value + $Version + $match.Groups[3].Value
        } # End of scriptblock replacer.
        $updatedText = [regex]::Replace($manifestText, $versionBlockPattern, $replacer)
        Write-Utf8NoBom -Path $ManifestPath -Text $updatedText
        Write-Host "    Cargo.toml: $currentVersion -> $Version"
    } # End of IF/ELSE version changed.
} # End of function Set-WorkspaceVersion.

function Update-WorkspaceLock {
    # Rewrites only the workspace members' entries in Cargo.lock; every dependency keeps its locked version.
    Invoke-Checked -What 'cargo update --workspace --offline' -Command { cargo update --workspace --offline }
    Write-Host "    Cargo.lock: workspace entries refreshed."
} # End of function Update-WorkspaceLock.

function Set-FrontendVersion {
    param(
        [string]$FrontendDir,
        [string]$Version
    )

    $packageJsonPath = Join-Path $FrontendDir 'package.json'
    $package = [System.IO.File]::ReadAllText($packageJsonPath) | ConvertFrom-Json
    $currentVersion = [string]$package.version
    $versionUnchanged = ($currentVersion -eq $Version)
    if ($versionUnchanged) {
        Write-Host "    package.json: already $Version."
    }
    else {
        # --ignore-scripts: no version lifecycle script runs; --no-git-tag-version: no commit and no tag.
        Invoke-Checked -What 'npm version' -Command {
            npm version $Version --no-git-tag-version --ignore-scripts --prefix $FrontendDir | Out-Host
        } # End of scriptblock npm version.
        Write-Host "    package.json and package-lock.json: $currentVersion -> $Version"
    } # End of IF/ELSE version changed.
} # End of function Set-FrontendVersion.

function Add-ChangelogHeading {
    # Adds '## [<Version>] - <date>' right under '## [Unreleased]', so the unreleased entries become the
    # release's entries and a new, empty [Unreleased] section stays on top (Keep a Changelog).
    param(
        [string]$ChangelogPath,
        [string]$Version
    )

    $changelogText = [System.IO.File]::ReadAllText($ChangelogPath)
    $escapedVersion = [regex]::Escape($Version)
    $hasVersionHeading = ($changelogText -match "(?m)^##\s+\[$escapedVersion\]")
    if ($hasVersionHeading) {
        Write-Host "    CHANGELOG.md: already has a [$Version] heading."
    }
    else {
        $usesCrLf = $changelogText.Contains("`r`n")
        $newline = "`n"
        if ($usesCrLf) {
            $newline = "`r`n"
        } # End of IF uses CRLF.

        $releaseDate = (Get-Date).ToString('yyyy-MM-dd')
        $versionHeading = "## [$Version] - $releaseDate"
        $unreleasedMatch = [regex]::Match($changelogText, '(?m)^## \[Unreleased\][ \t]*(?=\r?$)')
        $firstSectionMatch = [regex]::Match($changelogText, '(?m)^## \[')

        if ($unreleasedMatch.Success) {
            $insertAt = $unreleasedMatch.Index + $unreleasedMatch.Length
            $insertText = $newline + $newline + $versionHeading
        }
        elseif ($firstSectionMatch.Success) {
            $insertAt = $firstSectionMatch.Index
            $insertText = $versionHeading + $newline + $newline
        }
        else {
            $insertAt = $changelogText.Length
            $insertText = $newline + $versionHeading + $newline
        } # End of IF/ELSEIF/ELSE heading position.

        $updatedText = $changelogText.Insert($insertAt, $insertText)
        Write-Utf8NoBom -Path $ChangelogPath -Text $updatedText
        Write-Host "    CHANGELOG.md: added '$versionHeading'."
    } # End of IF/ELSE has version heading.
} # End of function Add-ChangelogHeading.

function Invoke-StrictGates {
    # CI=true turns every gate `cargo xtask ci` would skip locally (no nextest, no cargo-deny, no npm, no
    # CANDOR_TEST_ROOT) into a failure; the caller's CI value is restored afterwards.
    Invoke-WithEnvironment -Variables @{ CI = 'true' } -Command {
        Invoke-Checked -What 'cargo xtask ci (CI=true)' -Command { cargo xtask ci }
    } # End of scriptblock strict gates.
} # End of function Invoke-StrictGates.

function Invoke-ReleaseBuild {
    param(
        [string]$OutDir,
        [string]$SignCommand,
        [string]$SignTool
    )

    $signingVariables = @{
        CANDOR_SIGN_COMMAND = $null
        CANDOR_SIGNTOOL = $null
    }
    $hasSignCommand = -not [string]::IsNullOrWhiteSpace($SignCommand)
    if ($hasSignCommand) {
        $signingVariables['CANDOR_SIGN_COMMAND'] = $SignCommand
    } # End of IF has sign command.
    $hasSignTool = -not [string]::IsNullOrWhiteSpace($SignTool)
    if ($hasSignTool) {
        $signingVariables['CANDOR_SIGNTOOL'] = $SignTool
        # xtask and Tauri start the sign command as written: with signtool's folder first on PATH a bare `signtool`
        # in -SignCommand works too. Invoke-WithEnvironment restores PATH afterwards.
        $signToolFolder = Split-Path -Parent $SignTool
        $signingVariables['PATH'] = "$signToolFolder;$env:PATH"
    } # End of IF has sign tool.

    $inheritedSignCommand = -not [string]::IsNullOrWhiteSpace($env:CANDOR_SIGN_COMMAND)
    $signingEnabled = ($hasSignCommand -or $inheritedSignCommand)
    if ($signingEnabled) {
        Write-Step "Building the release (signed): cargo xtask release --out $OutDir"
    }
    else {
        Write-Step "Building the release (UNSIGNED - the default): cargo xtask release --out $OutDir"
        Write-Warning "No signing command given; the build is unsigned. SmartScreen and Smart App Control treat unsigned builds as unknown."
    } # End of IF/ELSE signing.

    Invoke-WithEnvironment -Variables $signingVariables -Command {
        Invoke-Checked -What 'cargo xtask release' -Command { cargo xtask release --out $OutDir }
    } # End of scriptblock release build.
} # End of function Invoke-ReleaseBuild.

function Write-ReleaseReport {
    param(
        [string]$OutDir,
        [string]$Version,
        [bool]$ToolMismatchAllowed
    )

    $resolvedOut = (Resolve-Path -LiteralPath $OutDir).Path
    Write-Step "Release built in $resolvedOut"

    $artifacts = Get-ChildItem -LiteralPath $resolvedOut -Recurse -File | Sort-Object FullName
    foreach ($artifact in $artifacts) {
        $relativePath = $artifact.FullName.Substring($resolvedOut.Length).TrimStart('\')
        Write-Host ("    {0}  ({1:N0} bytes)" -f $relativePath, $artifact.Length)
    } # End of FOREACH artifact.

    if ($ToolMismatchAllowed) {
        Write-Host ""
        Write-Warning ("Built with -AllowToolMismatch: one or more tools differed from the pins in ci\tools.toml, " +
            "rust-toolchain.toml or .nvmrc. $(Join-Path $resolvedOut 'toolchain.txt') records the versions used; " +
            "do not publish this build as the reference release.")
    } # End of IF tool mismatch allowed.

    Write-Host ""
    Write-Host "Next (manual by design - this script never commits, tags or publishes):" -ForegroundColor Yellow
    Write-Host "  1. Commit the version files: Cargo.toml, Cargo.lock, crates\candor-gui\frontend\package.json,"
    Write-Host "     crates\candor-gui\frontend\package-lock.json and CHANGELOG.md."
    Write-Host "  2. Tag that commit candor-v$Version; build the published release from the tag (the CI release"
    Write-Host "     job runs on refs/tags), so the artifacts match a committed tree."
    Write-Host "  3. Check the folder: scripts\Test-Release.ps1 -ReleaseDir $resolvedOut (read-only here), and"
    Write-Host "     with -OnThrowawayVm on a disposable VM as a standard user (silent install and uninstall)."
    Write-Host "  4. On that VM also: no network request at GUI start-up (outbound firewall rule)."
    Write-Host "  5. Publish together: the installer, the portable zip, the licenses\ folder (LICENSE-MIT,"
    Write-Host "     LICENSE-APACHE and the THIRD-PARTY-LICENSES-* reports), the sbom\ folder and"
    Write-Host "     SHA256SUMS.txt (docs\RELEASE.md)."
    Write-Host ""
    Write-Host "Done." -ForegroundColor Green
} # End of function Write-ReleaseReport.

# --- Locate the repository ----------------------------------------------------

$candorRoot = Split-Path -Parent $PSScriptRoot
$workspaceManifest = Join-Path $candorRoot 'Cargo.toml'
$workspaceLock = Join-Path $candorRoot 'Cargo.lock'
$changelogPath = Join-Path $candorRoot 'CHANGELOG.md'
$frontendDir = Join-Path $candorRoot 'crates\candor-gui\frontend'
$versionFiles = @(
    $workspaceManifest,
    $workspaceLock,
    (Join-Path $frontendDir 'package.json'),
    (Join-Path $frontendDir 'package-lock.json'),
    $changelogPath
)

$manifestMissing = -not (Test-Path -LiteralPath $workspaceManifest)
if ($manifestMissing) {
    throw "Cannot find Cargo.toml at $workspaceManifest. Keep this script in the repo's scripts\ folder."
} # End of IF manifest missing.

$manifestText = [System.IO.File]::ReadAllText($workspaceManifest)
$notAWorkspace = ($manifestText -notmatch '(?m)^\[workspace\]')
if ($notAWorkspace) {
    throw "$workspaceManifest is not the workspace root manifest ([workspace] not found)."
} # End of IF not a workspace.

# --- Validate inputs before anything changes ----------------------------------

Write-Step "Checking the inputs"

$versionPattern = '^\d+\.\d+\.\d+$'
$versionIsInvalid = ($Version -notmatch $versionPattern)
if ($versionIsInvalid) {
    throw "Version '$Version' is not x.y.z (for example 1.2.3). Pre-release and build-metadata versions are refused until a pre-release build is verified."
} # End of IF version invalid.

$cargoMissing = ($null -eq (Get-Command cargo -ErrorAction SilentlyContinue))
if ($cargoMissing) {
    throw "cargo was not found on PATH. Install the Rust toolchain (see rust-toolchain.toml)."
} # End of IF cargo missing.

$npmMissing = ($null -eq (Get-Command npm -ErrorAction SilentlyContinue))
if ($npmMissing) {
    throw "npm was not found on PATH. Install Node.js (see docs\RELEASE.md)."
} # End of IF npm missing.

$prerequisitesScript = Join-Path $PSScriptRoot 'Install-Prerequisites.ps1'
Assert-CargoTargetDir -PrerequisitesScript $prerequisitesScript
Assert-ToolVersions -PrerequisitesScript $prerequisitesScript -AllowMismatch $AllowToolMismatch.IsPresent

$signToolGiven = -not [string]::IsNullOrWhiteSpace($SignTool)
if ($signToolGiven) {
    $SignTool = Assert-SignTool -Path $SignTool
} # End of IF sign tool given.

$outDirNotGiven = [string]::IsNullOrWhiteSpace($OutDir)
if ($outDirNotGiven) {
    $OutDir = Get-DefaultOutDir -CandorRoot $candorRoot -Version $Version
}
else {
    $OutDir = Resolve-FullPath -Path $OutDir
} # End of IF/ELSE OutDir not given.
Assert-EmptyOutDir -Path $OutDir
Write-Host "    Output folder = $OutDir"

if ($SkipCi) {
    Write-Warning "Skipping 'cargo xtask ci' (-SkipCi). The gates and the CANDOR_TEST_ROOT check will not run."
}
else {
    Assert-TestRoot
} # End of IF/ELSE skip ci.

Push-Location -LiteralPath $candorRoot
$releaseSucceeded = $false
# -AllowToolMismatch: npm must not refuse a Node.js outside package.json "engines" (npm version, npm ci).
$previousEngineStrict = [Environment]::GetEnvironmentVariable('npm_config_engine_strict', 'Process')
if ($AllowToolMismatch) {
    [Environment]::SetEnvironmentVariable('npm_config_engine_strict', 'false', 'Process')
} # End of IF allow tool mismatch.
try {
    # --- Warn on a dirty tree -------------------------------------------------

    try {
        $gitStatus = & git status --porcelain -- .
        $treeIsDirty = -not [string]::IsNullOrWhiteSpace(($gitStatus | Out-String))
        if ($treeIsDirty) {
            Write-Warning "The working tree has uncommitted changes. A published release should be built from a clean, tagged commit."
        } # End of IF tree is dirty.
    }
    catch {
        # git is unavailable or this is not a repository; the clean-tree check is skipped.
        Write-Verbose "Skipped the clean-tree check: $_"
    } # End of TRY/CATCH git status.

    # Fetch the locked dependencies first, so the offline Cargo.lock refresh below finds every crate in the
    # local cache on a fresh PC; --locked fails when Cargo.lock is out of date with Cargo.toml.
    Write-Step "Fetching the locked dependencies: cargo fetch --locked"
    Invoke-Checked -What 'cargo fetch --locked' -Command { cargo fetch --locked }

    $snapshot = Save-FileSnapshot -Paths $versionFiles

    # --- Step 1: set the version ----------------------------------------------

    Write-Step "Setting the version to $Version"
    Set-WorkspaceVersion -ManifestPath $workspaceManifest -Version $Version
    Update-WorkspaceLock
    Set-FrontendVersion -FrontendDir $frontendDir -Version $Version
    Add-ChangelogHeading -ChangelogPath $changelogPath -Version $Version

    # --- Step 2: gates --------------------------------------------------------

    if (-not $SkipCi) {
        Write-Step "Running the gates strictly: cargo xtask ci (CI=true)"
        Invoke-StrictGates
    } # End of IF gates run.

    # --- Step 3: build and package --------------------------------------------

    Invoke-ReleaseBuild -OutDir $OutDir -SignCommand $SignCommand -SignTool $SignTool
    $releaseSucceeded = $true
}
finally {
    $hasSnapshot = (Test-Path -LiteralPath Variable:\snapshot)
    $mustRestore = ((-not $releaseSucceeded) -and $hasSnapshot)
    if ($mustRestore) {
        Write-Host ""
        Write-Host "Restoring the version files to their state before this run:" -ForegroundColor Yellow
        Restore-FileSnapshot -Snapshot $snapshot
        foreach ($path in $snapshot.Keys) {
            Write-Host "    $path"
        } # End of FOREACH restored file.
        Write-Host "    Any partly written output stays in $OutDir; delete it before the next run."
    } # End of IF must restore.
    if ($AllowToolMismatch) {
        # A $null previous value removes the variable again.
        [Environment]::SetEnvironmentVariable('npm_config_engine_strict', $previousEngineStrict, 'Process')
    } # End of IF allow tool mismatch.
    Pop-Location
} # End of TRY/FINALLY release run.

# --- Report -------------------------------------------------------------------

Write-ReleaseReport -OutDir $OutDir -Version $Version -ToolMismatchAllowed $AllowToolMismatch.IsPresent
