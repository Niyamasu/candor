#Requires -Version 5.1
<#
.SYNOPSIS
    Checks a built Candor release folder; installs it only on a throwaway VM.

.DESCRIPTION
    Verifies the output of scripts\Release.ps1 (or `cargo xtask release --out <dir>`).

    The license files, as `cargo xtask release` writes them to a licenses\ folder in the release
    folder, the portable zip and the install folder: LICENSE-MIT, LICENSE-APACHE,
    THIRD-PARTY-LICENSES-candor-cli.html, THIRD-PARTY-LICENSES-candor-gui.html,
    THIRD-PARTY-LICENSES-candor-elevated.html and THIRD-PARTY-LICENSES-frontend.txt.

    Read-only checks (the default; nothing is installed, run or changed outside the work folder):
      - the folder holds the installer, the portable zip, toolchain.txt, licenses\ with the six
        license files, the sbom\ folder and SHA256SUMS.txt;
      - every SHA256SUMS.txt line matches its file (Get-FileHash), and every published file
        (installer, zip, toolchain.txt, licenses/<file>, sbom/<file>) is listed;
      - the portable zip holds one top folder with candor.exe, candor-gui.exe,
        candor-elevated.exe, a non-empty portable.marker and licenses\ with the six license
        files, and nothing else;
      - for each executable of the zip (extracted into the work folder): the seven VERSIONINFO
        strings plus LegalCopyright, ProductName Candor, the version, OriginalFilename, the
        manifest requestedExecutionLevel (asInvoker; candor-elevated.exe requireAdministrator)
        and the Authenticode signature (signtool verify /pa when signed and signtool is found);
      - the installer's VERSIONINFO and signature, and its file list (the three executables and
        licenses\ with the six license files) when 7-Zip is installed.

    With -OnThrowawayVm, and only then, it also:
      - installs the NSIS installer silently for the current user (/S), refusing to run
        elevated or when Candor is already installed;
      - checks the uninstall entry (per-user, DisplayVersion) and the install folder: the three
        executables, uninstall.exe and licenses\ with the six license files;
      - runs the VERSIONINFO, manifest and signature checks on the installed executables and
        `candor.exe --version`;
      - uninstalls silently (uninstall.exe /S) and checks that the files and the entry are gone.

    The script never elevates, never changes system settings and never adds firewall rules:
    the "no network request at GUI start-up" check stays a manual VM step.

    The exit code is 0 when no check failed and 1 otherwise. A WARN or SKIP does not fail.

.PARAMETER ReleaseDir
    The release folder to check, for example D:\release\candor-0.1.0 (an example path).

.PARAMETER Version
    The expected version (x.y.z). Defaults to the version in the portable zip's name.

.PARAMETER WorkDir
    Where the portable zip is extracted (a new candor-test-release-<id> folder, deleted at the
    end). Defaults to the release folder's parent (the release folder itself when it is a drive
    root), so the extracted executables stay on the release's drive.

.PARAMETER OnThrowawayVm
    Install and uninstall the release. Only on a disposable VM or sandbox, as a standard user.

.PARAMETER RequireSigned
    Fail, instead of noting it, when an executable or the installer is unsigned.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Release.ps1 -ReleaseDir D:\release\candor-0.1.0

    Read-only checks of a release folder on the build PC.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Release.ps1 -ReleaseDir C:\candor-0.1.0 -OnThrowawayVm

    On a throwaway VM, signed in as a standard user, with the release folder copied in.

.NOTES
    Windows PowerShell 5.1+. Needs no Rust or Node.js tools. 7-Zip (7z.exe on PATH or in
    Program Files) is optional: it lists the installer's files without installing.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$ReleaseDir,

    [string]$Version,

    [string]$WorkDir,

    [switch]$OnThrowawayVm,

    [switch]$RequireSigned
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Any terminating error aborts the checks with a clear, non-zero exit.
trap {
    Write-Host ""
    Write-Error "Release check aborted: $_"
    exit 1
} # End of trap.

# --- Constants ----------------------------------------------------------------

$productName = 'Candor'
$cliExe = 'candor.exe'
$guiExe = 'candor-gui.exe'
$elevatedExe = 'candor-elevated.exe'
$executables = @($cliExe, $guiExe, $elevatedExe)
$licensesFolder = 'licenses'
$shippedPackages = @('candor-cli', 'candor-gui', 'candor-elevated')
# The licenses\ folder as `cargo xtask release` writes it (xtask/src/release.rs license_file_names): Candor's own
# licenses, one cargo-about report per shipped package, then the frontend's npm report.
$licenseFiles = @('LICENSE-MIT', 'LICENSE-APACHE') +
@($shippedPackages | ForEach-Object { "THIRD-PARTY-LICENSES-$_.html" }) +
@('THIRD-PARTY-LICENSES-frontend.txt')
# The same files relative to a release, zip or install folder: '/' as SHA256SUMS.txt and zip entries write them,
# '\' as paths on disk.
$licenseEntries = @($licenseFiles | ForEach-Object { "$licensesFolder/$_" })
$licensePaths = @($licenseFiles | ForEach-Object { "$licensesFolder\$_" })
$portableMarker = 'portable.marker'
$sumsFile = 'SHA256SUMS.txt'
# The record of the tools that built the release (xtask/src/release.rs TOOLCHAIN_FILE); published and listed in
# SHA256SUMS.txt.
$toolchainFile = 'toolchain.txt'
$uninstallKeyPath = "Software\Microsoft\Windows\CurrentVersion\Uninstall\$productName"
$versionInfoFields = @(
    'CompanyName',
    'FileDescription',
    'FileVersion',
    'InternalName',
    'OriginalFilename',
    'ProductName',
    'ProductVersion',
    'LegalCopyright'
)

# --- Results ------------------------------------------------------------------

$script:Results = New-Object System.Collections.Generic.List[object]

function Add-Result {
    param(
        [string]$Check,
        [ValidateSet('PASS', 'FAIL', 'WARN', 'SKIP', 'INFO')]
        [string]$Status,
        [string]$Detail
    )

    $result = [pscustomobject]@{
        Status = $Status
        Check = $Check
        Detail = $Detail
    }
    $script:Results.Add($result)

    $color = 'Gray'
    switch ($Status) {
        'PASS' { $color = 'Green' }
        'FAIL' { $color = 'Red' }
        'WARN' { $color = 'Yellow' }
        default { $color = 'Gray' }
    } # End of SWITCH status color.
    Write-Host ("  [{0}] {1}: {2}" -f $Status, $Check, $Detail) -ForegroundColor $color
} # End of function Add-Result.

function Add-PassOrFail {
    param(
        [string]$Check,
        [bool]$Passed,
        [string]$PassDetail,
        [string]$FailDetail
    )

    if ($Passed) {
        Add-Result -Check $Check -Status 'PASS' -Detail $PassDetail
    }
    else {
        Add-Result -Check $Check -Status 'FAIL' -Detail $FailDetail
    } # End of IF/ELSE passed.
} # End of function Add-PassOrFail.

function Write-Section {
    param([string]$Title)

    Write-Host ""
    Write-Host "==> $Title" -ForegroundColor Cyan
} # End of function Write-Section.

# --- Release folder -----------------------------------------------------------

function Get-ReleaseVersion {
    # The version comes from -Version, else from the portable zip's name (Candor-<version>-portable.zip).
    param(
        [string]$Folder,
        [string]$GivenVersion
    )

    $versionGiven = -not [string]::IsNullOrWhiteSpace($GivenVersion)
    if ($versionGiven) {
        $releaseVersion = $GivenVersion
    }
    else {
        $zipNames = @(Get-ChildItem -LiteralPath $Folder -File -Filter "$productName-*-portable.zip" |
            ForEach-Object { $_.Name })
        $hasOneZip = ($zipNames.Count -eq 1)
        if (-not $hasOneZip) {
            throw "Expected one $productName-<version>-portable.zip in $Folder, found $($zipNames.Count). Pass -Version."
        } # End of IF not one zip.
        $null = $zipNames[0] -match "^$productName-(.+)-portable\.zip$"
        $releaseVersion = $Matches[1]
    } # End of IF/ELSE version given.

    $isPlainVersion = ($releaseVersion -match '^\d+\.\d+\.\d+$')
    if (-not $isPlainVersion) {
        throw "Version '$releaseVersion' is not x.y.z."
    } # End of IF not a plain version.

    $releaseVersion
} # End of function Get-ReleaseVersion.

function Test-ReleaseLayout {
    param(
        [string]$Folder,
        [string]$InstallerName,
        [string]$ZipName
    )

    $expectedFiles = @($InstallerName, $ZipName, $toolchainFile, $sumsFile) + $licensePaths
    foreach ($name in $expectedFiles) {
        $filePath = Join-Path $Folder $name
        $fileExists = Test-Path -LiteralPath $filePath -PathType Leaf
        Add-PassOrFail -Check "release file $name" -Passed $fileExists -PassDetail 'present' -FailDetail "missing in $Folder"
    } # End of FOREACH expected file.

    $sbomFolder = Join-Path $Folder 'sbom'
    $sbomFiles = @(Get-ChildItem -LiteralPath $sbomFolder -File -Filter '*.cdx.json' -ErrorAction SilentlyContinue)
    $hasSboms = ($sbomFiles.Count -gt 0)
    Add-PassOrFail -Check 'release folder sbom\' -Passed $hasSboms -PassDetail "$($sbomFiles.Count) CycloneDX files" -FailDetail 'no *.cdx.json files'
} # End of function Test-ReleaseLayout.

function Test-Sha256Sums {
    # Every line must be '<64 hex>  <relative path>', match its file, and the published files must all be listed.
    param(
        [string]$Folder,
        [string[]]$MustBeListed
    )

    $sumsPath = Join-Path $Folder $sumsFile
    $sumsMissing = -not (Test-Path -LiteralPath $sumsPath -PathType Leaf)
    if ($sumsMissing) {
        Add-Result -Check $sumsFile -Status 'FAIL' -Detail 'missing; nothing to verify'
        return
    } # End of IF sums missing.

    $listedNames = New-Object System.Collections.Generic.List[string]
    $lines = @(Get-Content -LiteralPath $sumsPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    foreach ($line in $lines) {
        $isWellFormed = ($line -match '^([0-9A-Fa-f]{64})  (.+)$')
        if (-not $isWellFormed) {
            Add-Result -Check $sumsFile -Status 'FAIL' -Detail "malformed line '$line'"
            continue
        } # End of IF not well formed.

        $expectedHash = $Matches[1]
        $relativeName = $Matches[2].Trim()
        $listedNames.Add($relativeName)
        $filePath = Join-Path $Folder ($relativeName -replace '/', '\')
        $fileExists = Test-Path -LiteralPath $filePath -PathType Leaf
        if (-not $fileExists) {
            Add-Result -Check "sha256 $relativeName" -Status 'FAIL' -Detail 'listed but missing'
            continue
        } # End of IF file missing.

        $actualHash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash
        $hashMatches = ($actualHash -ieq $expectedHash)
        Add-PassOrFail -Check "sha256 $relativeName" -Passed $hashMatches -PassDetail 'matches' -FailDetail "expected $expectedHash, got $actualHash"
    } # End of FOREACH sums line.

    foreach ($name in $MustBeListed) {
        $isListed = $listedNames.Contains($name)
        Add-PassOrFail -Check "$sumsFile lists $name" -Passed $isListed -PassDetail 'listed' -FailDetail 'not listed'
    } # End of FOREACH must be listed.
} # End of function Test-Sha256Sums.

function Get-PublishedNames {
    # The files a release publishes, relative to the folder with '/' separators (as SHA256SUMS.txt writes them).
    param(
        [string]$Folder,
        [string]$InstallerName,
        [string]$ZipName
    )

    $names = New-Object System.Collections.Generic.List[string]
    $names.Add($InstallerName)
    $names.Add($ZipName)
    $names.Add($toolchainFile)
    foreach ($licenseEntry in $licenseEntries) {
        $names.Add($licenseEntry)
    } # End of FOREACH license entry.

    $sbomFolder = Join-Path $Folder 'sbom'
    $sbomFiles = @(Get-ChildItem -LiteralPath $sbomFolder -File -Filter '*.cdx.json' -ErrorAction SilentlyContinue)
    foreach ($sbomFile in $sbomFiles) {
        $names.Add("sbom/$($sbomFile.Name)")
    } # End of FOREACH sbom file.

    $names.ToArray()
} # End of function Get-PublishedNames.

# --- Portable zip -------------------------------------------------------------

function Get-ZipFileEntries {
    # Returns the zip's file entries (directories left out) with '/' separators.
    param([string]$ZipPath)

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $entries = @($archive.Entries |
            ForEach-Object { $_.FullName -replace '\\', '/' } |
            Where-Object { -not $_.EndsWith('/') })
    }
    finally {
        $archive.Dispose()
    } # End of TRY/FINALLY archive.

    $entries
} # End of function Get-ZipFileEntries.

function Test-PortableZip {
    param(
        [string]$ZipPath,
        [string]$TopFolder
    )

    $entries = @(Get-ZipFileEntries -ZipPath $ZipPath)
    $prefix = "$TopFolder/"
    $outsideTop = @($entries | Where-Object { -not $_.StartsWith($prefix, [StringComparison]::Ordinal) })
    $allUnderTop = ($outsideTop.Count -eq 0)
    Add-PassOrFail -Check 'zip top folder' -Passed $allUnderTop -PassDetail "every entry under $TopFolder/" -FailDetail ("entries outside {0}/: {1}" -f $TopFolder, ($outsideTop -join ', '))

    $relativeEntries = @($entries |
        Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) } |
        ForEach-Object { $_.Substring($prefix.Length) })

    $requiredEntries = @($executables) + @($portableMarker) + $licenseEntries
    foreach ($required in $requiredEntries) {
        $isPresent = ($relativeEntries -contains $required)
        Add-PassOrFail -Check "zip has $required" -Passed $isPresent -PassDetail 'present' -FailDetail 'missing'
    } # End of FOREACH required entry.

    $extraEntries = @($relativeEntries | Where-Object { $requiredEntries -notcontains $_ })
    $hasExtras = ($extraEntries.Count -gt 0)
    if ($hasExtras) {
        Add-Result -Check 'zip extra entries' -Status 'WARN' -Detail ($extraEntries -join ', ')
    }
    else {
        Add-Result -Check 'zip extra entries' -Status 'PASS' -Detail 'none'
    } # End of IF/ELSE extra entries.
} # End of function Test-PortableZip.

function Expand-PortableZip {
    param(
        [string]$ZipPath,
        [string]$Destination
    )

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $null = New-Item -ItemType Directory -Path $Destination -Force
    # ExtractToDirectory refuses entries that would land outside the destination.
    [System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $Destination)
} # End of function Expand-PortableZip.

function Test-PortableMarker {
    param([string]$PortableFolder)

    $markerPath = Join-Path $PortableFolder $portableMarker
    $markerExists = Test-Path -LiteralPath $markerPath -PathType Leaf
    $markerHasText = $markerExists -and ((Get-Item -LiteralPath $markerPath).Length -gt 0)
    Add-PassOrFail -Check "zip $portableMarker" -Passed $markerHasText -PassDetail 'present beside the executables, not empty' -FailDetail 'missing or empty'
} # End of function Test-PortableMarker.

# --- Executables --------------------------------------------------------------

function Get-ManifestLevels {
    # The RT_MANIFEST resource is stored as the manifest's UTF-8 text inside the image, so a byte search finds
    # every requestedExecutionLevel. Latin-1 maps each byte to one character, which keeps the search exact.
    param([string]$ExePath)

    $bytes = [System.IO.File]::ReadAllBytes($ExePath)
    $imageText = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)
    $levelPattern = '<requestedExecutionLevel\b[^>]*?\blevel\s*=\s*["'']([A-Za-z]+)["'']'
    $levels = @([regex]::Matches($imageText, $levelPattern) |
        ForEach-Object { $_.Groups[1].Value } |
        Sort-Object -Unique)

    $levels
} # End of function Get-ManifestLevels.

function Test-ManifestLevel {
    param(
        [string]$Label,
        [string]$ExePath
    )

    $exeName = Split-Path -Leaf $ExePath
    $expectedLevel = 'asInvoker'
    $isElevatedHelper = ($exeName -ieq $elevatedExe)
    if ($isElevatedHelper) {
        $expectedLevel = 'requireAdministrator'
    } # End of IF elevated helper.

    $levels = @(Get-ManifestLevels -ExePath $ExePath)
    $hasNoLevel = ($levels.Count -eq 0)
    $hasOnlyExpected = (($levels.Count -eq 1) -and ($levels[0] -ceq $expectedLevel))
    $check = "$Label $exeName manifest level"
    if ($hasOnlyExpected) {
        Add-Result -Check $check -Status 'PASS' -Detail $expectedLevel
    }
    elseif ($hasNoLevel -and -not $isElevatedHelper) {
        Add-Result -Check $check -Status 'WARN' -Detail "no requestedExecutionLevel (Windows runs it as the invoker; expected an explicit $expectedLevel)"
    }
    else {
        Add-Result -Check $check -Status 'FAIL' -Detail ("expected {0}, found '{1}'" -f $expectedLevel, ($levels -join ', '))
    } # End of IF/ELSEIF/ELSE manifest level.
} # End of function Test-ManifestLevel.

function Test-VersionInfo {
    param(
        [string]$Label,
        [string]$ExePath,
        [string]$ExpectedVersion
    )

    $exeName = Split-Path -Leaf $ExePath
    $versionInfo = (Get-Item -LiteralPath $ExePath).VersionInfo
    $missingFields = @($versionInfoFields | Where-Object { [string]::IsNullOrWhiteSpace($versionInfo.$_) })
    $hasAllFields = ($missingFields.Count -eq 0)
    Add-PassOrFail -Check "$Label $exeName VERSIONINFO strings" -Passed $hasAllFields -PassDetail 'all eight present' -FailDetail ("missing: {0}" -f ($missingFields -join ', '))

    $acceptedVersions = @($ExpectedVersion, "$ExpectedVersion.0")
    $fileVersionMatches = ($acceptedVersions -contains [string]$versionInfo.FileVersion)
    $productVersionMatches = ($acceptedVersions -contains [string]$versionInfo.ProductVersion)
    $versionsMatch = ($fileVersionMatches -and $productVersionMatches)
    Add-PassOrFail -Check "$Label $exeName version" -Passed $versionsMatch -PassDetail $ExpectedVersion -FailDetail ("FileVersion '{0}', ProductVersion '{1}', expected {2}" -f $versionInfo.FileVersion, $versionInfo.ProductVersion, $ExpectedVersion)

    $productNameMatches = ($versionInfo.ProductName -ceq $productName)
    $originalNameMatches = ($versionInfo.OriginalFilename -ieq $exeName)
    $namesMatch = ($productNameMatches -and $originalNameMatches)
    Add-PassOrFail -Check "$Label $exeName names" -Passed $namesMatch -PassDetail "ProductName $productName, OriginalFilename $exeName" -FailDetail ("ProductName '{0}', OriginalFilename '{1}'" -f $versionInfo.ProductName, $versionInfo.OriginalFilename)
} # End of function Test-VersionInfo.

function Find-SignTool {
    $signTool = $null
    $onPath = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($null -ne $onPath) {
        $signTool = $onPath.Source
    } # End of IF signtool on PATH.

    $configured = $env:CANDOR_SIGNTOOL
    $hasConfigured = (-not [string]::IsNullOrWhiteSpace($configured)) -and (Test-Path -LiteralPath $configured -PathType Leaf)
    if ($hasConfigured) {
        $signTool = $configured
    } # End of IF configured signtool.

    $signTool
} # End of function Find-SignTool.

function Test-Signature {
    param(
        [string]$Label,
        [string]$FilePath
    )

    $fileName = Split-Path -Leaf $FilePath
    $check = "$Label $fileName signature"
    $signature = Get-AuthenticodeSignature -LiteralPath $FilePath
    $status = [string]$signature.Status
    $isUnsigned = ($status -eq 'NotSigned')
    $isValid = ($status -eq 'Valid')

    if ($isUnsigned -and $RequireSigned) {
        Add-Result -Check $check -Status 'FAIL' -Detail 'unsigned (-RequireSigned)'
    }
    elseif ($isUnsigned) {
        Add-Result -Check $check -Status 'INFO' -Detail 'unsigned (releases are unsigned by default)'
    }
    elseif ($isValid) {
        $signTool = Find-SignTool
        $hasSignTool = ($null -ne $signTool)
        if ($hasSignTool) {
            # Windows PowerShell 5.1 turns redirected native stderr into errors; judge by the exit code alone.
            $ErrorActionPreference = 'Continue'
            $null = & $signTool verify /pa /all $FilePath 2>&1
            $verifyPassed = ($LASTEXITCODE -eq 0)
            Add-PassOrFail -Check $check -Passed $verifyPassed -PassDetail ("valid; signtool verify /pa passed ({0})" -f $signature.SignerCertificate.Subject) -FailDetail "signtool verify /pa failed (exit code $LASTEXITCODE)"
        }
        else {
            Add-Result -Check $check -Status 'PASS' -Detail ("valid ({0}); signtool not found, verify /pa skipped" -f $signature.SignerCertificate.Subject)
        } # End of IF/ELSE has signtool.
    }
    else {
        Add-Result -Check $check -Status 'FAIL' -Detail "signature status $status"
    } # End of IF/ELSEIF/ELSE signature status.
} # End of function Test-Signature.

function Test-Executable {
    param(
        [string]$Label,
        [string]$ExePath,
        [string]$ExpectedVersion
    )

    Test-VersionInfo -Label $Label -ExePath $ExePath -ExpectedVersion $ExpectedVersion
    Test-ManifestLevel -Label $Label -ExePath $ExePath
    Test-Signature -Label $Label -FilePath $ExePath
} # End of function Test-Executable.

# --- Installer ----------------------------------------------------------------

function Test-InstallerMetadata {
    param(
        [string]$InstallerPath,
        [string]$ExpectedVersion
    )

    $versionInfo = (Get-Item -LiteralPath $InstallerPath).VersionInfo
    $productNameMatches = ($versionInfo.ProductName -ceq $productName)
    $versionMatches = (@($ExpectedVersion, "$ExpectedVersion.0") -contains [string]$versionInfo.ProductVersion)
    $metadataMatches = ($productNameMatches -and $versionMatches)
    Add-PassOrFail -Check 'installer VERSIONINFO' -Passed $metadataMatches -PassDetail "ProductName $productName, ProductVersion $ExpectedVersion" -FailDetail ("ProductName '{0}', ProductVersion '{1}'" -f $versionInfo.ProductName, $versionInfo.ProductVersion)
    Test-Signature -Label 'installer' -FilePath $InstallerPath
} # End of function Test-InstallerMetadata.

function Find-SevenZip {
    $sevenZip = $null
    $onPath = Get-Command 7z.exe -ErrorAction SilentlyContinue
    if ($null -ne $onPath) {
        $sevenZip = $onPath.Source
    } # End of IF 7z on PATH.

    $programFilesCopy = Join-Path $env:ProgramFiles '7-Zip\7z.exe'
    $hasProgramFilesCopy = ($null -eq $sevenZip) -and (Test-Path -LiteralPath $programFilesCopy -PathType Leaf)
    if ($hasProgramFilesCopy) {
        $sevenZip = $programFilesCopy
    } # End of IF 7z in Program Files.

    $sevenZip
} # End of function Find-SevenZip.

function Test-InstallerFileList {
    # 7-Zip reads the NSIS installer's file list without running it; without 7-Zip only -OnThrowawayVm checks it.
    param([string]$InstallerPath)

    $sevenZip = Find-SevenZip
    $noSevenZip = ($null -eq $sevenZip)
    if ($noSevenZip) {
        Add-Result -Check 'installer file list' -Status 'SKIP' -Detail '7-Zip not found; install 7-Zip or run with -OnThrowawayVm on a VM'
        return
    } # End of IF no 7-Zip.

    # Windows PowerShell 5.1 turns redirected native stderr into errors; judge by the exit code alone.
    $ErrorActionPreference = 'Continue'
    $listing = @(& $sevenZip l -ba -slt $InstallerPath 2>$null)
    $listFailed = ($LASTEXITCODE -ne 0)
    if ($listFailed) {
        Add-Result -Check 'installer file list' -Status 'FAIL' -Detail "7-Zip could not list the installer (exit code $LASTEXITCODE)"
        return
    } # End of IF list failed.

    # 7-Zip prefixes each packed path with the NSIS output folder ($INSTDIR); compare the trailing segments only.
    $packedPaths = @($listing |
        Where-Object { $_ -like 'Path = *' } |
        ForEach-Object { $_.Substring(7) -replace '\\', '/' })
    $packedNames = @($packedPaths | ForEach-Object { ($_ -split '/')[-1] })
    foreach ($required in $executables) {
        $isPacked = ($packedNames -contains $required)
        Add-PassOrFail -Check "installer packs $required" -Passed $isPacked -PassDetail 'present' -FailDetail 'missing from the installer'
    } # End of FOREACH required executable.

    foreach ($licenseEntry in $licenseEntries) {
        $suffix = "/$licenseEntry"
        $matchingPaths = @($packedPaths | Where-Object {
                ($_ -eq $licenseEntry) -or $_.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)
            })
        $isPacked = ($matchingPaths.Count -gt 0)
        Add-PassOrFail -Check "installer packs $licenseEntry" -Passed $isPacked -PassDetail 'present' -FailDetail 'missing from the installer (it installs licenses\ beside the executables)'
    } # End of FOREACH license entry.
} # End of function Test-InstallerFileList.

# --- Throwaway VM: install and uninstall --------------------------------------

function Test-IsElevated {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal $identity
    $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
} # End of function Test-IsElevated.

function Get-UninstallEntry {
    # Returns the uninstall entry from HKCU (per-user install) or HKLM, or $null.
    param([string]$Hive)

    $entryPath = "{0}:\{1}" -f $Hive, $uninstallKeyPath
    $entry = Get-ItemProperty -LiteralPath $entryPath -ErrorAction SilentlyContinue
    $entry
} # End of function Get-UninstallEntry.

function Assert-CleanVm {
    $isElevated = Test-IsElevated
    if ($isElevated) {
        throw "-OnThrowawayVm runs as a standard user only (the installer must not need an admin prompt). Start PowerShell without 'Run as administrator'."
    } # End of IF elevated.

    $existingUserEntry = Get-UninstallEntry -Hive 'HKCU'
    $existingMachineEntry = Get-UninstallEntry -Hive 'HKLM'
    $alreadyInstalled = ($null -ne $existingUserEntry) -or ($null -ne $existingMachineEntry)
    if ($alreadyInstalled) {
        throw "$productName is already installed on this machine. -OnThrowawayVm needs a clean VM; it never removes an existing install."
    } # End of IF already installed.
} # End of function Assert-CleanVm.

function Get-InstallFolder {
    param([object]$Entry)

    $installFolder = Join-Path $env:LOCALAPPDATA $productName
    $hasLocation = ($null -ne $Entry) -and ($Entry.PSObject.Properties.Name -contains 'InstallLocation')
    if ($hasLocation) {
        $installFolder = ([string]$Entry.InstallLocation).Trim('"')
    } # End of IF has location.

    $installFolder
} # End of function Get-InstallFolder.

function Invoke-SilentInstall {
    param(
        [string]$InstallerPath,
        [string]$ExpectedVersion
    )

    $process = Start-Process -FilePath $InstallerPath -ArgumentList '/S' -Wait -PassThru
    $installSucceeded = ($process.ExitCode -eq 0)
    Add-PassOrFail -Check 'silent install (/S, current user)' -Passed $installSucceeded -PassDetail 'exit code 0' -FailDetail "exit code $($process.ExitCode)"

    $userEntry = Get-UninstallEntry -Hive 'HKCU'
    $machineEntry = Get-UninstallEntry -Hive 'HKLM'
    $isPerUser = ($null -ne $userEntry) -and ($null -eq $machineEntry)
    Add-PassOrFail -Check 'uninstall entry per user' -Passed $isPerUser -PassDetail "HKCU\$uninstallKeyPath" -FailDetail 'no HKCU entry, or an HKLM entry exists'

    $hasDisplayVersion = ($null -ne $userEntry) -and ($userEntry.PSObject.Properties.Name -contains 'DisplayVersion')
    $displayVersion = ''
    if ($hasDisplayVersion) {
        $displayVersion = [string]$userEntry.DisplayVersion
    } # End of IF has display version.
    $displayVersionMatches = ($displayVersion -eq $ExpectedVersion)
    Add-PassOrFail -Check 'uninstall entry DisplayVersion' -Passed $displayVersionMatches -PassDetail $ExpectedVersion -FailDetail "'$displayVersion'"

    $installFolder = Get-InstallFolder -Entry $userEntry
    $installFolder
} # End of function Invoke-SilentInstall.

function Test-InstalledFiles {
    param(
        [string]$InstallFolder,
        [string]$ExpectedVersion
    )

    $requiredFiles = @($executables) + @('uninstall.exe') + $licensePaths
    foreach ($name in $requiredFiles) {
        $filePath = Join-Path $InstallFolder $name
        $fileExists = Test-Path -LiteralPath $filePath -PathType Leaf
        Add-PassOrFail -Check "installed $name" -Passed $fileExists -PassDetail $InstallFolder -FailDetail "missing in $InstallFolder"
    } # End of FOREACH required file.

    foreach ($name in $executables) {
        $exePath = Join-Path $InstallFolder $name
        $exeExists = Test-Path -LiteralPath $exePath -PathType Leaf
        if ($exeExists) {
            Test-Executable -Label 'installed' -ExePath $exePath -ExpectedVersion $ExpectedVersion
        } # End of IF exe exists.
    } # End of FOREACH installed executable.
} # End of function Test-InstalledFiles.

function Test-CliRuns {
    param(
        [string]$InstallFolder,
        [string]$ExpectedVersion
    )

    $cliPath = Join-Path $InstallFolder $cliExe
    $cliMissing = -not (Test-Path -LiteralPath $cliPath -PathType Leaf)
    if ($cliMissing) {
        Add-Result -Check 'installed candor.exe --version' -Status 'SKIP' -Detail 'candor.exe is not installed'
        return
    } # End of IF cli missing.

    # Windows PowerShell 5.1 turns redirected native stderr into errors; judge by the exit code alone.
    $ErrorActionPreference = 'Continue'
    $output = (& $cliPath --version 2>&1 | Out-String).Trim()
    $exitedCleanly = ($LASTEXITCODE -eq 0)
    $namesVersion = $output.Contains($ExpectedVersion)
    $runPassed = ($exitedCleanly -and $namesVersion)
    Add-PassOrFail -Check 'installed candor.exe --version' -Passed $runPassed -PassDetail "'$output'" -FailDetail "exit code $LASTEXITCODE, output '$output'"
} # End of function Test-CliRuns.

function Invoke-SilentUninstall {
    # The NSIS uninstaller copies itself to TEMP and returns at once, so the result is polled for up to two minutes.
    param([string]$InstallFolder)

    $uninstallerPath = Join-Path $InstallFolder 'uninstall.exe'
    $uninstallerMissing = -not (Test-Path -LiteralPath $uninstallerPath -PathType Leaf)
    if ($uninstallerMissing) {
        Add-Result -Check 'silent uninstall (/S)' -Status 'FAIL' -Detail "no uninstall.exe in $InstallFolder; remove the VM"
        return
    } # End of IF uninstaller missing.

    $null = Start-Process -FilePath $uninstallerPath -ArgumentList '/S' -Wait -PassThru
    $deadline = (Get-Date).AddMinutes(2)
    do {
        Start-Sleep -Seconds 2
        $entryGone = ($null -eq (Get-UninstallEntry -Hive 'HKCU'))
        $remainingExes = @($executables | Where-Object { Test-Path -LiteralPath (Join-Path $InstallFolder $_) })
        $filesGone = ($remainingExes.Count -eq 0)
        $isRemoved = ($entryGone -and $filesGone)
        $timedOut = ((Get-Date) -gt $deadline)
    } while (-not ($isRemoved -or $timedOut)) # End of DO/WHILE uninstall poll.

    Add-PassOrFail -Check 'silent uninstall (/S)' -Passed $isRemoved -PassDetail 'entry and executables removed' -FailDetail ("after 2 minutes: entry removed {0}, executables left: {1}" -f $entryGone, ($remainingExes -join ', '))
} # End of function Invoke-SilentUninstall.

# --- Main ---------------------------------------------------------------------

$releaseFolderMissing = -not (Test-Path -LiteralPath $ReleaseDir -PathType Container)
if ($releaseFolderMissing) {
    throw "Release folder $ReleaseDir does not exist."
} # End of IF release folder missing.
$releaseFolder = (Resolve-Path -LiteralPath $ReleaseDir).ProviderPath

if ($OnThrowawayVm) {
    Assert-CleanVm
} # End of IF on throwaway VM.

$releaseVersion = Get-ReleaseVersion -Folder $releaseFolder -GivenVersion $Version
$installerName = "{0}_{1}_x64-setup.exe" -f $productName, $releaseVersion
$topFolder = "$productName-$releaseVersion-portable"
$zipName = "$topFolder.zip"
$installerPath = Join-Path $releaseFolder $installerName
$zipPath = Join-Path $releaseFolder $zipName

# The zip is extracted beside the release folder by default, so the check writes only to the release's drive.
$workBaseGiven = -not [string]::IsNullOrWhiteSpace($WorkDir)
$workBase = [System.IO.Path]::GetDirectoryName($releaseFolder)
$releaseAtDriveRoot = [string]::IsNullOrEmpty($workBase)
if ($releaseAtDriveRoot) {
    $workBase = $releaseFolder
} # End of IF release at drive root.
if ($workBaseGiven) {
    $workBase = $WorkDir
} # End of IF work base given.
$workFolder = Join-Path $workBase ("candor-test-release-{0}" -f [guid]::NewGuid().ToString('N').Substring(0, 8))

Write-Host "Checking $releaseFolder (version $releaseVersion)"
$modeText = 'read-only checks'
if ($OnThrowawayVm) {
    $modeText = 'read-only checks, then install and uninstall (-OnThrowawayVm)'
} # End of IF mode text.
Write-Host "Mode: $modeText"

try {
    Write-Section 'Release folder'
    Test-ReleaseLayout -Folder $releaseFolder -InstallerName $installerName -ZipName $zipName

    Write-Section $sumsFile
    $publishedNames = Get-PublishedNames -Folder $releaseFolder -InstallerName $installerName -ZipName $zipName
    Test-Sha256Sums -Folder $releaseFolder -MustBeListed $publishedNames

    $zipExists = Test-Path -LiteralPath $zipPath -PathType Leaf
    if ($zipExists) {
        Write-Section 'Portable zip'
        Test-PortableZip -ZipPath $zipPath -TopFolder $topFolder
        Expand-PortableZip -ZipPath $zipPath -Destination $workFolder
        $portableFolder = Join-Path $workFolder $topFolder
        Test-PortableMarker -PortableFolder $portableFolder
        foreach ($name in $executables) {
            $exePath = Join-Path $portableFolder $name
            $exeExists = Test-Path -LiteralPath $exePath -PathType Leaf
            if ($exeExists) {
                Test-Executable -Label 'zip' -ExePath $exePath -ExpectedVersion $releaseVersion
            } # End of IF exe exists.
        } # End of FOREACH zip executable.
    } # End of IF zip exists.

    $installerExists = Test-Path -LiteralPath $installerPath -PathType Leaf
    if ($installerExists) {
        Write-Section 'Installer'
        Test-InstallerMetadata -InstallerPath $installerPath -ExpectedVersion $releaseVersion
        Test-InstallerFileList -InstallerPath $installerPath
    } # End of IF installer exists.

    $canInstall = ($OnThrowawayVm -and $installerExists)
    if ($canInstall) {
        Write-Section 'Install and uninstall (throwaway VM)'
        $installFolder = Invoke-SilentInstall -InstallerPath $installerPath -ExpectedVersion $releaseVersion
        Test-InstalledFiles -InstallFolder $installFolder -ExpectedVersion $releaseVersion
        Test-CliRuns -InstallFolder $installFolder -ExpectedVersion $releaseVersion
        Invoke-SilentUninstall -InstallFolder $installFolder
    }
    else {
        Add-Result -Check 'install and uninstall' -Status 'SKIP' -Detail 'read-only mode (pass -OnThrowawayVm on a disposable VM)'
    } # End of IF/ELSE can install.
}
finally {
    $workFolderExists = Test-Path -LiteralPath $workFolder
    if ($workFolderExists) {
        Remove-Item -LiteralPath $workFolder -Recurse -Force
    } # End of IF work folder exists.
} # End of TRY/FINALLY checks.

# --- Summary ------------------------------------------------------------------

$failed = @($script:Results | Where-Object { $_.Status -eq 'FAIL' })
$warned = @($script:Results | Where-Object { $_.Status -eq 'WARN' })
$passed = @($script:Results | Where-Object { $_.Status -eq 'PASS' })
$skipped = @($script:Results | Where-Object { $_.Status -eq 'SKIP' })

Write-Host ""
Write-Host ("Summary: {0} passed, {1} failed, {2} warnings, {3} skipped" -f $passed.Count, $failed.Count, $warned.Count, $skipped.Count)
$hasFailures = ($failed.Count -gt 0)
if ($hasFailures) {
    Write-Host "Failed checks:" -ForegroundColor Red
    foreach ($failure in $failed) {
        Write-Host ("  - {0}: {1}" -f $failure.Check, $failure.Detail) -ForegroundColor Red
    } # End of FOREACH failure.
    exit 1
} # End of IF has failures.

Write-Host "No check failed." -ForegroundColor Green
exit 0
