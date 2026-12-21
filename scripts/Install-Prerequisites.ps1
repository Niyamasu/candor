#Requires -Version 5.1
<#
.SYNOPSIS
    Checks, and with -Install installs, the tools needed to build and release Candor.

.DESCRIPTION
    Reads the pinned versions from ci\tools.toml (the Rust channel, components and targets
    from rust-toolchain.toml, the Node.js version from .nvmrc through ci\tools.toml) and prints
    one line per prerequisite:

      OK             present at the pinned version
      MISSING        not installed, or not set
      WRONG VERSION  installed at a version other than the pin
      WRONG SETTING  present, but configured in a way the build cannot use

    Every line that is not OK is followed by the command that fixes it. Optional items are
    marked "(optional)" and never change the exit code.

    Default mode only checks: nothing is installed, downloaded or changed.

    With -Install the script installs what is missing or at the wrong version, but only what
    installs without administrator rights:
      - rustup (winget, per user, with no default toolchain and the MSVC host; an installed
        rustup older than 1.28.0 is updated with `rustup self update`) and the pinned
        toolchain (`rustup toolchain install`);
      - the cargo tools (`cargo install --locked <tool> --version <version>`).
    It never elevates. What needs administrator rights (Visual Studio Build Tools and the
    Windows SDK, Node.js, the WebView2 runtime, Docker Desktop) and every persistent setting
    (CANDOR_TEST_ROOT, CARGO_TARGET_DIR, the rustup default host) is only printed, for you to
    run. Each install asks for confirmation unless -Yes is given; -WhatIf shows what would run.

.PARAMETER Install
    Install the missing or wrong-version items that need no administrator rights.

.PARAMETER Yes
    With -Install: do not ask before each install (for CI).

.PARAMETER Only
    Check only these prerequisites, by id: rustup, rust-toolchain, rust-host, msvc,
    windows-sdk, signtool, node, npm, the cargo tool names in ci\tools.toml [cargo-tools]
    (cargo-nextest, cargo-deny, cargo-about, cargo-cyclonedx), webview2, docker, nsis,
    test-root, target-dir. CI uses it to install only the cargo tools a job needs.

.EXAMPLE
    .\scripts\Install-Prerequisites.ps1
    Checks this PC and prints the pass/fail table (changes nothing).

.EXAMPLE
    .\scripts\Install-Prerequisites.ps1 -Install
    Installs rustup, the pinned toolchain and the cargo tools that are missing, asking first.

.EXAMPLE
    .\scripts\Install-Prerequisites.ps1 -Only cargo-nextest,cargo-deny -Install -Yes
    What a CI job runs: installs exactly the pinned versions of two cargo tools.

.NOTES
    Windows PowerShell 5.1+ or PowerShell 7. Run it from anywhere; it locates the Candor folder
    from its own location. Exit code 0 when every required item is OK, 1 otherwise.

    Network downloads, all made only by -Install or by the commands it prints: rustup and the
    pinned toolchain (static.rust-lang.org), the cargo tools and their crates (crates.io),
    Visual Studio Build Tools, Node.js, WebView2 and Docker Desktop (winget). The build itself
    later downloads the crates in Cargo.lock (crates.io), the npm packages in package-lock.json
    (registry.npmjs.org) and NSIS with the nsis_tauri_utils plug-in (github.com, fetched by the
    Tauri CLI into %LOCALAPPDATA%\tauri on the first installer build).
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Install,

    [switch]$Yes,

    [string[]]$Only
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --- Locate the Candor folder ------------------------------------------------

$repoRoot = Split-Path -Parent $PSScriptRoot
$toolsFile = Join-Path $repoRoot 'ci\tools.toml'
$toolchainFile = Join-Path $repoRoot 'rust-toolchain.toml'
$cargoConfigFile = Join-Path $repoRoot '.cargo\config.toml'
$scriptCmdlet = $PSCmdlet
# The oldest rustup whose bare `rustup toolchain install` installs what rust-toolchain.toml names.
$rustupMinimumVersion = '1.28.0'

# --- Helpers ------------------------------------------------------------------

function Read-ToolsFile {
    # Parses the TOML subset ci\tools.toml uses: [section] headers, key = "string" pairs and
    # full-line # comments. Anything else is refused, so the file cannot drift into syntax that
    # the other readers (the CI fuzz job, xtask fuzz) would not understand.
    param([string]$Path)

    $sections = [ordered]@{}
    $section = $null
    $lineNumber = 0
    foreach ($rawLine in (Get-Content -LiteralPath $Path)) {
        $lineNumber += 1
        $line = $rawLine.Trim()
        $isBlankOrComment = (($line.Length -eq 0) -or $line.StartsWith('#'))
        $headerMatch = [regex]::Match($line, '^\[([A-Za-z0-9_-]+)\]$')
        $pairMatch = [regex]::Match($line, '^([A-Za-z0-9_-]+)\s*=\s*"([^"\\]*)"$')
        $hasNoSection = ($null -eq $section)

        if ($isBlankOrComment) {
            continue
        }
        elseif ($headerMatch.Success) {
            $section = [ordered]@{}
            $sections[$headerMatch.Groups[1].Value] = $section
        }
        elseif ($pairMatch.Success -and -not $hasNoSection) {
            $section[$pairMatch.Groups[1].Value] = $pairMatch.Groups[2].Value
        }
        else {
            throw "${Path}:${lineNumber}: unsupported line (only [section], key = ""value"" and # comments): $rawLine"
        } # End of IF line kind.
    } # End of FOREACH line.

    $sections
} # End of function Read-ToolsFile.

function Get-Pin {
    # One value from the parsed tools file; a missing one is a broken tools file.
    param(
        [System.Collections.IDictionary]$Tools,
        [string]$Section,
        [string]$Key
    )

    $sectionMissing = -not $Tools.Contains($Section)
    if ($sectionMissing) {
        throw "ci\tools.toml has no [$Section] section."
    } # End of IF section missing.

    $keyMissing = -not $Tools[$Section].Contains($Key)
    if ($keyMissing) {
        throw "ci\tools.toml [$Section] has no $Key."
    } # End of IF key missing.

    $Tools[$Section][$Key]
} # End of function Get-Pin.

function Invoke-NativeQuiet {
    # Runs a native program for its standard output only. Returns the exit code and the output
    # lines; a program that cannot start gives exit code -1. Never throws on stderr output.
    param(
        [string]$Program,
        [string[]]$Arguments = @()
    )

    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $lines = @()
    $exitCode = -1
    try {
        $lines = @(& $Program @Arguments 2>$null | ForEach-Object { "$_" })
        $exitCode = $LASTEXITCODE
    }
    catch {
        $lines = @()
        $exitCode = -1
    }
    finally {
        $ErrorActionPreference = $previousPreference
    } # End of TRY/CATCH/FINALLY native command.

    [pscustomobject]@{
        ExitCode = $exitCode
        Lines    = $lines
    }
} # End of function Invoke-NativeQuiet.

function Test-CommandExists {
    param([string]$Name)

    $null -ne (Get-Command $Name -ErrorAction SilentlyContinue)
} # End of function Test-CommandExists.

function ConvertTo-Version {
    # The first a.b.c[.d] number in a text as [version], or $null.
    param([string]$Text)

    $versionMatch = [regex]::Match("$Text", '\d+\.\d+\.\d+(\.\d+)?')
    $parsed = $null
    $isParsed = ($versionMatch.Success -and [version]::TryParse($versionMatch.Value, [ref]$parsed))
    if ($isParsed) {
        $parsed
    }
    else {
        $null
    } # End of IF is parsed.
} # End of function ConvertTo-Version.

function Format-Command {
    param(
        [string]$Program,
        [string[]]$Arguments
    )

    $quoted = @($Arguments | ForEach-Object {
            $needsQuotes = ($_ -match '\s')
            if ($needsQuotes) { """$_""" } else { $_ } # End of IF needs quotes.
        })
    (@($Program) + $quoted) -join ' '
} # End of function Format-Command.

function New-Result {
    # One prerequisite line. InstallProgram is set only for what -Install may run (no
    # administrator rights needed); Fix is the text printed when the item is not OK.
    param(
        [string]$Id,
        [string]$Name,
        [string]$Status,
        [string]$Detail,
        [string]$Fix = '',
        [bool]$Optional = $false,
        [string]$InstallProgram = '',
        [string[]]$InstallArguments = @()
    )

    $isInstallable = ($InstallProgram.Length -gt 0)
    $fixText = $Fix
    if ($isInstallable) {
        $fixText = Format-Command -Program $InstallProgram -Arguments $InstallArguments
    } # End of IF is installable.

    [pscustomobject]@{
        Id               = $Id
        Name             = $Name
        Status           = $Status
        Detail           = $Detail
        Fix              = $fixText
        Optional         = $Optional
        InstallProgram   = $InstallProgram
        InstallArguments = $InstallArguments
    }
} # End of function New-Result.

function Get-VersionStatus {
    # OK when the found version equals the pin (or, with -AllowNewer, is at least the pin).
    param(
        [object]$Found,
        [string]$Pinned,
        [switch]$AllowNewer
    )

    $pinnedVersion = [version]$Pinned
    $isMissing = ($null -eq $Found)
    $isExact = ((-not $isMissing) -and ($Found -eq $pinnedVersion))
    $isNewerAllowed = ((-not $isMissing) -and $AllowNewer -and ($Found -gt $pinnedVersion))

    if ($isMissing) {
        'MISSING'
    }
    elseif ($isExact -or $isNewerAllowed) {
        'OK'
    }
    else {
        'WRONG VERSION'
    } # End of IF version status.
} # End of function Get-VersionStatus.

# --- Checks -------------------------------------------------------------------

function Test-Rustup {
    # rustup itself: present and at least $rustupMinimumVersion, because the toolchain step runs a bare
    # `rustup toolchain install`, which reads rust-toolchain.toml only from rustup 1.28.0 on.
    param([System.Collections.IDictionary]$Tools)

    $wingetId = Get-Pin $Tools 'rust' 'rustup-winget-id'
    $hostTriple = Get-Pin $Tools 'rust' 'host'
    # A per-user install with no toolchain: `rustup toolchain install` then installs the pinned one.
    $rustupInitArguments = "-y --default-toolchain none --default-host $hostTriple"
    $hasRustup = Test-CommandExists 'rustup'
    if ($hasRustup) {
        $output = Invoke-NativeQuiet 'rustup' @('--version')
        $version = ConvertTo-Version ($output.Lines -join ' ')
        $isUnreadable = ($null -eq $version)
        $status = Get-VersionStatus -Found $version -Pinned $rustupMinimumVersion -AllowNewer
        $isTooOld = ($status -ne 'OK')
        if ($isUnreadable) {
            New-Result -Id 'rustup' -Name 'rustup' -Status 'WRONG VERSION' `
                -Detail "could not read 'rustup --version'; needs $rustupMinimumVersion or later" `
                -InstallProgram 'rustup' -InstallArguments @('self', 'update')
        }
        elseif ($isTooOld) {
            New-Result -Id 'rustup' -Name 'rustup' -Status 'WRONG VERSION' `
                -Detail "found rustup $version, needs $rustupMinimumVersion or later (a bare 'rustup toolchain install' reads rust-toolchain.toml from 1.28.0 on)" `
                -InstallProgram 'rustup' -InstallArguments @('self', 'update')
        }
        else {
            New-Result -Id 'rustup' -Name 'rustup' -Status 'OK' -Detail "rustup $version"
        } # End of IF rustup version state.
    }
    else {
        New-Result -Id 'rustup' -Name 'rustup' -Status 'MISSING' `
            -Detail 'rustup is not on the PATH (open a new terminal after installing it)' `
            -InstallProgram 'winget' `
            -InstallArguments @('install', '--id', $wingetId, '--exact', '--scope', 'user', '--override', $rustupInitArguments)
    } # End of IF has rustup.
} # End of function Test-Rustup.

function Read-ToolchainPin {
    # The channel and components from rust-toolchain.toml.
    $text = Get-Content -Raw -LiteralPath $toolchainFile
    $channelMatch = [regex]::Match($text, '(?m)^\s*channel\s*=\s*"([^"]+)"')
    $componentsMatch = [regex]::Match($text, '(?m)^\s*components\s*=\s*\[([^\]]*)\]')
    $channelMissing = -not $channelMatch.Success
    if ($channelMissing) {
        throw "rust-toolchain.toml has no channel line."
    } # End of IF channel missing.

    $components = @()
    if ($componentsMatch.Success) {
        $components = @([regex]::Matches($componentsMatch.Groups[1].Value, '"([^"]+)"') |
                ForEach-Object { $_.Groups[1].Value })
    } # End of IF components listed.

    [pscustomobject]@{
        Channel    = $channelMatch.Groups[1].Value
        Components = $components
    }
} # End of function Read-ToolchainPin.

function Test-RustToolchain {
    param([System.Collections.IDictionary]$Tools)

    $pin = Read-ToolchainPin
    $hostTriple = Get-Pin $Tools 'rust' 'host'
    $toolchainName = "$($pin.Channel)-$hostTriple"
    $hasRustup = Test-CommandExists 'rustup'
    $installArguments = @('toolchain', 'install')
    $listed = @()
    if ($hasRustup) {
        $listed = @((Invoke-NativeQuiet 'rustup' @('toolchain', 'list')).Lines |
                Where-Object { $_ -like "$toolchainName*" })
    } # End of IF has rustup.

    $isInstalled = ($listed.Count -gt 0)
    if (-not $hasRustup) {
        New-Result -Id 'rust-toolchain' -Name 'Rust toolchain' -Status 'MISSING' `
            -Detail "needs rustup first; then $toolchainName from rust-toolchain.toml" `
            -InstallProgram 'rustup' -InstallArguments $installArguments
    }
    elseif (-not $isInstalled) {
        New-Result -Id 'rust-toolchain' -Name 'Rust toolchain' -Status 'MISSING' `
            -Detail "$toolchainName (rust-toolchain.toml) is not installed" `
            -InstallProgram 'rustup' -InstallArguments $installArguments
    }
    else {
        $installedComponents = @((Invoke-NativeQuiet 'rustup' @('component', 'list', '--installed', '--toolchain', $toolchainName)).Lines)
        $missingComponents = @($pin.Components | Where-Object {
                $baseName = $_ -replace '-preview$', ''
                $matching = @($installedComponents | Where-Object { $_ -like "$baseName-*" })
                $matching.Count -eq 0
            })
        $hasAllComponents = ($missingComponents.Count -eq 0)
        if ($hasAllComponents) {
            New-Result -Id 'rust-toolchain' -Name 'Rust toolchain' -Status 'OK' `
                -Detail "$toolchainName with $($pin.Components -join ', ')"
        }
        else {
            New-Result -Id 'rust-toolchain' -Name 'Rust toolchain' -Status 'MISSING' `
                -Detail "$toolchainName lacks components: $($missingComponents -join ', ')" `
                -InstallProgram 'rustup' -InstallArguments $installArguments
        } # End of IF has all components.
    } # End of IF toolchain state.
} # End of function Test-RustToolchain.

function Test-RustHost {
    param([System.Collections.IDictionary]$Tools)

    $hostTriple = Get-Pin $Tools 'rust' 'host'
    $fix = "rustup set default-host $hostTriple; then rustup toolchain install (in the Candor folder)"
    $hasRustup = Test-CommandExists 'rustup'
    $defaultHost = ''
    if ($hasRustup) {
        $hostLine = @((Invoke-NativeQuiet 'rustup' @('show')).Lines | Where-Object { $_ -match '^Default host:\s*(\S+)' })
        $hasHostLine = ($hostLine.Count -gt 0)
        if ($hasHostLine) {
            $defaultHost = ($hostLine[0] -replace '^Default host:\s*', '').Trim()
        } # End of IF has host line.
    } # End of IF has rustup.

    $isMsvcHost = ($defaultHost -eq $hostTriple)
    if (-not $hasRustup) {
        New-Result -Id 'rust-host' -Name 'Rust default host' -Status 'MISSING' `
            -Detail "needs rustup first; then the host must be $hostTriple" -Fix $fix
    }
    elseif ($isMsvcHost) {
        New-Result -Id 'rust-host' -Name 'Rust default host' -Status 'OK' -Detail $defaultHost
    }
    else {
        New-Result -Id 'rust-host' -Name 'Rust default host' -Status 'WRONG SETTING' `
            -Detail "found '$defaultHost', every build expects $hostTriple" -Fix $fix
    } # End of IF host state.
} # End of function Test-RustHost.

function Get-VisualStudioFix {
    param([System.Collections.IDictionary]$Tools)

    $override = '--wait --passive --add {0} --add {1} --add {2}' -f `
    (Get-Pin $Tools 'msvc' 'workload'), `
    (Get-Pin $Tools 'msvc' 'vc-component'), `
    (Get-Pin $Tools 'msvc' 'windows-sdk-component')
    "winget install --id $(Get-Pin $Tools 'msvc' 'winget-id') --exact --override ""$override""   (needs administrator rights: run it yourself)"
} # End of function Get-VisualStudioFix.

function Test-Msvc {
    param([System.Collections.IDictionary]$Tools)

    $vcComponent = Get-Pin $Tools 'msvc' 'vc-component'
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $hasVswhere = Test-Path -LiteralPath $vswhere
    $names = @()
    if ($hasVswhere) {
        $names = @((Invoke-NativeQuiet $vswhere @('-products', '*', '-requires', $vcComponent, '-property', 'displayName')).Lines |
                Where-Object { $_.Trim().Length -gt 0 })
    } # End of IF has vswhere.

    $hasVcTools = ($names.Count -gt 0)
    if ($hasVcTools) {
        New-Result -Id 'msvc' -Name 'MSVC C++ build tools' -Status 'OK' -Detail "$($names[0]) with $vcComponent"
    }
    else {
        New-Result -Id 'msvc' -Name 'MSVC C++ build tools' -Status 'MISSING' `
            -Detail "no Visual Studio with $vcComponent" -Fix (Get-VisualStudioFix $Tools)
    } # End of IF has VC tools.
} # End of function Test-Msvc.

function Get-WindowsKitsRoot {
    $rootsKey = 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots'
    $root = (Get-ItemProperty -LiteralPath $rootsKey -Name 'KitsRoot10' -ErrorAction SilentlyContinue)
    $hasRegistryRoot = ($null -ne $root)
    if ($hasRegistryRoot) {
        $root.KitsRoot10
    }
    else {
        Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
    } # End of IF has registry root.
} # End of function Get-WindowsKitsRoot.

function Test-WindowsSdk {
    param([System.Collections.IDictionary]$Tools)

    $pinned = Get-Pin $Tools 'msvc' 'windows-sdk-version'
    $libRoot = Join-Path (Get-WindowsKitsRoot) 'Lib'
    $versions = @()
    $hasLibRoot = Test-Path -LiteralPath $libRoot
    if ($hasLibRoot) {
        $versions = @(Get-ChildItem -LiteralPath $libRoot -Directory |
                Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'um\x64\kernel32.lib') } |
                ForEach-Object { ConvertTo-Version $_.Name } |
                Where-Object { $null -ne $_ } |
                Sort-Object)
    } # End of IF has lib root.

    $hasAnySdk = ($versions.Count -gt 0)
    $newest = $null
    if ($hasAnySdk) {
        $newest = $versions[-1]
    } # End of IF has any SDK.

    $status = Get-VersionStatus -Found $newest -Pinned $pinned -AllowNewer
    $hasPinned = (@($versions | Where-Object { $_ -eq [version]$pinned }).Count -gt 0)
    $detail = "found: $($versions -join ', '); pinned $pinned; the linker uses the newest"
    if (-not $hasAnySdk) {
        $detail = "no Windows 10/11 SDK with um\x64\kernel32.lib; pinned $pinned"
    }
    elseif ($hasPinned) {
        $detail = "$pinned present; the linker uses the newest installed ($newest)"
    } # End of IF SDK detail.

    New-Result -Id 'windows-sdk' -Name 'Windows SDK' -Status $status -Detail $detail -Fix (Get-VisualStudioFix $Tools)
} # End of function Test-WindowsSdk.

function Test-Signtool {
    param([System.Collections.IDictionary]$Tools)

    $binRoot = Join-Path (Get-WindowsKitsRoot) 'bin'
    $found = @()
    $hasBinRoot = Test-Path -LiteralPath $binRoot
    if ($hasBinRoot) {
        $found = @(Get-ChildItem -LiteralPath $binRoot -Directory |
                Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'x64\signtool.exe') } |
                Sort-Object { ConvertTo-Version $_.Name } |
                ForEach-Object { $_.Name })
    } # End of IF has bin root.

    $hasSigntool = ($found.Count -gt 0)
    if ($hasSigntool) {
        New-Result -Id 'signtool' -Name 'signtool (signing only)' -Status 'OK' -Optional $true `
            -Detail "Windows Kits\10\bin\$($found[-1])\x64\signtool.exe (set CANDOR_SIGNTOOL to it when signing)"
    }
    else {
        New-Result -Id 'signtool' -Name 'signtool (signing only)' -Status 'MISSING' -Optional $true `
            -Detail 'needed only for signed releases' -Fix (Get-VisualStudioFix $Tools)
    } # End of IF has signtool.
} # End of function Test-Signtool.

function Test-Node {
    param([System.Collections.IDictionary]$Tools)

    $pinned = Get-Pin $Tools 'node' 'version'
    $versionFile = Join-Path $repoRoot (Get-Pin $Tools 'node' 'version-file')
    $fileVersion = (Get-Content -LiteralPath $versionFile -TotalCount 1).Trim()
    $pinsDisagree = ($fileVersion -ne $pinned)
    if ($pinsDisagree) {
        Write-Warning ".nvmrc says $fileVersion but ci\tools.toml [node] says $pinned; make them equal."
    } # End of IF pins disagree.

    $fix = "winget install --id $(Get-Pin $Tools 'node' 'winget-id') --exact --version $pinned   (the MSI asks for administrator rights: run it yourself), or: nvm install $pinned"
    $hasNode = Test-CommandExists 'node'
    $found = $null
    if ($hasNode) {
        $found = ConvertTo-Version ((Invoke-NativeQuiet 'node' @('--version')).Lines -join ' ')
    } # End of IF has node.

    $status = Get-VersionStatus -Found $found -Pinned $pinned -AllowNewer
    $detail = "found $found, pinned $pinned (.nvmrc)"
    if (-not $hasNode) {
        $detail = "node is not on the PATH; pinned $pinned (.nvmrc)"
    } # End of IF no node.

    New-Result -Id 'node' -Name 'Node.js' -Status $status -Detail $detail -Fix $fix
} # End of function Test-Node.

function Test-Npm {
    param([System.Collections.IDictionary]$Tools)

    $minimum = Get-Pin $Tools 'node' 'npm-minimum'
    $hasNpm = Test-CommandExists 'npm.cmd'
    $found = $null
    if ($hasNpm) {
        $found = ConvertTo-Version ((Invoke-NativeQuiet 'npm.cmd' @('--version')).Lines -join ' ')
    } # End of IF has npm.

    $status = Get-VersionStatus -Found $found -Pinned $minimum -AllowNewer
    New-Result -Id 'npm' -Name 'npm' -Status $status -Detail "found $found, at least $minimum (ships with Node.js)" `
        -Fix "reinstall Node.js $(Get-Pin $Tools 'node' 'version'); npm ships with it"
} # End of function Test-Npm.

function Test-CargoTool {
    param(
        [string]$Tool,
        [string]$Pinned
    )

    $subcommand = $Tool -replace '^cargo-', ''
    $hasTool = Test-CommandExists $Tool
    $found = $null
    if ($hasTool) {
        $found = ConvertTo-Version ((Invoke-NativeQuiet $Tool @($subcommand, '--version')).Lines | Select-Object -First 1)
    } # End of IF has tool.

    $status = Get-VersionStatus -Found $found -Pinned $Pinned
    $detail = "found $found, pinned $Pinned"
    if (-not $hasTool) {
        $detail = "not on the PATH; pinned $Pinned"
    } # End of IF no tool.

    New-Result -Id $Tool -Name $Tool -Status $status -Detail $detail `
        -InstallProgram 'cargo' -InstallArguments @('install', '--locked', $Tool, '--version', $Pinned)
} # End of function Test-CargoTool.

function Test-WebView2 {
    param([System.Collections.IDictionary]$Tools)

    $clientId = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
    $keys = @(
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$clientId",
        "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$clientId",
        "HKCU:\Software\Microsoft\EdgeUpdate\Clients\$clientId"
    )
    $versions = @($keys | ForEach-Object {
            $entry = Get-ItemProperty -LiteralPath $_ -Name 'pv' -ErrorAction SilentlyContinue
            $hasEntry = ($null -ne $entry)
            if ($hasEntry) { $entry.pv } # End of IF has entry.
        } | Where-Object { ($_ -as [string]).Length -gt 0 -and $_ -ne '0.0.0.0' })

    $hasRuntime = ($versions.Count -gt 0)
    if ($hasRuntime) {
        New-Result -Id 'webview2' -Name 'WebView2 runtime' -Status 'OK' -Detail "$($versions[0]) (Evergreen)"
    }
    else {
        New-Result -Id 'webview2' -Name 'WebView2 runtime' -Status 'MISSING' `
            -Detail 'needed to run the GUI from source or from the portable zip' `
            -Fix "winget install --id $(Get-Pin $Tools 'webview2' 'winget-id') --exact   (may ask for administrator rights: run it yourself)"
    } # End of IF has runtime.
} # End of function Test-WebView2.

function Test-Docker {
    param([System.Collections.IDictionary]$Tools)

    $image = Get-Pin $Tools 'fuzz' 'image'
    $serverOs = Get-Pin $Tools 'docker' 'server-os'
    $installFix = "winget install --id $(Get-Pin $Tools 'docker' 'winget-id') --exact   (needs administrator rights: run it yourself); use Linux containers (WSL2)"
    $hasDocker = Test-CommandExists 'docker'
    $foundOs = ''
    if ($hasDocker) {
        $foundOs = ((Invoke-NativeQuiet 'docker' @('version', '--format', '{{.Server.Os}}')).Lines -join '').Trim()
    } # End of IF has docker.

    $isRunning = ($foundOs.Length -gt 0)
    $isLinux = ($foundOs -eq $serverOs)
    if (-not $hasDocker) {
        New-Result -Id 'docker' -Name 'Docker (fuzzing only)' -Status 'MISSING' -Optional $true `
            -Detail "cargo xtask fuzz runs $image in Docker" -Fix $installFix
    }
    elseif (-not $isRunning) {
        New-Result -Id 'docker' -Name 'Docker (fuzzing only)' -Status 'WRONG SETTING' -Optional $true `
            -Detail 'the Docker engine is not running' -Fix 'start Docker Desktop (Linux containers)'
    }
    elseif ($isLinux) {
        New-Result -Id 'docker' -Name 'Docker (fuzzing only)' -Status 'OK' -Optional $true `
            -Detail "engine running with $foundOs containers; fuzz image $image"
    }
    else {
        New-Result -Id 'docker' -Name 'Docker (fuzzing only)' -Status 'WRONG SETTING' -Optional $true `
            -Detail "engine runs $foundOs containers; cargo-fuzz needs $serverOs" `
            -Fix 'Docker Desktop tray menu: Switch to Linux containers'
    } # End of IF docker state.
} # End of function Test-Docker.

function Test-Nsis {
    param([System.Collections.IDictionary]$Tools)

    $version = Get-Pin $Tools 'nsis' 'version'
    $fetchedBy = Get-Pin $Tools 'nsis' 'fetched-by'
    $folder = Join-Path $env:LOCALAPPDATA "tauri\NSIS-$version"
    $hasNsis = Test-Path -LiteralPath (Join-Path $folder 'makensis.exe')
    if ($hasNsis) {
        New-Result -Id 'nsis' -Name 'NSIS (installer build)' -Status 'OK' -Optional $true `
            -Detail "NSIS $version already fetched into %LOCALAPPDATA%\tauri"
    }
    else {
        New-Result -Id 'nsis' -Name 'NSIS (installer build)' -Status 'MISSING' -Optional $true `
            -Detail "NSIS $version is downloaded by $fetchedBy on the first installer build" `
            -Fix 'nothing to run: cargo xtask release fetches it (needs github.com)'
    } # End of IF has NSIS.
} # End of function Test-Nsis.

function Test-TestRoot {
    $value = $env:CANDOR_TEST_ROOT
    $userValue = [Environment]::GetEnvironmentVariable('CANDOR_TEST_ROOT', 'User')
    $systemDrive = "$env:SystemDrive\"
    $fix = "`$env:CANDOR_TEST_ROOT = '<drive>:\CandorTestRoot' for this session, or [Environment]::SetEnvironmentVariable('CANDOR_TEST_ROOT', '<drive>:\CandorTestRoot', 'User'); use a drive other than $env:SystemDrive"
    $isUnset = [string]::IsNullOrWhiteSpace($value)
    $hasUserValue = -not [string]::IsNullOrWhiteSpace($userValue)
    $isRooted = ((-not $isUnset) -and [IO.Path]::IsPathRooted($value))
    $root = ''
    if ($isRooted) {
        $root = [IO.Path]::GetPathRoot($value)
    } # End of IF is rooted.

    $isSystemDrive = ($root.TrimEnd('\') -eq $systemDrive.TrimEnd('\'))
    $rootExists = (($root.Length -gt 0) -and (Test-Path -LiteralPath $root))

    if ($isUnset -and $hasUserValue) {
        New-Result -Id 'test-root' -Name 'CANDOR_TEST_ROOT' -Status 'MISSING' `
            -Detail "not set in this session (your user setting is $userValue): open a new terminal" -Fix $fix
    }
    elseif ($isUnset) {
        New-Result -Id 'test-root' -Name 'CANDOR_TEST_ROOT' -Status 'MISSING' `
            -Detail 'not set; the tests write only under it' -Fix $fix
    }
    elseif ((-not $isRooted) -or $isSystemDrive -or (-not $rootExists)) {
        New-Result -Id 'test-root' -Name 'CANDOR_TEST_ROOT' -Status 'WRONG SETTING' `
            -Detail "$value must be an absolute path on an existing drive other than $env:SystemDrive" -Fix $fix
    }
    else {
        New-Result -Id 'test-root' -Name 'CANDOR_TEST_ROOT' -Status 'OK' -Detail "$value (not the system drive)"
    } # End of IF test root state.
} # End of function Test-TestRoot.

function Test-TargetDirPin {
    # The committed .cargo/config.toml pins target-dir to a folder on D: for the maintainer's
    # PC. CARGO_TARGET_DIR overrides it; without D: and without the override, every cargo
    # command fails.
    $override = $env:CARGO_TARGET_DIR
    $hasOverride = -not [string]::IsNullOrWhiteSpace($override)
    $pinned = ''
    $hasConfig = Test-Path -LiteralPath $cargoConfigFile
    if ($hasConfig) {
        $pinMatch = [regex]::Match((Get-Content -Raw -LiteralPath $cargoConfigFile), '(?m)^\s*target-dir\s*=\s*"([^"]+)"')
        if ($pinMatch.Success) {
            $pinned = $pinMatch.Groups[1].Value
        } # End of IF pin found.
    } # End of IF has config.

    $hasPin = ($pinned.Length -gt 0)
    $hasRootedPin = ($hasPin -and [IO.Path]::IsPathRooted($pinned))
    $pinRoot = ''
    if ($hasRootedPin) {
        $pinRoot = [IO.Path]::GetPathRoot($pinned)
    } # End of IF has rooted pin.

    $pinDriveExists = (($pinRoot.Length -gt 0) -and (Test-Path -LiteralPath $pinRoot))
    $overrideRoot = ''
    if ($hasOverride) {
        $overrideRoot = [IO.Path]::GetPathRoot($override)
    } # End of IF has override.

    $overrideDriveExists = (($overrideRoot.Length -gt 0) -and (Test-Path -LiteralPath $overrideRoot))
    $fix = "set CARGO_TARGET_DIR for this session (`$env:CARGO_TARGET_DIR = '<drive>:\cargo-target\candor') or for your user ([Environment]::SetEnvironmentVariable('CARGO_TARGET_DIR', '<drive>:\cargo-target\candor', 'User')), or change the one target-dir line in .cargo\config.toml"

    if ($hasOverride -and $overrideDriveExists) {
        New-Result -Id 'target-dir' -Name 'Cargo target dir' -Status 'OK' `
            -Detail "CARGO_TARGET_DIR=$override overrides the committed pin"
    }
    elseif ($hasOverride) {
        New-Result -Id 'target-dir' -Name 'Cargo target dir' -Status 'WRONG SETTING' `
            -Detail "CARGO_TARGET_DIR=$override is not an absolute path on an existing drive" -Fix $fix
    }
    elseif (-not $hasPin) {
        New-Result -Id 'target-dir' -Name 'Cargo target dir' -Status 'OK' `
            -Detail 'no target-dir pin; cargo builds into target\ in the Candor folder'
    }
    elseif (-not $hasRootedPin) {
        New-Result -Id 'target-dir' -Name 'Cargo target dir' -Status 'OK' `
            -Detail "target-dir = $pinned, relative to the Candor folder"
    }
    elseif ($pinDriveExists) {
        New-Result -Id 'target-dir' -Name 'Cargo target dir' -Status 'OK' `
            -Detail "the committed pin $pinned (.cargo\config.toml); drive $pinRoot exists"
    }
    else {
        New-Result -Id 'target-dir' -Name 'Cargo target dir' -Status 'WRONG SETTING' `
            -Detail "the committed .cargo\config.toml pins target-dir = $pinned, but drive $pinRoot does not exist here" -Fix $fix
    } # End of IF target dir state.
} # End of function Test-TargetDirPin.

function Invoke-Check {
    # Runs the check for one prerequisite id.
    param(
        [string]$Id,
        [System.Collections.IDictionary]$Tools
    )

    $isCargoTool = $Tools['cargo-tools'].Contains($Id)
    if ($isCargoTool) {
        Test-CargoTool -Tool $Id -Pinned $Tools['cargo-tools'][$Id]
    }
    else {
        switch ($Id) {
            'rustup' { Test-Rustup $Tools }
            'rust-toolchain' { Test-RustToolchain $Tools }
            'rust-host' { Test-RustHost $Tools }
            'msvc' { Test-Msvc $Tools }
            'windows-sdk' { Test-WindowsSdk $Tools }
            'signtool' { Test-Signtool $Tools }
            'node' { Test-Node $Tools }
            'npm' { Test-Npm $Tools }
            'webview2' { Test-WebView2 $Tools }
            'docker' { Test-Docker $Tools }
            'nsis' { Test-Nsis $Tools }
            'test-root' { Test-TestRoot }
            'target-dir' { Test-TargetDirPin }
            default { throw "Unknown prerequisite id '$Id'." }
        } # End of SWITCH id.
    } # End of IF is cargo tool.
} # End of function Invoke-Check.

function Write-Result {
    param([pscustomobject]$Result)

    $isOk = ($Result.Status -eq 'OK')
    $color = 'Yellow'
    if ($isOk) {
        $color = 'Green'
    }
    elseif (-not $Result.Optional) {
        $color = 'Red'
    } # End of IF color.

    $name = $Result.Name
    if ($Result.Optional) {
        $name = "$name (optional)"
    } # End of IF optional.

    Write-Host ('{0,-14} {1,-36} {2}' -f $Result.Status, $name, $Result.Detail) -ForegroundColor $color
    $showFix = ((-not $isOk) -and ($Result.Fix.Length -gt 0))
    if ($showFix) {
        Write-Host ('{0,-14} fix: {1}' -f '', $Result.Fix)
    } # End of IF show fix.
} # End of function Write-Result.

function Invoke-Install {
    # Runs one install that needs no administrator rights, after -WhatIf and the confirmation.
    # Returns $true when the install command ran.
    param([pscustomobject]$Result)

    $commandText = $Result.Fix
    $mayRun = $scriptCmdlet.ShouldProcess($Result.Name, $commandText)
    $isConfirmed = ($mayRun -and ($Yes -or $scriptCmdlet.ShouldContinue($commandText, "Install $($Result.Name)?")))
    if (-not $isConfirmed) {
        Write-Host "    skipped: $commandText"
        return $false
    } # End of IF not confirmed.

    Write-Host "==> $commandText" -ForegroundColor Cyan
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $exitCode = -1
    Push-Location -LiteralPath $repoRoot
    try {
        $installArguments = $Result.InstallArguments
        & $Result.InstallProgram @installArguments | Out-Host
        $exitCode = $LASTEXITCODE
    }
    catch {
        Write-Warning "Could not start $($Result.InstallProgram): $_"
    }
    finally {
        Pop-Location
        $ErrorActionPreference = $previousPreference
    } # End of TRY/CATCH/FINALLY install.

    $installFailed = ($exitCode -ne 0)
    if ($installFailed) {
        Write-Warning "$commandText failed (exit code $exitCode)."
    } # End of IF install failed.

    $isRustup = ($Result.Id -eq 'rustup')
    if ($isRustup) {
        # rustup lands in CARGO_HOME\bin; add it to this session so the next installs find it.
        $cargoHome = $env:CARGO_HOME
        $hasNoCargoHome = [string]::IsNullOrWhiteSpace($cargoHome)
        if ($hasNoCargoHome) {
            $cargoHome = Join-Path $env:USERPROFILE '.cargo'
        } # End of IF no CARGO_HOME.
        $env:PATH = "$(Join-Path $cargoHome 'bin');$env:PATH"
    } # End of IF is rustup.

    $true
} # End of function Invoke-Install.

# --- Main ---------------------------------------------------------------------

$tools = Read-ToolsFile $toolsFile
$allIds = @('rustup', 'rust-toolchain', 'rust-host', 'msvc', 'windows-sdk', 'signtool', 'node', 'npm') +
@($tools['cargo-tools'].Keys) +
@('webview2', 'docker', 'nsis', 'test-root', 'target-dir')

$ids = $allIds
# powershell.exe -File passes "a,b" as one string: split on commas as well.
$onlyIds = @($Only | Where-Object { $null -ne $_ } | ForEach-Object { $_ -split ',' } |
        ForEach-Object { $_.Trim() } | Where-Object { $_.Length -gt 0 })
$hasOnly = ($onlyIds.Count -gt 0)
if ($hasOnly) {
    $unknown = @($onlyIds | Where-Object { $allIds -notcontains $_ })
    $hasUnknown = ($unknown.Count -gt 0)
    if ($hasUnknown) {
        throw "Unknown prerequisite id(s): $($unknown -join ', '). Known: $($allIds -join ', ')."
    } # End of IF has unknown.
    $ids = @($allIds | Where-Object { $onlyIds -contains $_ })
} # End of IF has only.

# Checks never download: stop rustup from installing a toolchain while it is queried.
$previousAutoInstall = $env:RUSTUP_AUTO_INSTALL
$env:RUSTUP_AUTO_INSTALL = '0'
try {
    Write-Host "Candor prerequisites (pins: ci\tools.toml, rust-toolchain.toml, .nvmrc)"
    Write-Host ""
    $results = @($ids | ForEach-Object { Invoke-Check -Id $_ -Tools $tools })
    $results | ForEach-Object { Write-Result $_ }

    $installable = @($results | Where-Object { ($_.Status -ne 'OK') -and ($_.InstallProgram.Length -gt 0) })
    $shouldInstall = ($Install -and ($installable.Count -gt 0))
    if ($shouldInstall) {
        Write-Host ""
        Write-Host "Installing what needs no administrator rights:"
        $ranCount = 0
        foreach ($item in $installable) {
            $ran = Invoke-Install $item
            if ($ran) {
                $ranCount += 1
            } # End of IF ran.
        } # End of FOREACH installable.

        $hasRun = ($ranCount -gt 0)
        if ($hasRun) {
            Write-Host ""
            Write-Host "After -Install:"
            $results = @($ids | ForEach-Object { Invoke-Check -Id $_ -Tools $tools })
            $results | ForEach-Object { Write-Result $_ }
        } # End of IF has run.
    } # End of IF should install.
}
finally {
    $env:RUSTUP_AUTO_INSTALL = $previousAutoInstall
} # End of TRY/FINALLY auto-install guard.

$failures = @($results | Where-Object { ($_.Status -ne 'OK') -and (-not $_.Optional) })
$okCount = @($results | Where-Object { $_.Status -eq 'OK' }).Count
Write-Host ""
Write-Host "$okCount OK, $($failures.Count) required item(s) not OK, $($results.Count) checked."
$hasFailures = ($failures.Count -gt 0)
if ($hasFailures) {
    $canInstallSome = (@($failures | Where-Object { $_.InstallProgram.Length -gt 0 }).Count -gt 0)
    if ($canInstallSome -and (-not $Install)) {
        Write-Host "Run again with -Install to install the items whose fix is a rustup, winget or cargo command shown above."
    } # End of IF can install some.
    exit 1
} # End of IF has failures.

exit 0
