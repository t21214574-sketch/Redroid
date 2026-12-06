#requires -Version 5.1
<#
.SYNOPSIS
    Installs WSL2 with a Linux distribution and writes a transcript the agent can read.

.DESCRIPTION
    Stage 0 of the adb-multiplexer environment: the crate has Linux-only code paths
    (unix sockets, SO_PEERCRED) that a Windows build never compiles, so it has to be
    built and tested inside Linux at least once.

    Everything this script does is written to `logs\wsl-install-<timestamp>.log`
    next to the repository, including exit codes of every native call. That file is
    what the agent reads when the console says "error" and the text is not visible.

    Run it from an elevated PowerShell (right click -> Run as administrator).

.PARAMETER Distribution
    Distribution to install. Default: Ubuntu.

.PARAMETER Configure
    Post-install mode: installs the build toolchain (build-essential, curl,
    pkg-config, libssl-dev, git) and Rust via rustup inside the distribution.

.EXAMPLE
    # elevated, first run
    .\setup_wsl.ps1

    # after the install (no elevation needed)
    .\setup_wsl.ps1 -Configure
#>
[CmdletBinding()]
param(
    [string]$Distribution = "Ubuntu",
    [switch]$Configure
)

$ErrorActionPreference = "Continue"

$repoRoot = Split-Path -Parent $PSScriptRoot
$logDir = Join-Path $repoRoot "logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$logPath = Join-Path $logDir ("wsl-install-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))

Start-Transcript -Path $logPath -Force | Out-Null
Write-Host "transcript: $logPath"

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-WslProbe {
    # wsl.exe writes UTF-16 that PowerShell 5.1 renders as mojibake; the text is
    # logged for diagnostics, decisions are made on the exit code.
    param([string[]]$Arguments)

    $output = & wsl.exe @Arguments 2>&1
    $code = $LASTEXITCODE
    Write-Host ("  wsl {0} -> exit {1}" -f ($Arguments -join " "), $code)
    foreach ($line in @($output)) {
        $clean = (($line | Out-String) -replace "`0", "").Trim()
        if ($clean) { Write-Host "  | $clean" }
    }
    return [pscustomobject]@{ ExitCode = $code; Output = (($output | Out-String) -replace "`0", "").Trim() }
}

function Invoke-Native {
    param([string]$FilePath, [string[]]$Arguments)

    Write-Host ("-> {0} {1}" -f $FilePath, ($Arguments -join " "))
    $output = & $FilePath @Arguments 2>&1
    $code = $LASTEXITCODE
    foreach ($line in @($output)) { Write-Host "  | $line" }
    Write-Host ("  exit {0}" -f $code)
    return $code
}

function Get-WslDistributions {
    $probe = Invoke-WslProbe -Arguments @("-l", "-q")
    if ($probe.ExitCode -ne 0) { return @() }
    # The leading comma keeps a one-element result an array: PowerShell otherwise
    # unrolls it, and `$result[0]` would then return the first character of the name.
    return ,@($probe.Output -split "`r?`n" | Where-Object { $_.Trim() })
}

try {
    Write-Host "=== Host ==="
    Write-Host ("administrator: {0}" -f (Test-Administrator))
    Write-Host ("windows build: {0}" -f (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild)
    Write-Host ("wsl binary: {0}" -f (Get-Command wsl.exe -ErrorAction SilentlyContinue).Source)
    $null = Invoke-WslProbe -Arguments @("--version")

    if ($Configure) {
        Write-Host "=== Configure mode ==="

        # Wrapped in @() so a single distribution still indexes as an array.
        $distributions = @(Get-WslDistributions)
        if ($distributions.Count -eq 0) {
            Write-Host "No WSL distribution is reachable. Run this script without -Configure first." -ForegroundColor Red
            exit 2
        }
        $name = $distributions[0].Trim()
        Write-Host ("distribution: {0}" -f $name)

        # Who we are inside the distribution: the default user owns rustup, root owns apt.
        $null = Invoke-Native -FilePath "wsl.exe" -Arguments @(
            "-d", $name, "--exec", "bash", "-lc", "id -un; echo HOME=`$HOME; cat /etc/os-release | head -n 2"
        )

        # apt as root: the default WSL user may not have passwordless sudo, and a
        # sudo password prompt inside a non-interactive exec would hang the script.
        $code = Invoke-Native -FilePath "wsl.exe" -Arguments @(
            "-d", $name, "-u", "root", "--exec", "bash", "-lc",
            "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential curl pkg-config libssl-dev git"
        )
        if ($code -ne 0) {
            Write-Host "apt failed" -ForegroundColor Red
            exit $code
        }

        # rustup as the default user, so the toolchain lands in that user's home.
        $code = Invoke-Native -FilePath "wsl.exe" -Arguments @(
            "-d", $name, "--exec", "bash", "-lc",
            "if [ -x `$HOME/.cargo/bin/cargo ]; then echo 'rust already installed'; else curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal; fi"
        )
        if ($code -ne 0) {
            Write-Host "rustup failed" -ForegroundColor Red
            exit $code
        }

        $code = Invoke-Native -FilePath "wsl.exe" -Arguments @(
            "-d", $name, "--exec", "bash", "-lc",
            "source `$HOME/.cargo/env && cargo --version && rustc --version && cc --version | head -n 1 && pkg-config --version"
        )
        Write-Host "=== done ===" -ForegroundColor Green
        exit $code
    }

    Write-Host "=== Install mode ==="

    if (-not (Test-Administrator)) {
        Write-Host "This script must run as Administrator (right click -> Run as administrator)." -ForegroundColor Red
        exit 2
    }

    $existing = Get-WslDistributions
    if ($existing.Count -gt 0) {
        Write-Host "WSL already has a distribution:" -ForegroundColor Green
        $null = Invoke-WslProbe -Arguments @("-l", "-v")
        Write-Host "Next: .\setup_wsl.ps1 -Configure" -ForegroundColor Green
        exit 0
    }

    # The features must be on before any distribution can start. 3010 means "reboot
    # required", 740 means "not elevated", 50 means the feature does not exist.
    foreach ($feature in @("Microsoft-Windows-Subsystem-Linux", "VirtualMachinePlatform")) {
        $code = Invoke-Native -FilePath "dism.exe" -Arguments @(
            "/online", "/enable-feature", "/featurename:$feature", "/all", "/norestart"
        )
        if ($code -notin @(0, 3010)) {
            Write-Host ("enabling {0} failed with {1}" -f $feature, $code) -ForegroundColor Red
            exit $code
        }
    }

    $code = Invoke-Native -FilePath "wsl.exe" -Arguments @("--set-default-version", "2")
    if ($code -ne 0) { Write-Host "wsl --set-default-version 2 failed; continuing" -ForegroundColor Yellow }

    # The Store path sometimes fails behind a broken Store or a policy; --web-download
    # fetches the same distribution over HTTPS instead.
    $code = Invoke-Native -FilePath "wsl.exe" -Arguments @("--install", "-d", $Distribution)
    if ($code -ne 0) {
        Write-Host "wsl --install from the Store failed; retrying with --web-download" -ForegroundColor Yellow
        $code = Invoke-Native -FilePath "wsl.exe" -Arguments @("--install", "-d", $Distribution, "--web-download")
    }
    if ($code -ne 0) {
        Write-Host "wsl --install failed; the log above has the exit code" -ForegroundColor Red
        exit $code
    }

    Write-Host ""
    Write-Host "Installed. Reboot if Windows asks, then run: .\setup_wsl.ps1 -Configure" -ForegroundColor Green
    Write-Host "The first 'wsl' launch asks for a UNIX username and password." -ForegroundColor Yellow
}
catch {
    # A terminating error must be visible in the transcript: the whole point of the
    # log is that the agent reads it when the console text is gone.
    Write-Host ("SCRIPT FAILED: {0}" -f $_.Exception.Message) -ForegroundColor Red
    Write-Host ("at: {0}" -f $_.InvocationInfo.PositionMessage) -ForegroundColor Red
    Write-Host $_.ScriptStackTrace
    exit 1
}
finally {
    Write-Host ""
    Write-Host ("log written: {0}" -f $logPath)
    Stop-Transcript | Out-Null
}
