<#
.SYNOPSIS
    Rebuilds the Rust/Cargo environment for this repository.

.DESCRIPTION
    This host has a broken Windows TLS stack: every schannel client (curl.exe,
    libcurl inside cargo, .NET) fails with SEC_E_NO_CREDENTIALS before the TLS
    handshake. Node ships its own OpenSSL, so the workaround is:

      1. install a stable toolchain into %TEMP%\dsh-rust (rustup uses rustls and
         therefore still works),
      2. point cargo at a plain-HTTP sparse-registry mirror on loopback,
      3. start that mirror (scripts/cargo-mirror.mjs) if it is not running.

    Nothing is written to the repository or to OneDrive, so the OneDrive folder
    does not have to sync a 600 MB toolchain. Re-running the script is safe.

.EXAMPLE
    .\scripts\dev-env.ps1
    cargo test --all-targets
#>

$ErrorActionPreference = "Stop"

$root = Join-Path $env:TEMP "dsh-rust"
$cargoBin = Join-Path $root "cargo\bin"
$mirrorPort = 18931
$init = Join-Path $root "rustup-init.exe"

New-Item -ItemType Directory -Force -Path $root | Out-Null

# --- 1. rustup-init ---------------------------------------------------------
if (-not (Test-Path $init)) {
    Write-Host "downloading rustup-init..."
    $fetchScript = Join-Path $root "fetch.mjs"
    @'
import fs from "node:fs";
const [dest, url] = process.argv.slice(2);
const res = await fetch(url, { redirect: "follow" });
if (!res.ok) { console.error(`HTTP ${res.status}`); process.exit(2); }
fs.writeFileSync(dest, Buffer.from(await res.arrayBuffer()));
'@ | Set-Content -Path $fetchScript -Encoding UTF8
    node $fetchScript $init "https://win.rustup.rs/x86_64"
    if (-not (Test-Path $init)) { throw "rustup-init download failed" }
}

# --- 2. toolchain -----------------------------------------------------------
$env:RUSTUP_HOME = Join-Path $root "rustup"
$env:CARGO_HOME = Join-Path $root "cargo"

if (-not (Test-Path (Join-Path $cargoBin "cargo.exe"))) {
    Write-Host "installing stable toolchain (minimal profile)..."
    & $init -y --profile minimal --default-toolchain stable --no-modify-path
    if ($LASTEXITCODE -ne 0) { throw "rustup-init failed: $LASTEXITCODE" }
    & (Join-Path $cargoBin "rustup.exe") component add clippy rustfmt
}

$env:CARGO_TARGET_DIR = Join-Path $root "target"
$env:PATH = "$cargoBin;$env:PATH"

# --- 3. cargo source replacement -------------------------------------------
@"
[source.crates-io]
replace-with = "local-mirror"

[source.local-mirror]
registry = "sparse+http://127.0.0.1:$mirrorPort/"

[net]
retry = 5
"@ | Set-Content -Path (Join-Path $env:CARGO_HOME "config.toml") -Encoding ASCII

# --- 4. registry mirror -----------------------------------------------------
# TCP probe, not Invoke-WebRequest: the machine-wide IE proxy is dead and
# PowerShell 5.1 would route even a loopback request through it.
$alive = Test-NetConnection -ComputerName 127.0.0.1 -Port $mirrorPort -InformationLevel Quiet -WarningAction SilentlyContinue

if (-not $alive) {
    Write-Host "starting cargo registry mirror on $mirrorPort..."
    $env:MIRROR_PORT = "$mirrorPort"
    $env:MIRROR_LOG = Join-Path $root "mirror.log"
    Start-Process -FilePath "node" -ArgumentList (Join-Path $PSScriptRoot "cargo-mirror.mjs") -WindowStyle Hidden
    Start-Sleep -Seconds 1
}

if (-not (Test-NetConnection -ComputerName 127.0.0.1 -Port $mirrorPort -InformationLevel Quiet -WarningAction SilentlyContinue)) {
    throw "registry mirror did not start; see $root\mirror.log"
}

Write-Host "ready: $(& (Join-Path $cargoBin 'cargo.exe') --version)"
Write-Host "CARGO_HOME=$env:CARGO_HOME"
Write-Host "CARGO_TARGET_DIR=$env:CARGO_TARGET_DIR"
