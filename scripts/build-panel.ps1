<#
.SYNOPSIS
    Builds the React panel and embeds the bundle into the control-plane binary.

.DESCRIPTION
    On a normal host this is `npm ci && npm run build`. On this build host the
    sandbox blocks Node's piped-stdio child processes, which is how Vite's esbuild
    service starts, so `vite build` fails with `spawn EPERM`. The workaround keeps
    the same inputs and the same artifact shape:

      1. `tsc --noEmit` for the type check (no child processes);
      2. the esbuild CLI run as a plain process (no Node spawn);
      3. a hand-written index.html referencing the two emitted assets;
      4. copy `dist` into the Go module so `//go:embed` picks it up.

    Everything happens in %TEMP%, so neither `node_modules` nor the bundle land in
    OneDrive; the repository keeps only sources and the "not built" stub.
#>

$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$panel = Join-Path $repo "web\panel"
$embed = Join-Path $repo "go\control-plane\internal\webui\dist"
$work = Join-Path $env:TEMP "dsh-web\panel"

New-Item -ItemType Directory -Force -Path $work | Out-Null
Copy-Item (Join-Path $panel "package.json"), (Join-Path $panel "tsconfig.json"), (Join-Path $panel "vite.config.ts"), (Join-Path $panel "index.html") -Destination $work -Force
Copy-Item (Join-Path $panel "src") -Destination $work -Recurse -Force

$env:npm_config_cache = Join-Path $env:TEMP "dsh-web\npm-cache"
Push-Location $work
try {
    npm install --ignore-scripts --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw "npm install failed: $LASTEXITCODE" }

    node (Join-Path $work "node_modules\typescript\bin\tsc") --noEmit
    if ($LASTEXITCODE -ne 0) { throw "type check failed: $LASTEXITCODE" }

    $esbuild = Join-Path $work "node_modules\@esbuild\win32-x64\esbuild.exe"
    Remove-Item (Join-Path $work "dist") -Recurse -Force -ErrorAction SilentlyContinue

    # `--%` stops PowerShell parsing; `\"` survives Windows argv parsing, so esbuild
    # sees the string "production" and statically drops React's development build.
    & $esbuild --% src/main.tsx --bundle --minify --jsx=automatic --loader:.tsx=tsx --outdir=dist --entry-names=assets/app --asset-names=assets/[name]-[hash] --define:process.env.NODE_ENV=\"production\" --log-level=warning
    if ($LASTEXITCODE -ne 0) { throw "esbuild failed: $LASTEXITCODE" }
} finally {
    Pop-Location
}

@'
<!doctype html>
<html lang="ru">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Очередь фермы</title>
    <link rel="stylesheet" href="/assets/app.css" />
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/assets/app.js"></script>
  </body>
</html>
'@ | ForEach-Object {
    # UTF-8 without BOM: a byte-order mark before <!doctype> is legal but sloppy.
    [System.IO.File]::WriteAllText(
        (Join-Path $work "dist\index.html"),
        $_,
        (New-Object System.Text.UTF8Encoding($false)))
}

Copy-Item (Join-Path $work "dist\*") -Destination $embed -Recurse -Force
Write-Host "panel embedded: $embed"
Get-ChildItem $embed -Recurse -File | ForEach-Object { "{0,8} {1}" -f $_.Length, $_.Name }
