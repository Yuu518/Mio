[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputFile)
$ErrorActionPreference = 'Stop'
$zip = [IO.Path]::GetFullPath($OutputFile)
if ([IO.Path]::GetExtension($zip) -ne '.zip' -or (Test-Path -LiteralPath $zip)) { throw 'Choose a new .zip file' }
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$base = Join-Path $root '.build-deps'
$owned = !(Test-Path -LiteralPath $base)
$kit = Join-Path $base ('kit-' + [guid]::NewGuid().ToString('N'))
$envVars = @('GOOS','GOARCH','GOCACHE','GOMODCACHE','GOPATH','GOTMPDIR','TMP','TEMP','GOTOOLCHAIN','GOFLAGS','GOTELEMETRY','CGO_ENABLED')
$old = @{}
foreach ($var in $envVars) { $old[$var] = [Environment]::GetEnvironmentVariable($var) }
Push-Location -LiteralPath $root
try {
    git check-ignore --quiet .build-deps/probe
    if ($LASTEXITCODE -ne 0) {throw 'Exclude /.build-deps/ in .git/info/exclude first'}
    $env:GOMODCACHE = Join-Path $base 'gomod'
    $env:GOCACHE = Join-Path $base 'gocache'
    $env:GOPATH = Join-Path $base 'gopath'
    $env:GOTMPDIR = Join-Path $base 'tmp'
    $env:TEMP = $env:GOTMPDIR
    $env:TMP = $env:GOTMPDIR
    $env:GOTOOLCHAIN = 'local'
    $env:GOFLAGS = '-mod=readonly'
    $env:GOTELEMETRY = 'off'
    $env:CGO_ENABLED = '0'
    $env:GOARCH = 'amd64'
    New-Item -ItemType Directory -Path $env:GOTMPDIR,$kit -Force | Out-Null
    foreach ($os in @('windows','linux')) {
        $env:GOOS = $os
        $suffix = if ($os -eq 'windows') { '.exe' } else { '' }
        if ($os -eq 'windows') {
            go build -trimpath -ldflags '-s -w' -o (Join-Path $kit 'mio-lab.exe') ./tools/bench
            if ($LASTEXITCODE -ne 0) { throw 'Controller build failed' }
        }
        go test -trimpath -ldflags '-s -w' -c -o (Join-Path $kit "agent$suffix") ./tools/bench
        if ($LASTEXITCODE -ne 0) { throw 'Agent build failed' }
        go test -trimpath -ldflags '-s -w' -c -o (Join-Path $kit "recovery$suffix") ./app
        if ($LASTEXITCODE -ne 0) { throw 'Recovery build failed' }
    }
    $manifest = Get-ChildItem -LiteralPath $kit -File | ForEach-Object {
        (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash + '  ' + $_.Name
    }
    Set-Content -LiteralPath (Join-Path $kit 'SHA256SUMS') -Encoding ascii -Value $manifest
    foreach ($file in @('run.ps1','run-gcp.ps1','README.md','dashboard.html')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $kit
    }
    [IO.Compression.ZipFile]::CreateFromDirectory($kit,$zip,[IO.Compression.CompressionLevel]::Fastest,$false)
    Get-FileHash -Algorithm SHA256 -LiteralPath $zip
} finally {
    try {
        $env:GOOS = 'windows'
        if ($owned -and (Test-Path -LiteralPath $base) -and !(Get-Item -LiteralPath $base).LinkType -and (Resolve-Path -LiteralPath $base).Path -eq (Join-Path $root '.build-deps')) {
            go clean -testcache
            go clean -modcache
            go clean -cache
            Remove-Item -LiteralPath $base -Recurse -Force
        } elseif ((Test-Path -LiteralPath $kit) -and (Split-Path -Parent (Resolve-Path -LiteralPath $kit).Path) -eq $base -and !(Get-Item -LiteralPath $kit).LinkType) {
            Remove-Item -LiteralPath $kit -Recurse -Force
        }
    } finally {
        Pop-Location
        foreach ($var in $envVars) { [Environment]::SetEnvironmentVariable($var,$old[$var]) }
    }
}
