[CmdletBinding(DefaultParameterSetName='Remote')]
param(
    [Parameter(Mandatory, ParameterSetName='Remote')][string]$Client,
    [Parameter(Mandatory, ParameterSetName='Remote')][string]$Server,
    [Parameter(Mandatory, ParameterSetName='Remote')][string]$ClientIP,
    [Parameter(Mandatory, ParameterSetName='Remote')][string]$ServerIP,
    [Parameter(Mandatory, ParameterSetName='Smoke')][switch]$Smoke,
    [Parameter(Mandatory, ParameterSetName='Plan')][switch]$Plan,
    [string]$Results = (Join-Path $PSScriptRoot 'results')
)
$ErrorActionPreference = 'Stop'
$kit = $PSScriptRoot
$binary = Join-Path $kit 'mio-lab.exe'
if (!(Test-Path -LiteralPath $binary -PathType Leaf)) {
    throw 'Run this script from the extracted Mio lab package.'
}
foreach ($line in (Get-Content -LiteralPath (Join-Path $kit 'SHA256SUMS'))) {
    if ($line -notmatch '^([a-fA-F0-9]{64})  (agent|recovery|agent\.exe|recovery\.exe|mio-lab\.exe)$') { throw 'Invalid manifest' }
    $expected = $Matches[1]
    $name = $Matches[2]
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $kit $name)).Hash -ne $expected) { throw "Checksum mismatch for $name" }
}
if ($Plan) {
    & $binary -plan
} elseif ($Smoke) {
    $originalTemp = $env:TEMP
    $originalTmp = $env:TMP
    $base = Join-Path $kit '.build-deps'
    $created = !(Test-Path -LiteralPath $base)
    $tempDir = Join-Path $base ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    try {
        $env:TEMP = $tempDir
        $env:TMP = $tempDir
        & $binary -smoke -out $Results
    } finally {
        $env:TEMP = $originalTemp
        $env:TMP = $originalTmp
        if (!(Get-ChildItem -LiteralPath $tempDir -Force)) { Remove-Item -LiteralPath $tempDir }
        if ($created -and !(Get-ChildItem -LiteralPath $base -Force)) { Remove-Item -LiteralPath $base }
    }
} else {
    Get-Command ssh.exe,scp.exe -ErrorAction Stop | Out-Null
    & $binary -client $Client -server $Server -client-ip $ClientIP -server-ip $ServerIP -out $Results
}
if ($LASTEXITCODE -ne 0) { throw "Mio lab failed ($LASTEXITCODE). Check $Results" }
