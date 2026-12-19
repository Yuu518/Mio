[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]+$')][string]$Project,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]+$')][string]$Zone,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]+$')][string]$Client,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]+$')][string]$Server,
    [string]$Results = (Join-Path $PSScriptRoot 'results'),
    [string]$Gcloud = 'gcloud.cmd',
    [switch]$IAP,
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
if ($Client -eq $Server) { throw 'Choose two different instances' }
$common = @("--project=$Project", "--zone=$Zone", '--quiet')
function Get-LabInstance([string]$Name) {
    $raw = & $Gcloud compute instances describe $Name @common '--format=json(name,status,machineType,networkInterfaces,lastStartTimestamp,scheduling)'
    if ($LASTEXITCODE -ne 0) {throw "Cannot describe $Name"}
    $vm = $raw | ConvertFrom-Json
    if ($vm.status -ne 'RUNNING') {throw "$Name is not running"}
    $nic = $vm.networkInterfaces[0]
    $public = @($nic.accessConfigs | ForEach-Object { $_.natIP })[0]
    if (!$IAP -and (!$public -or $public -notmatch '^\d+\.\d+\.\d+\.\d+$')) {throw "Missing public address for direct SSH to $Name"}
    if ($IAP) { $public = $nic.networkIP }
    $end = $null
    if ($vm.scheduling.terminationTime) {
        $end = [DateTimeOffset]$vm.scheduling.terminationTime
    } elseif ($vm.scheduling.maxRunDuration.seconds) {
        $end = ([DateTimeOffset]$vm.lastStartTimestamp).AddSeconds([double]$vm.scheduling.maxRunDuration.seconds)
    }
    $remaining = if ($end) { [math]::Floor(($end - [DateTimeOffset]::UtcNow).TotalMinutes) } else { 'unknown' }
    Write-Host "$Name $($vm.machineType.Split('/')[-1]) $($nic.networkIP) minutes remaining: $remaining"
    if (!$CheckOnly -and $end -and $remaining -lt 30) {Write-Warning 'Less than 30 minutes remain for a 25-minute plan with deployment.'}
    return [pscustomobject]@{Name=$Name; Private=$nic.networkIP; External=$public; Network=$nic.network}
}
$left = Get-LabInstance $Client
$right = Get-LabInstance $Server
if (!$left.Network -or $left.Network -ne $right.Network -or $left.Private -eq $right.Private) {throw 'Expected distinct machines in the same VPC'}
if ($CheckOnly) {return}
$base = Join-Path $PSScriptRoot '.build-deps'
$created = !(Test-Path -LiteralPath $base)
$work = Join-Path $base ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -Force | Out-Null
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls.exe $work '/inheritance:r' '/grant:r' "*${owner}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Cannot protect temporary SSH directory' }
$oldConfig = $env:MIO_LAB_SSH_CONFIG
$known = Join-Path $work 'known_hosts'
$config = Join-Path $work 'config'
$key = Join-Path $work 'labkey'
$sshMode = @()
$oldPath = $env:PATH
if ($IAP) {
    $sshMode = @('--tunnel-through-iap')
    $env:PATH = (Split-Path -Parent (Get-Command $Gcloud).Source) + ';' + $oldPath
}
function Connect-LabInstance($Machine,[string]$Alias) {
    $lines = & $Gcloud compute ssh $Machine.Name @common @sshMode "--ssh-key-file=$key" '--ssh-key-expire-after=75m' '--command=id -un; cat /etc/ssh/ssh_host_ed25519_key.pub'
    if ($LASTEXITCODE -ne 0) {throw "gcloud SSH failed for $Alias"}
    $userLine = @($lines | Where-Object { $_ -match '^[a-zA-Z_][a-zA-Z0-9_.-]*$' })[-1]
    $hostLine = @($lines | Where-Object { $_ -match '^ssh-ed25519 [a-zA-Z0-9+/=]+' })[-1]
    if (!$userLine -or !$hostLine -or !(Test-Path -LiteralPath $key -PathType Leaf)) {throw "Could not establish OpenSSH configuration for $Alias"}
    Add-Content -LiteralPath $known -Encoding ascii -Value "$Alias $hostLine"
    $entries = @(
        "Host $Alias"
        "    HostName $($Machine.External)"
        "    User $userLine"
        "    HostKeyAlias $Alias"
        '    IdentitiesOnly yes'
        ('    IdentityFile "' + $key.Replace('\','/') + '"')
        ('    UserKnownHostsFile "' + $known.Replace('\','/') + '"')
    )
    if ($IAP) {
        $entries += "    ProxyCommand cmd.exe /d /c gcloud.cmd compute start-iap-tunnel $($Machine.Name) 22 --listen-on-stdin --zone=$Zone --project=$Project --quiet --verbosity=error"
    }
    [IO.File]::AppendAllLines($config, [string[]]$entries, [Text.UTF8Encoding]::new($false))
}
try {
    Connect-LabInstance $left 'mio-client'
    Connect-LabInstance $right 'mio-server'
    $env:MIO_LAB_SSH_CONFIG = $config
    & (Join-Path $PSScriptRoot 'run.ps1') -Client mio-client -Server mio-server -ClientIP $left.Private -ServerIP $right.Private -Results $Results
} finally {
    $env:MIO_LAB_SSH_CONFIG = $oldConfig
    $env:PATH = $oldPath
    foreach ($file in @($config,$known,$key,"$key.pub","$key.ppk")) {
        if (Test-Path -LiteralPath $file -PathType Leaf) {Remove-Item -LiteralPath $file -Force}
    }
    if (!(Get-ChildItem -LiteralPath $work -Force)) { Remove-Item -LiteralPath $work }
    if ($created -and !(Get-ChildItem -LiteralPath $base -Force)) { Remove-Item -LiteralPath $base }
}
