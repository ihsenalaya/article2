# Independent release-only guard. Azure operations are limited to the exact enrolled instances.
[CmdletBinding()]
param([string]$Directory,[string]$Group,[string]$Subscription,[switch]$Simulation,[switch]$Inspect)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$roles=@('runtimeguard-control-plane','runtimeguard-pilot','runtimeguard-worker-a')
function Get-IdentityHash([string]$Text){
    return ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text)))).ToLowerInvariant()
}
function Confirm-ReleaseScope($Record,$Name,$Lease){
    if($Name -notin $roles -or $Record.location -ne 'eastus2' -or $Record.tags.role -ne $Name.Substring(13) -or
       $Record.tags.campaign -ne 'runtimeguard-r1r2-cpu-v2-20261209' -or $Record.tags.rebuild -ne '20261215' -or
       (Get-IdentityHash $Record.vmId) -ne $Lease.identities.$Name -or
       $Record.id -ne "/subscriptions/$Subscription/resourceGroups/$Group/providers/Microsoft.Compute/virtualMachines/$Name"){
        throw 'release scope mismatch'
    }
}
function Get-Instance([string]$Name,$Lease){
    if($Name -notin $roles){throw 'foreign role'}
    $raw=az vm show --only-show-errors --subscription $Subscription -g $Group -n $Name --show-details --query '{vmId:vmId,id:id,tags:tags,location:location,powerState:powerState}' -o json
    if($LASTEXITCODE -ne 0){throw 'Azure view failed'}
    $v=$raw|ConvertFrom-Json
    Confirm-ReleaseScope $v $Name $Lease
    return $v
}
function Test-Expiry($Utc,$Tick,$Lease){
    return ($Utc -ge ($Lease.deadline_ms-480000) -or $Tick -ge ($Lease.cutoff_tick-480000))
}
if($Simulation){
    $Subscription='fake'
    $Group='scope'
    $n=$roles[1]
    $lease=[pscustomobject]@{identities=@{$n=(Get-IdentityHash 'fixture')};deadline_ms=980000;cutoff_tick=1080000}
    $v=[pscustomobject]@{id="/subscriptions/fake/resourceGroups/scope/providers/Microsoft.Compute/virtualMachines/$n";vmId='fixture';location='eastus2';tags=@{role='pilot';campaign='runtimeguard-r1r2-cpu-v2-20261209';rebuild='20261215'}}
    Confirm-ReleaseScope $v $n $lease
    if((Test-Expiry 499999 599999 $lease) -or !(Test-Expiry 500000 0 $lease) -or !(Test-Expiry 0 600000 $lease)){throw 'expiry'}
    $rejected=0
    try {Confirm-ReleaseScope $v 'runtimeguard-worker-b' $lease} catch {$rejected++}
    $v.vmId='substitution'
    try {Confirm-ReleaseScope $v $n $lease} catch {$rejected++}
    if($rejected -ne 2){throw 'identity'}
    'SIMULATION PASS: exact scope, B exclusion, replacement, independent UTC/tick expiry'
    return
}
if(!$Directory -or !$Subscription -or $Group -ne 'rg-runtimeguard-r1r2-cpu-v2-20261209'){throw 'scope required'}
$info=Get-Content -Raw -LiteralPath (Join-Path $Directory 'enrollment.json')|ConvertFrom-Json
if($info.subscription -ne (Get-IdentityHash $Subscription)){throw 'subscription drift'}
foreach($role in $roles){
    $v=Get-Instance $role $info
    if($v.powerState -ne 'VM deallocated'){throw 'unavailable'}
    "$role scope verified"
}
if($Inspect){return}
$enrollment=Join-Path $Directory 'lease.json'
$limit=[Environment]::TickCount64+600000
while(!(Test-Path -LiteralPath $enrollment)){
    if([Environment]::TickCount64 -ge $limit){throw 'no lease'}
    Start-Sleep -Milliseconds 400
}
$t=Get-Content -LiteralPath $enrollment -Raw|ConvertFrom-Json
if($t.id -ne $info.id -or $t.lease -notmatch '^[a-f0-9]{32}$' -or $t.deadline_ms -gt [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()+36000000 -or
   $t.cutoff_tick -gt [Environment]::TickCount64+36000000 -or (Test-Expiry ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) ([Environment]::TickCount64) $t)){throw 'invalid ticket'}
foreach($role in $roles){if($t.identities.$role -ne $info.identities.$role){throw 'foreign lease'}}
$ack=Join-Path $Directory 'outer-bound'
[IO.File]::WriteAllText("$ack.tmp",(@{lease=$t.lease;pid=$PID}|ConvertTo-Json -Compress))
[IO.File]::Move("$ack.tmp",$ack)
$done=Join-Path $Directory 'confirmed.json'
while(!(Test-Expiry ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) ([Environment]::TickCount64) $t)){
    if((Test-Path -LiteralPath $done) -and ((Get-Content -Raw -LiteralPath $done|ConvertFrom-Json).lease -eq $t.lease)){return}
    Start-Sleep -Seconds 2
}
# Even after loss of WSL the local enrollment and claim markers survive on Windows.
$pending=@($roles|Where-Object{Test-Path -LiteralPath (Join-Path $Directory ("$($_)."+$t.lease+".claimed"))})
while($pending.Count -gt 0){
    $next=@()
    foreach($role in $pending){
        try {
            $v=Get-Instance $role $t
            if($v.powerState -eq 'VM deallocated'){"$role deallocation confirmed";continue}
            if($v.powerState -ne 'VM deallocating'){
                az vm deallocate --subscription $Subscription --ids $v.id --no-wait --only-show-errors -o none
                if($LASTEXITCODE -ne 0){throw 'deallocation request failed'}
            }
        } catch {Write-Warning "$role release requires retry"}
        $next+=$role
    }
    $pending=$next
    if($pending.Count){Start-Sleep -Seconds 8}
}
