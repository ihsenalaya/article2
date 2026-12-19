param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][string]$ReceiptDirectory, [switch]$Once)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $Repository
$branch='codex/f4-20261218'
$area='campaigns/r1-r2-cpu-v2-20261209/experiments/F4/F4-R1-20261218'
if ((git branch --show-current) -ne $branch -or (git remote get-url origin) -ne 'https://github.com/ihsenalaya/article2.git'){throw 'wrong worktree'}
$mutex=[System.Threading.Mutex]::new($false,'Local\RuntimeGuardF4Publish')
function Publish-Checkpoint {
  $old=git rev-parse HEAD
  $stamp=[DateTimeOffset]::UtcNow
  if (!(Test-Path "$area/checkpoints")) {New-Item -ItemType Directory "$area/checkpoints" | Out-Null}
  $slots=@(Get-ChildItem "$area/receipts/*/receipt.json" -File -ErrorAction SilentlyContinue)
  $count=@($slots | Where-Object {!(Test-Path (Join-Path $_.DirectoryName 'exclusion.json')) -and (Get-Content -Raw -LiteralPath $_.FullName|ConvertFrom-Json).kind -in 'formal','retry'}).Count
  $row=@{utc=$stamp.ToString('o');previous=$old;completed=$count;planned=48;closed_attempts=$slots.Count}
  $row|ConvertTo-Json|Set-Content "$area/checkpoints/$($stamp.ToString('yyyyMMddTHHmmssZ')).json" -Encoding utf8NoBOM
  git add -f -- "$area/checkpoints"
  if((Test-Path "$area/sessions")) {
    $files=@(Get-ChildItem "$area/sessions" -Recurse -File | Where-Object { $_.Name -match '^(profiles\.jsonl|calibrated\.json|issuer\.json|checks\.json|power\.jsonl|run-rgs-f4-[a-f0-9]+-[0-9]+\.json\.gz|progress\.jsonl|setup\.json|restored\.json|pre-audit\.json|baseline\.json|restored-profile\.json|preflight\.json|result\.json|manifest\.json|raw\.tar\.gz|release\.json|recovered\.json|cleanup-lists-[0-9]+\.json|clock-check\.json|slot\.json|hold\.json|ledger-size\.jsonl|admission(-anchors|-summary)?\.json)$' } | ForEach-Object {
      if($_.Length -gt 90MB){throw 'oversize observation'}
      $_.FullName
    })
    for($i=0;$i -lt $files.Count;$i+=50){
      $paths=$files[$i..([Math]::Min($i+49,$files.Count-1))]
      git add -f -- @paths
      if($LASTEXITCODE){throw 'add failed'}
    }
  }
  if(Test-Path "$area/receipts"){
    foreach ($sub in (Get-ChildItem "$area/receipts" -Directory | Where-Object {Test-Path (Join-Path $_.FullName "receipt.json")})){
      $files=@((Get-ChildItem $sub.FullName -File|Where-Object Name -In "stdout.json","stderr.txt","observations.json","receipt.json","exclusion.json").FullName)
      git add -f -- @files
      if($LASTEXITCODE){throw 'receipt add failed'}
    }
  }
  $other=git diff --cached --name-only | Where-Object {!$_.StartsWith("$area/")}
  if ($other){throw 'staged path outside F4'}
  git -c gc.auto=0 commit -q -m "F4 checkpoint $($stamp.ToString('u')) - $count/48 evaluable slots"
  if ($LASTEXITCODE){throw 'commit failed'}
  $head=git rev-parse HEAD
  git -c credential.helper= -c "credential.helper=!gh auth git-credential" push origin "HEAD:refs/heads/$branch"
  if ($LASTEXITCODE){throw 'push failed'}
  $remote=((git ls-remote origin "refs/heads/$branch") -split '\s+')[0]
  if($remote -ne $head){throw 'remote SHA mismatch'}
  $time=[DateTimeOffset]::UtcNow
  [IO.File]::AppendAllText("$ReceiptDirectory/confirmed.jsonl",((@{utc=$time.ToString('o');epoch=$time.ToUnixTimeSeconds();sha=$head;count=$count}|ConvertTo-Json -Compress)+"`n"))
  Write-Output "$time verified $head"
}
do {
  if($mutex.WaitOne(60000)){
    try {Publish-Checkpoint} catch {if($Once){throw};Write-Warning $_; Start-Sleep -Seconds 30;continue} finally {$mutex.ReleaseMutex()}
  }
  if($Once){break}
  for($i=0;$i -lt 192;$i++){
    if(Test-Path "$ReceiptDirectory/end-publishing"){return}
    Start-Sleep -Seconds 5
  }
}while($true)
