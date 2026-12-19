param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][string]$ReceiptDirectory, [switch]$Once)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $Repository
$branch='codex/a3-20261219'
$area='campaigns/r1-r2-cpu-v2-20261209/experiments/A3/A3-R1-20261219'
if ((git branch --show-current) -ne $branch -or (git remote get-url origin) -ne 'https://github.com/ihsenalaya/article2.git'){throw 'wrong worktree'}
$mutex=[System.Threading.Mutex]::new($false,'Local\RuntimeGuardA3Publish')
function Publish-Checkpoint {
  $old=git rev-parse HEAD
  $stamp=[DateTimeOffset]::UtcNow
  if (!(Test-Path "$area/checkpoints")) {New-Item -ItemType Directory "$area/checkpoints" | Out-Null}
  $slots=@(Get-ChildItem "$area/sessions/*/attempts/*/result.json" -File -ErrorAction SilentlyContinue|ForEach-Object {Get-Content -Raw -LiteralPath $_.FullName|ConvertFrom-Json})
  $count=@($slots | Where-Object { $_.status -eq 'accepted' -and $_.phase -eq 'primary'}).Count
  $row=@{utc=$stamp.ToString('o');previous=$old;completed=$count;planned=15;starts=[int](($slots | Where-Object { $_.status -eq 'accepted' -and $_.phase -eq 'primary'}|Measure-Object -Property concurrency -Sum).Sum);closed_attempts=$slots.Count}
  $row|ConvertTo-Json|Set-Content "$area/checkpoints/$($stamp.ToString('yyyyMMddTHHmmssZ')).json" -Encoding utf8NoBOM
  git add -f -- "$area/checkpoints"
  if ((Test-Path "$area/sessions")) {
    $files=@(Get-ChildItem "$area/sessions" -Recurse -File | Where-Object { $_.Name -match '^(cpu-(limit|restore)\.json|reports-[0-9]+\.json\.gz|power\.jsonl|progress\.jsonl|restored\.json|restart\.json|hosts\.json|preflight\.json|setup\.json|baseline\.json|cleanup\.json|hold\.json|calibrated\.json|result\.json|manifest\.json|raw\.tar\.gz|plan\.json|qualified\.json|admission(-anchors|-summary)?\.json|closure(-anchors|-summary)?\.json)$' } | ForEach-Object {
      if($_.Length -gt 75MB){throw 'oversize observation'}
      $_.FullName
    })
    for($i=0;$i -lt $files.Count;$i+=50){
      $paths=$files[$i..([Math]::Min($i+49,$files.Count-1))]
      git add -f -- @paths
      if($LASTEXITCODE){throw 'add failed'}
    }
  }
  $other=git diff --cached --name-only | Where-Object {!$_.StartsWith("$area/")}
  if ($other){throw 'staged path outside A3'}
  git -c gc.auto=0 commit -q -m "A3 checkpoint $($stamp.ToString('u')) - $count/15 launch series"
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
  for($i=0;$i -lt 180;$i++){
    if(Test-Path "$ReceiptDirectory/end-publishing"){return}
    Start-Sleep -Seconds 5
  }
}while($true)
