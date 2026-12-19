param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][string]$ReceiptDirectory, [switch]$Once)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $Repository
$branch='codex/d1-20261219'
$area='campaigns/r1-r2-cpu-v2-20261209/experiments/D1/D1-20261219'
if ((git branch --show-current) -ne $branch -or (git remote get-url origin) -ne 'https://github.com/ihsenalaya/article2.git'){throw 'wrong worktree'}
$mutex=[System.Threading.Mutex]::new($false,'Local\RuntimeGuardD1Publish')
function Publish-Checkpoint {
  $old=git rev-parse HEAD
  $stamp=[DateTimeOffset]::UtcNow
  if (!(Test-Path "$area/checkpoints")) {New-Item -ItemType Directory "$area/checkpoints" | Out-Null}
  $slots=@(Get-ChildItem "$area/sessions/*/attempts/*/result.json" -File -ErrorAction SilentlyContinue|ForEach-Object {Get-Content -Raw -LiteralPath $_.FullName|ConvertFrom-Json})
  $count=@($slots | Where-Object { $_.status -eq 'complete' -and $_.phase -eq 'study'}).Count*10
  $row=@{utc=$stamp.ToString('o');previous=$old;completed=$count;planned=40;closed_attempts=$slots.Count}
  $row|ConvertTo-Json|Set-Content "$area/checkpoints/$($stamp.ToString('yyyyMMddTHHmmssZ')).json" -Encoding utf8NoBOM
  $items=@(Get-ChildItem "$area" -File -Recurse|Where-Object {$_.Extension -in '.py','.ps1','.md','.json','.gz','.jsonl','.csv','.svg','.pdf' -or $_.Name -eq "SHA256SUMS"}|ForEach-Object {
      if($_.Length -gt 75MB){throw 'oversize observation'}
      $_.FullName
  })
  for($i=0;$i -lt $items.Count;$i+=50){
      $paths=$items[$i..([Math]::Min($i+49,$items.Count-1))]
      git add -f -- @paths
      if($LASTEXITCODE){throw 'add failed'}
  }
  $other=git diff --cached --name-only | Where-Object {!$_.StartsWith("$area/")}
  if ($other){throw 'staged path outside D1'}
  git -c gc.auto=0 commit -q -m "D1 checkpoint $($stamp.ToString('u')) - $count/40 functional pairs"
  if ($LASTEXITCODE){throw 'commit failed'}
  $head=git rev-parse HEAD
  $wslpath=(wsl.exe --exec wslpath -a ($Repository.Replace([char]92,[char]47))).Trim()
  if($LASTEXITCODE -or !$wslpath){throw 'WSL location'}
  wsl.exe --exec git -C "$wslpath" -c credential.helper= -c "credential.helper=!gh auth git-credential" push origin "HEAD:refs/heads/$branch"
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
  for($i=0;$i -lt 120;$i++){
    if(Test-Path "$ReceiptDirectory/end-publishing"){return}
    Start-Sleep -Seconds 5
  }
}while($true)
