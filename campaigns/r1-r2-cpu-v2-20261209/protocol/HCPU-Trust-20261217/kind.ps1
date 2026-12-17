# Run in a fresh pwsh process. Target only a unique disposable Docker Desktop cluster.
$ErrorActionPreference='Stop'
$env:DOCKER_HOST='npipe:////./pipe/dockerDesktopLinuxEngine'
$env:DOCKER_CONTEXT='desktop-linux'
$env:KIND_EXPERIMENTAL_PROVIDER='docker'
$name='rg-lab-'+[guid]::NewGuid().ToString('N').Substring(0,12)
$work=Join-Path ([System.IO.Path]::GetTempPath()) $name
[void][System.IO.Directory]::CreateDirectory($work)
$env:KUBECONFIG=Join-Path $work config
$crd=Join-Path $PSScriptRoot '../../../../operator/config/crd/bases/aiops.imperium.io_runtimeplacementevidences.yaml'
function Invoke-LabKubectl {
  & kubectl --kubeconfig $env:KUBECONFIG --context "kind-$name" @args
  if ($LASTEXITCODE -ne 0) {throw 'local lab Kubernetes command failed'}
}
if (!(Test-Path -LiteralPath $crd)) {throw 'missing CRD'}
docker image inspect rg-trust:local17 --format '{{.Id}}'
if ($LASTEXITCODE) {throw 'local image not found'}
try {
  kind create cluster --name $name --image kindest/node:v1.35.0 --kubeconfig $env:KUBECONFIG --wait 120s
  if ($LASTEXITCODE) {throw 'kind creation failed'}
  $url=Invoke-LabKubectl config view --minify -o 'jsonpath={.clusters[0].cluster.server}'
  if ($url -notmatch '^https://127\.0\.0\.1:\d+$') {throw 'non-local server'}
  kind load docker-image rg-trust:local17 --name $name
  if ($LASTEXITCODE) {throw 'load failed'}
  Invoke-LabKubectl apply -f $crd
  Invoke-LabKubectl wait --for=condition=Established --timeout=45s crd/runtimeplacementevidences.aiops.imperium.io
  $obj=@{apiVersion='aiops.imperium.io/v1alpha1';kind='RuntimePlacementEvidence';metadata=@{name='schema-test'};spec=@{nodeName='lab';policyRef=@{name='fake'};targetRef=@{name='dummy'}}}
  $p=Join-Path $work fixture.json
  $obj|ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $p
  Invoke-LabKubectl create -f $p
  foreach ($algorithm in @('ed25519','ecdsa-p256-sha256','unsupported')) {
    $record=@{status=@{agentIntegrity=@{imageDigest=('lab.invalid/schema@sha256:'+'1'*64);digestVerified=$false};lossUnknown=$true;trustBinding=('a'*64);signature=@{algorithm=$algorithm;issuedAt='2026-12-17T00:00:00Z';expiresAt='2026-12-17T00:00:15Z';payloadDigest=('0'*64);signature=('0'*128)}}}
    $record|ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $p
    $result= & kubectl --kubeconfig $env:KUBECONFIG --context "kind-$name" patch rpe schema-test --subresource=status --type=merge --patch-file $p -o json 2>&1
    if ($algorithm -eq 'unsupported') {
      if (!$LASTEXITCODE -or ($result -join ' ') -notmatch 'Unsupported value') {throw 'unexpected invalid algorithm outcome'}
      'schema rejected unsupported algorithm'
    } else {
      if ($LASTEXITCODE) {throw ($result -join ' ')}
      $r=($result|ConvertFrom-Json).status
      if ($r.signature.algorithm -ne $algorithm -or !$r.lossUnknown -or $r.trustBinding -ne ('a'*64)) {throw 'schema mismatch'}
      "schema retained $algorithm"
    }
  }
  Invoke-LabKubectl apply -f (Join-Path $PSScriptRoot job.yaml)
  try {
    Invoke-LabKubectl wait --for=condition=complete --timeout=115s job/tpm-rehearsal
  } finally {Invoke-LabKubectl logs job/tpm-rehearsal}
} finally {
  kind delete cluster --name $name
  if ($LASTEXITCODE -or (kind get clusters) -contains $name) {throw "local cleanup unconfirmed for $name"}
  if(Test-Path -LiteralPath $env:KUBECONFIG){Remove-Item -LiteralPath $env:KUBECONFIG}
  if(Test-Path -LiteralPath (Join-Path $work fixture.json)){Remove-Item -LiteralPath (Join-Path $work fixture.json)}
  Remove-Item -LiteralPath $work -ErrorAction SilentlyContinue
  'Disposable local kind cluster removed'
}
