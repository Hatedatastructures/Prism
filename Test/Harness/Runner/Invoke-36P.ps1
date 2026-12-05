[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory,[string]$UdpQualificationArchive='',[string]$XhttpQualificationArchive='',
 [string]$TrojanEqualQualificationArchive='',[string]$TrojanSlowQualificationArchive='',
 [ValidateSet('all','ss2022-8x8','xudp-8x8','xhttp-64','trojan-equal','trojan-slow','trojan-both')][string]$Scenario='all',
 [datetime]$WindowDeadlineUtc=[datetime]::MaxValue,[switch]$PlanOnly,[switch]$Resume)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/SrcId.psm1')
$root=(Get-PrismRepositoryRoot)
$out=[IO.Path]::GetFullPath($OutputDirectory)
if(-not $out.StartsWith($root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $out -PathType Container)){throw 'Output directory must exist in workspace.'}
$manifestPath=Join-Path $out 'batch.json'
if((Test-Path -LiteralPath $manifestPath) -ne [bool]$Resume){throw 'Resume requires an existing manifest; a new batch requires an empty destination.'}
if(-not $PlanOnly -and $WindowDeadlineUtc -eq [datetime]::MaxValue){throw 'A scheduled window deadline is required.'}
$matrix=Get-Content -Raw (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json')|ConvertFrom-Json
if($matrix.version -ne '1.7.0'){throw 'Wrong matrix version.'}
$batchRunnerHash=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
$prism=(Get-FileHash (Join-Path $root 'build/src/Prism.exe')).Hash
if(-not $env:PRISM_HARNESS_EXPECT_PRISM_SHA256 -or $prism -ne $env:PRISM_HARNESS_EXPECT_PRISM_SHA256){throw 'Frozen Prism identity missing or incorrect.'}
$source=Get-HarnessSourceIdentity $root
if(-not $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256 -or $source.sourceSha256 -ne $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256){throw 'Frozen source identity missing or incorrect.'}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$qualificationHash=$null;$udpIdentities=@{}
if($Scenario -in @('all','ss2022-8x8','xudp-8x8')){
 if(-not $UdpQualificationArchive){throw 'UDP scenarios require the four-shard qualification archive.'}
 Import-Module (Join-Path $PSScriptRoot '../Core/UdpFix.psm1') -Force
 Import-Module (Join-Path $PSScriptRoot '../Core/UdpQual.psm1') -Force
 $prepared=Test-PreparedUdpFixture $root $env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST
 $qualification=[IO.Path]::GetFullPath($UdpQualificationArchive)
 $zip=[IO.Compression.ZipFile]::OpenRead($qualification)
 try {
  $udpWanted=@(if($Scenario -eq 'ss2022-8x8'){'ss2022'}elseif($Scenario -eq 'xudp-8x8'){'xudp'}else{'ss2022';'xudp'})
  foreach($protocol in $udpWanted) {
   $items=@($zip.Entries|Where-Object Name -eq "$protocol.json")
   if($items.Count -ne 1){throw 'UDP qualification archive is incomplete.'}
   $reader=[IO.StreamReader]::new($items[0].Open())
   try{$q=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
   $expectedProtocol=if($protocol -eq 'ss2022'){'ss2022-udp'}else{'xudp'}
   $check=Test-HarnessUdpQualification $q $expectedProtocol $matrix
   if(-not $check.valid){throw "UDP four-shard qualification is invalid: $($check.reasons -join ',')"}
   $paths=@{prism=(Join-Path $root 'build/src/Prism.exe');mihomo=(Join-Path $root 'build/Mihomo-v1.19.32-mihomo.exe');client=$prepared.path;target=(Join-Path $root 'build/Test/Prism/Integration/InteropUdpEchoTarget.exe');matrix=(Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json');runner=(Join-Path $PSScriptRoot '../Scenarios/Invoke-ULad.ps1');adapter=(Join-Path $PSScriptRoot '../Adapters/ProtoAds.psm1');telemetry=(Join-Path $PSScriptRoot '../Platform/WinTrace.psm1');assessment=(Join-Path $PSScriptRoot '../Core/Assessment.psm1');fixtureGoMod=(Join-Path $root 'Test/Harness/Fixtures/Go/go.mod');fixtureGoSum=(Join-Path $root 'Test/Harness/Fixtures/Go/go.sum');paths=(Join-Path $PSScriptRoot '../Core/Paths.psm1');fixtureSource=(Join-Path $root 'Test/Harness/Fixtures/Go/UdpLadder/Main.go');fixtureClock=(Join-Path $root 'Test/Harness/Fixtures/Go/UdpLadder/WinClk.go');windowPlan=(Join-Path $PSScriptRoot '../Core/WindowPlan.psm1');udpShards=(Join-Path $PSScriptRoot '../Core/UdpShards.psm1')}
   foreach($key in $paths.Keys){if((Get-FileHash -LiteralPath $paths[$key] -Algorithm SHA256).Hash -ne $q.identity.$key){throw "UDP qualification identity changed: $key"}}
   if($q.identity.gitHead -ne $source.gitHead -or $q.identity.sourceSha256 -ne $source.sourceSha256){throw 'UDP qualification source identity changed.'}
   $udpIdentities[$protocol]=@($q.identity.PSObject.Properties|Sort-Object Name|ForEach-Object {$_.Name+'='+[string]$_.Value}) -join '|'
  }
 } finally {$zip.Dispose()}
 $qualificationHash=(Get-FileHash -LiteralPath $qualification -Algorithm SHA256).Hash
}
$xhttpQualificationHash=$null;$xhttpIdentity=$null
if($Scenario -in @('all','xhttp-64')){
 if(-not $XhttpQualificationArchive){throw 'XHTTP requires a valid eight-shard qualification archive.'}
 Import-Module (Join-Path $PSScriptRoot '../Core/XShards.psm1') -Force
 $xhttpQualification=[IO.Path]::GetFullPath($XhttpQualificationArchive)
 $zip=[IO.Compression.ZipFile]::OpenRead($xhttpQualification)
 try{
  $items=@($zip.Entries|Where-Object Name -eq 'xhttp-qualification.json')
  if($items.Count -ne 1){throw 'XHTTP qualification archive is incomplete.'}
  $reader=[IO.StreamReader]::new($items[0].Open());try{$xhttpQualified=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
 }finally{$zip.Dispose()}
 $xhttpCheck=Test-HarnessXhttpShardTrend $xhttpQualified
 if(-not $xhttpCheck.valid){throw "XHTTP eight-shard qualification is invalid: $($xhttpCheck.reasons -join ',')"}
 $xhttpPaths=@{prism=(Join-Path $root 'build/src/Prism.exe');mihomo=(Join-Path $root 'build/Mihomo-v1.19.32-mihomo.exe');matrix=(Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json');runner=(Join-Path $PSScriptRoot '../Scenarios/Invoke-VmSt.ps1');assessment=(Join-Path $PSScriptRoot '../Core/Assessment.psm1');telemetry=(Join-Path $PSScriptRoot '../Platform/WinTrace.psm1');adapter=(Join-Path $PSScriptRoot '../Adapters/VmessAd.psm1');protocolAdapter=(Join-Path $PSScriptRoot '../Adapters/ProtoAds.psm1');guard=(Join-Path $root 'Scripts/Guard.ps1');fixtureGoMod=(Join-Path $root 'Test/Harness/Fixtures/Go/go.mod');fixtureGoSum=(Join-Path $root 'Test/Harness/Fixtures/Go/go.sum');paths=(Join-Path $PSScriptRoot '../Core/Paths.psm1');fixtureSource=(Join-Path $root 'Test/Harness/Fixtures/Go/MatrixLoad/Main.go');fixtureReplay=(Join-Path $root 'Test/Harness/Fixtures/Go/MatrixLoad/Replay.go');fixtureXhttp=(Join-Path $root 'Test/Harness/Fixtures/Go/MatrixLoad/Xhttp.go');fixtureClock=(Join-Path $root 'Test/Harness/Fixtures/Go/MatrixLoad/WinClk.go');windowPlan=(Join-Path $PSScriptRoot '../Core/WindowPlan.psm1');xhttpShards=(Join-Path $PSScriptRoot '../Core/XShards.psm1');harnessLauncher=(Join-Path $PSScriptRoot '../Runner/Invoke-Run.ps1');harnessRun=(Join-Path $PSScriptRoot '../Runner/Invoke-HRun.ps1');hostProcessObservation=(Join-Path $PSScriptRoot '../Platform/HostProc.psm1')}
 foreach($key in $xhttpPaths.Keys){if($xhttpQualified.identity.PSObject.Properties.Name -notcontains $key -or (Get-FileHash -LiteralPath $xhttpPaths[$key] -Algorithm SHA256).Hash -ne $xhttpQualified.identity.$key){throw "XHTTP qualification identity changed: $key"}}
 if($xhttpQualified.identity.gitHead -ne $source.gitHead -or $xhttpQualified.identity.sourceSha256 -ne $source.sourceSha256 -or -not $xhttpQualified.identity.fixture){throw 'XHTTP qualification source or fixture identity changed.'}
 $xhttpIdentity=@($xhttpQualified.identity.PSObject.Properties|Sort-Object Name|ForEach-Object {$_.Name+'='+[string]$_.Value}) -join '|'
 $xhttpQualificationHash=(Get-FileHash -LiteralPath $xhttpQualification -Algorithm SHA256).Hash
}
$trojanQualificationHashes=@{};$trojanIdentities=@{}
$trojanWanted=@(if($Scenario -eq 'trojan-both'){'trojan-equal';'trojan-slow'}elseif($Scenario -in @('trojan-equal','trojan-slow')){$Scenario})
if($trojanWanted.Count -gt 0){
 Import-Module (Join-Path $PSScriptRoot '../Adapters/TrojanQual.psm1') -Force
 foreach($wanted in $trojanWanted){
  $path=if($wanted -eq 'trojan-equal'){$TrojanEqualQualificationArchive}else{$TrojanSlowQualificationArchive}
  if(-not $path){throw "Trojan scenario requires a valid qualification archive: $wanted"}
  $path=[IO.Path]::GetFullPath($path)
  $zip=[IO.Compression.ZipFile]::OpenRead($path)
  try {
   $items=@($zip.Entries|Where-Object Name -eq 'pair.json');$plans=@($zip.Entries|Where-Object Name -eq 'qualification-plan.json')
   if($items.Count -ne 1 -or $plans.Count -ne 1){throw 'Trojan qualification archive is incomplete.'}
   $reader=[IO.StreamReader]::new($items[0].Open());try{$q=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
   $reader=[IO.StreamReader]::new($plans[0].Open());try{$qp=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
  } finally {$zip.Dispose()}
  if($qp.schema -ne 'PrismTrojanQualificationPlan/2' -or $qp.scenario -ne $wanted -or $qp.matrixVersion -ne $matrix.version -or
     $qp.gitHead -ne $source.gitHead -or $qp.sourceSha256 -ne $source.sourceSha256 -or
     $qp.prismSha256 -ne $prism -or $qp.batchRunnerSha256 -ne $batchRunnerHash -or
     $qp.qualificationRunnerSha256 -ne (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Invoke-TQua.ps1') -Algorithm SHA256).Hash -or
     $qp.qualificationGateSha256 -ne (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Adapters/TrojanQual.psm1') -Algorithm SHA256).Hash){throw "Trojan qualification plan or input changed: $wanted"}
  Test-HarnessTrojanIdentity $q.identity $root
  $check=Test-HarnessTrojanPair $q $wanted $matrix
  if(-not $check.valid){throw "Trojan qualification is invalid: $wanted $($check.reasons -join ',')"}
  $trojanIdentities[$wanted]=@($q.identity.PSObject.Properties|Sort-Object Name|ForEach-Object {$_.Name+'='+[string]$_.Value}) -join '|'
  $trojanQualificationHashes[$wanted]=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
 }
}
$runner=Join-Path $PSScriptRoot '../Runner/Invoke-Run.ps1'
$shell=(Get-Process -Id $PID).Path
$cleaner=Join-Path $root '.codex/scripts/CleanupPrismArtifacts.ps1'
$scratch=[IO.Path]::GetFullPath($env:PRISM_HARNESS_BATCH_SCRATCH)
$build=[IO.Path]::GetFullPath((Join-Path $root 'build'))
if(-not [IO.Path]::GetDirectoryName($scratch).Equals($build,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($scratch) -notmatch '^MeasurementHarness-\d{8}-\d{6}-[a-fA-F0-9]{32}$' -or -not (Test-Path $scratch -PathType Container)){throw 'Batch scratch must be an existing task-owned MeasurementHarness directory.'}
$scenarios=@(
 @{id='ss2022-8x8';args=@('-Phase','UdpLadder','-Protocol','ss2022-udp','-Associations','8','-InFlight','8','-PayloadBytes','512','-ClientShards','4')},
 @{id='xudp-8x8';args=@('-Phase','UdpLadder','-Protocol','xudp','-Associations','8','-InFlight','8','-PayloadBytes','512','-ClientShards','4')},
 @{id='xhttp-64';args=@('-Phase','CapacityDown','-Protocol','xhttp','-XhttpDirect','-XhttpConnections','64','-XhttpStreamsPerConnection','1','-XhttpTotalStreams','64','-XhttpClientShards','8')},
 @{id='trojan-equal';args=@('-Phase','EqualLoad','-Protocol','trojan')},
 @{id='trojan-slow';args=@('-Phase','Slow','-Protocol','trojan')}
)
if($Scenario -eq 'all'){$scenarios=@($scenarios|Where-Object {$_.id -in @('ss2022-8x8','xudp-8x8','xhttp-64')})}
elseif($Scenario -eq 'trojan-both'){$scenarios=@($scenarios|Where-Object {$_.id -in @('trojan-equal','trojan-slow')})}
else{$scenarios=@($scenarios|Where-Object {$_.id -eq $Scenario})}
$order=@('prism','mihomo','mihomo','prism','prism','mihomo')
$plan=@($scenarios|ForEach-Object {[ordered]@{id=$_.id;arguments=$_.args}})
if($Resume){
 $manifest=Get-Content -Raw -LiteralPath $manifestPath|ConvertFrom-Json -AsHashtable
 if($manifest.schema -ne 'PrismSixPairs/2' -or $manifest.state -ne 'WINDOW_ENDING' -or $manifest.matrixVersion -ne $matrix.version -or $manifest.batchRunnerSha256 -ne $batchRunnerHash -or $manifest.prismSha256 -ne $prism -or $manifest.gitHead -ne $source.gitHead -or $manifest.sourceSha256 -ne $source.sourceSha256 -or $manifest.udpQualificationSha256 -ne $qualificationHash -or $manifest.xhttpQualificationSha256 -ne $xhttpQualificationHash -or ($manifest.plan|ConvertTo-Json -Depth 10 -Compress) -ne ($plan|ConvertTo-Json -Depth 10 -Compress) -or ($manifest.firstArmOrder -join ',') -ne ($order -join ',')){throw 'Existing batch identity or plan does not permit resume.'}
 if($trojanWanted.Count -gt 0){foreach($wanted in $trojanWanted){if(-not $manifest.trojanQualificationSha256.ContainsKey($wanted) -or $manifest.trojanQualificationSha256[$wanted] -ne $trojanQualificationHashes[$wanted]){throw 'Existing Trojan qualification identity does not permit resume.'}}}
 foreach($old in @($manifest.scenarios)){
  $index=0
  foreach($entry in @($old.pairs)){$index++;$path=Join-Path $out $entry.archive;if($entry.pair -ne $index -or $entry.first -ne $order[$index-1] -or -not(Test-Path $path) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.archiveSha256){throw 'Existing pair archive or order failed verification.'}}
 }
 if($PlanOnly){[pscustomobject]@{status='RESUME_READY';scenarios=@($manifest.scenarios|ForEach-Object {@{id=$_.id;pairs=@($_.pairs).Count}})}|ConvertTo-Json -Depth 5;return}
 $manifest['resumeWindows']=@($manifest.windowDeadlineUtc,$WindowDeadlineUtc.ToString('o'));$manifest.state='RUNNING'
} else {
 $manifest=[ordered]@{schema='PrismSixPairs/2';matrixVersion=$matrix.version;batchRunnerSha256=$batchRunnerHash;gitHead=$source.gitHead;sourceSha256=$source.sourceSha256;prismSha256=$prism;udpQualificationSha256=$qualificationHash;xhttpQualificationSha256=$xhttpQualificationHash;plan=$plan;firstArmOrder=$order;window='15s warmup, 30s measurement';windowDeadlineUtc=$WindowDeadlineUtc.ToString('o');interval='paired log ratio, two-sided 95% t df=5; only if all 6 pairs valid';policy='retain invalid pairs; no replacement';state=if($PlanOnly){'PLANNED'}else{'RUNNING'};scenarios=@()}
 if($trojanWanted.Count -gt 0){$manifest['trojanQualificationSha256']=$trojanQualificationHashes;$manifest['window']='EqualLoad: 1s warmup, 3s measurement; Slow: 1s warmup, 30s measurement';$manifest['metrics']=@{ 'trojan-equal'='ingress CPU seconds per GiB'; 'trojan-slow'='ingress peak private bytes' }}
}
function Save-Manifest{[IO.File]::WriteAllText($manifestPath,($manifest|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))}
Save-Manifest
if($PlanOnly){$manifest|ConvertTo-Json -Depth 20;return}
foreach($ScenarioSpec in $scenarios){
 $entries=[Collections.Generic.List[object]]::new();$baseline=$null
 $prior=@($manifest.scenarios|Where-Object {$_.id -eq $ScenarioSpec.id})
 if($prior.Count -gt 1){throw 'Duplicate scenario in prior manifest.'}
 if($prior.Count -eq 1){
  $scenarioResult=$prior[0];foreach($item in @($scenarioResult.pairs)){$entries.Add($item)}
  if($entries.Count -gt 6){throw 'Too many prior pairs.'}
  if($entries.Count -gt 0){
   $priorZip=[IO.Compression.ZipFile]::OpenRead((Join-Path $out $entries[0].archive))
   try{$item=@($priorZip.Entries|Where-Object Name -eq 'pair.json');if($item.Count -ne 1){throw 'Prior identity unavailable.'};$reader=[IO.StreamReader]::new($item[0].Open());try{$priorResult=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()};$baseline=@($priorResult.identity.PSObject.Properties|Sort-Object Name|ForEach-Object {$_.Name+'='+[string]$_.Value}) -join '|'}finally{$priorZip.Dispose()}
  }
 } else {$scenarioResult=[ordered]@{id=$ScenarioSpec.id;validPairs=0;pairs=@();estimate=$null};$manifest.scenarios+=@($scenarioResult);Save-Manifest}
 for($i=$entries.Count;$i -lt 6;$i++){
  if(([datetime]$WindowDeadlineUtc-[datetime]::UtcNow).TotalSeconds -lt 180){$manifest.state='WINDOW_ENDING';Save-Manifest;Write-Host 'WINDOW_ENDING: insufficient time for another pair';return}
  if((Get-FileHash (Join-Path $root 'build/src/Prism.exe')).Hash -ne $prism){throw 'Prism binary changed; batch aborted.'}
  $now=Get-HarnessSourceIdentity $root
  if($now.gitHead -ne $source.gitHead -or $now.sourceSha256 -ne $source.sourceSha256){throw 'Frozen production source changed; batch aborted.'}
  $name=('{0}-{1}' -f $ScenarioSpec.id,($i+1));$dir=Join-Path $scratch $name;[void](New-Item -ItemType Directory -Path $dir)
  $result=Join-Path $dir 'pair.json'
  $args=@('-NoProfile','-NonInteractive','-File',$runner,'-Action','SelfTest')+$ScenarioSpec.args+@('-FormalWindow','-ResultPath',$result)
  if($order[$i] -eq 'mihomo'){$args+=@('-ReferenceFirst')}
  Write-Host "PAIR_START $name first=$($order[$i])"
  & $shell @args
  $exitCode=$LASTEXITCODE;$record=$null;$reason=@();$p=$null;$ref=$null;$identityChanged=$false;$trojanCheck=$null
  if($exitCode -ne 0){$reason+=@("runner_exit=$exitCode")}
  if(Test-Path $result){$record=Get-Content -Raw $result|ConvertFrom-Json}
  if($null -eq $record -or $record.schema -ne 'PrismMeasurementHarnessSelfTest/1'){$reason+=@('missing_or_infrastructure_failure')}
  else {
   if($record.matrixVersion -ne '1.7.0'){$reason+=@('matrix_mismatch')}
   if($record.assessment.status -ne 'VALID'){$reason+=@($record.assessment.reasons)}
   $p=@($record.arms|Where-Object implementation -eq 'prism');$ref=@($record.arms|Where-Object implementation -eq 'mihomo')
   if($p.Count -ne 1 -or $ref.Count -ne 1){$reason+=@('arms_missing')}else{$p=$p[0];$ref=$ref[0];if($record.arms[0].implementation -ne $order[$i]){$reason+=@('order_mismatch')}}
   $identity=@($record.identity.PSObject.Properties | Sort-Object Name | ForEach-Object { $_.Name + '=' + [string]$_.Value }) -join '|'
   if($ScenarioSpec.id -in @('ss2022-8x8','xudp-8x8')){
    $protocol=if($ScenarioSpec.id -eq 'ss2022-8x8'){'ss2022'}else{'xudp'}
    if($identity -ne $udpIdentities[$protocol]){$reason+=@('udp_qualification_identity_changed');$identityChanged=$true}
   }
   if($ScenarioSpec.id -eq 'xhttp-64' -and $identity -ne $xhttpIdentity){$reason+=@('xhttp_qualification_identity_changed');$identityChanged=$true}
   if($ScenarioSpec.id -in @('trojan-equal','trojan-slow')){
    if($identity -ne $trojanIdentities[$ScenarioSpec.id]){$reason+=@('trojan_qualification_identity_changed');$identityChanged=$true}
    $trojanCheck=Test-HarnessTrojanPair $record $ScenarioSpec.id $matrix
    if(-not $trojanCheck.valid){$reason+=@($trojanCheck.reasons)}
   }
   if($null -eq $baseline){$baseline=$identity}elseif($baseline -ne $identity){$reason+=@('batch_identity_changed')}
  }
  $entry=[ordered]@{pair=$i+1;first=$order[$i];exitCode=$exitCode;status=if($reason.Count){'INVALID'}else{'VALID'};reasons=$reason;prismMbps=if($p){[double]$p.workload.goodputBytesPerSecond*8/1e6}else{$null};mihomoMbps=if($ref){[double]$ref.workload.goodputBytesPerSecond*8/1e6}else{$null};prismBytes=if($p){$p.workload.verifiedBytes}else{$null};mihomoBytes=if($ref){$ref.workload.verifiedBytes}else{$null};archive="$name.zip"}
  if($ScenarioSpec.id -in @('trojan-equal','trojan-slow')){
   $entry['metricName']=if($ScenarioSpec.id -eq 'trojan-equal'){'ingressCpuSecondsPerGiB'}else{'ingressPeakPrivateBytes'}
   $entry['metricUnit']=if($ScenarioSpec.id -eq 'trojan-equal'){'CPU seconds per GiB'}else{'bytes'}
   $entry['prismMetric']=if($trojanCheck -and $trojanCheck.metrics.ContainsKey('prism')){$trojanCheck.metrics.prism.value}else{$null}
   $entry['mihomoMetric']=if($trojanCheck -and $trojanCheck.metrics.ContainsKey('mihomo')){$trojanCheck.metrics.mihomo.value}else{$null}
   $entry['metricDetails']=if($trojanCheck){$trojanCheck.metrics}else{$null}
  }
  $archive=Join-Path $out "$name.zip"
  Compress-Archive -LiteralPath $dir -DestinationPath $archive -CompressionLevel Optimal
  $zip=[IO.Compression.ZipFile]::OpenRead($archive)
  try {
   $files=@(Get-ChildItem -LiteralPath $dir -File -Recurse)
   if($zip.Entries.Count -ne $files.Count){throw 'Archive file count mismatch.'}
   foreach($file in $files){$relative=$file.FullName.Substring($dir.Length+1).Replace('\','/');$z=@($zip.Entries|Where-Object {$_.FullName.Replace('\','/').EndsWith('/'+$relative)});if($z.Count -ne 1){throw 'Archive entry mismatch.'};$stream=$z[0].Open();try{$hash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash}finally{$stream.Dispose()};if($hash -ne (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash){throw 'Archive hash mismatch.'}}
  } finally {$zip.Dispose()}
  $entry.archiveSha256=(Get-FileHash $archive -Algorithm SHA256).Hash
  $dry=& $cleaner -Path $dir -AnyBuildPath -DryRun|Out-String
  if($dry -notmatch 'DRY_RUN_ELIGIBLE'){throw 'Pair evidence directory cleanup refused after archive verification.'}
  & $cleaner -Path $dir -AnyBuildPath|Out-Null
  $entries.Add([pscustomobject]$entry)
  $scenarioResult.pairs=@($entries);$scenarioResult.validPairs=@($entries|Where-Object status -eq 'VALID').Count;Save-Manifest
  Write-Host "PAIR_END $name $($entry.status)"
  if($identityChanged){$manifest.state='IDENTITY_CHANGED';Save-Manifest;throw 'Qualification fixture or input identity changed; batch stopped.'}
 }
 $isTrojan=$ScenarioSpec.id -in @('trojan-equal','trojan-slow')
 $valid=@(if($isTrojan){$entries|Where-Object {$_.status -eq 'VALID' -and $_.prismMetric -gt 0 -and $_.mihomoMetric -gt 0}}else{$entries|Where-Object {$_.status -eq 'VALID' -and $_.prismMbps -gt 0 -and $_.mihomoMbps -gt 0}})
 $estimate=$null
 if($isTrojan){$metricName=if($ScenarioSpec.id -eq 'trojan-equal'){'ingressCpuSecondsPerGiB'}else{'ingressPeakPrivateBytes'};$estimate=Get-HarnessTrojanEstimate @($entries) $metricName}
 elseif($valid.Count -eq 6){$d=@($valid|ForEach-Object {[Math]::Log($_.prismMbps/$_.mihomoMbps)});$mean=($d|Measure-Object -Average).Average;$ss=0.0;foreach($v in $d){$ss+=($v-$mean)*($v-$mean)};$margin=2.57058183661474*[Math]::Sqrt($ss/5.0/6.0);$lo=[Math]::Exp($mean-$margin);$hi=[Math]::Exp($mean+$margin);$estimate=[ordered]@{geometricRatio=[Math]::Exp($mean);ci95Lower=$lo;ci95Upper=$hi;interpretation=if($lo -gt 1){'above'}elseif($hi -lt 1){'below'}else{'uncertain'}}}
 $scenarioResult.validPairs=$valid.Count;$scenarioResult.pairs=@($entries);$scenarioResult.estimate=$estimate
 Save-Manifest
}
$manifest.state='COMPLETE';Save-Manifest
$manifest|ConvertTo-Json -Depth 20
