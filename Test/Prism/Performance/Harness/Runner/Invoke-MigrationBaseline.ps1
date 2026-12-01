[CmdletBinding()]
param(
    [ValidateSet('DryRun','Run')][string]$Action='DryRun',
    [string]$OutputDirectory='',
    [string]$MigrationCommit='',
    [string]$ExpectedPrismSha256=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Repository=(Get-PrismRepositoryRoot)
$MatrixPath=Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json'
$Matrix=Get-Content -LiteralPath $MatrixPath -Raw | ConvertFrom-Json
if($Matrix.schema -ne 'PrismMeasurementMatrix/1' -or $Matrix.version -ne '1.3.0'){throw 'The migration plan requires matrix 1.3.0.'}
$Prism=Join-Path $Repository 'build/src/Prism.exe'
$Reference=Join-Path $Repository $Matrix.reference.repositoryPath
$Plans=@(
    @{id='vmess-tcp-none-duplex-c1-s1-w1-latency'; phase='Latency'; protocol='vmess'; arguments=@(); window='0 s warmup; 2.25 s; 200 open-loop requests at 100/s'},
    @{id='trojan-tls-none-duplex-c8-s1-w1-equal-load-cost'; phase='EqualLoad'; protocol='trojan'; arguments=@(); window='1 s warmup; 3 s; fixed 200-event replay, 8 users'},
    @{id='vless-xhttp-h2-down-c1-s64-w1-capacity'; phase='CapacityDown'; protocol='xhttp'; arguments=@('-XhttpDirect','-XhttpConnections','1','-XhttpStreamsPerConnection','64','-XhttpTotalStreams','64'); window='1 s warmup; 3 s; one verified H2 connection and 64 concurrent streams'},
    @{id='ss2022-udp-none-duplex-p512-a8-i8-w1-capacity'; phase='UdpLadder'; protocol='ss2022-udp'; arguments=@('-Associations','8','-InFlight','8','-PayloadBytes','512'); window='1 s warmup; 3 s; 8 associations, 8 in flight each'},
    @{id='vless-xudp-none-duplex-p512-a8-i8-w1-capacity'; phase='UdpLadder'; protocol='xudp'; arguments=@('-Associations','8','-InFlight','8','-PayloadBytes','512'); window='1 s warmup; 3 s; 8 associations, 8 in flight each'},
    @{id='trojan-tls-none-down-c256-s1-w1-slow-memory'; phase='Slow'; protocol='trojan'; arguments=@(); window='1 s warmup; 3 s; 256 established slow readers'}
)
$MatrixIds=@($Matrix.scenarios.id)
$MatrixIds+=@(foreach($S in $Matrix.scenarios | Where-Object {$_.PSObject.Properties.Name -contains 'idTemplate'}){
    foreach($B in $S.packetBytes){foreach($A in $S.associations){foreach($I in $S.inFlightPerAssociation){
        $S.idTemplate.Replace('{packetBytes}',"$B").Replace('{associations}',"$A").Replace('{inFlight}',"$I")
    }}}
})
foreach($Plan in $Plans){if($Plan.id -notin $MatrixIds){throw "Scenario missing from matrix: $($Plan.id)"}}
if(@($Plans.id | Select-Object -Unique).Count -ne 6){throw 'Migration plan must contain six distinct scenarios.'}

function Get-Inputs {
    $Files=@(Get-ChildItem -LiteralPath (Get-HarnessRoot) -File -Recurse | Where-Object Extension -in @('.ps1','.psm1','.json'))
    $Files+=@(Get-ChildItem -LiteralPath (Join-Path $Repository 'Test/Prism/Performance/Harness/Fixtures/Go/MatrixLoad') -File -Filter '*.go')
    $Files+=@(Get-ChildItem -LiteralPath (Join-Path $Repository 'Test/Prism/Performance/Harness/Fixtures/Go/UdpLadder') -File -Filter '*.go')
    $Files+=@(Get-Item -LiteralPath $Prism,$Reference,(Join-Path $Repository 'Scripts/InvokePrismGuarded.ps1'))
    return @($Files | Sort-Object FullName | ForEach-Object {
        [pscustomobject]@{path=$_.FullName.Substring($Repository.Length).TrimStart('\').Replace('\','/');sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}
    })
}
function Write-Manifest([string]$Path,$Data) {
    $Tmp="$Path.tmp"
    [IO.File]::WriteAllText($Tmp,($Data|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
    if(Test-Path -LiteralPath $Path){[IO.File]::Move($Tmp,$Path,$true)}else{[IO.File]::Move($Tmp,$Path)}
}
$InputList=@(Get-Inputs)
if(($InputList | Where-Object path -eq $Matrix.reference.repositoryPath).sha256 -ne $Matrix.reference.sha256){throw 'Pinned mihomo hash mismatch.'}
$Items=@(foreach($Plan in $Plans){for($Pair=1;$Pair -le 2;$Pair++){
    [pscustomobject]@{scenarioId=$Plan.id;pair=$Pair;phase=$Plan.phase;protocol=$Plan.protocol;arguments=@($Plan.arguments);window=$Plan.window;order=@('prism','mihomo');status='PLANNED';result='';exitCode=$null}
}})
$Manifest=[ordered]@{
    schema='PrismMigrationDetector/1';purpose='short exploratory migration regression detector; not G1 acceptance'
    action=$Action;matrixVersion=$Matrix.version;matrixSha256=(Get-FileHash -LiteralPath $MatrixPath -Algorithm SHA256).Hash
    requestedMigrationCommit=$MigrationCommit;observedHead=(& git -C $Repository rev-parse HEAD)
    sourceProvenance='A matching committed tree does not by itself prove the executable build provenance.'
    aa='NOT_ESTABLISHED';runOrder='fixed Prism then mihomo';pairsPerScenario=2
    invalidity='Retain invalid and failed pairs; do not replace or rerun in this batch.'
    prerequisites=@('Explicit migration-commit notification from the main session','Frozen committed product inputs and supplied Prism binary SHA256','No observed concurrent build; enforce frequency, CPU headroom and QPC gates','A/A must be established before interpreting comparative performance')
    inputs=$InputList;items=$Items
}
if($Action -eq 'DryRun'){
    $Manifest | ConvertTo-Json -Depth 30
    return
}
if($MigrationCommit -notmatch '^[a-fA-F0-9]{40}$' -or $MigrationCommit -ne $Manifest.observedHead){throw 'Run requires the explicitly authorized migration commit at HEAD.'}
if($ExpectedPrismSha256 -notmatch '^[a-fA-F0-9]{64}$' -or $ExpectedPrismSha256 -ne (Get-FileHash -LiteralPath $Prism -Algorithm SHA256).Hash){throw 'Run requires the expected frozen Prism executable SHA256.'}
if(@(& git -C $Repository status --porcelain --untracked-files=all -- Include Src CMakeLists.txt).Count){throw 'Product inputs are dirty; freeze them before running.'}
if(-not $OutputDirectory){throw 'Run requires a new workspace result directory.'}
$OutputDirectory=[IO.Path]::GetFullPath($OutputDirectory)
if(-not $OutputDirectory.StartsWith($Repository.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $OutputDirectory)){throw 'Result directory must be a new workspace path.'}
[void](New-Item -ItemType Directory -Path $OutputDirectory)
$ManifestPath=Join-Path $OutputDirectory 'manifest.json'
Write-Manifest $ManifestPath $Manifest
$Shell=(Get-Process -Id $PID).Path
$Index=0
foreach($Item in $Items){
    ++$Index
    $Current=@(Get-Inputs)
    if(($Current|ConvertTo-Json -Compress) -ne ($InputList|ConvertTo-Json -Compress) -or @(& git -C $Repository status --porcelain --untracked-files=all -- Include Src CMakeLists.txt).Count){
        $Item.status='SKIPPED_INPUT_CHANGED'
        Write-Manifest $ManifestPath $Manifest
        continue
    }
    $Filename='{0:D2}-pair-{1}.json' -f $Index,$Item.pair
    $ResultPath=Join-Path $OutputDirectory $Filename
    $Arguments=@('-NoProfile','-NonInteractive','-File',(Join-Path $PSScriptRoot '../Runner/Invoke-Harness.ps1'),'-Action','SelfTest','-Phase',$Item.phase,'-Protocol',$Item.protocol,'-ResultPath',$ResultPath)+@($Item.arguments)
    & $Shell @Arguments | Out-Host
    $Item.exitCode=$LASTEXITCODE
    $Item.result=$Filename
    if(Test-Path -LiteralPath $ResultPath){
        $Result=Get-Content -LiteralPath $ResultPath -Raw|ConvertFrom-Json
        if($Result.schema -eq 'PrismMeasurementHarnessSelfTest/1'){$Item.status=$Result.assessment.status}else{$Item.status='INFRA_FAILURE'}
    }else{$Item.status='INFRA_FAILURE'}
    $Current=@(Get-Inputs)
    if(($Current|ConvertTo-Json -Compress) -ne ($InputList|ConvertTo-Json -Compress) -or @(& git -C $Repository status --porcelain --untracked-files=all -- Include Src CMakeLists.txt).Count){$Item.status='INVALID_INPUT_CHANGED'}
    Write-Manifest $ManifestPath $Manifest
}
$Lines=[Collections.Generic.List[string]]::new()
$Lines.Add('# 精简迁移回退探测')
$Lines.Add('')
$Lines.Add('短窗口探索；不属于 G1 验收。A/A 未建立前不得解释比较性能。')
$Lines.Add('')
$Lines.Add('| 场景 | 对 | 状态 | 原始结果 |')
$Lines.Add('|---|---:|---|---|')
foreach($Item in $Items){$Lines.Add("| $($Item.scenarioId) | $($Item.pair) | $($Item.status) | $($Item.result) |")}
[IO.File]::WriteAllText((Join-Path $OutputDirectory 'summary.md'),($Lines -join "`n")+"`n",[Text.UTF8Encoding]::new($false))
$Manifest | ConvertTo-Json -Depth 30
