[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Smoke','DirectSmoke','DownDiagnostic','AA','Latency','Slow','Churn30','Datagram','UdpLadder','EqualLoad','Mixed','Overload','CapacityDown','CapacityUp')][string]$Phase,
    [ValidateSet('vmess','trojan','xhttp','ss2022-udp','xudp','trusttunnel')][string]$Protocol = 'vmess',
    [ValidateRange(1,64)][int]$Streams = 1,
    [ValidateSet(0,1,8)][int]$ExploratoryWorkers = 0,
    [switch]$XhttpDirect,
    [ValidateRange(1,64)][int]$XhttpConnections = 1,
    [ValidateRange(1,64)][int]$XhttpStreamsPerConnection = 1,
    [ValidateRange(0,256)][int]$XhttpTotalStreams = 0,
    [ValidateSet(1,4,8)][int]$XhttpClientShards = 1,
    [switch]$FormalWindow,
    [switch]$ReferenceFirst,
    [ValidateRange(0,1000)][int]$OverloadSteadyRate = 0,
    [ValidateRange(0,1000)][int]$OverloadBurstRate = 0,
    [ValidateRange(1,600)][int]$OverloadSteadySeconds = 240,
    [ValidateRange(1,600)][int]$OverloadBurstSeconds = 120,
    [ValidateRange(1,600)][int]$OverloadRecoverySeconds = 240,
    [ValidateRange(1,64)][int]$OverloadSlowReaders = 1,
    [ValidateRange(1,64)][int]$OverloadSlowWriters = 1,
    [ValidateRange(1,65536)][int]$OverloadSlowBytes = 1024,
    [switch]$ProfileClient,
    [switch]$SampleClientValidation,
    [ValidateSet(1,4)][int]$ClientShards = 1,
    [ValidateSet(1,8,64)][int]$Associations = 1,
    [ValidateSet(1,8,64)][int]$InFlight = 1,
    [ValidateSet(64,512,1200)][int]$PayloadBytes = 512,
    [string]$RuntimeDirectory = '',
    [Parameter(Mandatory)][string]$ResultPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($ExploratoryWorkers -and ($FormalWindow -or $ProfileClient -or $SampleClientValidation -or $XhttpDirect -or $XhttpClientShards -ne 1 -or -not (($Phase -eq 'CapacityDown' -and $Protocol -in @('vmess','trojan') -and $ClientShards -eq 1) -or ($Phase -eq 'UdpLadder' -and $Protocol -in @('ss2022-udp','xudp'))))) { throw 'Exploratory workers require an unprofiled TCP CapacityDown or UDP UdpLadder self-test.' }
if($FormalWindow -and $Phase -notin @('Latency','EqualLoad','Mixed','Overload','CapacityDown','CapacityUp','Slow','UdpLadder')) { throw 'Formal windows are only defined for selected matrix phases.' }
if($Phase -in @('Mixed','Overload') -and $Protocol -notin @('vmess','trojan')) { throw 'Mixed and overload replay require VMess or Trojan.' }
if($Phase -eq 'Overload' -and ($OverloadSteadyRate -lt 1 -or $OverloadBurstRate -le $OverloadSteadyRate -or
    $OverloadSteadySeconds+$OverloadBurstSeconds+$OverloadRecoverySeconds -gt 600 -or $ProfileClient -or $SampleClientValidation)) {
    throw 'Overload requires preselected steady/burst rates and at most 600 offered seconds, without profiling.'
}
if($ProfileClient -and $Phase -eq 'Datagram') { throw 'CPU profiling is unavailable for this fixture.' }
if($ClientShards -ne 1 -and ($Phase -ne 'UdpLadder' -or $Associations % $ClientShards -ne 0 -or $ProfileClient)){throw 'Sharded UDP requires evenly divided associations and no CPU profile.'}
if($SampleClientValidation -and (-not $XhttpDirect -or $Phase -ne 'CapacityDown' -or $ProfileClient)) { throw 'Sampled validation is restricted to unprofiled direct XHTTP download diagnostics.' }
if ($Phase -in @('DirectSmoke','Churn30') -and $Protocol -ne 'trojan') { throw 'Direct churn phases require the Trojan diagnostic transport.' }
if ($Phase -in @('Datagram','UdpLadder') -and $Protocol -notin @('ss2022-udp','xudp')) { throw 'Datagram self-tests support SS2022 UDP and XUDP.' }
if ($Phase -notin @('Datagram','UdpLadder') -and $Protocol -notin @('vmess','trojan','xhttp','trusttunnel')) { throw 'This phase supports VMess, Trojan, XHTTP or TrustTunnel only.' }
if ($Protocol -eq 'trusttunnel' -and $Streams -ne 1) { throw 'TrustTunnel adapter currently supports a single H2 stream.' }
if ($XhttpDirect -and ($Protocol -ne 'xhttp' -or $Phase -notin @('AA','CapacityDown','CapacityUp'))) { throw 'Controlled XHTTP streams require an XHTTP capacity or A/A self-test.' }
if ($XhttpDirect -and ($XhttpConnections * $XhttpStreamsPerConnection -gt 256 -or ($XhttpTotalStreams -ne 0 -and $XhttpTotalStreams -ne $XhttpConnections * $XhttpStreamsPerConnection))) { throw 'Invalid XHTTP physical connection / total stream plan.' }
if ($XhttpClientShards -gt 1 -and (-not $XhttpDirect -or $Phase -ne 'CapacityDown' -or $XhttpConnections -ne 64 -or $XhttpStreamsPerConnection -ne 1 -or $XhttpTotalStreams -ne 64 -or $SampleClientValidation)) { throw 'Sharded XHTTP requires full-validation 64x1 download.' }
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Repository = (Get-PrismRepositoryRoot)
Import-Module (Join-Path $PSScriptRoot '../Core/BuildAct.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/UdpFix.psm1') -Force
$Build = [IO.Path]::GetFullPath((Join-Path $Repository 'build'))
$WorkspacePrefix = $Repository.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
$ResultPath = [IO.Path]::GetFullPath($ResultPath)
if (-not $ResultPath.StartsWith($WorkspacePrefix,[StringComparison]::OrdinalIgnoreCase) -or
    -not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($ResultPath)) -PathType Container)) {
    throw 'The result parent must already exist inside the workspace.'
}
foreach ($Suffix in @('','.md','.journal.jsonl','.guard.json','.guard.jsonl','.build.guard.json','.build.guard.jsonl','.prism.guard.json','.prism.guard.jsonl','.mihomo.guard.json','.mihomo.guard.jsonl','.cleanup.json','.recovered.json')) {
    if (Test-Path -LiteralPath "$ResultPath$Suffix") { throw 'A result, journal, or receipt already exists.' }
}
if($ProfileClient -and @(Get-ChildItem -LiteralPath ([IO.Path]::GetDirectoryName($ResultPath)) -File | Where-Object { $_.Name.StartsWith([IO.Path]::GetFileName($ResultPath)+'.',[StringComparison]::OrdinalIgnoreCase) -and ($_.Name.EndsWith('.cpu.pprof',[StringComparison]::OrdinalIgnoreCase) -or $_.Name.EndsWith('.runtime.json',[StringComparison]::OrdinalIgnoreCase)) }).Count -gt 0){throw 'A diagnostic profile for this result already exists.'}
$RunId = [guid]::NewGuid().ToString('N')
if (-not $RuntimeDirectory) {
    $RuntimeDirectory = Join-Path $Build ('MeasurementHarness-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),$RunId)
}
$RuntimeDirectory = [IO.Path]::GetFullPath($RuntimeDirectory)
if (-not [IO.Path]::GetDirectoryName($RuntimeDirectory).Equals($Build,[StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetFileName($RuntimeDirectory) -notmatch '^MeasurementHarness-\d{8}-\d{6}-[a-fA-F0-9]{32}$' -or
    (Test-Path -LiteralPath $RuntimeDirectory)) {
    throw 'Runtime must be a new MeasurementHarness timestamp/UUID directory directly under build.'
}
$Drive = Get-PSDrive -Name ([IO.Path]::GetPathRoot($Build).TrimEnd(':','\'))
if ($Drive.Free -lt 2GB) { throw 'At least 2 GiB free space is required for the isolated Go build.' }
$Cleaner = Join-Path $Repository '.codex/scripts/CleanupPrismArtifacts.ps1'
$Guard = Join-Path $Repository 'Scripts/Guard.ps1'
$Shell = (Get-Process -Id $PID).Path
$Worker = Join-Path (Join-Path $PSScriptRoot '../Scenarios') $(if($Phase -eq 'UdpLadder'){'Invoke-ULad.ps1'}elseif($Phase -eq 'Datagram'){'Invoke-DgSm.ps1'}else{'Invoke-VmSt.ps1'})
$Go = (Get-Command go -ErrorAction Stop).Source
$SharedGoCache = ''
if ($env:PRISM_HARNESS_GO_CACHE) {
    $CandidateCache=[IO.Path]::GetFullPath($env:PRISM_HARNESS_GO_CACHE)
    $CandidateOwner=[IO.Path]::GetDirectoryName($CandidateCache)
    if (-not [IO.Path]::GetDirectoryName($CandidateOwner).Equals($Build,[StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($CandidateOwner) -notmatch '^MeasurementHarness-\d{8}-\d{6}-[a-fA-F0-9]{32}$' -or
        [IO.Path]::GetFileName($CandidateCache) -ne 'go-cache' -or -not (Test-Path -LiteralPath $CandidateCache -PathType Container) -or
        ((Get-Item -LiteralPath $CandidateCache).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ((Get-Item -LiteralPath $CandidateOwner).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Shared Go cache must be an existing go-cache under a task-owned MeasurementHarness scratch directory.'
    }
    $SharedGoCache=$CandidateCache
}
$SharedGoModCache = ''
if ($env:PRISM_HARNESS_GO_MODULE_CACHE) {
    $CandidateCache=[IO.Path]::GetFullPath($env:PRISM_HARNESS_GO_MODULE_CACHE)
    $CandidateOwner=[IO.Path]::GetDirectoryName($CandidateCache)
    if (-not [IO.Path]::GetDirectoryName($CandidateOwner).Equals($Build,[StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($CandidateOwner) -notmatch '^MeasurementHarness-\d{8}-\d{6}-[a-fA-F0-9]{32}$' -or
        [IO.Path]::GetFileName($CandidateCache) -ne 'go-mod' -or -not (Test-Path -LiteralPath $CandidateCache -PathType Container) -or
        ((Get-Item -LiteralPath $CandidateCache).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ((Get-Item -LiteralPath $CandidateOwner).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Shared module cache must be an existing go-mod under a task-owned MeasurementHarness scratch directory.'
    }
    $SharedGoModCache=$CandidateCache
}
$GoProxy = ''
# Read the existing download cache as a file proxy; Go still writes all new
# module and build cache entries to this run's scratch directory.
$ExistingCache = & $Go env GOMODCACHE
$FallbackProxy = & $Go env GOPROXY
$DownloadCache = Join-Path $ExistingCache 'cache/download'
if (Test-Path -LiteralPath $DownloadCache -PathType Container) {
    $GoProxy = ([uri]::new(($DownloadCache.TrimEnd('\') + '\'))).AbsoluteUri + ',' + $FallbackProxy
}
$Fixture = Join-Path $RuntimeDirectory $(if($Phase -eq 'UdpLadder' -or ($Phase -eq 'Datagram' -and $Protocol -eq 'ss2022-udp')){'UdpLadder.exe'}elseif($Protocol -eq 'xudp'){'XudpProbe.exe'}else{'MatrixLoad.exe'})
$Created = $false
$ExitCode = 1
$PairCredentials=$null

function Invoke-HarnessGuard {
    param([string]$Stage, [string]$Executable, [string[]]$Arguments, [bool]$Performance, [string]$WorkingDirectory=$Repository)
    $Suffix = switch($Stage) { 'build' {'.build'} 'selftest-prism' {'.prism'} 'selftest-mihomo' {'.mihomo'} default {''} }
    $TelemetryName = "PrismGuardTelemetry-Harness-$Stage-$RunId.jsonl"
    $Telemetry = Join-Path $Build $TelemetryName
    $PerformanceTimeout=if($Phase -eq 'UdpLadder'){240}else{1800}
    $Spec = @{guard=$Guard;executable=$Executable;arguments=$Arguments;telemetry=$TelemetryName;performance=$Performance;timeout=$PerformanceTimeout} | ConvertTo-Json -Depth 5 -Compress
    $EncodedSpec = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Spec))
    $Bootstrap = @"
`$spec = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$EncodedSpec')) | ConvertFrom-Json
if (`$spec.performance) {
    & `$spec.guard -FilePath `$spec.executable -CommandArgument @(`$spec.arguments) -PerformanceMode -JobMemoryMiB 0 -TimeoutSeconds `$spec.timeout -TelemetryName `$spec.telemetry
} else {
    & `$spec.guard -FilePath `$spec.executable -CommandArgument @(`$spec.arguments) -CpuCores 8 -TimeoutSeconds 120 -TelemetryName `$spec.telemetry
}
"@
    $Info = [Diagnostics.ProcessStartInfo]::new()
    $Info.FileName=$Shell; $Info.WorkingDirectory=$WorkingDirectory; $Info.UseShellExecute=$false
    $Info.CreateNoWindow=$true; $Info.RedirectStandardOutput=$true; $Info.RedirectStandardError=$true
    foreach ($Argument in @('-NoProfile','-NonInteractive','-Command',$Bootstrap)) { [void]$Info.ArgumentList.Add($Argument) }
    foreach ($Name in @('TEMP','TMP','GOTMPDIR')) { $Info.Environment[$Name]=$RuntimeDirectory }
    $Info.Environment['GOCACHE']=if($SharedGoCache){$SharedGoCache}else{Join-Path $RuntimeDirectory 'go-cache'}
    $Info.Environment['GOPATH']=Join-Path $RuntimeDirectory 'go-path'
    $Info.Environment['GOMODCACHE']=if($SharedGoModCache){$SharedGoModCache}else{Join-Path $RuntimeDirectory 'go-mod'}
    $Info.Environment['GOTOOLCHAIN']='local'; $Info.Environment['GOTELEMETRY']='off'; $Info.Environment['GOENV']='off'; $Info.Environment['GOFLAGS']='-modcacherw'
    if ($GoProxy) { $Info.Environment['GOPROXY']=$GoProxy }
    if ($Stage -in @('selftest-prism','selftest-mihomo')) {
        $Info.Environment['PRISM_HARNESS_PAIR_UUID']=$PairCredentials.uuid
        $Info.Environment['PRISM_HARNESS_PAIR_PASSWORD']=$PairCredentials.password
        $Info.Environment['PRISM_HARNESS_PAIR_PSK']=$PairCredentials.psk
    }
    $Process=[Diagnostics.Process]::new(); $Process.StartInfo=$Info
    if (-not $Process.Start()) { throw "Unable to start guarded $Stage." }
    $Stdout=$Process.StandardOutput.ReadToEndAsync(); $Stderr=$Process.StandardError.ReadToEndAsync()
    $Process.WaitForExit()
    $Out=$Stdout.GetAwaiter().GetResult().Replace($RuntimeDirectory.Replace('\','\\'),'<runtime>').Replace($Repository.Replace('\','\\'),'<workspace>').Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>')
    $Err=$Stderr.GetAwaiter().GetResult().Replace($RuntimeDirectory.Replace('\','\\'),'<runtime>').Replace($Repository.Replace('\','\\'),'<workspace>').Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>')
    @{stage=$Stage;pid=$Process.Id;exitCode=$Process.ExitCode;stdout=$Out;stderr=$Err} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$ResultPath$Suffix.guard.json" -Encoding utf8NoBOM
    if (Test-Path -LiteralPath $Telemetry) {
        Copy-Item -LiteralPath $Telemetry -Destination "$ResultPath$Suffix.guard.jsonl"
        $Dry = & $Cleaner -Path $Telemetry -AnyBuildPath -DryRun | Out-String
        if ($Dry -notmatch 'DRY_RUN_ELIGIBLE') { throw "Guard telemetry cleanup refused: $TelemetryName" }
        & $Cleaner -Path $Telemetry -AnyBuildPath | Out-Null
    }
    if ($Out) { Write-Host $Out }
    if ($Err) { Write-Warning $Err }
    return $Process.ExitCode
}

try {
    Wait-HarnessBuildIdle
    [void](New-Item -ItemType Directory -Path $RuntimeDirectory -ErrorAction Stop)
    $Created = $true
    $Prepared=$null
    if($Phase -eq 'UdpLadder' -and $env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST) {
        $Prepared=Test-PreparedUdpFixture $Repository $env:PRISM_HARNESS_UDP_FIXTURE_MANIFEST
        Copy-Item -LiteralPath $Prepared.path -Destination $Fixture
        if((Get-FileHash -LiteralPath $Fixture).Hash -ne $Prepared.sha256){throw 'Copied UDP fixture identity mismatch.'}
    }
    if ($null -eq $Prepared) {
        $BuildArgs=if($Phase -eq 'UdpLadder' -or ($Phase -eq 'Datagram' -and $Protocol -eq 'ss2022-udp')){
            @('build','-p','8','-o',$Fixture,
                (Join-Path $Repository 'Test/Harness/Fixtures/Go/UdpLadder/Main.go'),
                (Join-Path $Repository 'Test/Harness/Fixtures/Go/UdpLadder/WinClk.go'))
        }elseif($Protocol -eq 'xudp'){
            @('build','-p','8','-o',$Fixture,
                (Join-Path $Repository 'Test/Prism/Integration/Go/Interop/XudpProbe/main.go'),
                (Join-Path $Repository 'Test/Prism/Integration/Go/Interop/XudpProbe/clock.go'),
                (Join-Path $Repository 'Test/Prism/Integration/Go/Interop/XudpProbe/winclock.go'))
        }else{
            @('build','-p','8','-o',$Fixture,
                (Join-Path $Repository 'Test/Harness/Fixtures/Go/MatrixLoad/Main.go'),
                (Join-Path $Repository 'Test/Harness/Fixtures/Go/MatrixLoad/Xhttp.go'),
                (Join-Path $Repository 'Test/Harness/Fixtures/Go/MatrixLoad/Replay.go'),
                (Join-Path $Repository 'Test/Harness/Fixtures/Go/MatrixLoad/WinClk.go'))
        }
        $BuildDirectory=if($Phase -eq 'Datagram' -and $Protocol -eq 'xudp'){$Repository}else{Join-Path $Repository 'Test/Harness/Fixtures/Go'}
        if ((Invoke-HarnessGuard 'build' $Go $BuildArgs $false $BuildDirectory) -ne 0) { throw 'Guarded fixture build failed.' }
    }
    Wait-HarnessBuildIdle
    if($Phase -eq 'UdpLadder') {
        $PairCredentials=@{uuid=[guid]::NewGuid().ToString();password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16));psk=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))}
        $Parts=[Collections.Generic.List[object]]::new();$AvoidPorts='';$GuardExit=0
        $Variants=if($ReferenceFirst){@('mihomo','prism')}else{@('prism','mihomo')}
        foreach($Variant in $Variants) {
            # Idle waits occur before each separately guarded arm, so another
            # build cannot consume the other arm's watchdog allowance.
            Wait-HarnessBuildIdle
            $PartPath=Join-Path $RuntimeDirectory "arm-$Variant.json"
            $Arguments=@('-NoProfile','-NonInteractive','-File',$Worker,'-Phase',$Phase,'-Protocol',$Protocol,
                '-RuntimeDirectory',$RuntimeDirectory,'-ResultPath',$PartPath,'-ArmMode',$Variant,
                '-Associations',"$Associations",'-InFlight',"$InFlight",'-PayloadBytes',"$PayloadBytes",'-ClientShards',"$ClientShards")
            if($FormalWindow){$Arguments+=@('-FormalWindow')}
            if($ProfileClient){$Arguments+=@('-ProfileClient')}
            if($ExploratoryWorkers){$Arguments+=@('-ExploratoryWorkers',"$ExploratoryWorkers")}
            if($AvoidPorts){$Arguments+=@('-AvoidPorts',$AvoidPorts)}
            $GuardExit=Invoke-HarnessGuard "selftest-$Variant" $Shell $Arguments $true
            if($ProfileClient -and (Test-Path -LiteralPath "$PartPath.cpu.pprof")){Copy-Item -LiteralPath "$PartPath.cpu.pprof" -Destination "$ResultPath.$Variant.cpu.pprof"}
            if(Test-Path -LiteralPath "$PartPath.journal.jsonl") {
                [IO.File]::AppendAllText("$ResultPath.journal.jsonl",[IO.File]::ReadAllText("$PartPath.journal.jsonl"),[Text.UTF8Encoding]::new($false))
            }
            if($GuardExit -ne 0 -or -not(Test-Path -LiteralPath $PartPath)){throw "Guarded $Variant arm stopped or omitted its result (guard exit $GuardExit)."}
            $Part=Get-Content -Raw -LiteralPath $PartPath|ConvertFrom-Json
            if(@($Part.arms).Count -ne 1 -or $Part.arms[0].implementation -ne $Variant){throw 'Invalid individual arm result.'}
            $Parts.Add($Part)
            $AvoidPorts=(@($Part.arms[0].ports) -join ',')
        }
        Import-Module (Join-Path $PSScriptRoot '../Core/Assessment.psm1') -Force
        $A=$Parts[0];$B=$Parts[1];$Reasons=[Collections.Generic.List[string]]::new()
        foreach($Name in @('prism','mihomo','client','target','matrix','runner','adapter','telemetry','assessment','fixtureGoMod','fixtureGoSum','paths','fixtureSource','fixtureClock','windowPlan','udpShards','gitHead','sourceSha256')) {
            if($A.identity.$Name -ne $B.identity.$Name){$Reasons.Add("identity_changed:$Name")}
        }
        if(($A.roles|ConvertTo-Json -Depth 15 -Compress) -ne ($B.roles|ConvertTo-Json -Depth 15 -Compress)){$Reasons.Add('role_assignment_changed')}
        if(($A.windowPlan|ConvertTo-Json -Compress) -ne ($B.windowPlan|ConvertTo-Json -Compress)){$Reasons.Add('window_plan_changed')}
        if(@($A.arms[0].ports|Where-Object {$_ -in @($B.arms[0].ports)}).Count){$Reasons.Add('arm_ports_overlap')}
        if($A.arms[0].error -or $B.arms[0].error -or $null -eq $A.arms[0].window -or $null -eq $B.arms[0].window){$Reasons.Add('arm_execution_failed')}
        $Assessment=if($Reasons.Count){[pscustomobject]@{status='INVALID';valid=$false;reasons=@($Reasons)}}else{Test-HarnessPair $A.arms[0] $B.arms[0] $A.roles $A.limits}
        $DiagnosticAssessment=$null
        if($ProfileClient){$DiagnosticAssessment=$Assessment;$Assessment=[pscustomobject]@{status='PROFILE_ONLY';valid=$false;reasons=@('cpu_profile_instrumentation')}}
        if($ExploratoryWorkers){$DiagnosticAssessment=$Assessment;$Assessment=[pscustomobject]@{status='EXPLORATORY_ONLY';valid=$false;reasons=@('worker_comparison_not_qualified')}}
        $Combined=[pscustomobject]@{schema='PrismMeasurementHarnessSelfTest/1';phase=$Phase;protocol=$Protocol;scenarioId=$A.scenarioId;purpose=if($ProfileClient){'cpu-profile-diagnostic-only'}else{$A.purpose};windowPlan=$A.windowPlan;matrixVersion=$A.matrixVersion;qpcFrequency=$A.qpcFrequency;topology=$A.topology;roles=$A.roles;limits=$A.limits;identity=$A.identity;armIdentities=@($A.identity,$B.identity);assessment=$Assessment;diagnosticAssessment=$DiagnosticAssessment;arms=@($A.arms[0],$B.arms[0]);guardReceipts=@([IO.Path]::GetFileName("$ResultPath.prism.guard.json"),[IO.Path]::GetFileName("$ResultPath.mihomo.guard.json"))}
        if($ExploratoryWorkers){
            $Combined | Add-Member -NotePropertyName exploratory -NotePropertyValue @{requestedWorkers=$ExploratoryWorkers;ingressPhysicalCores=8;referenceGomaxprocs=8;qualification='NOT_APPLICABLE'}
            [IO.File]::AppendAllText("$ResultPath.journal.jsonl",((@{kind='paired_assessment';assessment=$Assessment;diagnosticAssessment=$DiagnosticAssessment}|ConvertTo-Json -Depth 20 -Compress)+"`n"),[Text.UTF8Encoding]::new($false))
        }
        $Combined | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $ResultPath -Encoding utf8NoBOM
    } else {
        $Arguments=@('-NoProfile','-NonInteractive','-File',$Worker,'-Phase',$Phase,'-Protocol',$Protocol,
            '-RuntimeDirectory',$RuntimeDirectory,'-ResultPath',$ResultPath)
        if($FormalWindow){$Arguments+=@('-FormalWindow')}
        if($ReferenceFirst){$Arguments+=@('-ReferenceFirst')}
        if($Phase -eq 'Overload'){$Arguments+=@('-OverloadSteadyRate',"$OverloadSteadyRate",'-OverloadBurstRate',"$OverloadBurstRate",
            '-OverloadSteadySeconds',"$OverloadSteadySeconds",'-OverloadBurstSeconds',"$OverloadBurstSeconds",
            '-OverloadRecoverySeconds',"$OverloadRecoverySeconds",'-OverloadSlowReaders',"$OverloadSlowReaders",
            '-OverloadSlowWriters',"$OverloadSlowWriters",'-OverloadSlowBytes',"$OverloadSlowBytes")}
        if($ProfileClient){$Arguments+=@('-ProfileClient')}
        if($SampleClientValidation){$Arguments+=@('-SampleClientValidation')}
        if($Phase -in @('CapacityDown','CapacityUp')){$Arguments+=@('-Streams',"$Streams")}
        if($ExploratoryWorkers){$Arguments+=@('-ExploratoryWorkers',"$ExploratoryWorkers")}
        if($XhttpDirect){$Arguments+=@('-XhttpDirect','-XhttpConnections',"$XhttpConnections",'-XhttpStreamsPerConnection',"$XhttpStreamsPerConnection",'-XhttpTotalStreams',"$XhttpTotalStreams",'-XhttpClientShards',"$XhttpClientShards")}
        $GuardExit=Invoke-HarnessGuard 'selftest' $Shell $Arguments $true
    }
    if ($GuardExit -ne 0 -or -not (Test-Path -LiteralPath $ResultPath)) { throw "Guarded self-test stopped or omitted its result (guard exit $GuardExit)." }
    if ($GuardExit -eq 0 -and (Test-Path -LiteralPath $ResultPath)) {
        $Result=Get-Content -LiteralPath $ResultPath -Raw | ConvertFrom-Json
        & (Join-Path $PSScriptRoot '../Reporting/Export-HRpt.ps1') -ResultPath $ResultPath -OutputPath "$ResultPath.md"
        $Valid=if ($Result.assessment.PSObject.Properties.Name -contains 'status') {
            $Result.assessment.status -in @('VALID','AA_VALID')
        } else { [bool]$Result.assessment.valid }
        $InteropPassed=($Result.phase -eq 'Datagram' -and @($Result.arms).Count -eq 2 -and @($Result.arms | Where-Object { $_.error -or $_.workload.status -ne 'verified' }).Count -eq 0)
        $ExitCode=if ($Valid -or $InteropPassed) { 0 } else { 2 }
    }
} catch {
    $Failure=$_.Exception.Message.Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>')
    if (-not (Test-Path -LiteralPath $ResultPath)) {
        $Recovery=''
        if ($Phase -eq 'AA' -and (Test-Path -LiteralPath "$ResultPath.journal.jsonl")) {
            try {
                & (Join-Path $PSScriptRoot '../Analysis/Recover-Jrn.ps1') -JournalPath "$ResultPath.journal.jsonl" -OutputPath "$ResultPath.recovered.json"
                $Recovery=[IO.Path]::GetFileName("$ResultPath.recovered.json")
            } catch { Write-Warning ('A/A journal recovery failed: '+$_.Exception.Message.Replace($Repository,'<workspace>')) }
        }
        $ReceiptSuffixes=if($Phase -eq 'UdpLadder'){@('.build.guard.json','.prism.guard.json','.mihomo.guard.json')}else{@('.build.guard.json','.guard.json')}
        @{schema='PrismMeasurementHarnessFailure/1';status='INFRA_FAILURE';phase=$Phase;protocol=$Protocol;error=$Failure;guardReceipts=@($ReceiptSuffixes|ForEach-Object {[IO.Path]::GetFileName("$ResultPath$_")});journal=[IO.Path]::GetFileName("$ResultPath.journal.jsonl");recovery=$Recovery} |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ResultPath -Encoding utf8NoBOM
        [IO.File]::WriteAllText("$ResultPath.md",("# Prism 测量 harness 运行失败`n`n- 阶段：$Phase`n- 协议：$Protocol`n- 结果：INFRA_FAILURE`n- 原因：$Failure`n- 查看同名前缀的守护器收据和 journal；没有正式性能结果。`n"),[Text.UTF8Encoding]::new($false))
    }
    Write-Warning $Failure
    $ExitCode=1
} finally {
    if ($Created -and (Test-Path -LiteralPath $RuntimeDirectory)) {
        $CleanupStatus='REFUSED'; $CleanupDetail=''; $CleanedChildren=[Collections.Generic.List[string]]::new()
        try {
            $Dry=& $Cleaner -Path $RuntimeDirectory -DryRun | Out-String
            if ($Dry -notmatch 'DRY_RUN_ELIGIBLE') { throw 'Dry-run did not return DRY_RUN_ELIGIBLE.' }
            & $Cleaner -Path $RuntimeDirectory | Out-Null
            $CleanupStatus=if (Test-Path -LiteralPath $RuntimeDirectory) { 'REMAINS' } else { 'REMOVED' }
        } catch {
            $CleanupDetail=$_.Exception.Message.Replace($Repository,'<workspace>')
            foreach($Child in @(Get-ChildItem -LiteralPath $RuntimeDirectory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(run-[a-f0-9]{32}|udp-ladder-(prism|mihomo)|ss2022-udp-(prism|mihomo)|xudp-(prism|mihomo)|MatrixLoad\.exe|UdpLadder\.exe|XudpProbe\.exe)$' })) {
                try {
                    $ChildDry=& $Cleaner -Path $Child.FullName -AnyBuildPath -DryRun | Out-String
                    if($ChildDry -match 'DRY_RUN_ELIGIBLE') {
                        & $Cleaner -Path $Child.FullName -AnyBuildPath | Out-Null
                        if(-not(Test-Path -LiteralPath $Child.FullName)){$CleanedChildren.Add($Child.Name)}
                    }
                } catch { $CleanupDetail+='; child cleanup refused: '+$Child.Name }
            }
        }
        @{status=$CleanupStatus;runtime=$RuntimeDirectory.Replace($Repository,'<workspace>');detail=$CleanupDetail;cleanedChildren=@($CleanedChildren)} |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$ResultPath.cleanup.json" -Encoding utf8NoBOM
        if ($CleanupStatus -ne 'REMOVED') { Write-Warning "Task runtime cleanup incomplete: $RuntimeDirectory ($CleanupDetail)"; $ExitCode=1 }
    }
}
exit $ExitCode
