[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Phase,
    [Parameter(Mandatory)][ValidateSet('ss2022-udp','xudp')][string]$Protocol,
    [Parameter(Mandatory)][string]$RuntimeDirectory,
    [Parameter(Mandatory)][string]$ResultPath,
    [ValidateSet(0,1,8)][int]$ExploratoryWorkers=0,
    [ValidateSet(1,8,64)][int]$Associations=1,
    [ValidateSet(1,8,64)][int]$InFlight=1,
    [ValidateSet(64,512,1200)][int]$PayloadBytes=512,
    [switch]$FormalWindow,
    [switch]$ProfileClient,
    [ValidateSet(1,4)][int]$ClientShards=1,
    [ValidateSet('both','prism','mihomo')][string]$ArmMode='both',
    [string]$AvoidPorts=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($ExploratoryWorkers -and ($Phase -ne 'UdpLadder' -or $FormalWindow -or $ProfileClient)){throw 'Exploratory UDP workers require an unprofiled UdpLadder self-test.'}
if($env:PRISM_GUARD_ACTIVE -ne '1'){throw 'UDP ladder requires the guarded job.'}
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/SrcId.psm1')
$Repository=(Get-PrismRepositoryRoot)
$RuntimeDirectory=[IO.Path]::GetFullPath($RuntimeDirectory);$ResultPath=[IO.Path]::GetFullPath($ResultPath)
Import-Module (Join-Path $PSScriptRoot '../Platform/WinTrace.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/PortBudget.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot '../Adapters/ProtoAds.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Adapters/VmessAd.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/Assessment.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/BuildAct.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/WindowPlan.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/UdpShards.psm1') -Force
if(([PrismHarness.Native]::JobCpuFlags() -band 1) -ne 0){throw 'The guarded job must be uncapped.'}
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json')|ConvertFrom-Json
$WindowPlan=Get-HarnessWindowPlan $Matrix $Phase -FormalWindow:$FormalWindow
$Mihomo=Test-HarnessMihomoReference $Repository $Matrix.reference
$Prism=Join-Path $Repository 'build/src/Prism.exe'
$ClientBinary=Join-Path $RuntimeDirectory 'UdpLadder.exe'
$TargetBinary=Join-Path $Repository 'build/Test/Prism/Integration/InteropUdpEchoTarget.exe'
foreach($File in @($Prism,$Mihomo,$ClientBinary,$TargetBinary)){if(-not(Test-Path -LiteralPath $File -PathType Leaf)){throw "Required executable missing: $([IO.Path]::GetFileName($File))"}}
$Hashes=@{prism=(Get-FileHash -LiteralPath $Prism).Hash;mihomo=(Get-FileHash -LiteralPath $Mihomo).Hash;client=(Get-FileHash -LiteralPath $ClientBinary).Hash;target=(Get-FileHash -LiteralPath $TargetBinary).Hash;matrix=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json')).Hash;runner=(Get-FileHash -LiteralPath $PSCommandPath).Hash;adapter=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Adapters/ProtoAds.psm1')).Hash;telemetry=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Platform/WinTrace.psm1')).Hash;assessment=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/Assessment.psm1')).Hash}
$Source=Get-HarnessSourceIdentity $Repository
$Hashes.gitHead=$Source.gitHead
$Hashes.sourceSha256=$Source.sourceSha256
if($env:PRISM_HARNESS_EXPECT_SOURCE_SHA256 -and $Hashes.sourceSha256 -ne $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256){throw 'Frozen production source changed.'}
if($env:PRISM_HARNESS_EXPECT_PRISM_SHA256 -and $Hashes.prism -ne $env:PRISM_HARNESS_EXPECT_PRISM_SHA256){throw 'The requested Prism binary identity is not present.'}
$Hashes.fixtureGoMod=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/go.mod')).Hash
$Hashes.fixtureGoSum=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/go.sum')).Hash
$Hashes.paths=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/Paths.psm1')).Hash
$Hashes.fixtureSource=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/UdpLadder/Main.go')).Hash
$Hashes.fixtureClock=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/UdpLadder/WinClk.go')).Hash
$Hashes.windowPlan=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/WindowPlan.psm1')).Hash
$Hashes.udpShards=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/UdpShards.psm1')).Hash
$Topology=@(Get-HarnessTopology)
$ClientCores=if($ClientShards -eq 1){2}else{$ClientShards}
if($Associations % $ClientShards -ne 0 -or ($ClientShards -gt 1 -and $ProfileClient)){throw 'Invalid sharded client plan.'}
$CoreBudget=@{target=2;client=$ClientCores}
if($ExploratoryWorkers){$CoreBudget.ingress=8}
$RoleTopology=$Topology
if($ExploratoryWorkers -and $ClientShards -gt 1){
    $RequiredCores=1+$CoreBudget.target+$CoreBudget.ingress+$CoreBudget.client
    $EligibleClass=@($Topology | Where-Object {$_.group -eq 0 -and $_.logical.Count -gt 0} | Group-Object efficiencyClass | Where-Object Count -ge $RequiredCores | Sort-Object {[int]$_.Name} -Descending | Select-Object -First 1)
    if($EligibleClass.Count -ne 1){throw 'Not enough physical cores in one efficiency class for exploratory UDP.'}
    $RoleTopology=@($EligibleClass[0].Group)
}
$Roles=@(New-HarnessRoleAssignment -Topology $RoleTopology -RoleNames @('controller','target','ingress','client') -RoleCores $CoreBudget)
if($ClientShards -gt 1 -and @($Roles | ForEach-Object {$_.logicalProcessors | ForEach-Object efficiencyClass} | Select-Object -Unique).Count -ne 1){throw 'Sharded UDP requires cores of one efficiency class.'}
$Controller=Get-Process -Id $PID; $ControllerRole=$Roles|Where-Object role -eq controller
$Controller.ProcessorAffinity=[IntPtr]([int64]([uint64]1 -shl [int]$ControllerRole.logicalProcessors[0].logical))
$Used=[Collections.Generic.HashSet[int]]::new();$Arms=[Collections.Generic.List[object]]::new()
foreach($Port in @($AvoidPorts -split ',' | Where-Object { $_ })) {
    $Number=0
    if(-not [int]::TryParse($Port,[ref]$Number) -or $Number -lt 1 -or $Number -gt 65535){throw 'Invalid reserved-port history.'}
    [void]$Used.Add($Number)
}
if($ArmMode -eq 'both') {
    $Uuid=[guid]::NewGuid().ToString();$Password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16));$Psk=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
} else {
    $Uuid=$env:PRISM_HARNESS_PAIR_UUID;$Password=$env:PRISM_HARNESS_PAIR_PASSWORD;$Psk=$env:PRISM_HARNESS_PAIR_PSK
    if(-not $Uuid -or -not $Password -or -not $Psk){throw 'Independent arms require task-local shared credentials.'}
}
$Journal="$ResultPath.journal.jsonl"
function Write-Journal($Value){[IO.File]::AppendAllText($Journal,(($Value|ConvertTo-Json -Depth 20 -Compress)+"`n"),[Text.UTF8Encoding]::new($false))}
function Start-Owned([string]$File,[string[]]$Arguments,[string]$Role,[string]$Directory,[int]$Shard=-1){
    $Assignment=$Roles|Where-Object role -eq $Role;$Mask=[uint64]0
    $Cores=if($Shard -ge 0){@($Assignment.logicalProcessors[$Shard])}else{@($Assignment.logicalProcessors)}
    foreach($Core in $Cores){$Mask=$Mask -bor ([uint64]1 -shl [int]$Core.logical)}
    $Info=[Diagnostics.ProcessStartInfo]::new();$Info.FileName=$File;$Info.WorkingDirectory=$Directory;$Info.UseShellExecute=$false;$Info.CreateNoWindow=$true;$Info.RedirectStandardOutput=$true;$Info.RedirectStandardError=$true
    $Info.Environment['GOMAXPROCS']=if($Shard -ge 0){'1'}else{"$($Assignment.budgetLogicalCpus)"}
    [void]$Info.Environment.Remove('PRISM_HARNESS_UDP_PROFILE_PATH')
    if($Role -eq 'client' -and $ProfileClient){$Info.Environment['PRISM_HARNESS_UDP_PROFILE_PATH']="$ResultPath.cpu.pprof"}
    if($Role -eq 'client'){$Info.Environment['PRISM_HARNESS_PSK']=$Psk;$Info.Environment['PRISM_HARNESS_UUID']=$Uuid}
    foreach($Argument in $Arguments){[void]$Info.ArgumentList.Add($Argument)}
    $Process=[Diagnostics.Process]::new();$Process.StartInfo=$Info;if(-not $Process.Start()){throw "Unable to start $Role."}
    try {
        $Process.ProcessorAffinity=[IntPtr]([int64]$Mask);if([uint64]$Process.ProcessorAffinity.ToInt64() -ne $Mask){throw "Affinity mismatch for $Role."}
        $Safe=@($Arguments|ForEach-Object{$_.Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Psk,'<credential>').Replace($Uuid,'<credential>')})
        $Owned=[pscustomobject]@{role=$Role;process=$Process;startTicks=$Process.StartTime.ToUniversalTime().Ticks;stdout=$Process.StandardOutput.ReadToEndAsync();stderr=$Process.StandardError.ReadToEndAsync();mask=('0x{0:X}' -f $Mask);executable=[IO.Path]::GetFileName($File);arguments=$Safe}
        Write-Journal @{kind='process_start';role=$Role;pid=$Process.Id;startTicks=$Owned.startTicks;executable=$Owned.executable;arguments=$Safe;affinity=$Owned.mask}
        return $Owned
    }catch{if(-not $Process.HasExited){$Process.Kill();[void]$Process.WaitForExit(5000)};throw}
}
function Wait-Listener([int]$Port,$Owned,[string]$Kind){
    $Deadline=[DateTime]::UtcNow.AddSeconds(20)
    while([DateTime]::UtcNow -lt $Deadline){
        if($Owned.process.HasExited){throw "$($Owned.role) exited before readiness ($($Owned.process.ExitCode))."}
        $Found=if($Kind -eq 'udp'){Get-NetUDPEndpoint -LocalPort $Port -OwningProcess $Owned.process.Id -ErrorAction SilentlyContinue}else{Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue|Where-Object OwningProcess -eq $Owned.process.Id}
        if($Found){return};Start-Sleep -Milliseconds 100
    }
    throw "$($Owned.role) $Kind readiness timed out."
}
function Wait-ClientReady([string]$Path,$Owned){
    $Deadline=[DateTime]::UtcNow.AddSeconds(40)
    while([DateTime]::UtcNow -lt $Deadline){
        if(Test-Path -LiteralPath $Path){return (Get-Content -Raw -LiteralPath $Path|ConvertFrom-Json)}
        if($Owned.process.HasExited){throw "client exited before association readiness ($($Owned.process.ExitCode))."}
        Start-Sleep -Milliseconds 50
    }
    throw 'client association readiness timed out.'
}
function Invoke-LadderArm([string]$Variant){
    Wait-HarnessBuildIdle
    $Directory=Join-Path $RuntimeDirectory "udp-ladder-$Variant";[void](New-Item -ItemType Directory -Path $Directory)
    $Owned=[Collections.Generic.List[object]]::new();$Reservations=@();$Samples=[Collections.Generic.List[object]]::new();$ProcessSamples=[Collections.Generic.List[object]]::new();$BuildObservations=[Collections.Generic.List[object]]::new()
    $Query=$null;$Config=$null;$Window=$null;$ClientResult=$null;$ErrorText='';$Feature=$null;$PortBlock=@();$WorkerReadback=$null
    try {
        $ServerPath=if($Variant -eq 'prism'){$Prism}else{$Mihomo}
        if((Get-FileHash -LiteralPath $ServerPath).Hash -ne $Hashes[$Variant]){throw 'Server binary identity changed before arm.'}
        $Reservations=@(New-HarnessPortReservations -Used $Used)
        $PortBlock=@($Reservations|ForEach-Object { [int]$_.port })
        $TargetPort=$Reservations|Where-Object role -eq target;$IngressPort=$Reservations|Where-Object role -eq ingress;$FrontPort=$Reservations|Where-Object role -eq front
        Write-Journal @{kind='port_preflight';arm=$Variant;block=@($Reservations|ForEach-Object{@{role=$_.role;port=$_.port}})}
        $Config=New-HarnessProtocolConfigs -Scenario $Protocol -Repository $Repository -Directory $Directory -IngressPort $IngressPort.port -FrontPort $FrontPort.port -Uuid $Uuid -Password $Password -Psk $Psk -WorkerCount $(if($ExploratoryWorkers){$ExploratoryWorkers}else{1})
        if($ExploratoryWorkers){
            $WorkerReadback=[int](Get-Content -Raw -LiteralPath $Config.prism | ConvertFrom-Json).Runtime.WorkerCount
            if($WorkerReadback -ne $ExploratoryWorkers){throw 'Prism worker configuration readback mismatch.'}
            Write-Journal @{kind='exploratory_configuration';arm=$Variant;requestedWorkers=$ExploratoryWorkers;prismWorkerCountReadback=$WorkerReadback;referenceGomaxprocs=8;ingressRole=($Roles | Where-Object role -eq 'ingress')}
        }
        $Feature=Test-HarnessProtocolConfigs $Config;if(-not $Feature.configuredEquivalent){throw "Feature mismatch: $($Feature.issues -join ',')"}
        Release-HarnessPortReservation $TargetPort
        $Target=Start-Owned $TargetBinary @("$($TargetPort.port)") 'target' $Directory;$Owned.Add($Target);Wait-Listener $TargetPort.port $Target 'udp'
        Release-HarnessPortReservation $IngressPort
        if($Variant -eq 'prism'){$Server=Start-Owned $Prism @($Config.prism) 'ingress' $Directory}else{$Server=Start-Owned $Mihomo @('-d',$Directory,'-f',$Config.mihomo) 'ingress' $Directory}
        $Owned.Add($Server);Wait-Listener $IngressPort.port $Server $(if($Protocol -eq 'xudp'){'tcp'}else{'udp'})
        Release-HarnessPortReservation $FrontPort
        $WindowPath=Join-Path $Directory 'window.json'
        $Clients=[Collections.Generic.List[object]]::new();$ClientPaths=[Collections.Generic.List[string]]::new()
        $PerShard=[int]($Associations/$ClientShards)
        for($Shard=0;$Shard -lt $ClientShards;$Shard++){
            $Ready=Join-Path $Directory "client-$Shard-ready.json";$ClientPath=Join-Path $Directory "client-$Shard-result.json"
            $Start=$Shard*$PerShard
            $Arguments=@('-protocol',$Protocol,'-server',"127.0.0.1:$($IngressPort.port)",'-target',"127.0.0.1:$($TargetPort.port)",'-ready',$Ready,'-window',$WindowPath,'-output',$ClientPath,'-associations',"$PerShard",'-association-start',"$Start",'-in-flight',"$InFlight",'-payload',"$PayloadBytes")
            $Client=Start-Owned $ClientBinary $Arguments 'client' $Directory $(if($ClientShards -gt 1){$Shard}else{-1});$Owned.Add($Client);$Clients.Add($Client);$ClientPaths.Add($ClientPath)
            $State=Wait-ClientReady $Ready $Client
            if([int]$State.associations -ne $PerShard -or [int]$State.associationStart -ne $Start){throw 'Association readiness count or identity mismatch.'}
        }
        if(@(Get-HarnessBuildProcesses).Count -ne 0){throw 'Build processes appeared before the measurement window.'}
        $Query=New-HarnessCounterQuery $Roles;$Hz=[PrismHarness.Native]::Frequency();$Now=[PrismHarness.Native]::Now()
        $Window=New-HarnessWindow $Now $Hz $WindowPlan
        Write-HarnessJson "$WindowPath.tmp" $Window;[IO.File]::Move("$WindowPath.tmp",$WindowPath)
        Write-Journal @{kind='window';arm=$Variant;window=$Window;features=$Feature;configFingerprint=$Config.fingerprint;configHashes=$Config.hashes}
        while([PrismHarness.Native]::Now() -lt $Window.t1){
            Start-Sleep -Milliseconds 100
            $Before=[PrismHarness.Native]::Now();$Builds=@(Get-HarnessBuildProcesses);$After=[PrismHarness.Native]::Now()
            if($Builds.Count){$BuildObservations.Add([pscustomobject]@{qpcBefore=$Before;qpcAfter=$After;processes=$Builds})}
            $Counters=@(Get-HarnessCounterSamples $Query);$Tick=[Collections.Generic.List[object]]::new()
            foreach($Sample in $Counters){$Samples.Add($Sample)}
            $ShardSamples=[Collections.Generic.List[object]]::new()
            foreach($Item in $Owned){
                try{$ProcessSample=Get-HarnessProcessSample $Item.process $Item.role}catch{$ProcessSample=[pscustomobject]@{role=$Item.role;pid=$Item.process.Id;status='exited';qpcBefore=[PrismHarness.Native]::Now();qpcAfter=[PrismHarness.Native]::Now();cpuSeconds=0;peakPrivateBytes=$null;peakWorkingSetBytes=$null}}
                if($Item.role -eq 'client'){$ShardSamples.Add($ProcessSample)}else{$Tick.Add($ProcessSample)}
            }
            $Tick.Add((Join-HarnessUdpClientSamples @($ShardSamples)))
            $Tick.Add((Get-HarnessProcessSample $Controller 'controller'));foreach($Sample in $Tick){$ProcessSamples.Add($Sample)}
            Write-Journal @{kind='sample';arm=$Variant;counters=$Counters;processes=@($Tick);buildScan=@{qpcBefore=$Before;qpcAfter=$After;processes=$Builds}}
        }
        foreach($Client in $Clients){if(-not $Client.process.WaitForExit(15000)){throw 'UDP ladder client did not finish.'};if($Client.process.ExitCode -ne 0){throw 'UDP ladder client failed.'}}
        $ShardResults=@(foreach($Path in $ClientPaths){Get-Content -Raw -LiteralPath $Path|ConvertFrom-Json})
        $ClientResult=Join-HarnessUdpShardResults $ShardResults $Associations $ClientShards $InFlight $PayloadBytes
        if(-not $Server.process.HasExited){$Final=Get-HarnessProcessSample $Server.process 'ingress';$ProcessSamples.Add($Final);Write-Journal @{kind='post_window_process';arm=$Variant;sample=$Final}}
    }catch{$ErrorText=$_.Exception.Message.Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Psk,'<credential>').Replace($Uuid,'<credential>').Replace($Password,'<credential>')}
    finally{
        if($Query){[PrismHarness.Native]::Close($Query.handle)}
        foreach($Reservation in $Reservations){try{Release-HarnessPortReservation $Reservation}catch{$ErrorText+=' port_cleanup_failed'}}
        for($Index=$Owned.Count-1;$Index -ge 0;--$Index){$Item=$Owned[$Index];try{$Item.process.Refresh();if(-not $Item.process.HasExited){if($Item.process.StartTime.ToUniversalTime().Ticks -ne $Item.startTicks){throw 'PID identity mismatch'};$Item.process.Kill();if(-not $Item.process.WaitForExit(5000)){throw 'owned process did not exit'}}}catch{$ErrorText+=" cleanup:$($_.Exception.Message)"}}
    }
    $Records=@($Owned|ForEach-Object{[pscustomobject]@{role=$_.role;pid=$_.process.Id;startTicks=$_.startTicks;exitCode=$_.process.ExitCode;affinity=$_.mask;executable=$_.executable;arguments=$_.arguments;stdout=$_.stdout.GetAwaiter().GetResult().Replace($RuntimeDirectory.Replace('\','\\'),'<runtime>').Replace($Repository.Replace('\','\\'),'<workspace>').Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Psk,'<credential>').Replace($Uuid,'<credential>').Replace($Password,'<credential>');stderr=$_.stderr.GetAwaiter().GetResult().Replace($RuntimeDirectory.Replace('\','\\'),'<runtime>').Replace($Repository.Replace('\','\\'),'<workspace>').Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Psk,'<credential>').Replace($Uuid,'<credential>').Replace($Password,'<credential>')}})
    try{if((Get-FileHash -LiteralPath $ServerPath).Hash -ne $Hashes[$Variant]){$ErrorText+=' binary_identity_changed_during_arm'}}catch{$ErrorText+=' binary_identity_unavailable_after_arm'}
    $Totals=@{offered=[long]0;accepted=[long]0;verified=[long]0;lost=[long]0;timedOut=[long]0;duplicates=[long]0;lateOrUnknown=[long]0;reordered=[long]0;invalid=[long]0;sendErrors=[long]0;readErrors=[long]0}
    $WorkloadStatus='failed';$Goodput=0.0;$RttSummary=$null
    if($ClientResult){
        $RttTicks=[Collections.Generic.List[long]]::new()
        foreach($Item in $ClientResult.results){foreach($Name in @($Totals.Keys)){$Totals[$Name]+=[long]$Item.$Name}}
        $ValidShape=($ClientResult.associations -eq $Associations -and $ClientResult.inFlightPerAssociation -eq $InFlight -and $ClientResult.payloadBytes -eq $PayloadBytes -and @($ClientResult.results).Count -eq $Associations)
        foreach($Item in $ClientResult.results){
            $Ticks=@($Item.rttQpc | Where-Object {$null -ne $_})
            if($Item.accepted -lt $Item.verified -or $Item.lost -ne ($Item.accepted-$Item.verified) -or $Item.maxInFlight -gt $InFlight -or $Ticks.Count -ne $Item.verified){$ValidShape=$false}
            foreach($Tick in $Ticks){if([long]$Tick -lt 0){$ValidShape=$false}else{$RttTicks.Add([long]$Tick)}}
        }
        if($ValidShape -and $ClientResult.status -eq 'complete' -and $Totals.invalid -eq 0 -and $Totals.sendErrors -eq 0 -and $Totals.readErrors -eq 0 -and $Totals.verified -gt 0){$WorkloadStatus='verified'}
        $Goodput=$Totals.verified*$PayloadBytes/(($Window.t1-$Window.t0)/[double]$Window.qpcFrequency)
        if($RttTicks.Count){
            $RttTicks.Sort()
            $RttSummary=@{samples=$RttTicks.Count;p50Microseconds=$RttTicks[[Math]::Ceiling(.50*$RttTicks.Count)-1]*1000000.0/$Window.qpcFrequency;p95Microseconds=$RttTicks[[Math]::Ceiling(.95*$RttTicks.Count)-1]*1000000.0/$Window.qpcFrequency;p99Microseconds=$RttTicks[[Math]::Ceiling(.99*$RttTicks.Count)-1]*1000000.0/$Window.qpcFrequency}
        }
    }
    $Arm=[pscustomobject]@{label="udp-ladder-$Variant";implementation=$Variant;binarySha256=$Hashes[$Variant];ports=$PortBlock;configFingerprint=if($Config){$Config.fingerprint}else{''};configHashes=if($Config){$Config.hashes}else{@{}};contract=if($Config){$Config.contract}else{$null};window=$Window;samples=@($Samples);processSamples=@($ProcessSamples);processes=$Records;buildObservations=@($BuildObservations);workload=@{status=$WorkloadStatus;verifiedBytes=$Totals.verified*$PayloadBytes;goodputBytesPerSecond=$Goodput;verifiedPacketsPerSecond=if($Window){$Totals.verified/(($Window.t1-$Window.t0)/[double]$Window.qpcFrequency)}else{0};lossDefinition='accepted in window without verified reply by T1; includes late replies';totals=$Totals;rtt=$RttSummary;client=$ClientResult};error=$ErrorText}
    if($ExploratoryWorkers){$Arm | Add-Member -NotePropertyName prismWorkerCountReadback -NotePropertyValue $WorkerReadback}
    Write-Journal @{kind='arm_end';arm=$Variant;status=$WorkloadStatus;window=$Window;totals=$Totals;rtt=$RttSummary;client=$ClientResult;error=$ErrorText;processes=$Records}
    return $Arm
}
Write-Journal @{kind='begin';phase=$Phase;protocol=$Protocol;associations=$Associations;inFlight=$InFlight;payloadBytes=$PayloadBytes;roles=$Roles;hashes=$Hashes}
$Variants=if($ArmMode -eq 'both'){@('prism','mihomo')}else{@($ArmMode)}
foreach($Variant in $Variants){$Arms.Add((Invoke-LadderArm $Variant))}
$Assessment=if($ArmMode -ne 'both'){
    [pscustomobject]@{status='ARM_ONLY';valid=$false;reasons=@('paired_assessment_pending')}
}elseif($Arms[0].error -or $Arms[1].error -or $null -eq $Arms[0].window -or $null -eq $Arms[1].window){[pscustomobject]@{status='INVALID';valid=$false;reasons=@('arm_execution_failed')}}else{Test-HarnessPair $Arms[0] $Arms[1] $Roles $Matrix.defaults.validity}
$DiagnosticAssessment=$null
if($ExploratoryWorkers){$DiagnosticAssessment=$Assessment;$Assessment=[pscustomobject]@{status='EXPLORATORY_ONLY';valid=$false;reasons=@('worker_comparison_not_qualified')}}
$ScenarioPrefix=if($Protocol -eq 'xudp'){'vless-xudp'}else{'ss2022-udp'}
$ScenarioId="$ScenarioPrefix-none-duplex-p$PayloadBytes-a$Associations-i$InFlight-w$(if($ExploratoryWorkers){$ExploratoryWorkers}else{1})-capacity"
$Result=@{schema='PrismMeasurementHarnessSelfTest/1';phase=$Phase;protocol=$Protocol;scenarioId=$ScenarioId;purpose=if($ExploratoryWorkers){'worker-comparison-exploratory-only'}elseif($FormalWindow){'frozen-window-candidate'}else{'udp-capacity-self-test-only'};windowPlan=$WindowPlan;matrixVersion=$Matrix.version;qpcFrequency=[PrismHarness.Native]::Frequency();topology=$Topology;roles=$Roles;limits=$Matrix.defaults.validity;identity=$Hashes;assessment=$Assessment;arms=@($Arms)}
if($ExploratoryWorkers){$Result.exploratory=@{requestedWorkers=$ExploratoryWorkers;ingressPhysicalCores=8;referenceGomaxprocs=8;qualification='NOT_APPLICABLE'};$Result.diagnosticAssessment=$DiagnosticAssessment}
$Result|ConvertTo-Json -Depth 30|Set-Content -LiteralPath $ResultPath -Encoding utf8NoBOM
[pscustomobject]@{phase=$Phase;protocol=$Protocol;associations=$Associations;inFlight=$InFlight;payloadBytes=$PayloadBytes;status=$Assessment.status;errors=@($Arms|ForEach-Object error)}|ConvertTo-Json -Compress
