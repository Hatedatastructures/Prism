[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Smoke','DirectSmoke','DownDiagnostic','AA','Latency','Slow','Churn30','EqualLoad','Mixed','Overload','CapacityDown','CapacityUp')][string]$Phase,
    [ValidateSet('vmess','trojan','xhttp','trusttunnel')][string]$Protocol = 'vmess',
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
    [Parameter(Mandatory)][string]$RuntimeDirectory,
    [Parameter(Mandatory)][string]$ResultPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($ExploratoryWorkers -and ($Phase -ne 'CapacityDown' -or $Protocol -notin @('vmess','trojan') -or $FormalWindow -or $ProfileClient -or $SampleClientValidation -or $XhttpDirect -or $XhttpClientShards -ne 1)) { throw 'Exploratory workers require an unprofiled VMess or Trojan CapacityDown self-test.' }
if ($env:PRISM_GUARD_ACTIVE -ne '1' -or $env:PRISM_GUARD_PERFORMANCE -eq '0') {
    throw 'Run this self-test through Guard.ps1 -PerformanceMode.'
}
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/SrcId.psm1')
$Repository = (Get-PrismRepositoryRoot)
$RuntimeDirectory = [IO.Path]::GetFullPath($RuntimeDirectory)
$ResultPath = [IO.Path]::GetFullPath($ResultPath)
if (-not (Test-Path -LiteralPath $RuntimeDirectory -PathType Container) -or (Test-Path -LiteralPath $ResultPath)) {
    throw 'Runtime must exist and the result must be a new path.'
}
$JournalPath = "$ResultPath.journal.jsonl"
if (Test-Path -LiteralPath $JournalPath) { throw 'Journal must be a new path.' }
$RunDirectory = Join-Path $RuntimeDirectory ('run-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $RunDirectory -ErrorAction Stop)
Import-Module (Join-Path $PSScriptRoot '../Core/Assessment.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Platform/WinTrace.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Adapters/VmessAd.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/PortBudget.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot '../Adapters/ProtoAds.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/BuildAct.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/WindowPlan.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/Overload.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/XShards.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Platform/HostProc.psm1') -Force
if($XhttpClientShards -gt 1 -and (-not $XhttpDirect -or $Phase -ne 'CapacityDown' -or $XhttpConnections -ne 64 -or $XhttpStreamsPerConnection -ne 1 -or $XhttpTotalStreams -ne 64 -or $SampleClientValidation)){throw 'Sharded XHTTP requires full-validation 64x1 download.'}
if (([PrismHarness.Native]::JobCpuFlags() -band 1) -ne 0) { throw 'Guarded job has a CPU rate cap; performance mode is required.' }
$MatrixPath = Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json'
$Matrix = Get-Content -LiteralPath $MatrixPath -Raw | ConvertFrom-Json
$OverloadTotal=$OverloadSteadySeconds+$OverloadBurstSeconds+$OverloadRecoverySeconds
if($Phase -eq 'Overload' -and ($Protocol -notin @('vmess','trojan') -or $OverloadSteadyRate -lt 1 -or
    $OverloadBurstRate -le $OverloadSteadyRate -or $OverloadTotal -gt 600 -or $ProfileClient -or $SampleClientValidation)) {
    throw 'Invalid overload protocol, preselected rates, duration or instrumentation.'
}
$WindowPlan=Get-HarnessWindowPlan $Matrix $Phase -FormalWindow:$FormalWindow -OverloadOfferedSeconds $OverloadTotal
if($env:PRISM_HARNESS_PROFILE_DURATION_SECONDS){
    $Duration=0
    if(-not $ProfileClient -or $Phase -ne 'CapacityDown' -or -not [int]::TryParse($env:PRISM_HARNESS_PROFILE_DURATION_SECONDS,[ref]$Duration) -or $Duration -lt 30 -or $Duration -gt 300){throw 'Profile duration requires a profiled download between 30 and 300 seconds.'}
    $WindowPlan.measureSeconds=[double]$Duration
}
$ReferencePath = Test-HarnessMihomoReference $Repository $Matrix.reference
$PrismPath = Join-Path $Repository 'build/src/Prism.exe'
$LoadPath = Join-Path $RuntimeDirectory 'MatrixLoad.exe'
foreach ($Path in @($PrismPath,$LoadPath)) { if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing required file: $Path" } }
$Source = Get-HarnessSourceIdentity $Repository
if ($env:PRISM_HARNESS_EXPECT_SOURCE_SHA256 -and $Source.sourceSha256 -ne $env:PRISM_HARNESS_EXPECT_SOURCE_SHA256) {
    throw 'Frozen production source changed.'
}
$Identity = @{
    prism=(Get-FileHash -LiteralPath $PrismPath -Algorithm SHA256).Hash
    mihomo=(Get-FileHash -LiteralPath $ReferencePath -Algorithm SHA256).Hash
    fixture=(Get-FileHash -LiteralPath $LoadPath -Algorithm SHA256).Hash
    matrix=(Get-FileHash -LiteralPath $MatrixPath -Algorithm SHA256).Hash
    runner=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    assessment=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/Assessment.psm1') -Algorithm SHA256).Hash
    telemetry=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Platform/WinTrace.psm1') -Algorithm SHA256).Hash
    adapter=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Adapters/VmessAd.psm1') -Algorithm SHA256).Hash
    protocolAdapter=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Adapters/ProtoAds.psm1') -Algorithm SHA256).Hash
    guard=(Get-FileHash -LiteralPath (Join-Path $Repository 'Scripts/Guard.ps1') -Algorithm SHA256).Hash
    fixtureGoMod=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/go.mod') -Algorithm SHA256).Hash
    fixtureGoSum=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/go.sum') -Algorithm SHA256).Hash
    paths=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Algorithm SHA256).Hash
    fixtureSource=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/MatrixLoad/Main.go') -Algorithm SHA256).Hash
    fixtureReplay=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/MatrixLoad/Replay.go') -Algorithm SHA256).Hash
    fixtureXhttp=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/MatrixLoad/Xhttp.go') -Algorithm SHA256).Hash
    fixtureClock=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/MatrixLoad/WinClk.go') -Algorithm SHA256).Hash
    windowPlan=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/WindowPlan.psm1') -Algorithm SHA256).Hash
    xhttpShards=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/XShards.psm1') -Algorithm SHA256).Hash
    harnessLauncher=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Runner/Invoke-Run.ps1') -Algorithm SHA256).Hash
    harnessRun=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Runner/Invoke-HRun.ps1') -Algorithm SHA256).Hash
    hostProcessObservation=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Platform/HostProc.psm1') -Algorithm SHA256).Hash
    gitHead=$Source.gitHead
    sourceSha256=$Source.sourceSha256
}
if($Phase -eq 'Mixed' -and $Protocol -eq 'trojan'){$Identity.portBudget=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/PortBudget.psm1') -Algorithm SHA256).Hash}
if($Phase -eq 'Overload'){$Identity.overloadMetrics=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot '../Core/Overload.psm1') -Algorithm SHA256).Hash}
if($env:PRISM_HARNESS_EXPECT_PRISM_SHA256 -and $Identity.prism -ne $env:PRISM_HARNESS_EXPECT_PRISM_SHA256) { throw 'The requested Prism binary identity is not present.' }
$Topology = @(Get-HarnessTopology)
$CoreBudget=@{target=[int]$Matrix.defaults.selfTestAaPhysicalCores.target;front=[int]$Matrix.defaults.selfTestAaPhysicalCores.front;client=[int]$Matrix.defaults.selfTestAaPhysicalCores.client}
if($ExploratoryWorkers){$CoreBudget.ingress=8}
$TrojanMixed = $Phase -eq 'Mixed' -and $Protocol -eq 'trojan'
$DirectChurn = $Phase -in @('DirectSmoke','Churn30') -or $TrojanMixed
$DirectTopology = $DirectChurn -or $XhttpDirect
if($XhttpDirect){$CoreBudget.client=if($XhttpClientShards -eq 8){8}else{[int]$Matrix.defaults.xhttpDirectClientPhysicalCores}}
$RoleNames=if($DirectTopology){@('controller','target','ingress','client')}else{@('controller','target','ingress','front','client')}
$Roles = if($XhttpDirect -and $XhttpClientShards -eq 8){@(New-HarnessXhttpEightShardRoles $Topology)}else{@(New-HarnessRoleAssignment -Topology $Topology -RoleNames $RoleNames -RoleCores $CoreBudget)}
if($XhttpDirect -and $XhttpClientShards -ne 8) {
    $Classes=@($Roles | ForEach-Object { $_.logicalProcessors | ForEach-Object efficiencyClass } | Select-Object -Unique)
    if($Classes.Count -ne 1) { throw 'Controlled XHTTP qualification requires disjoint physical cores of one efficiency class.' }
}
$Controller = Get-Process -Id $PID
$ControllerRole = $Roles | Where-Object role -eq 'controller'
$Controller.ProcessorAffinity = [IntPtr]([int64]([uint64]1 -shl [int]$ControllerRole.logicalProcessors[0].logical))
$Uuid = [guid]::NewGuid().ToString()
$TestPassword = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
$TestPsk = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
$SharedCertificate=if ($Protocol -in @('trojan','xhttp','trusttunnel')) { New-HarnessTestCertificate $RunDirectory } else { $null }
$TrustVariant=if($Phase -eq 'DownDiagnostic' -and $Protocol -eq 'trusttunnel' -and $env:PRISM_HARNESS_TRUST_VARIANT){$env:PRISM_HARNESS_TRUST_VARIANT}else{'normal'}
$AssignedPorts = [Collections.Generic.HashSet[int]]::new()
$ReplayPlan=$null; $ReplayPath=''; $ReplayHash=''
if ($Phase -eq 'Overload') {
    $ReplayPlan = New-HarnessOverloadReplay $Matrix $OverloadSteadyRate $OverloadBurstRate $OverloadSteadySeconds $OverloadBurstSeconds $OverloadRecoverySeconds $OverloadSlowReaders $OverloadSlowWriters $OverloadSlowBytes
} elseif ($Phase -eq 'Mixed') {
    $ReplayPlan = New-HarnessMixedReplay $Matrix
} elseif ($Phase -eq 'EqualLoad') {
    $Events=@(for ($Index=0; $Index -lt 200; ++$Index) {
        $Kind=if (($Index % 2) -eq 0) {'persistent'} else {'churn'}
        @{offsetMicros=10000*$Index;user=([int][Math]::Floor($Index/2) % 8);kind=$Kind;payloadBytes=4096;close=if($Kind -eq 'persistent'){'end-of-window'}else{'after-response'}}
    })
    $ReplayPlan=@{schema='PrismEqualLoadSchedule/1';users=8;events=$Events}
}
$MixedShortCount=if($TrojanMixed){@($ReplayPlan.events | Where-Object kind -eq 'churn').Count}else{0}
$MixedPersistentCount=if($TrojanMixed){@($ReplayPlan.events | Where-Object kind -eq 'persistent').Count}else{0}
if ($null -ne $ReplayPlan) {
    $ReplayPath=Join-Path $RunDirectory 'equal-schedule.json'
    Write-HarnessJson $ReplayPath $ReplayPlan
    $ReplayHash=(Get-FileHash -LiteralPath $ReplayPath -Algorithm SHA256).Hash
}

function Write-HarnessJournal {
    param($Record)
    $Line = $Record | ConvertTo-Json -Depth 20 -Compress
    [IO.File]::AppendAllText($JournalPath, "$Line`n", [Text.UTF8Encoding]::new($false))
}
Write-HarnessJournal @{kind='begin';phase=$Phase;identity=$Identity;roles=$Roles;qpc=[PrismHarness.Native]::Now()}
if($TrojanMixed){Write-HarnessJournal @{kind='mixed_plan';replay=$ReplayPlan;sha256=$ReplayHash;plannedLong=8;plannedShort=$MixedShortCount;windowPlan=$WindowPlan}}

function Start-HarnessOwned {
    param([string]$Executable, [string[]]$Arguments, [string]$Role, [string]$Directory, [int]$Shard = -1)
    $Assignment = $Roles | Where-Object role -eq $Role
    $Mask=[uint64]0
    if($Shard -ge 0 -and ($Role -ne 'client' -or $Shard -ge @($Assignment.logicalProcessors).Count)){throw 'Invalid client shard affinity.'}
    $Cores=if($Shard -ge 0){@($Assignment.logicalProcessors[$Shard])}else{@($Assignment.logicalProcessors)}
    foreach($Core in $Cores){$Mask=$Mask -bor ([uint64]1 -shl [int]$Core.logical)}
    $Start = [Diagnostics.ProcessStartInfo]::new()
    $Start.FileName = $Executable; $Start.WorkingDirectory = $Directory
    $Start.UseShellExecute = $false; $Start.CreateNoWindow = $true
    $Start.RedirectStandardOutput = $true; $Start.RedirectStandardError = $true
    $Start.Environment['GOMAXPROCS'] = if($Shard -ge 0){'1'}else{"$($Assignment.budgetLogicalCpus)"}
    [void]$Start.Environment.Remove('PRISM_HARNESS_SAMPLE_VALIDATE')
    if ($Role -eq 'client' -and $DirectChurn) {
        $Start.Environment['PRISM_HARNESS_PASSWORD']=$TestPassword
        $Start.Environment['PRISM_HARNESS_CA_PATH']=$SharedCertificate.certificate
    }
    if ($Role -eq 'client' -and $XhttpDirect) {
        $Start.Environment['PRISM_HARNESS_UUID']=$Uuid
        $Start.Environment['PRISM_HARNESS_CA_PATH']=$SharedCertificate.certificate
    }
    [void]$Start.Environment.Remove('PRISM_HARNESS_RUNTIME_TELEMETRY_PATH')
    [void]$Start.Environment.Remove('PRISM_HARNESS_CPU_PROFILE_PATH')
    if ($Role -eq 'client' -and $ProfileClient) {
        $ProfileName=if($Shard -ge 0){"client-$Shard"}else{'client'}
        $Start.Environment['PRISM_HARNESS_CPU_PROFILE_PATH']=Join-Path $Directory "$ProfileName.cpu.pprof"
        $Start.Environment['PRISM_HARNESS_RUNTIME_TELEMETRY_PATH']=Join-Path $Directory "$ProfileName.runtime.json"
    }
    if ($Role -eq 'client' -and $SampleClientValidation) { $Start.Environment['PRISM_HARNESS_SAMPLE_VALIDATE']='1' }
    foreach ($Argument in $Arguments) { [void]$Start.ArgumentList.Add($Argument) }
    $Process = [Diagnostics.Process]::new(); $Process.StartInfo = $Start
    if (-not $Process.Start()) { throw "Unable to start owned $Role process." }
    try {
        $Process.ProcessorAffinity = [IntPtr]([int64]$Mask)
        if ([uint64]$Process.ProcessorAffinity.ToInt64() -ne $Mask) { throw "Affinity verification failed for $Role." }
        $Owned = [pscustomobject]@{
            role=$Role; process=$Process; startTicks=$Process.StartTime.ToUniversalTime().Ticks
            stdout=$Process.StandardOutput.ReadToEndAsync(); stderr=$Process.StandardError.ReadToEndAsync()
            executable=[IO.Path]::GetFileName($Executable); arguments=@($Arguments | ForEach-Object { $_.Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>') })
            mask=('0x{0:X}' -f $Mask); shard=$Shard
        }
        Write-HarnessJournal @{kind='process_start';role=$Role;shard=$Shard;pid=$Process.Id;startTicks=$Owned.startTicks;executable=$Owned.executable;arguments=$Owned.arguments;affinity=$Owned.mask;qpc=[PrismHarness.Native]::Now()}
        return $Owned
    } catch {
        if (-not $Process.HasExited) { $Process.Kill(); [void]$Process.WaitForExit(5000) }
        throw
    }
}

function Wait-HarnessReadyFile {
    param([string]$Path, $Owned, [int]$Seconds = 30)
    $Deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ([DateTime]::UtcNow -lt $Deadline) {
        if (Test-Path -LiteralPath $Path) { return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json) }
        if ($Owned.process.HasExited) { throw "$($Owned.role) exited before ready (exit=$($Owned.process.ExitCode))." }
        Start-Sleep -Milliseconds 50
    }
    throw "$($Owned.role) readiness timed out."
}

function Wait-HarnessListener {
    param([int]$Port, $Owned)
    $Deadline = [DateTime]::UtcNow.AddSeconds(25)
    while ([DateTime]::UtcNow -lt $Deadline) {
        if ($Owned.process.HasExited) { throw "$($Owned.role) exited before listen (exit=$($Owned.process.ExitCode))." }
        $Match = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
            Where-Object { $_.OwningProcess -eq $Owned.process.Id } | Select-Object -First 1
        if ($null -ne $Match) { return }
        Start-Sleep -Milliseconds 100
    }
    throw "$($Owned.role) listener readiness timed out."
}

function Stop-HarnessOwned {
    param($Owned)
    if ($null -eq $Owned) { return }
    $Process = $Owned.process
    $Process.Refresh()
    if (-not $Process.HasExited) {
        if ($Process.StartTime.ToUniversalTime().Ticks -ne $Owned.startTicks) { throw "PID identity mismatch: $($Process.Id)" }
        $Process.Kill()
        if (-not $Process.WaitForExit(5000)) { throw "Owned PID did not exit: $($Process.Id)" }
    }
}

function Read-HarnessOutput {
    param($Owned)
    return [pscustomobject]@{
        role=$Owned.role; pid=$Owned.process.Id; startTicks=$Owned.startTicks; exitCode=$Owned.process.ExitCode
        executable=$Owned.executable; arguments=$Owned.arguments; affinity=$Owned.mask; shard=$Owned.shard
        stdout=$Owned.stdout.GetAwaiter().GetResult().Replace($RuntimeDirectory.Replace('\','\\'),'<runtime>').Replace($Repository.Replace('\','\\'),'<workspace>').Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Uuid,'<credential>').Replace($TestPassword,'<credential>').Replace($TestPsk,'<credential>')
        stderr=$Owned.stderr.GetAwaiter().GetResult().Replace($RuntimeDirectory.Replace('\','\\'),'<runtime>').Replace($Repository.Replace('\','\\'),'<workspace>').Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Uuid,'<credential>').Replace($TestPassword,'<credential>').Replace($TestPsk,'<credential>')
    }
}

function Invoke-HarnessArm {
    param([string]$Label, [ValidateSet('prism','mihomo')][string]$Implementation, [string]$Mode, $PreviousMixed = $null)
    $Directory = Join-Path $RunDirectory $Label
    [void](New-Item -ItemType Directory -Path $Directory -ErrorAction Stop)
    $Processes = [Collections.Generic.List[object]]::new()
    $CounterSamples = [Collections.Generic.List[object]]::new()
    $ProcessSamples = [Collections.Generic.List[object]]::new()
    $ShardProcessSamples = [Collections.Generic.List[object]]::new()
    $HostProcessSamples = [Collections.Generic.List[object]]::new()
    $ProcessOutputs = [Collections.Generic.List[object]]::new()
    $Clients = [Collections.Generic.List[object]]::new()
    $ClientResultPaths = [Collections.Generic.List[string]]::new()
    $ErrorText = ''; $Query = $null; $Config = $null; $ConfigHashes=@{}; $WorkerReadback=$null; $Window = $null; $ClientResult = $null; $TargetResult = $null
    $Reservations=@(); $SourceReservation=$null; $PortBudget=$null; $TargetResultPath=''; $Target=$null
    $ClientStates=[Collections.Generic.List[object]]::new()
    $DirectMixedEvidence=if($TrojanMixed){[pscustomobject]@{targetPort=0;tcpRange=$null;sourceStart=0;sourceEnd=0;
        transport='direct-trojan-tls';dynamicLegsPerRequest=1;plannedLong=8;plannedShort=$MixedShortCount;plannedDynamicPorts=8+$MixedShortCount;replaySha256=$ReplayHash;readyLongPorts=@();resultLongPorts=@();longPortResultMatches=$false;sourceValidation=$null;retentionValidation=$null;priorPortWait=$null}}else{$null}
    $BuildObservations=[Collections.Generic.List[object]]::new()
    try {
        Wait-HarnessBuildIdle
        if($TrojanMixed) {
            if([int]$ReplayPlan.users -ne 8 -or $MixedShortCount -ne 3000 -or $MixedPersistentCount -ne 3000 -or @($ReplayPlan.events).Count -ne 6000) { throw 'Trojan mixed replay differs from the frozen 8 long / 3000 short plan.' }
            if($null -ne $PreviousMixed -and [int]$PreviousMixed.targetPort -gt 0) {
                if($null -eq $PreviousMixed.tcpRange) { throw 'Previous mixed arm has no dynamic port range evidence.' }
                $DirectMixedEvidence.priorPortWait=Wait-HarnessTargetPortQuiescence -TargetPort ([int]$PreviousMixed.targetPort) -Range $PreviousMixed.tcpRange -TimeoutSeconds 300
                Write-HarnessJournal @{kind='mixed_prior_port_wait';label=$Label;result=$DirectMixedEvidence.priorPortWait}
                if(-not $DirectMixedEvidence.priorPortWait.cleared) { throw 'Previous mixed target dynamic ports did not retire before the deadline.' }
                $CurrentRange=Get-HarnessDynamicRange 'tcp'
                if($CurrentRange.start -ne $PreviousMixed.tcpRange.start -or $CurrentRange.count -ne $PreviousMixed.tcpRange.count) { throw 'Dynamic TCP range changed between mixed arms.' }
            }
        }
        $IdentityPath=if($Implementation -eq 'prism'){$PrismPath}else{$ReferencePath}
        if ((Get-FileHash -LiteralPath $IdentityPath -Algorithm SHA256).Hash -ne $Identity[$Implementation]) {
            throw "Binary identity changed before arm: $Implementation."
        }
        $Count = if ($XhttpDirect) { $XhttpConnections * $XhttpStreamsPerConnection } elseif ($Mode -eq 'slow') { 256 } elseif ($Mode -eq 'equal') { $ReplayPlan.users } elseif ($Phase -eq 'AA') { 8 } elseif ($Phase -in @('CapacityDown','CapacityUp')) { $Streams } else { 1 }
        $BudgetRate = if ($Phase -eq 'Mixed') { $Matrix.defaults.latency.requestsPerSecond } elseif ($Mode -eq 'equal') { 50 } elseif ($Mode -eq 'latency') { 100 } else { $Count }
        $BudgetSeconds = if ($Phase -eq 'Mixed') { $Matrix.defaults.mixedReplay.offeredSeconds } elseif ($Phase -eq 'Churn30') { 30 } elseif ($Mode -in @('latency','equal')) { 3 } else { 1 }
        $DynamicLegs = if ($DirectChurn) { 1 } elseif ($XhttpDirect) { 2 } else { 3 }
        if ($Phase -eq 'Overload') {
            $BudgetRate=$OverloadBurstRate; $BudgetSeconds=$OverloadTotal
            $PlannedChurn=[long]$OverloadSteadyRate*($OverloadSteadySeconds+$OverloadRecoverySeconds)+[long]$OverloadBurstRate*$OverloadBurstSeconds+[long]$ReplayPlan.users+[long]$OverloadSlowReaders+[long]$OverloadSlowWriters
            $PortBudget=Get-HarnessPortBudget -Rate $BudgetRate -DurationSeconds $BudgetSeconds -DynamicLegs $DynamicLegs -PlannedRequests $PlannedChurn
        } elseif ($TrojanMixed) {
            $PortBudget = Get-HarnessPortBudget -Rate $BudgetRate -DurationSeconds $BudgetSeconds -DynamicLegs $DynamicLegs -PlannedRequests (8+$MixedShortCount)
            $DirectMixedEvidence.tcpRange=$PortBudget.tcpRange
        } else {
            $PortBudget = Get-HarnessPortBudget -Rate $BudgetRate -DurationSeconds $BudgetSeconds -DynamicLegs $DynamicLegs
        }
        if (-not $PortBudget.admissible) { throw "Conservative dynamic port budget is insufficient: planned=$($PortBudget.conservativeNewPorts) available=$($PortBudget.guardRemainingBeforeHalfRange)." }
        $Reservations=@(New-HarnessPortReservations -Used $AssignedPorts)
        $TargetReservation=$Reservations | Where-Object role -eq 'target'
        $IngressReservation=$Reservations | Where-Object role -eq 'ingress'
        $FrontReservation=$Reservations | Where-Object role -eq 'front'
        $IngressPort=[int]$IngressReservation.port; $FrontPort=[int]$FrontReservation.port
        if($TrojanMixed){$DirectMixedEvidence.targetPort=[int]$TargetReservation.port}
        Write-HarnessJournal @{kind='port_preflight';label=$Label;budget=$PortBudget;block=@($Reservations | ForEach-Object { @{role=$_.role;port=$_.port} })}
        if ($DirectChurn) {
            $SourceCount=if($TrojanMixed){8+$MixedShortCount}elseif($Phase -eq 'Churn30'){3000}else{200}
            $SourceReservation=New-HarnessSourcePortReservation -Count $SourceCount -Used $AssignedPorts
            if($TrojanMixed){$DirectMixedEvidence.sourceStart=$SourceReservation.start;$DirectMixedEvidence.sourceEnd=$SourceReservation.end}
            Write-HarnessJournal @{kind='source_port_preflight';label=$Label;start=$SourceReservation.start;end=$SourceReservation.end;count=$SourceReservation.count;transport='direct-trojan-tls'}
        }
        $TargetReady = Join-Path $Directory 'target-ready.json'
        $WindowPath = Join-Path $Directory 'window.json'
        $TargetResultPath = Join-Path $Directory 'target.json'
        Release-HarnessPortReservation $TargetReservation
        $Target = Start-HarnessOwned $LoadPath @('-role','target','-mode',$Mode,'-listen',"127.0.0.1:$($TargetReservation.port)",'-ready',$TargetReady,'-window',$WindowPath,'-output',$TargetResultPath) 'target' $Directory
        $Processes.Add($Target)
        $TargetState = Wait-HarnessReadyFile $TargetReady $Target
        Write-HarnessJournal @{kind='ready';role='target';pid=$Target.process.Id;qpc=[PrismHarness.Native]::Now()}
        $Config = if ($Protocol -eq 'vmess') {
            New-HarnessVmessConfigs $Repository $Directory $IngressPort $FrontPort $Uuid $(if($ExploratoryWorkers){$ExploratoryWorkers}else{1})
        } else {
            New-HarnessProtocolConfigs -Scenario $Protocol -Repository $Repository -Directory $Directory -IngressPort $IngressPort -FrontPort $FrontPort -Uuid $Uuid -Password $TestPassword -Psk $TestPsk -SharedCertificate $SharedCertificate -Diagnostic:($Phase -eq 'DownDiagnostic') -TrustVariant $TrustVariant -WorkerCount $(if($ExploratoryWorkers){$ExploratoryWorkers}else{1})
        }
        if($ExploratoryWorkers){
            $WorkerReadback = [int](Get-Content -LiteralPath $Config.prism -Raw | ConvertFrom-Json).Runtime.WorkerCount
            if($WorkerReadback -ne $ExploratoryWorkers){throw 'Prism worker configuration readback mismatch.'}
            Write-HarnessJournal @{kind='exploratory_configuration';label=$Label;requestedWorkers=$ExploratoryWorkers;prismWorkerCountReadback=$WorkerReadback;referenceGomaxprocs=8;ingressRole=($Roles | Where-Object role -eq 'ingress')}
        }
        $Equivalence=if ($Protocol -eq 'vmess') { Test-HarnessVmessConfigs $Config } else { Test-HarnessProtocolConfigs $Config }
        Write-HarnessJournal @{kind='feature_preflight';label=$Label;result=$Equivalence}
        if (-not $Equivalence.configuredEquivalent) { throw "Feature configuration mismatch: $($Equivalence.issues -join ',')" }
        $ConfigHashes = if ($Protocol -eq 'vmess') { @{prism=$Config.prismSha256;mihomo=$Config.mihomoSha256;front=$Config.frontSha256} } else { $Config.hashes }
        Release-HarnessPortReservation $IngressReservation
        if ($Implementation -eq 'prism') {
            $Ingress = Start-HarnessOwned $PrismPath @($Config.prism) 'ingress' $Directory
        } else {
            $Ingress = Start-HarnessOwned $ReferencePath @('-d',$Directory,'-f',$Config.mihomo) 'ingress' $Directory
        }
        $Processes.Add($Ingress); Wait-HarnessListener $IngressPort $Ingress
        Write-HarnessJournal @{kind='ready';role='ingress';pid=$Ingress.process.Id;qpc=[PrismHarness.Native]::Now()}
        Release-HarnessPortReservation $FrontReservation
        if (-not $DirectTopology) {
            $Front = Start-HarnessOwned $ReferencePath @('-d',$Directory,'-f',$Config.front) 'front' $Directory
            $Processes.Add($Front); Wait-HarnessListener $FrontPort $Front
            Write-HarnessJournal @{kind='ready';role='front';pid=$Front.process.Id;qpc=[PrismHarness.Native]::Now()}
        }
        $ClientProxy=if($DirectTopology){"127.0.0.1:$IngressPort"}else{"127.0.0.1:$FrontPort"}
        $Requests=if($TrojanMixed -or $Phase -eq 'Churn30'){3000}else{200}
        $ShardCount=if($XhttpDirect){$XhttpClientShards}else{1}
        $PerConnection=if($XhttpDirect){[int]($XhttpConnections/$ShardCount)}else{$Count}
        for($Shard=0;$Shard -lt $ShardCount;$Shard++){
            $Name=if($ShardCount -gt 1){"client-$Shard"}else{'client'}
            $ClientReady=Join-Path $Directory "$Name-ready.json"
            $ClientResultPath=Join-Path $Directory "$Name.json"
            $ClientArgs=@('-role','client','-mode',$Mode,'-proxy',$ClientProxy,'-target',$TargetState.address,
                '-ready',$ClientReady,'-window',$WindowPath,'-output',$ClientResultPath,'-connections',"$PerConnection",'-requests',"$Requests",'-rate','100')
            if ($Mode -eq 'equal') { $ClientArgs+=@('-schedule',$ReplayPath) }
            if ($DirectChurn) {
                $ClientArgs+=@('-transport','trojan-direct','-source-start',"$($SourceReservation.start)")
                Release-HarnessSourcePortReservation $SourceReservation
            }
            if ($XhttpDirect) {
                $ClientArgs+=@('-transport','xhttp-direct','-connection-start',"$($Shard*$PerConnection)",'-streams-per-connection',"$XhttpStreamsPerConnection",'-total-streams',"$($PerConnection*$XhttpStreamsPerConnection)")
            }
            $Client=Start-HarnessOwned $LoadPath $ClientArgs 'client' $Directory $(if($ShardCount -gt 1){$Shard}else{-1})
            $Processes.Add($Client);$Clients.Add($Client);$ClientResultPaths.Add($ClientResultPath)
            $ClientState=Wait-HarnessReadyFile $ClientReady $Client
            if([int]$ClientState.pid -ne $Client.process.Id){throw 'Client readiness PID mismatch.'}
            $ClientStates.Add($ClientState)
            if($TrojanMixed) {
                $Ports=@(if($ClientState.PSObject.Properties['trojanSourcePorts']){$ClientState.trojanSourcePorts})
                $DirectMixedEvidence.readyLongPorts=$Ports
                Write-HarnessJournal @{kind='mixed_source_ready';label=$Label;ports=$Ports;connections=$ClientState.connections;sourceStart=$SourceReservation.start}
                if([int]$ClientState.connections -ne 8 -or $Ports.Count -ne 8) { throw 'Trojan mixed persistent readiness is incomplete.' }
                for($User=0;$User -lt 8;++$User){if([int]$Ports[$User] -ne $SourceReservation.start+$User){throw 'Trojan mixed persistent source port mismatch.'}}
            }
            Write-HarnessJournal @{kind='ready';role='client';shard=$Shard;pid=$Client.process.Id;connections=$ClientState.connections;qpc=[PrismHarness.Native]::Now()}

            if($Phase -eq 'Overload') {
                if([int]$ClientState.connections -ne [int]$ReplayPlan.users -or
                   -not $ClientState.PSObject.Properties['slowGroups'] -or @($ClientState.slowGroups).Count -ne 2) {
                    throw 'Overload readiness is missing dedicated slow groups.'
                }
                foreach($SlowSpec in $ReplayPlan.slowGroups) {
                    $Matching=@($ClientState.slowGroups | Where-Object { $_.kind -eq $SlowSpec.kind })
                    if($Matching.Count -ne 1 -or [int]$Matching[0].connections -ne [int]$SlowSpec.connections) {
                        throw 'Overload readiness slow group differs from the hashed plan.'
                    }
                }
            }
            if ($Mode -eq 'slow' -and [int]$ClientState.connections -ne 256) { throw 'Slow-client readiness did not establish 256 connections.' }
            if ($XhttpDirect -and ([int]$ClientState.connections -ne $PerConnection*$XhttpStreamsPerConnection -or [int]$ClientState.xhttp.physicalConnections -ne $PerConnection -or [int]$ClientState.xhttp.totalStreams -ne $PerConnection*$XhttpStreamsPerConnection -or @($ClientState.xhttp.connections | Where-Object { $_.readyStreams -ne $XhttpStreamsPerConnection -or $_.dialAttempts -ne 1 -or $_.alpn -ne 'h2' -or -not $_.tlsVerified }).Count -gt 0)) { throw 'XHTTP physical connection/stream readiness did not match the plan.' }
        }
        if($ShardCount -gt 1){[void](Join-HarnessXhttpShardEvidence @($ClientStates) $XhttpConnections $XhttpStreamsPerConnection $ShardCount)}
        $Query = New-HarnessCounterQuery $Roles
        $Hz = [PrismHarness.Native]::Frequency(); $Now = [PrismHarness.Native]::Now()
        $Window = New-HarnessWindow $Now $Hz $WindowPlan
        $T1 = $Window.t1
        $ObserveHost=$ProfileClient -and $env:PRISM_HARNESS_HOST_PROCESS_DIAGNOSTIC -eq '1'
        $NextHostSample=[long]$Window.t0
        $BuildsBefore=@(Get-HarnessBuildProcesses)
        if ($BuildsBefore.Count -gt 0) { throw 'Build processes appeared before the measurement window.' }
        $TemporaryWindow = "$WindowPath.tmp"
        Write-HarnessJson $TemporaryWindow $Window
        [IO.File]::Move($TemporaryWindow,$WindowPath)
        Write-HarnessJournal @{kind='window';label=$Label;window=$Window;configFingerprint=$Config.fingerprint;configHashes=$ConfigHashes}
        while ([PrismHarness.Native]::Now() -lt $T1) {
            Start-Sleep -Milliseconds 100
            $BuildBefore=[PrismHarness.Native]::Now()
            $Builds=@(Get-HarnessBuildProcesses)
            $BuildAfter=[PrismHarness.Native]::Now()
            if ($Builds.Count -gt 0) { $BuildObservations.Add([pscustomobject]@{qpcBefore=$BuildBefore;qpcAfter=$BuildAfter;processes=$Builds}) }
            $TickCounters = @(Get-HarnessCounterSamples $Query)
            $TickProcesses = [Collections.Generic.List[object]]::new()
            $TickShards = [Collections.Generic.List[object]]::new()
            foreach ($Sample in $TickCounters) { $CounterSamples.Add($Sample) }
            foreach ($Owned in $Processes) {
                try { $Sample=Get-HarnessProcessSample $Owned.process $Owned.role }
                catch { $Sample=[pscustomobject]@{role=$Owned.role;pid=$Owned.process.Id;status='exited';qpcBefore=[PrismHarness.Native]::Now();qpcAfter=[PrismHarness.Native]::Now();cpuSeconds=0;peakPrivateBytes=$null;peakWorkingSetBytes=$null} }
                if($ShardCount -gt 1 -and $Owned.role -eq 'client'){$TickShards.Add($Sample);$ShardProcessSamples.Add($Sample)}else{$TickProcesses.Add($Sample)}
            }
            if($ShardCount -gt 1){$TickProcesses.Add((Join-HarnessXhttpClientSamples @($TickShards) $ShardCount))}
            $TickProcesses.Add((Get-HarnessProcessSample $Controller 'controller'))
            foreach ($Sample in $TickProcesses) { $ProcessSamples.Add($Sample) }
            $HostSample=$null;$HostNow=[PrismHarness.Native]::Now()
            if($ObserveHost -and $HostNow -ge $NextHostSample -and $HostNow -lt $T1){
                try {$HostSample=Get-HarnessHostProcessSnapshot}catch{$HostSample=[pscustomobject]@{qpcBefore=$HostNow;qpcAfter=[PrismHarness.Native]::Now();status='error';unavailable=-1;processes=@()}}
                $HostProcessSamples.Add($HostSample);$NextHostSample=$HostNow+5*$Hz
            }
            Write-HarnessJournal @{kind='sample';label=$Label;counters=$TickCounters;processes=@($TickProcesses);clientShardProcesses=@($TickShards);hostProcesses=$HostSample;buildScan=@{qpcBefore=$BuildBefore;qpcAfter=$BuildAfter;processes=$Builds}}
        }
        foreach($Client in $Clients){if(-not $Client.process.WaitForExit(15000)){throw 'Client did not complete after the window.'};if($Client.process.ExitCode -ne 0){throw 'Fixture client process failed.'}}
        if (-not $Target.process.WaitForExit(15000)) { throw 'Target did not complete after the window.' }
        if ($Target.process.ExitCode -ne 0) { throw 'Fixture target process failed.' }
        $Parts=@(foreach($Path in $ClientResultPaths){Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json})
        for($i=0;$i -lt $Parts.Count;$i++){if([int]$Parts[$i].pid -ne $Clients[$i].process.Id){throw 'Client result PID mismatch.'}}
        $ClientResult=if($ShardCount -gt 1){Join-HarnessXhttpShardResults $Parts $Window $XhttpConnections $XhttpStreamsPerConnection $ShardCount}else{$Parts[0]}
        $TargetResult = Get-Content -LiteralPath $TargetResultPath -Raw | ConvertFrom-Json
        if($TrojanMixed -and [int]$TargetResult.pid -ne $Target.process.Id){$TargetResult=$null;throw 'Target result PID mismatch.'}
        $PostWindowOwned=@($Ingress)
        if (-not $DirectTopology) { $PostWindowOwned+=@($Front) }
        foreach ($Owned in $PostWindowOwned) {
            if (-not $Owned.process.HasExited) {
                $FinalSample = Get-HarnessProcessSample $Owned.process $Owned.role
                $ProcessSamples.Add($FinalSample)
                Write-HarnessJournal @{kind='post_window_process';label=$Label;sample=$FinalSample}
            }
        }
    } catch { $ErrorText = $_.Exception.Message.Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Uuid,'<credential>').Replace($TestPassword,'<credential>').Replace($TestPsk,'<credential>') }
    finally {
        if ($null -ne $Query) { [PrismHarness.Native]::Close($Query.handle) }
        foreach ($Reservation in $Reservations) { try { Release-HarnessPortReservation $Reservation } catch { $ErrorText += " port cleanup: $($_.Exception.Message)" } }
        if ($null -ne $SourceReservation) { try { Release-HarnessSourcePortReservation $SourceReservation } catch { $ErrorText += " source port cleanup: $($_.Exception.Message)" } }
        for ($Index = $Processes.Count-1; $Index -ge 0; --$Index) {
            try { Stop-HarnessOwned $Processes[$Index] } catch { $ErrorText += " cleanup: $($_.Exception.Message)" }
        }
        foreach ($Owned in $Processes) {
            try { $ProcessOutputs.Add((Read-HarnessOutput $Owned)) } catch { $ErrorText += " output: $($_.Exception.Message)" }
        }
        if($TrojanMixed -and $null -eq $ClientResult -and $ClientResultPaths.Count -eq 1 -and (Test-Path -LiteralPath $ClientResultPaths[0] -PathType Leaf)) {
            try {
                $Partial=Get-Content -LiteralPath $ClientResultPaths[0] -Raw | ConvertFrom-Json
                if($Clients.Count -ne 1 -or -not $Partial.PSObject.Properties['pid'] -or [int]$Partial.pid -ne $Clients[0].process.Id){throw 'client result PID mismatch'}
                $ClientResult=$Partial
            } catch { $ErrorText += ' client_result_unreadable_or_pid_mismatch' }
        }
        if($TrojanMixed -and $null -eq $TargetResult -and $TargetResultPath -and (Test-Path -LiteralPath $TargetResultPath -PathType Leaf)) {
            try {
                $Partial=Get-Content -LiteralPath $TargetResultPath -Raw | ConvertFrom-Json
                if($null -eq $Target -or -not $Partial.PSObject.Properties['pid'] -or [int]$Partial.pid -ne $Target.process.Id){throw 'target result PID mismatch'}
                $TargetResult=$Partial
            } catch { $ErrorText += ' target_result_unreadable_or_pid_mismatch' }
        }
        if($ProfileClient) {
            $ProfileNames=if($XhttpClientShards -gt 1){@(0..($XhttpClientShards-1)|ForEach-Object {"client-$_"})}else{@('client')}
            foreach($ProfileName in $ProfileNames){
                $OutputPrefix=if($XhttpClientShards -gt 1){"$ResultPath.$Label.$ProfileName"}else{"$ResultPath.$Label"}
                $Profile=Join-Path $Directory "$ProfileName.cpu.pprof"
                if(Test-Path -LiteralPath $Profile -PathType Leaf){Copy-Item -LiteralPath $Profile -Destination "$OutputPrefix.cpu.pprof"}
                $RuntimeTelemetry=Join-Path $Directory "$ProfileName.runtime.json"
                if(Test-Path -LiteralPath $RuntimeTelemetry -PathType Leaf){Copy-Item -LiteralPath $RuntimeTelemetry -Destination "$OutputPrefix.runtime.json"}
            }
        }
        try {
            $IdentityPath=if($Implementation -eq 'prism'){$PrismPath}else{$ReferencePath}
            if ((Get-FileHash -LiteralPath $IdentityPath -Algorithm SHA256).Hash -ne $Identity[$Implementation]) { $ErrorText += ' binary_identity_changed_during_arm' }
        } catch { $ErrorText += ' binary_identity_unavailable_after_arm' }
    }
    $Diagnostics=[Collections.Generic.List[object]]::new()
    if($Phase -eq 'DownDiagnostic' -and $Implementation -eq 'prism') {
        $Log=Join-Path $Directory 'prism.log'
        if(Test-Path -LiteralPath $Log -PathType Leaf) {
            foreach($Line in @(Get-Content -LiteralPath $Log -Tail 200)) {
                $Fields=[ordered]@{}
                foreach($Event in @('SessionClosed','CarrierProbeFailed','CarrierCommitFailed','RecognitionFailed','AuthenticationFailed','AcceptFailed','DialFailed','RelayFailed')) {
                    if($Line.Contains($Event)){$Fields['Event']=$Event;break}
                }
                foreach($Key in @('Status','FaultCode','PhaseSequence','Stage','ElapsedMs','Outcome','Reason','UploadFault','DownloadFault')) {
                    if($Line -match ("\b"+$Key+"=([A-Za-z0-9_./:>+-]+)")){$Fields[$Key]=$Matches[1]}
                }
                if($Fields.Count){$Diagnostics.Add([pscustomobject]$Fields)}
            }
        }
    }
    $Goodput = 0.0; $Verified = 0; $WorkloadStatus = 'failed'
    if($TrojanMixed -and $null -ne $ClientResult) {
        $Verified=[long]$ClientResult.verifiedBytes
        if($null -ne $Window -and $Window.t1 -gt $Window.t0 -and $Window.qpcFrequency -gt 0) {
            $Goodput=$Verified/(($Window.t1-$Window.t0)/[double]$Window.qpcFrequency)
        }
    }
    if ($null -ne $ClientResult -and $null -ne $TargetResult -and (-not $TrojanMixed -or $null -ne $Window)) {
        $Verified = [long]$ClientResult.verifiedBytes
        if ($Mode -eq 'up') { $Verified = [long]$TargetResult.verifiedBytes }
        if ($Phase -eq 'Overload') {
            $Within=@($ClientResult.requests | Where-Object { -not $_.PSObject.Properties['error'] -and
                $_.PSObject.Properties['completeQpc'] -and $_.startQpc -ge $Window.t0 -and $_.completeQpc -le $Window.t1 })
            $Verified=[long](($Within | Measure-Object -Property payloadBytes -Sum).Sum)
        }
        if ($Mode -ne 'slow') { $Goodput = $Verified / (($Window.t1 - $Window.t0) / [double]$Window.qpcFrequency) }
        if ($ClientResult.failures -eq 0 -and $TargetResult.failures -eq 0 -and $Verified -gt 0) { $WorkloadStatus = 'verified' }
        if ($SampleClientValidation -and ($ClientResult.validationMode -ne 'sampled-first-last-64-and-three-interior-16' -or $ClientResult.checkedBytes -le 0 -or $ClientResult.checkedBytes -gt $Verified)) { $WorkloadStatus='failed' }
        if ($XhttpDirect -and ([int]$ClientResult.xhttp.physicalConnections -ne $XhttpConnections -or [int]$ClientResult.xhttp.totalStreams -ne $Count)) { $WorkloadStatus='failed' }
        if ($Mode -eq 'equal' -and ($ClientResult.scheduleSha256 -ne $ReplayHash -or ($TrojanMixed -and -not $ClientResult.PSObject.Properties['requests']) -or @($ClientResult.requests).Count -ne $ReplayPlan.events.Count -or @($ClientResult.requests | Where-Object { $_.PSObject.Properties.Name -notcontains 'completeQpc' -or $_.completeQpc -gt $Window.t1 -or $_.completeQpc -lt $Window.t0 }).Count -gt 0)) { $WorkloadStatus='failed' }
    }
    if($TrojanMixed) {
        $ReadyPorts=@($DirectMixedEvidence.readyLongPorts)
        $ResultPorts=@(if($null -ne $ClientResult -and $ClientResult.PSObject.Properties['trojanSourcePorts']){$ClientResult.trojanSourcePorts})
        $DirectMixedEvidence.resultLongPorts=$ResultPorts
        $LongMatch=$ReadyPorts.Count -eq 8 -and $ResultPorts.Count -eq 8
        if($LongMatch){for($User=0;$User -lt 8;++$User){if([int]$ReadyPorts[$User] -ne [int]$ResultPorts[$User]){$LongMatch=$false;break}}}
        $DirectMixedEvidence.longPortResultMatches=$LongMatch
        if($ReadyPorts.Count -eq 0){$ReadyPorts=$ResultPorts}
        $RequestEvidence=@(if($null -ne $ClientResult -and $ClientResult.PSObject.Properties['requests']){$ClientResult.requests})
        try {
            $DirectMixedEvidence.sourceValidation=Test-HarnessTrojanMixedSourceEvidence -Events @($ReplayPlan.events) -Requests $RequestEvidence -ReadyPorts $ReadyPorts -SourceStart ([int]$DirectMixedEvidence.sourceStart)
        } catch {
            $DirectMixedEvidence.sourceValidation=[pscustomobject]@{valid=$false;issues=@('source_evidence_invalid')}
            $ErrorText+=' source_evidence_invalid'
        }
        try {
            $DirectMixedEvidence.retentionValidation=Test-HarnessTrojanMixedRetention -Client $ClientResult -Target $TargetResult -Window $Window -SourceStart ([int]$DirectMixedEvidence.sourceStart)
        } catch {
            $DirectMixedEvidence.retentionValidation=[pscustomobject]@{valid=$false;issues=@('retention_evidence_invalid')}
            $ErrorText+=' retention_evidence_invalid'
        }
        if(-not $DirectMixedEvidence.sourceValidation.valid -or -not $LongMatch -or -not $DirectMixedEvidence.retentionValidation.valid){$WorkloadStatus='failed'}
    }
    $Schedule=$null
    if ($Mode -in @('latency','equal') -and $null -ne $ClientResult -and (-not $TrojanMixed -or $ClientResult.PSObject.Properties['requests']) -and @($ClientResult.requests).Count -gt 0) {
        $RequestList = @($ClientResult.requests)
        if ($Phase -in @('Mixed','Overload')) {
            $RequestList = @($RequestList | Where-Object kind -eq 'churn')
        }
        $Lags=@($RequestList | ForEach-Object {
            $Rate=100.0
            if($Phase -eq 'Overload') {
                $Index=[int]$_.index
                if($Index -lt 0 -or $Index -ge $ReplayPlan.events.Count){ return [double]::PositiveInfinity }
                $Offset=[long]$ReplayPlan.events[$Index].offsetMicros
                $Rate=if($Offset -lt $ReplayPlan.phases[1].startMicros){$OverloadSteadyRate}elseif($Offset -lt $ReplayPlan.phases[2].startMicros){$OverloadBurstRate}else{$OverloadSteadyRate}
            }
            ([double]$_.startQpc-[double]$_.scheduledQpc)/[double]$Window.qpcFrequency*$Rate
        } | Sort-Object)
        if($Lags.Count -gt 0) {
            $Schedule=[pscustomobject]@{ratePerSecond=if($Phase -eq 'Overload'){$null}else{100};samples=$RequestList.Count;
                p99LagPeriods=$Lags[[Math]::Ceiling(0.99*$Lags.Count)-1];outsideWindow=@($RequestList|Where-Object { $_.startQpc -lt $Window.t0 -or $_.startQpc -gt $Window.t1 }).Count;
                sha256=if($Mode -eq 'equal'){$ReplayHash}else{''}}
        }
    }

    $EqualCost=$null
    if ($Mode -eq 'equal' -and $Phase -ne 'Overload' -and $null -ne $ClientResult -and $null -ne $Window -and (-not $TrojanMixed -or $ClientResult.PSObject.Properties['requests'])) {
        $IngressSamples=@($ProcessSamples | Where-Object { $_.role -eq 'ingress' -and $_.status -eq 'ok' -and $_.qpcBefore -ge $Window.t0 -and $_.qpcAfter -le $Window.t1 } | Sort-Object qpcBefore)
        $Memory=@($ProcessSamples | Where-Object { $_.role -eq 'ingress' -and $_.status -eq 'ok' -and $null -ne $_.peakPrivateBytes })
        if ($IngressSamples.Count -ge 2 -and $Memory.Count -gt 0) {
            $First=$IngressSamples[0]; $Last=$IngressSamples[-1]
            $Completed=@($ClientResult.requests | Where-Object { ($_.PSObject.Properties.Name -notcontains 'error' -or -not $_.error) -and $_.PSObject.Properties.Name -contains 'completeQpc' -and $_.startQpc -ge $First.qpcAfter -and $_.completeQpc -le $Last.qpcBefore })
            $Bytes=[long](($Completed | Measure-Object -Property payloadBytes -Sum).Sum)
            $CpuSeconds=[double]$Last.cpuSeconds-[double]$First.cpuSeconds
            $Peak=[long](($Memory.peakPrivateBytes | Measure-Object -Maximum).Maximum)
            $EqualCost=[pscustomobject]@{cpuSeconds=$CpuSeconds;cpuSampleStartQpc=$First.qpcAfter;cpuSampleEndQpc=$Last.qpcBefore;completedRequests=$Completed.Count;verifiedResponseBytes=$Bytes;cpuSecondsPerGiB=if($Bytes -gt 0){$CpuSeconds/($Bytes/[double]1GB)}else{$null};cpuSecondsPer10000Requests=if($Completed.Count -gt 0){$CpuSeconds*10000/$Completed.Count}else{$null};peakPrivateBytes=$Peak;peakPrivateBytesPerEstablishedConnection=$Peak/8.0;method='CPU between inner process samples; denominator is responses wholly within that interval; boundary partial work remains in CPU'}
        }
    }
    $Overload=$null
    if($Phase -eq 'Overload') {
        if($null -ne $ClientResult -and $null -ne $Window -and $ClientResult.PSObject.Properties['requests']) {
            try { $Overload=Get-HarnessOverloadMetrics $ReplayPlan $ClientResult $Window @($ProcessSamples) ([double]$Matrix.defaults.validity.maximumScheduleLagP99Periods) }
            catch { $Overload=[pscustomobject]@{status='INCOMPLETE';recovery=@{status='INCOMPLETE';elapsedMs=$null};slowGroups=@(@{status='INCOMPLETE'});error=$_.Exception.Message} }
        } else { $Overload=[pscustomobject]@{status='UNAVAILABLE';recovery=@{status='INCOMPLETE';elapsedMs=$null};slowGroups=@(@{status='INCOMPLETE'})} }
    }

    if($Phase -eq 'Overload' -and $WorkloadStatus -eq 'verified' -and
       ($null -eq $Overload -or @($Overload.slowGroups).Count -ne 2 -or
        @($Overload.slowGroups | Where-Object { $_.status -ne 'OBSERVED' }).Count -ne 0)) {
        $WorkloadStatus='failed'
    }
    $EndRecord=@{kind='arm_end';label=$Label;status=$WorkloadStatus;window=$Window;verifiedBytes=$Verified;goodputBytesPerSecond=$Goodput;client=$ClientResult;target=$TargetResult;schedule=$Schedule;equalLoadCost=$EqualCost;diagnostics=@($Diagnostics);error=$ErrorText;processes=@($ProcessOutputs);qpc=[PrismHarness.Native]::Now()}
    if($TrojanMixed){$EndRecord.directMixed=$DirectMixedEvidence}
    Write-HarnessJournal $EndRecord
    $Arm=[pscustomobject]@{
        label=$Label; implementation=$Implementation; binarySha256=$Identity[$Implementation]
        configFingerprint=if ($Config) { $Config.fingerprint } else { '' }
        configHashes=$ConfigHashes; prismWorkerCountReadback=if($Config){$WorkerReadback}else{$null}
        contract=if ($Config) { $Config.contract } else { $null }; portBudget=$PortBudget
        window=$Window; samples=@($CounterSamples); processSamples=@($ProcessSamples); shardProcessSamples=@($ShardProcessSamples); hostProcessSamples=@($HostProcessSamples); processes=@($ProcessOutputs); buildObservations=@($BuildObservations)
        workload=@{status=$WorkloadStatus;goodputBytesPerSecond=$Goodput;verifiedBytes=$Verified;client=$ClientResult;target=$TargetResult};schedule=$Schedule;equalLoadCost=$EqualCost;overload=$Overload;diagnostics=@($Diagnostics)
        error=$ErrorText
    }
    if($TrojanMixed){$Arm | Add-Member -NotePropertyName directMixed -NotePropertyValue $DirectMixedEvidence}
    return $Arm
}

$Arms = [Collections.Generic.List[object]]::new()
$Pairs = [Collections.Generic.List[object]]::new()
if ($Phase -in @('Smoke','DirectSmoke','DownDiagnostic','Churn30')) {
    $Mode = if ($Phase -in @('Smoke','DirectSmoke','Churn30')) { 'latency' } else { 'down' }
    $Arms.Add((Invoke-HarnessArm "$($Phase.ToLowerInvariant())-prism" 'prism' $Mode))
    $Assessment = if ($Arms[0].error -or $null -eq $Arms[0].window) {
        [pscustomobject]@{status='INVALID';valid=$false;reasons=@('arm_execution_failed')}
    } else { Test-HarnessArm $Arms[0] $Roles $Matrix.defaults.validity }
} elseif ($Phase -eq 'AA') {
    for ($Pair = 1; $Pair -le 3; ++$Pair) {
        $A = Invoke-HarnessArm "aa-$Pair-first" 'prism' 'down'
        $B = Invoke-HarnessArm "aa-$Pair-second" 'prism' 'down'
        $Arms.Add($A); $Arms.Add($B)
        if ($A.error -or $B.error -or $null -eq $A.window -or $null -eq $B.window) {
            $Pairs.Add([pscustomobject]@{status='AA_INCONCLUSIVE';valid=$false;reasons=@('arm_execution_failed');symmetricRatio=$null})
        } else { $Pairs.Add((Test-HarnessPair $A $B $Roles $Matrix.defaults.validity -AA)) }
    }
    $Assessment = Test-HarnessAaBatch @($Pairs) $Matrix.defaults.validity
} else {
    $Mode = if ($Phase -eq 'Latency') { 'latency' } elseif ($Phase -in @('EqualLoad','Mixed','Overload')) { 'equal' } elseif ($Phase -eq 'CapacityDown') { 'down' } elseif ($Phase -eq 'CapacityUp') { 'up' } else { 'slow' }
    $Variants=if($ReferenceFirst){@('mihomo','prism')}else{@('prism','mihomo')}
    foreach ($Implementation in $Variants) {
        $PreviousMixed=if($TrojanMixed -and $Arms.Count -gt 0){$Arms[0].directMixed}else{$null}
        $Arms.Add((Invoke-HarnessArm "$Mode-$Implementation" $Implementation $Mode $PreviousMixed))
    }
    $Assessment = if ($Arms[0].error -or $Arms[1].error -or $null -eq $Arms[0].window -or $null -eq $Arms[1].window) {
        [pscustomobject]@{status='INVALID';valid=$false;reasons=@('arm_execution_failed')}
    } else { Test-HarnessPair $Arms[0] $Arms[1] $Roles $Matrix.defaults.validity }
}
$DiagnosticAssessment=$null
if($Phase -eq 'Overload'){$DiagnosticAssessment=$Assessment;$Assessment=[pscustomobject]@{status='OVERLOAD_DIAGNOSTIC';valid=$false;reasons=@('not_a_frozen_acceptance_scenario')}}
if($ProfileClient){$DiagnosticAssessment=$Assessment;$Assessment=[pscustomobject]@{status='PROFILE_ONLY';valid=$false;reasons=@('cpu_profile_instrumentation')}}
if($SampleClientValidation){$DiagnosticAssessment=$Assessment;$Assessment=[pscustomobject]@{status='SAMPLED_DIAGNOSTIC_ONLY';valid=$false;reasons=@('sampled_payload_validation')}}
if($ExploratoryWorkers){$DiagnosticAssessment=$Assessment;$Assessment=[pscustomobject]@{status='EXPLORATORY_ONLY';valid=$false;reasons=@('worker_comparison_not_qualified')}}
$Output = [pscustomobject]@{
    schema='PrismMeasurementHarnessSelfTest/1'; phase=$Phase; protocol=$Protocol; purpose=if($ExploratoryWorkers){'worker-comparison-exploratory-only'}elseif($Phase -eq 'Overload'){'overload-diagnostic-only'}elseif($ProfileClient){'cpu-profile-diagnostic-only'}elseif($SampleClientValidation){'sampled-validation-diagnostic-only'}elseif($FormalWindow){'frozen-window-candidate'}else{'harness-self-test-only'};windowPlan=$WindowPlan
    exploratory=if($ExploratoryWorkers){@{requestedWorkers=$ExploratoryWorkers;ingressPhysicalCores=8;referenceGomaxprocs=8;qualification='NOT_APPLICABLE'}}else{$null}
    identity=$Identity; matrixVersion=$Matrix.version; qpcFrequency=[PrismHarness.Native]::Frequency()
    topology=$Topology; roles=$Roles; limits=$Matrix.defaults.validity; assessment=$Assessment; diagnosticAssessment=$DiagnosticAssessment; arms=@($Arms); replaySchedule=$ReplayPlan; replaySha256=$ReplayHash;trustDiagnosticVariant=$TrustVariant
}
Write-HarnessJson $ResultPath $Output
[pscustomobject]@{phase=$Phase;status=if ($Phase -in @('Smoke','DirectSmoke','DownDiagnostic','Churn30')) { if ($Assessment.valid) { 'VALID' } else { 'INVALID' } } else { $Assessment.status };result=$ResultPath;arms=$Arms.Count;errors=@($Arms | ForEach-Object error)} | ConvertTo-Json -Compress
