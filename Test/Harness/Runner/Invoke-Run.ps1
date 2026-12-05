# Plan 展开矩阵中的 UDP 场景；SelfTest 将参数交给实际运行入口。
[CmdletBinding()]
param(
    [ValidateSet('Plan','SelfTest')][string]$Action = 'Plan',
    [ValidateSet('Smoke','DirectSmoke','DownDiagnostic','AA','Latency','Slow','Churn30','Datagram','UdpLadder','EqualLoad','Mixed','Overload','CapacityDown','CapacityUp')][string]$Phase = 'Smoke',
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
    [string]$ResultPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($ExploratoryWorkers -and ($Action -ne 'SelfTest' -or $FormalWindow -or $ProfileClient -or $SampleClientValidation -or $XhttpDirect -or $XhttpClientShards -ne 1 -or -not (($Phase -eq 'CapacityDown' -and $Protocol -in @('vmess','trojan') -and $ClientShards -eq 1) -or ($Phase -eq 'UdpLadder' -and $Protocol -in @('ss2022-udp','xudp'))))) { throw 'Exploratory workers require an unprofiled TCP CapacityDown or UDP UdpLadder self-test.' }
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Repository = (Get-PrismRepositoryRoot)
$MatrixPath = Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json'
$Matrix = Get-Content -LiteralPath $MatrixPath -Raw | ConvertFrom-Json
if ($Matrix.schema -ne 'PrismMeasurementMatrix/1') { throw 'Unsupported matrix schema.' }
$Ids = @($Matrix.scenarios | ForEach-Object id)
if (@($Ids | Select-Object -Unique).Count -ne $Ids.Count) { throw 'Scenario IDs must be unique.' }
if ($Action -eq 'Plan') {
    $Expanded=@(foreach($Scenario in $Matrix.scenarios | Where-Object { $_.PSObject.Properties.Name -contains 'idTemplate' }) {
        foreach($Bytes in $Scenario.packetBytes) { foreach($Count in $Scenario.associations) { foreach($Depth in $Scenario.inFlightPerAssociation) {
            $Id=$Scenario.idTemplate.Replace('{packetBytes}',"$Bytes").Replace('{associations}',"$Count").Replace('{inFlight}',"$Depth")
            [pscustomobject]@{id=$Id;protocol=$Scenario.protocol;carrier=$Scenario.carrier;mux=$Scenario.mux;direction=$Scenario.direction;connections=$Count;streams=1;workers=$Scenario.workers;intent=$Scenario.intent;packetBytes=$Bytes;associations=$Count;inFlightPerAssociation=$Depth;state=$Scenario.state}
        } } }
    })
    if (@($Expanded.id | Select-Object -Unique).Count -ne $Expanded.Count) { throw 'Expanded UDP scenario IDs must be unique.' }
    [pscustomobject]@{schema=$Matrix.schema;version=$Matrix.version;reference=$Matrix.reference;adapterStatus=$Matrix.adapterStatus;scenarios=$Matrix.scenarios;expandedUdpScenarios=$Expanded;futureProtocolSlots=$Matrix.futureProtocolSlots} | ConvertTo-Json -Depth 20
    return
}
if (-not $ResultPath) { throw 'SelfTest requires a new result path.' }
& (Join-Path $PSScriptRoot '../Runner/Invoke-HRun.ps1') -Phase $Phase -Protocol $Protocol -Streams $Streams -ExploratoryWorkers $ExploratoryWorkers -XhttpDirect:$XhttpDirect -XhttpConnections $XhttpConnections -XhttpStreamsPerConnection $XhttpStreamsPerConnection -XhttpTotalStreams $XhttpTotalStreams -XhttpClientShards $XhttpClientShards -FormalWindow:$FormalWindow -ReferenceFirst:$ReferenceFirst -OverloadSteadyRate $OverloadSteadyRate -OverloadBurstRate $OverloadBurstRate -OverloadSteadySeconds $OverloadSteadySeconds -OverloadBurstSeconds $OverloadBurstSeconds -OverloadRecoverySeconds $OverloadRecoverySeconds -OverloadSlowReaders $OverloadSlowReaders -OverloadSlowWriters $OverloadSlowWriters -OverloadSlowBytes $OverloadSlowBytes -ProfileClient:$ProfileClient -SampleClientValidation:$SampleClientValidation -ClientShards $ClientShards -Associations $Associations -InFlight $InFlight -PayloadBytes $PayloadBytes -RuntimeDirectory $RuntimeDirectory -ResultPath $ResultPath
exit $LASTEXITCODE
