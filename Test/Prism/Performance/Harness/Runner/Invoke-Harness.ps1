[CmdletBinding()]
param(
    [ValidateSet('Plan','SelfTest')][string]$Action = 'Plan',
    [ValidateSet('Smoke','DirectSmoke','DownDiagnostic','AA','Latency','Slow','Churn30','Datagram','UdpLadder','EqualLoad','CapacityDown','CapacityUp')][string]$Phase = 'Smoke',
    [ValidateSet('vmess','trojan','xhttp','ss2022-udp','xudp','trusttunnel')][string]$Protocol = 'vmess',
    [ValidateRange(1,64)][int]$Streams = 1,
    [switch]$XhttpDirect,
    [ValidateRange(1,64)][int]$XhttpConnections = 1,
    [ValidateRange(1,64)][int]$XhttpStreamsPerConnection = 1,
    [ValidateRange(0,256)][int]$XhttpTotalStreams = 0,
    [ValidateSet(1,4,8)][int]$XhttpClientShards = 1,
    [switch]$FormalWindow,
    [switch]$ReferenceFirst,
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
& (Join-Path $PSScriptRoot '../Runner/Invoke-HarnessRun.ps1') -Phase $Phase -Protocol $Protocol -Streams $Streams -XhttpDirect:$XhttpDirect -XhttpConnections $XhttpConnections -XhttpStreamsPerConnection $XhttpStreamsPerConnection -XhttpTotalStreams $XhttpTotalStreams -XhttpClientShards $XhttpClientShards -FormalWindow:$FormalWindow -ReferenceFirst:$ReferenceFirst -ProfileClient:$ProfileClient -SampleClientValidation:$SampleClientValidation -ClientShards $ClientShards -Associations $Associations -InFlight $InFlight -PayloadBytes $PayloadBytes -RuntimeDirectory $RuntimeDirectory -ResultPath $ResultPath
exit $LASTEXITCODE

