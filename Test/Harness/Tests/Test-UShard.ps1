$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/UdpShards.psm1') -Force
$samples=@([pscustomobject]@{status='ok';qpcBefore=10;qpcAfter=12;cpuSeconds=1.25;peakPrivateBytes=10;peakWorkingSetBytes=20},[pscustomobject]@{status='ok';qpcBefore=11;qpcAfter=13;cpuSeconds=2.5;peakPrivateBytes=30;peakWorkingSetBytes=40})
$joined=Join-HarnessUdpClientSamples $samples
if($joined.cpuSeconds -ne 3.75 -or $joined.peakPrivateBytes -ne 40 -or $joined.qpcBefore -ne 10 -or $joined.qpcAfter -ne 13){throw 'Shard CPU aggregation failed.'}
$samples[1].status='exited'; if((Join-HarnessUdpClientSamples $samples).status -ne 'exited'){throw 'Exited shard was hidden.'}
$parts=@(0..3|ForEach-Object{$start=$_*2;[pscustomobject]@{pid=100+$_;associationStart=$start;associations=2;inFlightPerAssociation=8;payloadBytes=512;status='complete';results=@([pscustomobject]@{id=$start},[pscustomobject]@{id=$start+1})}})
$joined=Join-HarnessUdpShardResults $parts 8 4 8 512
if($joined.results.Count -ne 8 -or $joined.clientShards -ne 4){throw 'Shard results were not combined.'}
$parts[2].results[0].id=0;$rejected=$false;try{[void](Join-HarnessUdpShardResults $parts 8 4 8 512)}catch{$rejected=$true};if(-not $rejected){throw 'Cross-shard identity accepted.'}
'UDP shard accounting tests PASS'
