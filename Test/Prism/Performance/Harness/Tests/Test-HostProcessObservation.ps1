$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../Platform/WindowsTelemetry.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Platform/HostProcessObservation.psm1') -Force
$sample=Get-HarnessHostProcessSnapshot
$self=@($sample.processes|Where-Object pid -eq $PID)
if($sample.status -ne 'ok' -or $sample.qpcBefore -gt $sample.qpcAfter -or $sample.unavailable -lt 0 -or $self.Count -ne 1 -or $self[0].startTicks -le 0 -or $self[0].cpuSeconds -lt 0){throw 'Host process snapshot is incomplete.'}
if($self[0].PSObject.Properties.Name -contains 'path' -or $self[0].PSObject.Properties.Name -contains 'commandLine'){throw 'Host snapshot unexpectedly includes a command line or path.'}
'Host process observation test PASS'
