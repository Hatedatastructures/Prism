# 核对进程快照的时间范围、自身进程和输出字段。
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../Platform/WinTrace.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Platform/HostProc.psm1') -Force
$sample=Get-HarnessHostProcessSnapshot
$self=@($sample.processes|Where-Object pid -eq $PID)
if($sample.status -ne 'ok' -or $sample.qpcBefore -gt $sample.qpcAfter -or $sample.unavailable -lt 0 -or $self.Count -ne 1 -or $self[0].startTicks -le 0 -or $self[0].cpuSeconds -lt 0){throw 'Host process snapshot is incomplete.'}
if($self[0].PSObject.Properties.Name -contains 'path' -or $self[0].PSObject.Properties.Name -contains 'commandLine'){throw 'Host snapshot unexpectedly includes a command line or path.'}
'Host process observation test PASS'
