[CmdletBinding()]
param([Parameter(Mandatory)][string]$ResultPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# The ladder opens associations sequentially and waits for a single echoed
# datagram before entering its window. This isolates the first ready probe.
& (Join-Path $PSScriptRoot '../Runner/Invoke-Harness.ps1') -Action SelfTest -Phase UdpLadder `
    -Protocol ss2022-udp -Associations 1 -InFlight 1 -PayloadBytes 512 -ResultPath $ResultPath
exit $LASTEXITCODE
