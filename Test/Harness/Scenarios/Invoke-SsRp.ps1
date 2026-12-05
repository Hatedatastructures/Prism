[CmdletBinding()]
param([Parameter(Mandatory)][string]$ResultPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# 阶梯测试逐个建立关联，进入测量窗口前等待一次数据报回显，以隔离首次就绪探测。
& (Join-Path $PSScriptRoot '../Runner/Invoke-Run.ps1') -Action SelfTest -Phase UdpLadder `
    -Protocol ss2022-udp -Associations 1 -InFlight 1 -PayloadBytes 512 -ResultPath $ResultPath
exit $LASTEXITCODE
