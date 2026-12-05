Set-StrictMode -Version Latest

# 采集可访问进程的身份和 CPU 时间；调用前需加载 PrismHarness.Native。
function Get-HarnessHostProcessSnapshot {
    $Before = [PrismHarness.Native]::Now()
    $Items = [Collections.Generic.List[object]]::new()
    $Unavailable = 0
    foreach ($Process in @(Get-Process)) {
        try {
            $Process.Refresh()
            $Items.Add([pscustomobject]@{
                pid = $Process.Id
                name = $Process.ProcessName
                startTicks = $Process.StartTime.ToUniversalTime().Ticks
                cpuSeconds = $Process.TotalProcessorTime.TotalSeconds
            })
        } catch {
            $Unavailable++
        } finally {
            $Process.Dispose()
        }
    }
    [pscustomobject]@{
        qpcBefore = $Before
        qpcAfter = [PrismHarness.Native]::Now()
        status = 'ok'
        unavailable = $Unavailable
        processes = @($Items)
    }
}

Export-ModuleMember -Function Get-HarnessHostProcessSnapshot
