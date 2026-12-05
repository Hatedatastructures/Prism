Set-StrictMode -Version Latest

# 查询已登记名称的构建进程及其启动时间。
function Get-HarnessBuildProcesses {
    $Names = @('cmake', 'cl', 'link', 'g++', 'cc1plus', 'clang++', 'ld')
    return @(Get-Process -Name $Names -ErrorAction SilentlyContinue | ForEach-Object {
        $StartTicks = try { $_.StartTime.ToUniversalTime().Ticks } catch { 0 }
        [pscustomobject]@{
            pid = $_.Id
            name = $_.ProcessName
            startTicks = $StartTicks
        }
    })
}

# 等待已登记的构建进程消失并保持指定时长。
function Wait-HarnessBuildIdle {
    param([int]$PollMilliseconds = 2000, [int]$QuietSeconds = 3)
    $Reported = $false
    $IdleSince = $null
    while ($true) {
        $Builds = @(Get-HarnessBuildProcesses)
        if ($Builds.Count -eq 0) {
            if ($null -eq $IdleSince) { $IdleSince = [DateTime]::UtcNow }
            if (([DateTime]::UtcNow - $IdleSince).TotalSeconds -ge $QuietSeconds) { return }
        } else {
            $IdleSince = $null
            if (-not $Reported) {
                Write-Host ('Waiting for existing build processes: ' + (($Builds | ForEach-Object { "$($_.name):$($_.pid)" }) -join ', '))
                $Reported = $true
            }
        }
        Start-Sleep -Milliseconds $PollMilliseconds
    }
}

Export-ModuleMember -Function Get-HarnessBuildProcesses, Wait-HarnessBuildIdle
