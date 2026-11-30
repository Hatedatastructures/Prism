#Requires -Version 7.0
<#
.SYNOPSIS
    L4 生产对拍一键脚本：启动 Prism.exe，依次运行 Prism 客户端互操作用例。
.DESCRIPTION
    流程：起 Prism.exe（PrismConfigurationMatrix.json）→ 轮询入站端口可连 → 逐协议跑
    InteropPrismL4（echo 模式 ×5 + socks5 authfail）→ finally 收敛 Prism 进程。
    前置：build/ 目录已完成构建（build/src/Prism.exe 与 InteropPrismL4.exe 存在）。
.PARAMETER PrismExe
    生产可执行文件路径（相对仓库根）。
.PARAMETER InteropExe
    InteropPrismL4 测试可执行文件路径（相对仓库根）。
.PARAMETER Config
    Prism 配置文件路径。
.PARAMETER Addr
    可选的手工入站地址。省略时生成仅绑定 loopback 的唯一租赁端口配置；
    指定时沿用调用者提供的配置和地址，供单机手工诊断使用。
.PARAMETER WaitSecs
    等待 Prism 监听就绪的秒数。
.EXAMPLE
    pwsh Scripts/RunInteropL4.ps1
.NOTES
    退出码：0 = 全部 PASS，1 = 存在 FAIL 或前置缺失。Prism 进程在 finally 中强制收敛。
#>
param(
    [string]$PrismExe = "build/src/Prism.exe",
    [string]$InteropExe = "build/Test/Prism/Integration/InteropPrismL4.exe",
    [string]$Config = "PrismConfigurationMatrix.json",
    [string]$Addr = "",
    [int]$WaitSecs = 15
)
$ErrorActionPreference = "Stop"

$root = (Resolve-Path "$PSScriptRoot/..").Path
. (Join-Path $root 'Scripts/Interop/InvokeInterop.ps1') -LibraryOnly
$prismPath = Join-Path $root $PrismExe
$interopPath = Join-Path $root $InteropExe
$configPath = Join-Path $root $Config

$sourceConfigPath = $configPath
foreach ($f in @($prismPath, $interopPath, $sourceConfigPath)) {
    if (-not (Test-Path $f)) {
        Write-Host "FAIL: 缺少前置文件 $f" -ForegroundColor Red
        exit 1
    }
}

$scratch = Join-Path (Resolve-Path (Join-Path $root 'build')).Path `
    ('RunInteropL4-' + [guid]::NewGuid().ToString('N'))
$stdoutPath = Join-Path $scratch 'prism.stdout.log'
$stderrPath = Join-Path $scratch 'prism.stderr.log'
$leasedPorts = @()
$proc = $null
$failed = 0

function Get-ProcessOutputTail([string]$stdoutPath, [string]$stderrPath) {
    $lines = @(
        Get-Content -LiteralPath $stdoutPath -Tail 30 -ErrorAction SilentlyContinue
        Get-Content -LiteralPath $stderrPath -Tail 30 -ErrorAction SilentlyContinue
    )
    return ($lines -join "`n")
}

try {
    New-Item -ItemType Directory -Path $scratch -Force | Out-Null

    if ([string]::IsNullOrWhiteSpace($Addr)) {
        $runtimeConfig = New-LeasedPrismJsonConfiguration `
            -SourceConfigPath $sourceConfigPath `
            -DestinationPath (Join-Path $scratch 'configuration.json') `
            -LoggingDirectory $scratch
        $leasedPorts = @($runtimeConfig.leased_ports)
        $listenPort = [int]$runtimeConfig.listener_port
        $Addr = "127.0.0.1:$listenPort"
        $configPath = $runtimeConfig.config_path
    } else {
        $listenPort = [int]($Addr.Split(':')[-1])
    }

    Write-Host "== 启动 Prism（$configPath，入站 $Addr）"
    $proc = Start-Process -FilePath $prismPath -ArgumentList "`"$configPath`"" -PassThru `
        -WorkingDirectory $root -WindowStyle Hidden `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    $ready = $false
    for ($i = 0; $i -lt $WaitSecs * 10; ++$i) {
        if ($proc.HasExited) {
            $tail = Get-ProcessOutputTail $stdoutPath $stderrPath
            throw "Prism 提前退出（code=$($proc.ExitCode)）`n$tail"
        }
        Start-Sleep -Milliseconds 100
        $output = Get-Content -LiteralPath $stdoutPath -Raw -ErrorAction SilentlyContinue
        if ($output -match '(?m)^Prism READY tcp_ports=(?<ports>\d+(?:,\d+)*) ') {
            $readyPorts = @($Matches['ports'].Split(',') | ForEach-Object { [int]$_ })
            if ($readyPorts -contains $listenPort) {
                $owned = Test-InteropOwnedTcpPort -ProcessId $proc.Id -Port $listenPort
                if ($owned -eq $true) {
                    $ready = $true
                } elseif ($owned -eq $false) {
                    throw "Prism READY reports port $listenPort but the launched process does not own it"
                }
            }
        }
        if ($ready) { break }
    }
    if (-not $ready) {
        $tail = Get-ProcessOutputTail $stdoutPath $stderrPath
        throw "Prism 未在 ${WaitSecs}s 内监听 127.0.0.1:$listenPort`n$tail"
    }
    Write-Host "== Prism 就绪，开始对拍"

    foreach ($proto in @("socks5", "ss2022", "vless", "trojan", "vmess")) {
        Write-Host "-- [$proto] echo"
        & $interopPath -addr $Addr -proto $proto -mode echo
        if ($LASTEXITCODE -ne 0) {
            Write-Host "   FAIL: $proto echo" -ForegroundColor Red
            ++$failed
        }
    }

    Write-Host "-- [socks5] authfail"
    & $interopPath -addr $Addr -proto socks5 -mode authfail
    if ($LASTEXITCODE -ne 0) {
        Write-Host "   FAIL: socks5 authfail" -ForegroundColor Red
        ++$failed
    }

    if ($failed -eq 0) {
        Write-Host "== L4 interop 全部 PASS" -ForegroundColor Green
    } else {
        Write-Host "== L4 interop 失败 $failed 例" -ForegroundColor Red
    }
}
finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-InteropProcessTree -Process $proc
    }
    if ($proc) {
        $proc.Dispose()
    }

    $cleanupFailure = $null
    try {
        if ($leasedPorts.Count -gt 0) {
            Complete-InteropPortCleanup -Ports $leasedPorts -TimeoutSeconds 10
        } else {
            Release-InteropPortLeases
        }
    } catch {
        $cleanupFailure = $_
    }

    if (Test-Path -LiteralPath $scratch) {
        $cleanup = Join-Path $root '.codex/scripts/CleanupPrismArtifacts.ps1'
        try {
            $check = & $cleanup -Path $scratch -AnyBuildPath -DryRun | ConvertFrom-Json
            if ($check.Status -ne 'DRY_RUN_ELIGIBLE') {
                throw "Scratch cleanup was not eligible: $($check.Status)"
            }
            $removed = & $cleanup -Path $scratch -AnyBuildPath | ConvertFrom-Json
            if ($removed.Status -ne 'REMOVED') {
                throw "Scratch cleanup did not complete: $($removed.Status)"
            }
        } catch {
            if ($null -eq $cleanupFailure) {
                $cleanupFailure = $_
            } else {
                Write-Warning "Port cleanup also failed: $($cleanupFailure.Exception.Message)"
            }
        }
    }
    if ($null -ne $cleanupFailure) {
        throw $cleanupFailure
    }
}
exit ($failed -eq 0 ? 0 : 1)
