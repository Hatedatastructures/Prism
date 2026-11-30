param(
    [string]$PrismExe = '',
    [Alias('ConfigurationPath')][string]$Config = '',
    [string]$OutputDirectory = '',
    [int]$Port = -1,
    [int]$ReadyTimeoutSeconds = 30,
    [string]$ReadyPattern = '(?m)^Prism READY tcp_ports=(?<ports>\d+(?:,\d+)*) udp_port=(?<udp_port>\d+) udp_ready=(?<udp_ready>true|false) quic_ready=(?<quic_ready>true|false) generation=(?<generation>\d+)(?:\s+quic_socket_ready=(?:true|false)\s+quic_handshake_ready=(?:true|false)\s+quic_protocol_ready=(?:true|false))?\s*$',
    [string]$SmokeClient = '',
    [string]$SmokeProtocol = 'socks5',
    [string]$SmokeTarget = '',
    [switch]$LibraryOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PrismEvidenceStatus {
    param(
        [Parameter(Mandatory = $true)][bool]$Ready,
        [Parameter(Mandatory = $true)][object[]]$Cases,
        [switch]$DependencyMissing
    )

    if ($DependencyMissing) {
        return 'environment-unavailable'
    }
    if (-not $Ready) {
        return 'protocol-failure'
    }
    if ($Cases.Count -eq 0 -or @($Cases | Where-Object { $_.status -ne 'pass' }).Count -gt 0) {
        return 'prism-only-blocked'
    }
    return 'pass'
}

function Get-PrismModeObservations {
    param([AllowEmptyString()][string]$Text)

    return [ordered]@{
        strict = [bool]($Text -match '(?im)\b(strict|deterministic)\b')
        fallback = [bool]($Text -match '(?im)(?:^|[^A-Za-z0-9_])fallback(?:$|[^A-Za-z0-9_])|production_fallback')
    }
}

function Get-PrismReadinessEvidence {
    param(
        [AllowEmptyString()][string]$Output,
        [Parameter(Mandatory = $true)][int]$ExpectedPort,
    [string]$Pattern = '(?m)^Prism READY tcp_ports=(?<ports>\d+(?:,\d+)*) udp_port=(?<udp_port>\d+) udp_ready=(?<udp_ready>true|false) quic_ready=(?<quic_ready>true|false) generation=(?<generation>\d+)(?:\s+quic_socket_ready=(?:true|false)\s+quic_handshake_ready=(?:true|false)\s+quic_protocol_ready=(?:true|false))?\s*$'
    )

    $Evidence = [ordered]@{
        ready_log = $false
        ready_port = $false
        tcp_ports = @()
        udp_port = $null
        udp_ready = $false
        quic_ready = $false
        ready_generation = $null
    }
    $Match = [regex]::Match($Output, $Pattern)
    if (-not $Match.Success) {
        return $Evidence
    }

    $TcpPorts = @($Match.Groups['ports'].Value.Split(',') | ForEach-Object { [int]$_ })
    $Evidence.ready_log = $true
    $Evidence.ready_port = $TcpPorts -contains $ExpectedPort
    $Evidence.tcp_ports = $TcpPorts
    $Evidence.udp_port = [int]$Match.Groups['udp_port'].Value
    $Evidence.udp_ready = $Match.Groups['udp_ready'].Value -eq 'true'
    $Evidence.quic_ready = $Match.Groups['quic_ready'].Value -eq 'true'
    $Evidence.ready_generation = [int64]$Match.Groups['generation'].Value
    return $Evidence
}

function Get-PrismHashEvidence {
    param(
        [Parameter(Mandatory = $true)][string]$ExecutablePath,
        [Parameter(Mandatory = $true)][string]$ConfigPath
    )

    $ExecutableInfo = Get-Item -LiteralPath $ExecutablePath -ErrorAction Stop
    $ConfigInfo = Get-Item -LiteralPath $ConfigPath -ErrorAction Stop
    return [ordered]@{
        algorithm = 'SHA256'
        executable_sha256 = (Get-FileHash -LiteralPath $ExecutablePath -Algorithm SHA256).Hash
        configuration_sha256 = (Get-FileHash -LiteralPath $ConfigPath -Algorithm SHA256).Hash
        executable_size_bytes = [int64]$ExecutableInfo.Length
        configuration_size_bytes = [int64]$ConfigInfo.Length
    }
}

function Remove-PrismTemporaryDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return [ordered]@{ status = 'already-absent'; path = $Path; error = '' }
    }
    try {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $Path) {
            return [ordered]@{ status = 'failed'; path = $Path; error = 'directory still exists after removal' }
        }
        return [ordered]@{ status = 'completed'; path = $Path; error = '' }
    } catch {
        return [ordered]@{ status = 'failed'; path = $Path; error = $_.Exception.Message }
    }
}

function Resolve-PrismEvidencePath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$RepoRoot
    )

    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $RepoRoot $Path))
}

function Test-PrismTcpPort {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$Port
    )

    $Client = [System.Net.Sockets.TcpClient]::new()
    try {
        $Async = $Client.BeginConnect($TargetHost, $Port, $null, $null)
        if (-not $Async.AsyncWaitHandle.WaitOne(500)) {
            return $false
        }
        $Client.EndConnect($Async)
        return $true
    } catch {
        return $false
    } finally {
        $Client.Dispose()
    }
}

function Test-PrismOwnedTcpPort {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [Parameter(Mandatory = $true)][int]$Port
    )

    try {
        $Endpoints = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop)
        return @($Endpoints | Where-Object { $_.OwningProcess -eq $ProcessId }).Count -gt 0
    } catch {
        return $false
    }
}

function Stop-PrismProcess {
    param(
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [int]$WaitMilliseconds = 5000
    )

    if ($Process.HasExited) {
        return 'already-exited'
    }

    try {
        if ($IsWindows) {
            & taskkill.exe /PID $Process.Id /T *> $null
        } else {
            & kill -TERM $Process.Id *> $null
        }
    } catch {
    }

    $Deadline = [DateTime]::UtcNow.AddMilliseconds($WaitMilliseconds)
    while (-not $Process.HasExited -and [DateTime]::UtcNow -lt $Deadline) {
        Start-Sleep -Milliseconds 100
    }
    if (-not $Process.HasExited) {
        Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
        return 'forced'
    }
    return 'graceful'
}

function Invoke-PrismSmokeCase {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Mode,
        [Parameter(Mandatory = $true)][string]$OutputDirectory,
        [int]$TimeoutSeconds = 30
    )

    $SafeMode = $Mode -replace '[^A-Za-z0-9_.-]', '_'
    $StdoutPath = Join-Path $OutputDirectory ("smoke-{0}.stdout.log" -f $SafeMode)
    $StderrPath = Join-Path $OutputDirectory ("smoke-{0}.stderr.log" -f $SafeMode)
    $Watch = [System.Diagnostics.Stopwatch]::StartNew()
    $Process = $null
    $TimedOut = $false
    try {
        $Process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput $StdoutPath -RedirectStandardError $StderrPath
        while (-not $Process.HasExited -and $Watch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
            Start-Sleep -Milliseconds 100
        }
        if (-not $Process.HasExited) {
            $TimedOut = $true
            Stop-PrismProcess -Process $Process | Out-Null
        }
        $ExitCode = if ($TimedOut) { 124 } else { $Process.ExitCode }
        $Combined = ((Get-Content -LiteralPath $StdoutPath -Raw -ErrorAction SilentlyContinue),
                     (Get-Content -LiteralPath $StderrPath -Raw -ErrorAction SilentlyContinue) -join "`n")
        return [ordered]@{
            mode = $Mode
            status = if ($ExitCode -eq 0) { 'pass' } else { 'protocol-failure' }
            exit_code = $ExitCode
            command = ($Executable + ' ' + ($Arguments -join ' '))
            stdout = $StdoutPath
            stderr = $StderrPath
            output = $Combined
        }
    } catch {
        return [ordered]@{
            mode = $Mode
            status = 'environment-unavailable'
            exit_code = 127
            command = ($Executable + ' ' + ($Arguments -join ' '))
            stdout = $StdoutPath
            stderr = $StderrPath
            output = $_.Exception.Message
        }
    } finally {
        $Watch.Stop()
        if ($Process -and -not $Process.HasExited) {
            Stop-PrismProcess -Process $Process | Out-Null
        }
    }
}

if ($LibraryOnly) {
    return
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $RepoRoot 'Scripts/Interop/InvokeInterop.ps1') -LibraryOnly
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $RepoRoot 'build/prism-runner'
}
$OutputDirectory = Resolve-PrismEvidencePath -Path $OutputDirectory -RepoRoot $RepoRoot
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$TempDirectory = Join-Path $OutputDirectory ('.tmp-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TempDirectory -Force | Out-Null
$PublicStdoutPath = Join-Path $OutputDirectory 'prism.stdout.log'
$PublicStderrPath = Join-Path $OutputDirectory 'prism.stderr.log'
$RuntimeConfigDirectory = Join-Path $RepoRoot ('build/PrismRunnerRuntime-' + [Guid]::NewGuid().ToString('N'))
$RuntimeConfigPath = $null
$LeasedPorts = @()

$Record = [ordered]@{
    schema = 'prism.runner.v1'
    status = 'pending'
    mode = 'prism-only'
    executable = $PrismExe
    config = $Config
    command = $null
    source_sha = $null
    dirty = $null
    compiler = $null
    platform = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    executable_sha256 = $null
    configuration_sha256 = $null
    runtime_configuration_sha256 = $null
    hash_algorithm = 'SHA256'
    executable_size_bytes = $null
    configuration_size_bytes = $null
    runtime_configuration_size_bytes = $null
    dynamic_port_mode = $Port -le 0
    port = if ($Port -gt 0) { $Port } else { $null }
    operations_port = $null
    leased_ports = @()
    tcp_ports = @()
    udp_port = $null
    udp_ready = $false
    quic_ready = $false
    pid = $null
    process_exit_code = $null
    ready_log = $false
    ready_port = $false
    ready_generation = $null
    mode_observations = [ordered]@{ strict = $false; fallback = $false }
    cases = @()
    shutdown = 'not-attempted'
    cleanup = 'pending'
    port_cleanup = if ($Port -le 0) { 'pending' } else { 'not-required-manual-config' }
    runtime_config_cleanup = 'not-created'
    exit_code = 0
    cleanup_error = ''
    temporary_evidence_directory = $null
    stdout = $PublicStdoutPath
    stderr = $PublicStderrPath
    readiness = [ordered]@{
        log = $false
        tcp_socket = $false
        generation = $null
    }
    reason = ''
    generated_utc = [DateTime]::UtcNow.ToString('o')
}
$ServerProcess = $null
$StdoutPath = Join-Path $TempDirectory 'prism.stdout.log'
$StderrPath = Join-Path $TempDirectory 'prism.stderr.log'
$ExitCode = 0

try {
    if ([string]::IsNullOrWhiteSpace($PrismExe) -or [string]::IsNullOrWhiteSpace($Config)) {
        $Record.reason = 'Prism executable and config are required'
        $Record.status = 'environment-unavailable'
        $ExitCode = 2
    } else {
        $ExePath = Resolve-PrismEvidencePath -Path $PrismExe -RepoRoot $RepoRoot
        $ConfigPath = Resolve-PrismEvidencePath -Path $Config -RepoRoot $RepoRoot
        $Record.executable = $ExePath
        $Record.config = $ConfigPath
        $Record.command = "`"$ExePath`" `"$ConfigPath`""
        $Record.source_sha = (& git -C $RepoRoot rev-parse HEAD 2>$null).Trim()
        $Record.dirty = [bool]((@(& git -C $RepoRoot status --porcelain 2>$null)).Count -gt 0)
        $CompilerCommand = Get-Command g++ -ErrorAction SilentlyContinue
        if ($CompilerCommand) {
            $Record.compiler = (& $CompilerCommand.Source --version 2>$null | Select-Object -First 1).Trim()
        }
        if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
            $Record.reason = "Prism executable not found: $ExePath"
            $Record.status = 'environment-unavailable'
            $ExitCode = 2
        } elseif (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
            $Record.reason = "Prism config not found: $ConfigPath"
            $Record.status = 'environment-unavailable'
            $ExitCode = 2
        } else {
            $HashEvidence = Get-PrismHashEvidence -ExecutablePath $ExePath -ConfigPath $ConfigPath
            $Record.executable_sha256 = $HashEvidence.executable_sha256
            $Record.configuration_sha256 = $HashEvidence.configuration_sha256
            $Record.executable_size_bytes = $HashEvidence.executable_size_bytes
            $Record.configuration_size_bytes = $HashEvidence.configuration_size_bytes
            if ($Port -le 0) {
                New-Item -ItemType Directory -Path $RuntimeConfigDirectory -Force | Out-Null
                $RuntimeConfigPath = Join-Path $RuntimeConfigDirectory 'configuration.json'
                $RuntimeConfig = New-LeasedPrismJsonConfiguration `
                    -SourceConfigPath $ConfigPath `
                    -DestinationPath $RuntimeConfigPath `
                    -LoggingDirectory $RuntimeConfigDirectory
                $LeasedPorts = @($RuntimeConfig.leased_ports)
                $Port = [int]$RuntimeConfig.listener_port
                $ConfigPath = $RuntimeConfig.config_path
                $RuntimeConfigInfo = Get-Item -LiteralPath $ConfigPath
                $Record.port = $Port
                $Record.operations_port = [int]$RuntimeConfig.operations_port
                $Record.leased_ports = @($LeasedPorts)
                $Record.runtime_configuration_sha256 =
                    (Get-FileHash -LiteralPath $ConfigPath -Algorithm SHA256).Hash
                $Record.runtime_configuration_size_bytes = [int64]$RuntimeConfigInfo.Length
                $Record.command = "`"$ExePath`" `"$ConfigPath`""
            }
            $ServerProcess = Start-Process -FilePath $ExePath -ArgumentList @('"' + $ConfigPath + '"') `
                -WorkingDirectory $RepoRoot -PassThru -WindowStyle Hidden `
                -RedirectStandardOutput $StdoutPath -RedirectStandardError $StderrPath
            $Record.pid = $ServerProcess.Id
            $Deadline = [DateTime]::UtcNow.AddSeconds($ReadyTimeoutSeconds)
            while (-not $ServerProcess.HasExited -and [DateTime]::UtcNow -lt $Deadline) {
                $ServerOutput = ((Get-Content -LiteralPath $StdoutPath -Raw -ErrorAction SilentlyContinue),
                                 (Get-Content -LiteralPath $StderrPath -Raw -ErrorAction SilentlyContinue) -join "`n")
                $Readiness = Get-PrismReadinessEvidence -Output $ServerOutput `
                    -ExpectedPort $Port -Pattern $ReadyPattern
                $Record.ready_log = $Readiness.ready_log
                $Record.tcp_ports = $Readiness.tcp_ports
                $Record.udp_port = $Readiness.udp_port
                $Record.udp_ready = $Readiness.udp_ready
                $Record.quic_ready = $Readiness.quic_ready
                $Record.ready_generation = $Readiness.ready_generation
                $SocketReady = $false
                if ($Readiness.ready_port) {
                    $Owned = Test-PrismOwnedTcpPort -ProcessId $ServerProcess.Id -Port $Port
                    $SocketReady = $Owned -eq $true
                    if (-not $IsWindows -and -not $SocketReady) {
                        $SocketReady = Test-PrismTcpPort -TargetHost '127.0.0.1' -Port $Port
                    }
                }
                $Record.ready_port = $Readiness.ready_port -and $SocketReady
                $Record.readiness.log = $Record.ready_log
                $Record.readiness.tcp_socket = $Record.ready_port
                $Record.readiness.generation = $Record.ready_generation
                if ($Record.ready_log -and $Record.ready_port) {
                    break
                }
                Start-Sleep -Milliseconds 100
            }

            if (-not ($Record.ready_log -and $Record.ready_port)) {
                $Record.reason = 'Prism did not produce a ready log and listening port within the timeout'
                $Record.status = 'protocol-failure'
                $ExitCode = 1
            } else {
                $ClientPath = $SmokeClient
                if ([string]::IsNullOrWhiteSpace($ClientPath)) {
                    $Candidates = @(
                        (Join-Path $RepoRoot 'build/Test/Prism/Integration/InteropPrismL4.exe'),
                        (Join-Path $RepoRoot 'build/Test/Prism/Integration/InteropPrismL4')
                    )
                    $ClientPath = $Candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
                } else {
                    $ClientPath = Resolve-PrismEvidencePath -Path $ClientPath -RepoRoot $RepoRoot
                }

                if ([string]::IsNullOrWhiteSpace($ClientPath) -or -not (Test-Path -LiteralPath $ClientPath -PathType Leaf)) {
                    $Record.status = 'prism-only-blocked'
                    $Record.cases = @([ordered]@{
                        mode = 'echo/authfail'
                        status = 'environment-unavailable'
                        exit_code = 127
                        reason = 'No local Prism smoke/interop client was available'
                    })
                    $Record.reason = 'Prism server was ready, but no local smoke client was available'
                } else {
                    $Address = "127.0.0.1:$Port"
                    $Cases = @()
                    $SmokeModes = if ($SmokeProtocol -eq 'http') {
                        @('echo')
                    } else {
                        @('echo', 'authfail')
                    }
                    foreach ($Mode in $SmokeModes) {
                        $SmokeArguments = if ($SmokeProtocol -eq 'http') {
                            @('-mode', 'client', '-addr', $Address)
                        } else {
                            @('-addr', $Address, '-proto', $SmokeProtocol, '-mode', $Mode)
                        }
                        if ($SmokeProtocol -eq 'http' -and -not [string]::IsNullOrWhiteSpace($SmokeTarget)) {
                            $SmokeArguments += @('-target', $SmokeTarget)
                        }
                        $Cases += Invoke-PrismSmokeCase -Executable $ClientPath `
                            -Arguments $SmokeArguments `
                            -Mode $Mode -OutputDirectory $OutputDirectory
                    }
                    $Record.cases = @($Cases)
                    $AllOutput = (($Cases | ForEach-Object { $_.output }) -join "`n") + "`n" +
                        (Get-Content -LiteralPath $StdoutPath -Raw -ErrorAction SilentlyContinue) + "`n" +
                        (Get-Content -LiteralPath $StderrPath -Raw -ErrorAction SilentlyContinue)
                    $Record.mode_observations = Get-PrismModeObservations -Text $AllOutput
                }
            }
        }
    }
} catch {
    $Record.status = 'protocol-failure'
    $Record.reason = $_.Exception.Message
    $ExitCode = 1
} finally {
    if ($ServerProcess) {
        $Record.shutdown = Stop-PrismProcess -Process $ServerProcess
        try {
            $Record.process_exit_code = $ServerProcess.ExitCode
        } catch {
            $Record.process_exit_code = $null
        }
    }

    foreach ($EvidencePair in @(
        @{ Source = $StdoutPath; Destination = $PublicStdoutPath },
        @{ Source = $StderrPath; Destination = $PublicStderrPath }
    )) {
        if (Test-Path -LiteralPath $EvidencePair.Source -PathType Leaf) {
            try {
                Copy-Item -LiteralPath $EvidencePair.Source -Destination $EvidencePair.Destination -Force -ErrorAction Stop
            } catch {
                $Record.cleanup_error = $_.Exception.Message
            }
        }
    }

    if ($Record.status -eq 'environment-unavailable') {
        $Record.status = 'environment-unavailable'
    } elseif ($Record.status -eq 'protocol-failure') {
        $Record.status = 'protocol-failure'
    } else {
        $Record.status = Get-PrismEvidenceStatus -Ready:($Record.ready_log -and $Record.ready_port) -Cases @($Record.cases)
    }

    try {
        if ($LeasedPorts.Count -gt 0) {
            Complete-InteropPortCleanup -Ports $LeasedPorts -TimeoutSeconds 10
            $Record.port_cleanup = 'completed-with-rebind-verification'
        } else {
            Release-InteropPortLeases
            $Record.port_cleanup = 'not-required-manual-config'
        }
    } catch {
        Release-InteropPortLeases
        $Record.port_cleanup = 'failed'
        $Record.cleanup_error = $_.Exception.Message
        $Record.status = 'cleanup-failure'
        $ExitCode = 1
    }
    if (Test-Path -LiteralPath $RuntimeConfigDirectory) {
        $ArtifactCleanup = Join-Path $RepoRoot '.codex/scripts/CleanupPrismArtifacts.ps1'
        try {
            $CleanupCheck = & $ArtifactCleanup -Path $RuntimeConfigDirectory -AnyBuildPath -DryRun |
                ConvertFrom-Json
            if ($CleanupCheck.Status -ne 'DRY_RUN_ELIGIBLE') {
                throw "Runtime config cleanup was not eligible: $($CleanupCheck.Status)"
            }
            $CleanupResult = & $ArtifactCleanup -Path $RuntimeConfigDirectory -AnyBuildPath |
                ConvertFrom-Json
            if ($CleanupResult.Status -ne 'REMOVED') {
                throw "Runtime config cleanup did not complete: $($CleanupResult.Status)"
            }
            $Record.runtime_config_cleanup = 'completed'
        } catch {
            $Record.runtime_config_cleanup = 'failed'
            $Record.cleanup_error = $_.Exception.Message
            $Record.status = 'cleanup-failure'
            $ExitCode = 1
        }
    }

    if ($Record.status -eq 'protocol-failure' -and (Test-Path -LiteralPath $TempDirectory)) {
        $Record.cleanup = 'preserved-failure-evidence'
        $Record.temporary_evidence_directory = $TempDirectory
    } else {
        $CleanupResult = Remove-PrismTemporaryDirectory -Path $TempDirectory
        $Record.cleanup = $CleanupResult.status
        if ($CleanupResult.status -eq 'failed') {
            $Record.cleanup_error = $CleanupResult.error
        }
    }
    if ($Record.status -eq 'protocol-failure') {
        $ExitCode = 1
    }
    $Record.exit_code = $ExitCode
    $Record.generated_utc = [DateTime]::UtcNow.ToString('o')
    try {
        $Record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'summary.json') -Encoding UTF8
    } catch {
        $Record.cleanup = 'failed'
        $Record.cleanup_error = $_.Exception.Message
    }
}

Write-Output ("Prism evidence: status={0}, ready_log={1}, tcp_ports={2}, expected_port_ready={3}, udp_port={4}, udp_ready={5}, quic_ready={6}, cases={7}" -f `
        $Record.status, $Record.ready_log, ($Record.tcp_ports -join ','), $Record.ready_port, $Record.udp_port,
        $Record.udp_ready, $Record.quic_ready, @($Record.cases).Count)
exit $ExitCode
