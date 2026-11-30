param(
    [switch]$LibraryOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-InteropStatus {
    param(
        [Parameter(Mandatory = $true)][int]$ExitCode,
        [AllowEmptyString()][string]$Output,
        [switch]$BlockedProductionPrerequisite
    )

    if ($BlockedProductionPrerequisite) {
        return 'blocked-production-prerequisite'
    }
    if ($ExitCode -eq 127 -or $Output -match '(?im)(command not found|no such file|cannot find the path|not recognized)') {
        return 'environment-unavailable'
    }
    if ($Output -match '(?im)^\s*BLOCKED:\s*interface-gap\b') {
        return 'interface-gap'
    }
    if ($Output -match '(?im)(echo mismatch|wire mismatch|header mismatch|implementation mismatch)') {
        return 'implementation-mismatch'
    }
    if ($ExitCode -ne 0) {
        return 'protocol-failure'
    }
    return 'pass'
}

function Get-InteropMatrixScope {
    param(
        [AllowEmptyString()][string]$PrismExe
    )

    if ([string]::IsNullOrWhiteSpace($PrismExe)) {
        return 'prism-only'
    }
    return 'full'
}

function Get-GateDClassification {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('full', 'prism-only')][string]$Scope,
        [Parameter(Mandatory = $true)][ValidateSet('pass', 'failed', 'blocked-production-prerequisite', 'environment-unavailable', 'interface-gap')][string]$Status
    )

    if ($Status -eq 'blocked-production-prerequisite') {
        if ($Scope -eq 'full') {
            return 'production-blocked'
        }
        return 'prism-only-blocked'
    }
    if ($Status -in @('environment-unavailable', 'interface-gap')) {
        return 'prism-only-blocked'
    }
    if ($Status -eq 'failed') {
        return 'failed'
    }
    return 'pass'
}

function Get-InteropReferenceVersions {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot
    )

    $Versions = [ordered]@{}
    $GoMod = Join-Path $RepoRoot 'Test/Prism/Integration/Go/go.mod'
    if (-not (Test-Path -LiteralPath $GoMod -PathType Leaf)) {
        return $Versions
    }
    foreach ($Line in (Get-Content -LiteralPath $GoMod -ErrorAction Stop)) {
        if ($Line -match '^\s*([^\s]+)\s+(v[^\s]+)(?:\s+//.*)?$') {
            $Versions[$Matches[1]] = $Matches[2]
        }
    }
    return $Versions
}

function New-InteropResult {
    param(
        [Parameter(Mandatory = $true)][string]$Protocol,
        [Parameter(Mandatory = $true)][string]$Direction,
        [Parameter(Mandatory = $true)][string]$Scenario,
        [Parameter(Mandatory = $true)][string]$Implementation,
        [Parameter(Mandatory = $true)][string]$Commit,
        [Parameter(Mandatory = $true)][string]$Platform,
        [Parameter(Mandatory = $true)][ValidateSet('pass', 'protocol-failure', 'implementation-mismatch', 'environment-unavailable', 'interface-gap', 'blocked-production-prerequisite')][string]$Status,
        [Parameter(Mandatory = $true)][int]$ExitCode,
        [Parameter(Mandatory = $true)][string]$Command,
        [string[]]$Artifacts = @(),
        [ValidateSet('Deterministic', 'MixedTrial', 'direct-handler', 'not-exercised')][string]$RecognitionMode = 'not-exercised',
        [string]$CandidateProfile = '',
        [string]$Route = '',
        [double]$WallTimeMs = 0,
        [UInt64]$PeakWorkingSetBytes = 0,
        [string]$Timestamp = ([DateTime]::UtcNow.ToString('o'))
    )

    return [ordered]@{
        protocol = $Protocol
        direction = $Direction
        scenario = $Scenario
        implementation = $Implementation
        recognition_mode = $RecognitionMode
        candidate_profile = $CandidateProfile
        route = $Route
        commit = $Commit
        platform = $Platform
        status = $Status
        exit_code = $ExitCode
        command = $Command
        artifacts = @($Artifacts)
        wall_time_ms = $WallTimeMs
        peak_working_set_bytes = $PeakWorkingSetBytes
        metrics_available = ($WallTimeMs -gt 0 -or $PeakWorkingSetBytes -gt 0)
        timestamp_utc = $Timestamp
    }
}

function Write-InteropResult {
    param(
        [Parameter(Mandatory = $true)][object]$Result,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $Parent = Split-Path -Parent $Path
    if ($Parent) {
        New-Item -ItemType Directory -Path $Parent -Force | Out-Null
    }
    $Result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Clear-InteropArtifacts {
    param(
        [Parameter(Mandatory = $true)][string]$OutputDirectory
    )

    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    $Artifacts = @(Get-ChildItem -LiteralPath $OutputDirectory -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in @('.json', '.log') })
    foreach ($Artifact in $Artifacts) {
        try {
            Remove-Item -LiteralPath $Artifact.FullName -Force -ErrorAction Stop
        } catch {
            Write-Warning ("Clear-InteropArtifacts: skipped '{0}' because it could not be removed (likely locked): {1}" -f
                $Artifact.FullName, $_.Exception.Message)
        }
    }
}

function Stop-InteropProcessTree {
    param(
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [int]$WaitMilliseconds = 5000
    )

    try {
        $Process.Refresh()
    } catch {
    }
    if ($Process.HasExited) {
        return
    }

    try {
        if (Test-WindowsInteropHost) {
            & taskkill.exe /PID $Process.Id /T /F *> $null
        } elseif (Get-Command kill -ErrorAction SilentlyContinue) {
            & kill -TERM $Process.Id *> $null
        } else {
            Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
        }
    } catch {
    }

    $Deadline = [DateTime]::UtcNow.AddMilliseconds($WaitMilliseconds)
    while (-not $Process.HasExited -and [DateTime]::UtcNow -lt $Deadline) {
        Start-Sleep -Milliseconds 100
        try {
            $Process.Refresh()
        } catch {
            break
        }
    }
    if (-not $Process.HasExited) {
        Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
    }
}

function Test-InteropOwnedTcpPort {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [Parameter(Mandatory = $true)][int]$Port
    )

    try {
        $Endpoints = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop)
        if ($Endpoints.Count -eq 0) {
            return $false
        }
        return @($Endpoints | Where-Object { $_.OwningProcess -ne $ProcessId }).Count -eq 0
    } catch {
        return $null
    }
}

function Test-InteropOwnedUdpPort {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [Parameter(Mandatory = $true)][int]$Port
    )

    try {
        $Endpoints = @(Get-NetUDPEndpoint -LocalPort $Port -ErrorAction Stop)
        if ($Endpoints.Count -eq 0) {
            return $false
        }
        return @($Endpoints | Where-Object { $_.OwningProcess -ne $ProcessId }).Count -eq 0
    } catch {
        return $null
    }
}

$script:InteropPortLeases = [System.Collections.Generic.Dictionary[int, object]]::new()

function Test-WindowsInteropHost {
    return [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
}

function Lock-InteropPortLease {
    param(
        [Parameter(Mandatory = $true)][int]$Port
    )

    if ($script:InteropPortLeases.ContainsKey($Port)) {
        return $false
    }
    if (Test-WindowsInteropHost) {
        $CreatedNew = $false
        $Mutex = [System.Threading.Mutex]::new(
            $false, ("Local\Prism.TestPort.v1.{0}" -f $Port), [ref]$CreatedNew)
        if (-not $CreatedNew) {
            $Mutex.Dispose()
            return $false
        }
        $script:InteropPortLeases.Add($Port, $Mutex)
        return $true
    }

    $Path = Join-Path ([System.IO.Path]::GetTempPath()) ("prism-test-port-v1-{0}.lock" -f $Port)
    try {
        $Stream = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::OpenOrCreate,
            [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::None)
        $script:InteropPortLeases.Add($Port, $Stream)
        return $true
    }
    catch [System.IO.IOException] {
        return $false
    }
}

function Test-InteropPortLeaseHeld {
    param(
        [Parameter(Mandatory = $true)][int]$Port
    )

    return $script:InteropPortLeases.ContainsKey($Port)
}

function Release-InteropPortLease {
    param(
        [Parameter(Mandatory = $true)][int]$Port
    )

    if (-not $script:InteropPortLeases.ContainsKey($Port)) {
        return
    }
    $Lease = $script:InteropPortLeases[$Port]
    [void]$script:InteropPortLeases.Remove($Port)
    $Lease.Dispose()
}

function Release-InteropPortLeases {
    foreach ($Lease in @($script:InteropPortLeases.Values)) {
        $Lease.Dispose()
    }
    $script:InteropPortLeases.Clear()
}

function Get-FreeInteropPort {
    $SeedListener = [System.Net.Sockets.TcpListener]::new(
        [System.Net.IPAddress]::Loopback, 0)
    try {
        $SeedListener.ExclusiveAddressUse = $true
        $SeedListener.Start()
        $Port = ([System.Net.IPEndPoint]$SeedListener.LocalEndpoint).Port
    } finally {
        $SeedListener.Stop()
    }

    # Keep Prism-owned endpoints outside the Windows dynamic client range.
    # An OS-assigned ephemeral port can be reused by an unrelated process after
    # probing, even while the Prism-only lease is held.
    $FirstPort = 20000
    $LastPort = 29999
    $PortSpan = $LastPort - $FirstPort + 1
    $Port = $FirstPort + ($Port % $PortSpan)
    for ($Attempt = 0; $Attempt -lt $PortSpan; $Attempt++) {
        if (-not (Lock-InteropPortLease -Port $Port)) {
            $Port = if ($Port -ge $LastPort) { $FirstPort } else { $Port + 1 }
            continue
        }
        if (Test-InteropPortBindable -Port $Port) {
            return $Port
        }
        Release-InteropPortLease -Port $Port
        $Port = if ($Port -ge $LastPort) { $FirstPort } else { $Port + 1 }
    }
    throw 'Unable to allocate a leased loopback TCP/UDP port'
}

function Resolve-InteropRuntimeConfigFile {
    param(
        [AllowEmptyString()][string]$Path,
        [Parameter(Mandatory = $true)][string]$BaseDirectory
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $Path
    }
    $Candidate = if ([IO.Path]::IsPathRooted($Path)) {
        [IO.Path]::GetFullPath($Path)
    } else {
        [IO.Path]::GetFullPath((Join-Path $BaseDirectory $Path))
    }
    if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {
        throw "Runtime configuration file does not exist: $Candidate"
    }
    return $Candidate
}

function New-LeasedPrismJsonConfiguration {
    param(
        [Parameter(Mandatory = $true)][string]$SourceConfigPath,
        [Parameter(Mandatory = $true)][string]$DestinationPath,
        [Parameter(Mandatory = $true)][string]$LoggingDirectory
    )

    $LeasedPorts = @()
    try {
        $ListenerPort = Get-FreeInteropPort
        do {
            $OperationsPort = Get-FreeInteropPort
        } while ($OperationsPort -eq $ListenerPort)
        $LeasedPorts = @($ListenerPort, $OperationsPort)

        $SourceConfigPath = (Resolve-Path -LiteralPath $SourceConfigPath).Path
        $ConfigBase = Split-Path -Parent $SourceConfigPath
        $Config = Get-Content -LiteralPath $SourceConfigPath -Raw | ConvertFrom-Json -AsHashtable
        if (-not $Config.ContainsKey('Listeners') -or $null -eq $Config.Listeners) {
            throw 'Prism configuration has no Listeners object'
        }

        $TcpListenerCount = 0
        foreach ($ListenerKind in @('Tcp', 'Udp', 'Quic')) {
            if (-not $Config.Listeners.ContainsKey($ListenerKind)) {
                continue
            }
            $Listeners = @($Config.Listeners[$ListenerKind])
            foreach ($Listener in $Listeners) {
                if ($null -eq $Listener) {
                    continue
                }
                $Listener.Address = '127.0.0.1'
                $Listener.Port = $ListenerPort
                if ($ListenerKind -eq 'Tcp') {
                    ++$TcpListenerCount
                }
            }
        }
        if ($TcpListenerCount -eq 0) {
            throw 'Prism configuration has no TCP listener'
        }

        if ($Config.ContainsKey('Operations') -and $null -ne $Config.Operations) {
            $Config.Operations.Endpoint = "127.0.0.1:$OperationsPort"
        }
        if ($Config.ContainsKey('Logging') -and $null -ne $Config.Logging) {
            $Config.Logging.Directory = $LoggingDirectory
            $Config.Logging.Console = $true
        }
        if ($Config.ContainsKey('NativeTls') -and $null -ne $Config.NativeTls) {
            foreach ($PathName in @('CertificateFile', 'PrivateKeyFile')) {
                if ($Config.NativeTls.ContainsKey($PathName)) {
                    $Config.NativeTls[$PathName] = Resolve-InteropRuntimeConfigFile `
                        -Path $Config.NativeTls[$PathName] -BaseDirectory $ConfigBase
                }
            }
            if ($Config.NativeTls.ContainsKey('Ech') -and $null -ne $Config.NativeTls.Ech) {
                foreach ($PathName in @('PrivateKeyFile', 'EchConfigFile')) {
                    if ($Config.NativeTls.Ech.ContainsKey($PathName)) {
                        $Config.NativeTls.Ech[$PathName] = Resolve-InteropRuntimeConfigFile `
                            -Path $Config.NativeTls.Ech[$PathName] -BaseDirectory $ConfigBase
                    }
                }
            }
        }

        $DestinationParent = Split-Path -Parent $DestinationPath
        if (-not (Test-Path -LiteralPath $DestinationParent -PathType Container)) {
            New-Item -ItemType Directory -Path $DestinationParent -Force | Out-Null
        }
        $Config | ConvertTo-Json -Depth 100 |
            Set-Content -LiteralPath $DestinationPath -Encoding utf8NoBOM
        return [ordered]@{
            config_path = $DestinationPath
            listener_port = $ListenerPort
            operations_port = $OperationsPort
            leased_ports = $LeasedPorts
        }
    } catch {
        foreach ($Port in $LeasedPorts) {
            Release-InteropPortLease -Port $Port
        }
        throw
    }
}

function Test-InteropPortBindable {
    param(
        [Parameter(Mandatory = $true)][int]$Port
    )

    $Listener = [System.Net.Sockets.TcpListener]::new(
        [System.Net.IPAddress]::Loopback, $Port)
    $Udp = $null
    try {
        $Listener.ExclusiveAddressUse = $true
        $Listener.Start()
        $Listener.Stop()
        $Udp = [System.Net.Sockets.UdpClient]::new(
            [System.Net.Sockets.AddressFamily]::InterNetwork)
        $Udp.ExclusiveAddressUse = $true
        $Udp.Client.Bind([System.Net.IPEndPoint]::new(
                [System.Net.IPAddress]::Loopback, $Port))
        return $true
    } catch {
        return $false
    } finally {
        if ($null -ne $Udp) {
            $Udp.Dispose()
        }
        $Listener.Stop()
    }
}

function Wait-InteropPortsReleased {
    param(
        [Parameter(Mandatory = $true)][int[]]$Ports,
        [ValidateRange(1, 60)][int]$TimeoutSeconds = 10
    )

    $Deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        $StillBound = @($Ports | Where-Object {
                -not (Test-InteropPortBindable -Port $_)
            })
        if ($StillBound.Count -eq 0) {
            return
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $Deadline)

    throw ("Interop ports were not released within {0} seconds: {1}" -f
        $TimeoutSeconds, ($StillBound -join ','))
}

function Complete-InteropPortCleanup {
    param(
        [Parameter(Mandatory = $true)][int[]]$Ports,
        [ValidateRange(1, 60)][int]$TimeoutSeconds = 10
    )

    try {
        Wait-InteropPortsReleased -Ports $Ports -TimeoutSeconds $TimeoutSeconds
    } finally {
        Release-InteropPortLeases
    }
}

function Invoke-InteropCase {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory = $true)][string]$Protocol,
        [Parameter(Mandatory = $true)][string]$Direction,
        [Parameter(Mandatory = $true)][string]$Scenario,
        [Parameter(Mandatory = $true)][string]$Implementation,
        [Parameter(Mandatory = $true)][string]$Commit,
        [Parameter(Mandatory = $true)][string]$Platform,
        [Parameter(Mandatory = $true)][string]$OutputDirectory,
        [switch]$BlockedProductionPrerequisite,
        [ValidateSet('Deterministic', 'MixedTrial', 'direct-handler', 'not-exercised')][string]$RecognitionMode = 'not-exercised',
        [string]$CandidateProfile = '',
        [string]$Route = '',
        [ValidateRange(1, 86400)][int]$TimeoutSeconds = 30
    )

    $CaseName = ($Protocol + '_' + $Direction + '_' + $Scenario) -replace '[^A-Za-z0-9_.-]', '_'
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    $StdoutPath = Join-Path $OutputDirectory ($CaseName + '.stdout.log')
    $StderrPath = Join-Path $OutputDirectory ($CaseName + '.stderr.log')
    $ResultPath = Join-Path $OutputDirectory ($CaseName + '.json')
    $Command = $Executable + ' ' + ($Arguments -join ' ')
    $ExitCode = 127
    $Output = ''
    $WallTimeMs = 0.0
    [UInt64]$PeakWorkingSetBytes = 0
    $TimedOut = $false

    if (Test-Path -LiteralPath $Executable -PathType Leaf) {
        $Process = $null
        $Watch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $Process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru -WindowStyle Hidden `
                -RedirectStandardOutput $StdoutPath -RedirectStandardError $StderrPath
            while (-not $Process.HasExited -and $Watch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
                try {
                    $Process.Refresh()
                    $WorkingSet = [UInt64]$Process.PeakWorkingSet64
                    if ($WorkingSet -gt $PeakWorkingSetBytes) {
                        $PeakWorkingSetBytes = $WorkingSet
                    }
                } catch {
                    # Process can exit between Refresh and PeakWorkingSet64.
                }
                Start-Sleep -Milliseconds 25
            }
            if (-not $Process.HasExited) {
                $TimedOut = $true
                Stop-InteropProcessTree -Process $Process | Out-Null
            }
            if ($TimedOut) {
                $ExitCode = 124
            } else {
                $Process.Refresh()
                $ExitCode = $Process.ExitCode
                try {
                    $WorkingSet = [UInt64]$Process.PeakWorkingSet64
                    if ($WorkingSet -gt $PeakWorkingSetBytes) {
                        $PeakWorkingSetBytes = $WorkingSet
                    }
                } catch {
                }
            }
        } finally {
            $Watch.Stop()
            $WallTimeMs = $Watch.Elapsed.TotalMilliseconds
            if ($Process -and -not $Process.HasExited) {
                Stop-InteropProcessTree -Process $Process | Out-Null
            }
        }
        Start-Sleep -Milliseconds 20
        $Output = ((Get-Content -LiteralPath $StdoutPath -Raw -ErrorAction SilentlyContinue),
                   (Get-Content -LiteralPath $StderrPath -Raw -ErrorAction SilentlyContinue) -join "`n")
    } else {
        "environment unavailable: executable not found: $Executable" | Set-Content -LiteralPath $StdoutPath -Encoding UTF8
        '' | Set-Content -LiteralPath $StderrPath -Encoding UTF8
        $Output = Get-Content -LiteralPath $StdoutPath -Raw
    }

    $Status = Get-InteropStatus -ExitCode $ExitCode -Output $Output -BlockedProductionPrerequisite:$BlockedProductionPrerequisite
    $Result = New-InteropResult -Protocol $Protocol -Direction $Direction -Scenario $Scenario `
        -Implementation $Implementation -Commit $Commit -Platform $Platform -Status $Status `
        -ExitCode $ExitCode -Command $Command -Artifacts @($StdoutPath, $StderrPath) `
        -RecognitionMode $RecognitionMode -CandidateProfile $CandidateProfile -Route $Route `
        -WallTimeMs $WallTimeMs -PeakWorkingSetBytes $PeakWorkingSetBytes
    Write-InteropResult -Result $Result -Path $ResultPath
    return $Result
}

if (-not $LibraryOnly) {
    throw 'InvokeInterop.ps1 is a library; use Invoke-InteropCase from a runner script.'
}
