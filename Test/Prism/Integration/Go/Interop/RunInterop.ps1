# SS2022 interop test orchestration
# Direction A: Go server (sing-shadowsocks v0.2.12) <- C++ common client
# Direction B: C++ common server <- Go client (sing-shadowsocks v0.2.12)
param(
    [Parameter(Mandatory = $true)][string]$CppClient,
    [Parameter(Mandatory = $true)][string]$CppServer,
    [Parameter(Mandatory = $true)][string]$GoServer,
    [Parameter(Mandatory = $true)][string]$GoClient,
    [string]$RepoRoot = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = [System.IO.Path]::GetFullPath(
        (Join-Path $PSScriptRoot '../../../../..'))
}
$InteropLibrary = Join-Path $RepoRoot 'Scripts/Interop/InvokeInterop.ps1'
. $InteropLibrary -LibraryOnly

function Stop-Proc([System.Diagnostics.Process]$p) {
    if ($p) {
        Stop-InteropProcessTree -Process $p | Out-Null
    }
}

function Wait-OwnedTcpListener {
    param(
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [Parameter(Mandatory = $true)][int]$Port,
        [ValidateRange(1, 60)][int]$TimeoutSeconds = 10
    )

    $Deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTime]::UtcNow -lt $Deadline) {
        if ($Process.HasExited) {
            return $false
        }
        if ((Test-InteropOwnedTcpPort -ProcessId $Process.Id -Port $Port) -eq $true) {
            return $true
        }
        Start-Sleep -Milliseconds 100
    }
    return $false
}

function Wait-ProcessExit {
    param(
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [ValidateRange(1, 60000)][int]$WaitMilliseconds = 10000
    )

    $Exited = $Process.WaitForExit($WaitMilliseconds)
    $ExitCode = $null
    if ($Exited) {
        $Process.Refresh()
        $ExitCode = $Process.ExitCode
    }
    return [pscustomobject]@{
        exited = $Exited
        exit_code = $ExitCode
    }
}

$goServerProc = $null
$cppServerProc = $null
$goServerPort = Get-FreeInteropPort
$cppServerPort = Get-FreeInteropPort
while ($cppServerPort -eq $goServerPort) {
    $cppServerPort = Get-FreeInteropPort
}
$goServerAddress = '127.0.0.1:' + $goServerPort
$cppServerAddress = '127.0.0.1:' + $cppServerPort
try {
    # Direction A: Go server + C++ client
    $goServerProc = Start-Process -FilePath $GoServer -ArgumentList $goServerAddress -PassThru -WindowStyle Hidden
    if (-not (Wait-OwnedTcpListener -Process $goServerProc -Port $goServerPort)) {
        throw 'Go SS2022 server did not own its allocated loopback port'
    }
    & $CppClient $goServerAddress
    if ($LASTEXITCODE -ne 0) {
        Write-Error "interop A (Go server <- C++ client) failed"
        exit 1
    }
    Stop-Proc $goServerProc
    $goServerProc = $null

    # Direction B: C++ server + Go client
    $cppServerProc = Start-Process -FilePath $CppServer -ArgumentList $cppServerAddress -PassThru -WindowStyle Hidden
    if (-not (Wait-OwnedTcpListener -Process $cppServerProc -Port $cppServerPort)) {
        throw 'Prism SS2022 server did not own its allocated loopback port'
    }
    & $GoClient $cppServerAddress
    $goClientExitCode = $LASTEXITCODE
    $cppServerExit = Wait-ProcessExit -Process $cppServerProc
    if ($goClientExitCode -ne 0 -or -not $cppServerExit.exited -or $cppServerExit.exit_code -ne 0) {
        $cppServerStatus = if ($cppServerExit.exited) {
            "exit code $($cppServerExit.exit_code)"
        } else {
            'did not exit within 10000 ms'
        }
        throw ("interop B failed (Go client exit code {0}; C++ server {1})" -f `
            $goClientExitCode, $cppServerStatus)
    }
    Stop-Proc $cppServerProc
    $cppServerProc = $null
    Write-Output "PASS: ss2022 interop both directions"
    exit 0
}
finally {
    Stop-Proc $goServerProc
    Stop-Proc $cppServerProc
    Complete-InteropPortCleanup -Ports @($goServerPort, $cppServerPort) -TimeoutSeconds 10
}
