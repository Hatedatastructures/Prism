param(
    [Parameter(Mandatory)][string]$Repository,
    [Parameter(Mandatory)][string]$PrismExe,
    [Parameter(Mandatory)][string]$FixtureExe
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repository = (Resolve-Path -LiteralPath $Repository).Path
$PrismExe = (Resolve-Path -LiteralPath $PrismExe).Path
$FixtureExe = (Resolve-Path -LiteralPath $FixtureExe).Path
$BuildDirectory = (Resolve-Path -LiteralPath (Join-Path $Repository 'build')).Path
$Cleaner = (Resolve-Path -LiteralPath (Join-Path $Repository '.codex/scripts/CleanupPrismArtifacts.ps1')).Path
Import-Module (Join-Path $Repository 'Test/Harness/Adapters/ProtoAds.psm1')
. (Join-Path $Repository 'Scripts/Interop/Interop.ps1') -LibraryOnly

function Start-XhttpFixtureProcess {
    param([string]$Executable, [string[]]$Arguments, [string]$Directory, [string]$Uuid = '')
    $Info = [Diagnostics.ProcessStartInfo]::new($Executable)
    $Info.WorkingDirectory = $Directory
    $Info.UseShellExecute = $false
    $Info.CreateNoWindow = $true
    $Info.RedirectStandardOutput = $true
    $Info.RedirectStandardError = $true
    if ($Uuid) {
        $Info.Environment['PRISM_HARNESS_UUID'] = $Uuid
    }
    foreach ($Argument in $Arguments) {
        [void]$Info.ArgumentList.Add($Argument)
    }
    $Process = [Diagnostics.Process]::Start($Info)
    try {
        return @{
            process = $Process
            start = $Process.StartTime.ToUniversalTime()
            stdout = $Process.StandardOutput.ReadToEndAsync()
            stderr = $Process.StandardError.ReadToEndAsync()
        }
    } catch {
        if (-not $Process.HasExited) {
            $Process.Kill()
            $Process.WaitForExit()
        }
        $Process.Dispose()
        throw
    }
}

function Stop-XhttpFixtureProcess {
    param($Owner)
    if (-not $Owner) {
        return
    }
    $Process = $Owner.process
    try {
        if (-not $Process.HasExited) {
            if ($Process.StartTime.ToUniversalTime() -ne $Owner.start) {
                throw 'The owned test process identity changed.'
            }
            $Process.Kill()
            if (-not $Process.WaitForExit(5000)) {
                throw "Owned test process $($Process.Id) did not exit."
            }
        }
    } finally {
        $Process.Dispose()
    }
}

function Wait-XhttpFixtureListener {
    param($Owner, [int]$Port)
    $Deadline = [DateTime]::UtcNow.AddSeconds(15)
    while ([DateTime]::UtcNow -lt $Deadline) {
        if ($Owner.process.HasExited) {
            throw "Prism exited before listening with code $($Owner.process.ExitCode)."
        }
        $OwnsPort = Test-InteropOwnedTcpPort -ProcessId $Owner.process.Id -Port $Port
        if ($OwnsPort -eq $true) {
            return
        }
        if ($null -eq $OwnsPort) {
            $Connection = [Net.Sockets.TcpClient]::new()
            try {
                if ($Connection.ConnectAsync('127.0.0.1', $Port).Wait(100) -and $Connection.Connected) {
                    return
                }
            } catch [System.AggregateException] {
            } finally {
                $Connection.Dispose()
            }
        }
        Start-Sleep -Milliseconds 50
    }
    throw 'Prism did not open the XHTTP loopback listener.'
}

$Scratch = Join-Path $BuildDirectory ('XhttpHalfClose-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), [guid]::NewGuid().ToString('N'))
$Uuid = [guid]::NewGuid().ToString()
$Password = [guid]::NewGuid().ToString('N')
$Psk = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
$Server = $null
$Client = $null
[void](New-Item -ItemType Directory -Path $Scratch)
try {
    $IngressPort = Get-FreeInteropPort
    $FrontPort = Get-FreeInteropPort
    $Config = New-HarnessProtocolConfigs -Scenario xhttp -Repository $Repository -Directory $Scratch `
        -IngressPort $IngressPort -FrontPort $FrontPort -Uuid $Uuid -Password $Password -Psk $Psk
    $Server = Start-XhttpFixtureProcess $PrismExe @($Config.prism) $Scratch
    Wait-XhttpFixtureListener $Server $IngressPort
    foreach ($Count in @(1, 8, 64)) {
        $Client = Start-XhttpFixtureProcess $FixtureExe @(
            '-mode', 'production-half-close', '-addr', "127.0.0.1:$IngressPort",
            '-ca', $Config.certificate, '-connections', "$Count"
        ) $Scratch $Uuid
        if (-not $Client.process.WaitForExit(35000)) {
            throw "XHTTP FIN-before-ACK did not complete for $Count connections."
        }
        $Output = $Client.stdout.GetAwaiter().GetResult()
        $ErrorOutput = $Client.stderr.GetAwaiter().GetResult()
        if ($Client.process.ExitCode -ne 0) {
            throw $ErrorOutput.Trim()
        }
        Write-Output $Output.Trim()
        Stop-XhttpFixtureProcess $Client
        $Client = $null
        if ($Server.process.HasExited) {
            throw 'Prism stopped while completing the XHTTP connections.'
        }
    }
} catch {
    $Failure = $_
    foreach ($Log in Get-ChildItem -LiteralPath $Scratch -File -Filter 'prism*.log' -ErrorAction SilentlyContinue) {
        $Lines = @(Get-Content -LiteralPath $Log.FullName -ErrorAction SilentlyContinue)
        $Relevant = @($Lines | Where-Object { $_ -match 'Xhttp.*(Close|Failed)|RelayFailed|RelayFailureDetails|Timeout|ResourceUnavailable' })
        foreach ($Line in ($Relevant | Select-Object -First 16)) {
            Write-Host ($Line.Replace($Uuid,'<credential>').Replace($Password,'<credential>').Replace($Psk,'<credential>'))
        }
    }
    throw $Failure
} finally {
    try {
        try {
            Stop-XhttpFixtureProcess $Client
        } finally {
            Stop-XhttpFixtureProcess $Server
        }
    } finally {
        Release-InteropPortLeases
        $DryRun = & $Cleaner -Path $Scratch -DryRun | Out-String
        if ($DryRun -notmatch 'DRY_RUN_ELIGIBLE') {
            throw "Cleanup refused the XHTTP scratch directory: $Scratch"
        }
        & $Cleaner -Path $Scratch | Out-Null
        if (Test-Path -LiteralPath $Scratch) {
            throw "XHTTP scratch directory still exists: $Scratch"
        }
    }
}
