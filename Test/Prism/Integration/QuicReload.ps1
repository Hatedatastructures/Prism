[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepoRoot,
    [Parameter(Mandatory)][string]$PrismExe,
    [Parameter(Mandatory)][string]$ClientExe,
    [string]$RuntimeDirectory='',
    [ValidateSet('hysteria2','tuic')][string]$Scenario='hysteria2'
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:PRISM_GUARD_ACTIVE -ne '1') { throw 'Run the reload fixture under the Prism guard.' }
$OwnRuntime=$false
Import-Module (Join-Path $RepoRoot 'Test/Prism/Performance/Harness/Adapters/QuicAdapter.psm1') -Force -DisableNameChecking
. (Join-Path $PSScriptRoot 'OperationsCommandAuth.ps1')
. (Join-Path $RepoRoot 'Scripts/Interop/InvokeInterop.ps1') -LibraryOnly

function New-FixtureProcess([string]$Executable, [string[]]$Arguments, [string]$Directory, [bool]$InputEnabled) {
    $Info=[Diagnostics.ProcessStartInfo]::new()
    $Info.FileName=$Executable; $Info.WorkingDirectory=$Directory; $Info.UseShellExecute=$false; $Info.CreateNoWindow=$true
    $Info.RedirectStandardInput=$InputEnabled; $Info.RedirectStandardOutput=$true; $Info.RedirectStandardError=$true
    foreach ($Argument in $Arguments) { [void]$Info.ArgumentList.Add($Argument) }
    $Process=[Diagnostics.Process]::new(); $Process.StartInfo=$Info
    if (-not $Process.Start()) { throw 'Failed to start fixture process.' }
    Write-Host "PROCESS_STARTED pid=$($Process.Id) executable=$([IO.Path]::GetFileName($Executable)) start=$($Process.StartTime.ToUniversalTime().ToString('o'))"
    return $Process
}

function Stop-FixtureProcess($Process) {
    if ($null -eq $Process) { return }
    if (-not $Process.HasExited) {
        $Process.Kill()
        if (-not $Process.WaitForExit(10000)) { throw "Fixture process did not exit: $($Process.Id)" }
    }
    Write-Host "PROCESS_EXITED pid=$($Process.Id) exit=$($Process.ExitCode)"
    $Process.Dispose()
}

function Wait-FixtureMarker($Process, [string]$Marker, [int]$TimeoutSeconds) {
    $Deadline=[DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTime]::UtcNow -lt $Deadline) {
        $Read=$Process.StandardOutput.ReadLineAsync()
        $Remaining=[Math]::Max(1,[int](($Deadline-[DateTime]::UtcNow).TotalMilliseconds))
        if (-not $Read.Wait($Remaining)) { throw "Client marker timed out: $Marker" }
        $Line=$Read.GetAwaiter().GetResult()
        if ($null -eq $Line) { throw "Client exited before marker: $Marker" }
        Write-Host $Line
        if ($Line -eq $Marker) { return }
        if ($Line -like 'FAIL:*') { throw 'Client reported failure before reload.' }
    }
    throw "Client marker timed out: $Marker"
}

$Prism=$null; $Client=$null; $PrismOutput=$null; $PrismError=$null
$Ports=@(); $Headers=$null; $Password=''; $Uuid=''
$PreviousPassword=[Environment]::GetEnvironmentVariable('PRISM_QUIC_RELOAD_PASSWORD','Process')
$PreviousUuid=[Environment]::GetEnvironmentVariable('PRISM_TUIC_RELOAD_UUID','Process')
try {
    if (-not $RuntimeDirectory) {
        $Name='QuicReload-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N')
        $RuntimeDirectory=Join-Path $RepoRoot "build/$Name"
        [void](New-Item -ItemType Directory -Path $RuntimeDirectory)
        $OwnRuntime=$true
    }
    $RuntimeDirectory=[IO.Path]::GetFullPath($RuntimeDirectory)
    $Ingress=Get-FreeInteropPort; $Ports+=@($Ingress)
    $Operations=Get-FreeInteropPort; $Ports+=@($Operations)
    $Front=Get-FreeInteropPort; $Ports+=@($Front)
    $Password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
    $env:PRISM_QUIC_RELOAD_PASSWORD=$Password
    $Uuid=[guid]::NewGuid().ToString(); $env:PRISM_TUIC_RELOAD_UUID=$Uuid
    $Config=New-HarnessQuicConfigs -Scenario $Scenario -Repository $RepoRoot -Directory $RuntimeDirectory -IngressPort $Ingress -FrontPort $Front -Uuid $env:PRISM_TUIC_RELOAD_UUID -Password $Password
    $Current=Get-Content -LiteralPath $Config.prism -Raw | ConvertFrom-Json -AsHashtable
    $Current.Protocols[1].Quic.ServerName='before.example'
    $Current.Operations.Enabled=$true; $Current.Operations.Endpoint="127.0.0.1:$Operations"
    $Current.HotReload.Enabled=$true
    [IO.File]::WriteAllText($Config.prism,($Current|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
    $Candidate=($Current|ConvertTo-Json -Depth 50)|ConvertFrom-Json -AsHashtable
    $Candidate.Secrets=@{}; $Candidate.Protocols[1].Quic.ServerName='after.example'
    if ($Scenario -eq 'tuic') { [void]$Candidate.Protocols[1].Quic.Remove('Uuid') }
    $Prism=New-FixtureProcess $PrismExe @($Config.prism) $RuntimeDirectory $false
    $PrismOutput=$Prism.StandardOutput.ReadToEndAsync(); $PrismError=$Prism.StandardError.ReadToEndAsync()
    $Deadline=[DateTime]::UtcNow.AddSeconds(30); $Ready=$false
    while ([DateTime]::UtcNow -lt $Deadline -and -not $Ready) {
        if ($Prism.HasExited) { throw 'Prism exited before QUIC readiness.' }
        try {
            $Health=Invoke-RestMethod -Uri "http://127.0.0.1:$Operations/Operations/Health" -TimeoutSec 2
            $Ready=[bool]($Health.value.ready -and $Health.value.quic_ready -and $Health.value.quic_socket_ready -and $Health.value.quic_protocol_ready)
        } catch { }
        if (-not $Ready) { Start-Sleep -Milliseconds 100 }
    }
    if (-not $Ready) { throw 'Prism QUIC readiness timed out.' }
    Write-Host 'PRISM_QUIC_READY=true'
    $Headers=Get-OperationsCommandHeaders -Port $Operations
    $Client=New-FixtureProcess $ClientExe @('-server',"127.0.0.1:$Ingress",'-mode','reload') $RuntimeDirectory $true
    $ClientError=$Client.StandardError.ReadToEndAsync()
    Wait-FixtureMarker $Client 'NEW_SNI_BEFORE_RELOAD_DID_NOT_COMPLETE=true' 30
    Wait-FixtureMarker $Client 'OLD_ASSOCIATION_READY=true' 5
    $Body=@{mode='apply';base_generation='1';configuration=$Candidate}|ConvertTo-Json -Depth 50 -Compress
    $Accepted=Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$Operations/Operations/Reload" -Headers $Headers -ContentType 'application/json' -Body $Body -TimeoutSec 10
    if ($Accepted.status -ne 'accepted' -or [string]$Accepted.operation -notmatch '^[1-9][0-9]*$') { throw "Reload was not accepted: $($Accepted.status)" }
    $Operation=[string]$Accepted.operation; $Deadline=[DateTime]::UtcNow.AddSeconds(15); $Finished=$false
    while ([DateTime]::UtcNow -lt $Deadline -and -not $Finished) {
        $Status=Invoke-RestMethod -Uri "http://127.0.0.1:$Operations/Operations/Operations/$Operation" -TimeoutSec 5
        $Finished=$Status.status -eq 'completed'
        if ($Status.status -in @('rejected','failed','unavailable')) { throw "Reload operation ended: $($Status.status) $($Status.message)" }
        if (-not $Finished) { Start-Sleep -Milliseconds 25 }
    }
    if (-not $Finished) { throw 'Reload completion timed out.' }
    Write-Host "RELOAD_COMPLETED operation=$Operation generation=$($Status.generation)"
    $Client.StandardInput.Write("RELOAD_APPLIED`n"); $Client.StandardInput.Close()
    $Remaining=$Client.StandardOutput.ReadToEndAsync()
    if (-not $Client.WaitForExit(45000)) { throw 'Client did not finish reload checks.' }
    $ClientText=$Remaining.GetAwaiter().GetResult(); $ClientErrText=$ClientError.GetAwaiter().GetResult()
    Write-Host $ClientText
    if ($ClientErrText) { Write-Host $ClientErrText }
    if ($Client.ExitCode -ne 0 -or $ClientText -notmatch 'PASS: (Hysteria2|TUIC) reload') { throw 'Reload data-plane checks failed.' }
    $Drain=Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$Operations/Operations/Drain?worker=0&force=false" -Headers $Headers -TimeoutSec 5
    if ($Drain.status -notin @('completed','accepted')) { throw "Drain was not accepted: $($Drain.status)" }
    if (-not $Prism.WaitForExit(30000)) { throw 'Prism did not exit after drain.' }
    if ($Prism.ExitCode -ne 0) { throw "Prism exit code $($Prism.ExitCode)" }
    Write-Host 'PASS: process-level QUIC reload and natural shutdown'
} catch {
    Write-Host "FIXTURE_FAILURE=$($_.Exception.Message)"
    if ($Prism -and $Prism.HasExited -and $PrismOutput -and $PrismError) {
        $Text=$PrismOutput.GetAwaiter().GetResult()+$PrismError.GetAwaiter().GetResult()
        if ($Password) { $Text=$Text.Replace($Password,'<credential>') }
        if ($Uuid) { $Text=$Text.Replace($Uuid,'<credential>') }
        $Text=$Text.Replace($RuntimeDirectory,'<runtime>').Replace($RepoRoot,'<workspace>')
        if ($Text.Length -gt 4000) { $Text=$Text.Substring($Text.Length-4000) }
        if ($Text) { Write-Host "PRISM_OUTPUT=$Text" }
    }
    throw
} finally {
    try {
        try { Stop-FixtureProcess $Client } finally { Stop-FixtureProcess $Prism }
    } finally {
        [Environment]::SetEnvironmentVariable('PRISM_QUIC_RELOAD_PASSWORD',$PreviousPassword,'Process')
        [Environment]::SetEnvironmentVariable('PRISM_TUIC_RELOAD_UUID',$PreviousUuid,'Process')
        try {
            if ($Ports.Count -gt 0) { Complete-InteropPortCleanup -Ports $Ports -TimeoutSeconds 10 }
        } finally {
            if ($OwnRuntime -and (Test-Path -LiteralPath $RuntimeDirectory)) {
                $Cleanup=Join-Path $RepoRoot '.codex/scripts/CleanupPrismArtifacts.ps1'
                $Dry=(& $Cleanup -Path $RuntimeDirectory -DryRun | Out-String)
                if ($Dry -notmatch 'DRY_RUN_ELIGIBLE') { throw 'Reload fixture cleanup was not eligible.' }
                & $Cleanup -Path $RuntimeDirectory
            }
        }
    }
}
