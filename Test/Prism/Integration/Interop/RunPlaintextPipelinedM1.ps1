param(
    [string] $PrismExecutable = 'build/src/Prism.exe',
    [string] $ClientExecutable = 'build/PlaintextPipelinedM1.exe'
)

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '../../../..')).Path
. (Join-Path $Root 'Scripts/Interop/InvokeInterop.ps1') -LibraryOnly
$BuildRoot = (Resolve-Path (Join-Path $Root 'build')).Path
$PrismPath = if ([IO.Path]::IsPathRooted($PrismExecutable)) {
    (Resolve-Path -LiteralPath $PrismExecutable).Path
} else { (Resolve-Path -LiteralPath (Join-Path $Root $PrismExecutable)).Path }
$ClientPath = if ([IO.Path]::IsPathRooted($ClientExecutable)) {
    (Resolve-Path -LiteralPath $ClientExecutable).Path
} else { (Resolve-Path -LiteralPath (Join-Path $Root $ClientExecutable)).Path }
$TemplatePath = Join-Path $Root 'Include/Prism/Application/Configuration/PrismConfiguration.json'
$Scratch = Join-Path $BuildRoot ('PlaintextPipelinedM1-' + [guid]::NewGuid().ToString('N'))
$User = 'wire-' + [guid]::NewGuid().ToString('N')
$Password = [guid]::NewGuid().ToString('N')
$Uuid = [guid]::NewGuid().ToString()

function New-TestConfig([string] $Protocol, [int] $Port) {
    $Config = Get-Content -LiteralPath $TemplatePath -Raw | ConvertFrom-Json -AsHashtable
    $Protocols = @($Config.Protocols | Where-Object { $_.Builtin -eq 'socks5' })
    if ($Protocols.Count -ne 1) { throw 'SOCKS template protocol unavailable' }
    $Item = $Protocols[0]
    $Bindings = @($Config.ProtocolBindings | Where-Object { $_.ProtocolId -eq $Item.Id -and $_.TcpEnabled -ne $false })
    if ($Bindings.Count -ne 1 -or $Config.Listeners.Tcp.Count -lt 1) { throw 'TCP template unavailable' }
    $Binding = $Bindings[0]
    $Listener = $Config.Listeners.Tcp[0]
    $Item.Id = 'wire-protocol'
    $Item.Name = $Protocol
    $Item.Builtin = $Protocol
    $null = $Item.Remove('Quic')
    $Binding.Id = 'wire-binding'
    $Binding.ProtocolId = $Item.Id
    $Binding.TcpEnabled = $true
    $Binding.UdpEnabled = $false
    $Binding.CarrierId = $null
    $Binding.MuxModes = @()
    $Listener.Id = 'wire-listener'
    $Listener.Address = '127.0.0.1'
    $Listener.Port = $Port
    $Listener.Recognition = @{ Mode = 'Configured'; ConfiguredCandidate = -1 }
    $Config.Runtime.WorkerCount = 1
    $Config.Runtime.RequiredCapabilities = @()
    $Config.Listeners.Tcp = @($Listener)
    $Config.Listeners.Udp = @()
    $Config.Listeners.Quic = @()
    $Config.Builtins = @()
    $Config.Protocols = @($Item)
    $Config.Carriers = @()
    $Config.ProtocolBindings = @($Binding)
    $Config.AccountGroups = @()
    $Policy = @{}
    foreach ($Name in @('Connections', 'Streams', 'TrafficBytes', 'UploadBytesPerSecond', 'DownloadBytesPerSecond', 'AdmissionsPerSecond')) {
        $Policy[$Name] = @{ Mode = 'Unlimited'; Value = 0 }
    }
    $Account = @{ Id = $User; Credential = $Password; Policy = $Policy }
    if ($Protocol -eq 'vless') { $Account.Id = $Uuid; $Account.Credentials = @{ Vless = $Uuid } }
    $Config.Accounts = @($Account)
    $Config['Secrets'] = @{}
    $Config.Routes = @()
    $Config.Dns.Servers = @()
    $Config.NativeTls.Enabled = $false
    $Config.NativeTls.CertificateFile = ''
    $Config.NativeTls.PrivateKeyFile = ''
    $Config.NativeTls.Ech.Enabled = $false
    $Config.NativeTls.Ech.PrivateKeyFile = ''
    $Config.NativeTls.Ech.EchConfigFile = ''
    $Config.Logging.Level = 'Info'
    $Config.Logging.Directory = $Scratch
    $Config.Logging.FileName = "$Protocol.log"
    $Config.Logging.Console = $false
    $Config.Statistics.Enabled = $false
    $Config.Operations.Enabled = $false
    $Config.Operations.Endpoint = '127.0.0.1:9090'
    $Config.Operations.WebDirectory = ''
    if (-not $Config.ContainsKey('Storage') -or $null -eq $Config.Storage) { $Config['Storage'] = @{} }
    $Config.Storage.Directory = $Scratch
    $Config.HotReload.Enabled = $false
    return ($Config | ConvertTo-Json -Depth 100)
}

function Start-Child([string] $Executable, [string[]] $Arguments, [bool] $WithCredentials) {
    $Info = [Diagnostics.ProcessStartInfo]::new()
    $Info.FileName = $Executable
    $Info.WorkingDirectory = $Root
    $Info.UseShellExecute = $false
    $Info.CreateNoWindow = $true
    $Info.RedirectStandardOutput = $true
    $Info.RedirectStandardError = $true
    foreach ($Argument in $Arguments) { $Info.ArgumentList.Add($Argument) }
    if ($WithCredentials) {
        $Info.Environment['PRISM_M0_USER'] = $User
        $Info.Environment['PRISM_M0_PASSWORD'] = $Password
        $Info.Environment['PRISM_M0_UUID'] = $Uuid
    }
    $Child = [Diagnostics.Process]::new()
    $Child.StartInfo = $Info
    if (-not $Child.Start()) { throw 'process start failed' }
    return $Child
}

function Stop-Child($Child) {
    if ($null -eq $Child) { return }
    try {
        if (-not $Child.HasExited) {
            try { $Child.Kill() } catch { if (-not $Child.HasExited) { throw } }
            $Child.WaitForExit()
        }
    } finally { $Child.Dispose() }
}

function Invoke-WireCase([string] $Protocol) {
    $Port = Get-FreeInteropPort
    $ConfigPath = Join-Path $Scratch "$Protocol.json"
    [IO.File]::WriteAllText($ConfigPath, (New-TestConfig $Protocol $Port), [Text.UTF8Encoding]::new($false))
    $Server = $null
    $Client = $null
    try {
        $Server = Start-Child $PrismPath @($ConfigPath) $false
        $Deadline = [DateTime]::UtcNow.AddSeconds(20)
        $Ready = $false
        while (-not $Ready -and [DateTime]::UtcNow -lt $Deadline) {
            $LineTask = $Server.StandardOutput.ReadLineAsync()
            $Remaining = [int][Math]::Max(1, ($Deadline - [DateTime]::UtcNow).TotalMilliseconds)
            if (-not $LineTask.Wait($Remaining)) { break }
            $Line = $LineTask.Result
            if ($null -eq $Line) { break }
            $Ready = $Line.StartsWith("Prism READY tcp_ports=$Port ")
        }
        if (-not $Ready) { throw "$Protocol Prism did not publish READY" }
        if ((Test-InteropOwnedTcpPort -ProcessId $Server.Id -Port $Port) -ne $true) {
            throw "$Protocol Prism listener is not owned by the launched process"
        }
        $Client = Start-Child $ClientPath @('-protocol', $Protocol, '-proxy', "127.0.0.1:$Port") $true
        $ClientOut = $Client.StandardOutput.ReadToEndAsync()
        $ClientErr = $Client.StandardError.ReadToEndAsync()
        if (-not $Client.WaitForExit(20000)) { throw "$Protocol client timed out" }
        $Output = $ClientOut.GetAwaiter().GetResult().Trim()
        $ErrorOutput = $ClientErr.GetAwaiter().GetResult().Trim()
        if ($Client.ExitCode -ne 0) { throw "$Protocol client failed: $ErrorOutput" }
        Write-Output "$Output prism_pid=$($Server.Id) client_pid=$($Client.Id)"
    } catch {
        $LogPath = Join-Path $Scratch "$Protocol.log"
        if (Test-Path -LiteralPath $LogPath -PathType Leaf) {
            Get-Content -LiteralPath $LogPath -Tail 30 | ForEach-Object {
                $_.Replace($User, '[account]').Replace($Password, '[credential]').Replace($Uuid, '[uuid]').Replace($Scratch, '[scratch]')
            } | Write-Output
        }
        throw
    } finally {
        try { Stop-Child $Client } finally { Stop-Child $Server }
    }
}

try {
    $null = New-Item -ItemType Directory -Path $Scratch
    Write-Output "prism_sha256=$((Get-FileHash -LiteralPath $PrismPath -Algorithm SHA256).Hash) client_sha256=$((Get-FileHash -LiteralPath $ClientPath -Algorithm SHA256).Hash)"
    foreach ($Protocol in @('socks5', 'http', 'vless')) { Invoke-WireCase $Protocol }
} finally {
    $CleanupFailure = $null
    try {
        $LeasedPorts = @($script:InteropPortLeases.Keys)
        if ($LeasedPorts.Count -gt 0) {
            Complete-InteropPortCleanup -Ports $LeasedPorts -TimeoutSeconds 10
        }
        else {
            Release-InteropPortLeases
        }
    }
    catch {
        $CleanupFailure = $_
    }
    try {
        if (Test-Path -LiteralPath $Scratch) {
            $Resolved = (Resolve-Path -LiteralPath $Scratch).Path
            if ((Split-Path -Parent $Resolved) -ne $BuildRoot) { throw 'scratch path escaped build directory' }
            $Directory = Get-Item -LiteralPath $Resolved -Force
            $Children = @(Get-ChildItem -LiteralPath $Resolved -Force)
            if (($Directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                @($Children | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }).Count -ne 0) {
                Write-Warning 'Temporary test directory contains an unexpected directory or reparse point; retaining it.'
            } else {
                $Cleanup = Join-Path $Root '.codex/scripts/CleanupPrismArtifacts.ps1'
                $Check = & $Cleanup -Path $Resolved -AnyBuildPath -DryRun | ConvertFrom-Json
                if ($Check.Status -ne 'DRY_RUN_ELIGIBLE') { throw 'Scratch cleanup dry run was not eligible.' }
                $Removed = & $Cleanup -Path $Resolved -AnyBuildPath | ConvertFrom-Json
                if ($Removed.Status -ne 'REMOVED') { throw 'Scratch cleanup did not complete.' }
            }
        }
    }
    catch {
        if ($null -eq $CleanupFailure) {
            $CleanupFailure = $_
        }
        else {
            Write-Warning "Scratch cleanup also failed: $($_.Exception.Message)"
        }
    }
    if ($null -ne $CleanupFailure) {
        throw $CleanupFailure
    }
}
