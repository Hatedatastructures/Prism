Set-StrictMode -Version Latest

function Get-HarnessSha256Text {
    param([Parameter(Mandatory)][string]$Text)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text)))
}

function Write-HarnessJson {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Value)
    $Json = $Value | ConvertTo-Json -Depth 50
    [IO.File]::WriteAllText($Path, $Json, [Text.UTF8Encoding]::new($false))
}

function New-HarnessVmessConfigs {
    param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][string]$Directory,
          [Parameter(Mandatory)][int]$IngressPort, [Parameter(Mandatory)][int]$FrontPort,
          [Parameter(Mandatory)][string]$Uuid, [ValidateSet(1,8)][int]$WorkerCount = 1)
    $Policy = [ordered]@{}
    foreach ($Name in @('Connections','Streams','TrafficBytes','UploadBytesPerSecond','DownloadBytesPerSecond','AdmissionsPerSecond')) {
        $Policy[$Name] = @{ Mode='Unlimited'; Value=0 }
    }
    $Prism = Get-Content -LiteralPath (Join-Path $Repository 'Include/Prism/Engine/Application/Configuration/Prism.json') -Raw | ConvertFrom-Json -AsHashtable
    $Prism.Runtime.WorkerCount = $WorkerCount
    $Prism.Listeners.Tcp = @(@{ Id='harness'; Address='127.0.0.1'; Port=$IngressPort; Timeout=5000; Recognition=@{ Mode='Configured'; ConfiguredCandidate=-1 } })
    $Prism.Listeners.Udp = @(); $Prism.Listeners.Quic = @()
    $Prism.NativeTls.Enabled = $false
    $Prism.Protocols = @(@{ Id='harness-vmess'; Name='vmess'; Builtin='vmess'; Requires=@() })
    $Prism.Carriers = @()
    $Prism.ProtocolBindings = @(@{ Id='harness-binding'; ProtocolId='harness-vmess'; TcpEnabled=$true; UdpEnabled=$false; MuxModes=@(); Priority=7; Recognition=@{} })
    $Prism.AccountGroups = @()
    $Prism.Accounts = @(@{ Id=$Uuid; Credential=$Uuid; Credentials=@{ Vmess=$Uuid }; Policy=$Policy })
    $Prism.Routes = @(); $Prism.Dns.Servers = @()
    $Prism.Logging.Directory = $Directory.Replace('\','/'); $Prism.Logging.FileName = 'prism.log'
    $Prism.Logging.Level = 'Warn'; $Prism.Logging.Console = $false
    $Prism.Statistics.Enabled = $false; $Prism.Operations.Enabled = $false; $Prism.HotReload.Enabled = $false
    $Prism.Storage = @{ Directory=$Directory.Replace('\','/'); HistoryMaxBytes=[uint64]67108864 }
    $Base = @{
        port=0; 'socks-port'=0; 'mixed-port'=0; 'redir-port'=0; 'tproxy-port'=0
        'allow-lan'=$false; 'bind-address'='127.0.0.1'; 'log-level'='warning'; ipv6=$false
        'geo-auto-update'=$false; 'geodata-mode'=$false; 'external-controller'=''
        tun=@{enable=$false}; dns=@{enable=$false}
    }
    $Server = $Base.Clone()
    $Server.mode = 'direct'
    $Server.listeners = @(@{name='harness';type='vmess';listen='127.0.0.1';port=$IngressPort;users=@(@{username='harness';uuid=$Uuid;alterId=0})})
    $Front = $Base.Clone()
    $Front['mixed-port'] = $FrontPort; $Front.mode = 'rule'
    $Front.proxies = @(@{name='harness';type='vmess';server='127.0.0.1';port=$IngressPort;udp=$false;uuid=$Uuid;alterId=0;cipher='aes-128-gcm'})
    $Front.rules = @('MATCH,harness')
    $PrismPath = Join-Path $Directory 'prism.json'
    $ServerPath = Join-Path $Directory 'mihomo-server.json'
    $FrontPath = Join-Path $Directory 'mihomo-front.json'
    Write-HarnessJson $PrismPath $Prism
    Write-HarnessJson $ServerPath $Server
    Write-HarnessJson $FrontPath $Front
    $Contract = [ordered]@{protocol='vmess';carrier='tcp';tls=$false;alterId=0;cipher='aes-128-gcm';mux='none';udp=$false;authentication='matching-uuid';role='inbound';workers=$WorkerCount}
    $Fingerprint = Get-HarnessSha256Text ($Contract | ConvertTo-Json -Compress)
    return [pscustomobject]@{
        prism=$PrismPath; mihomo=$ServerPath; front=$FrontPath; contract=$Contract; fingerprint=$Fingerprint
        prismSha256=(Get-FileHash -LiteralPath $PrismPath -Algorithm SHA256).Hash
        mihomoSha256=(Get-FileHash -LiteralPath $ServerPath -Algorithm SHA256).Hash
        frontSha256=(Get-FileHash -LiteralPath $FrontPath -Algorithm SHA256).Hash
    }
}

function Test-HarnessMihomoReference {
    param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)]$Reference)
    $Path = Join-Path $Repository $Reference.repositoryPath
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Pinned mihomo reference is missing.' }
    $Hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($Hash -ne $Reference.sha256) { throw 'Pinned mihomo reference SHA-256 mismatch.' }
    return $Path
}

function Test-HarnessVmessConfigs {
    param([Parameter(Mandatory)]$Configuration)
    $Prism=Get-Content -Raw -LiteralPath $Configuration.prism | ConvertFrom-Json -AsHashtable
    $Server=Get-Content -Raw -LiteralPath $Configuration.mihomo | ConvertFrom-Json -AsHashtable
    $Front=Get-Content -Raw -LiteralPath $Configuration.front | ConvertFrom-Json -AsHashtable
    $Listener=$Server.listeners[0]; $Proxy=$Front.proxies[0]; $Binding=$Prism.ProtocolBindings[0]
    $Issues=[Collections.Generic.List[string]]::new()
    if ($Prism.Protocols[0].Builtin -ne 'vmess' -or $Listener.type -ne 'vmess' -or $Proxy.type -ne 'vmess') { $Issues.Add('protocol_mismatch') }
    if ($Prism.Accounts[0].Credentials.Vmess -ne $Listener.users[0].uuid -or $Listener.users[0].uuid -ne $Proxy.uuid) { $Issues.Add('authentication_mismatch') }
    if ($Listener.users[0].alterId -ne 0 -or $Proxy.alterId -ne 0 -or $Proxy.cipher -ne 'aes-128-gcm') { $Issues.Add('vmess_security_mismatch') }
    if ($Prism.NativeTls.Enabled -or @($Prism.Carriers).Count -ne 0 -or @($Binding.MuxModes).Count -ne 0 -or $Binding.UdpEnabled -or $Proxy.udp) { $Issues.Add('carrier_mux_udp_mismatch') }
    if ($Prism.Listeners.Tcp[0].Port -ne $Listener.port -or $Listener.port -ne $Proxy.port) { $Issues.Add('ingress_port_mismatch') }
    return [pscustomobject]@{scenario='vmess';configuredEquivalent=($Issues.Count -eq 0);issues=@($Issues);wireStatus='NOT_VERIFIED'}
}

Export-ModuleMember -Function Get-HarnessSha256Text, Write-HarnessJson, New-HarnessVmessConfigs, Test-HarnessMihomoReference, Test-HarnessVmessConfigs
