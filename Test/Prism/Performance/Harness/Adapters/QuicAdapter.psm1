Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'ProtocolAdapters.psm1') -DisableNameChecking

function New-HarnessQuicConfigs {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('hysteria2','tuic')][string]$Scenario,
        [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][ValidateRange(1,65535)][int]$IngressPort,
        [Parameter(Mandatory)][ValidateRange(1,65535)][int]$FrontPort,
        [Parameter(Mandatory)][string]$Uuid,
        [Parameter(Mandatory)][string]$Password,
        $SharedCertificate=$null,
        [bool]$UdpEnabled=$true
    )
    if ($IngressPort -eq $FrontPort) { throw 'Ingress and front ports must differ.' }
    if (-not $UdpEnabled) { throw 'Prism QUIC currently requires UDP datagrams.' }
    if ([string]::IsNullOrWhiteSpace($Password)) { throw 'Invalid test credential.' }
    $ParsedUuid=[guid]::Empty
    if ($Scenario -eq 'tuic' -and -not [guid]::TryParse($Uuid,[ref]$ParsedUuid)) { throw 'Invalid TUIC UUID.' }
    foreach ($Name in @('prism.json','mihomo-server.json','mihomo-front.json','server.pem','server-key.pem')) {
        if (Test-Path -LiteralPath (Join-Path $Directory $Name)) { throw "Output already exists: $Name" }
    }
    if ($SharedCertificate) {
        if ([string]::IsNullOrWhiteSpace($SharedCertificate.serverName) -or
            -not (Test-Path -LiteralPath $SharedCertificate.certificate -PathType Leaf) -or
            -not (Test-Path -LiteralPath $SharedCertificate.privateKey -PathType Leaf)) { throw 'Invalid shared certificate.' }
        $CertificatePath=Join-Path $Directory 'server.pem'; $KeyPath=Join-Path $Directory 'server-key.pem'
        Copy-Item -LiteralPath $SharedCertificate.certificate -Destination $CertificatePath
        Copy-Item -LiteralPath $SharedCertificate.privateKey -Destination $KeyPath
        $Certificate=[pscustomobject]@{certificate=$CertificatePath;privateKey=$KeyPath;serverName=$SharedCertificate.serverName}
    } else { $Certificate=New-HarnessTestCertificate $Directory }
    $Reference='secret/harness/quic'
    $Prism=Get-Content -Raw -LiteralPath (Join-Path $Repository 'Include/Prism/Application/Configuration/PrismConfiguration.json') | ConvertFrom-Json -AsHashtable
    $Prism.Runtime.WorkerCount=1
    $Prism.Listeners.Tcp=@(@{Id='harness-tcp';Address='127.0.0.1';Port=$IngressPort;Timeout=5000;Recognition=@{Mode='Configured';ConfiguredCandidate=-1}})
    $Prism.Listeners.Udp=@()
    $Prism.Listeners.Quic=@(@{Id='harness-quic';Address='127.0.0.1';Port=$IngressPort;Timeout=5000})
    $Prism.NativeTls.Enabled=$true
    $Prism.NativeTls.CertificateFile=$Certificate.certificate; $Prism.NativeTls.PrivateKeyFile=$Certificate.privateKey
    $Quic=@{Alpn='h3';ServerName=$Certificate.serverName;CredentialSecretRef=$Reference;MaxStreams=64;MaxDatagrams=64;HandshakeTimeoutMs=5000;IdleTimeoutMs=30000}
    if ($Scenario -eq 'tuic') { $Quic.Uuid=$Uuid }
    $Prism.Protocols=@(@{Id='harness-socks';Name='socks5';Builtin='socks5';Requires=@()},
        @{Id='harness-quic-protocol';Name=$Scenario;Builtin=$Scenario;Requires=@();Quic=$Quic})
    $Prism.Carriers=@()
    $Prism.ProtocolBindings=@(@{Id='harness-socks-binding';ProtocolId='harness-socks';TcpEnabled=$true;UdpEnabled=$false;MuxModes=@();Priority=0;Recognition=@{}},
        @{Id='harness-quic-binding';ProtocolId='harness-quic-protocol';TcpEnabled=$false;UdpEnabled=$true;MuxModes=@();Priority=0;Recognition=@{}})
    $Prism.AccountGroups=@(); $Prism.Accounts=@(@{Id='harness-account';SecretRef=$Reference;Credential=''})
    $Prism.Secrets=@{}; $Prism.Secrets[$Reference]=$Password
    $Prism.Routes=@(); $Prism.Dns.Servers=@()
    $Prism.Logging.Directory=$Directory.Replace('\','/'); $Prism.Logging.FileName='prism.log'; $Prism.Logging.Level='Warn'; $Prism.Logging.Console=$false
    $Prism.Statistics.Enabled=$false; $Prism.Operations.Enabled=$false; $Prism.HotReload.Enabled=$false
    $Prism.Storage=@{Directory=$Directory.Replace('\','/');HistoryMaxBytes=[uint64]67108864}
    $Base=@{port=0;'socks-port'=0;'mixed-port'=0;'redir-port'=0;'tproxy-port'=0;'allow-lan'=$false;'bind-address'='127.0.0.1';'log-level'='warning';ipv6=$false;'geo-auto-update'=$false;'geodata-mode'=$false;'external-controller'='';tun=@{enable=$false};dns=@{enable=$false}}
    $Server=$Base.Clone(); $Server.mode='direct'
    $Front=$Base.Clone(); $Front['mixed-port']=$FrontPort; $Front.mode='rule'
    $Listener=@{name='harness';type=$Scenario;listen='127.0.0.1';port=$IngressPort;certificate=$Certificate.certificate;'private-key'=$Certificate.privateKey;alpn=@('h3');users=@{}}
    $Proxy=@{name='harness';type=$Scenario;server='127.0.0.1';port=$IngressPort;udp=$true;password=$Password;sni=$Certificate.serverName;'skip-cert-verify'=$true;alpn=@('h3')}
    if ($Scenario -eq 'hysteria2') {
        $Listener.users['harness']=$Password
        $Listener['ignore-client-bandwidth']=$true
    } else {
        $Listener.users[$Uuid]=$Password; $Listener['congestion-controller']='bbr'; $Listener['max-idle-time']=30000
        $Proxy.uuid=$Uuid; $Proxy['congestion-controller']='bbr'; $Proxy['udp-relay-mode']='native'
    }
    $Server.listeners=@($Listener); $Front.proxies=@($Proxy); $Front.rules=@('MATCH,harness')
    $Paths=@{prism=(Join-Path $Directory 'prism.json');mihomo=(Join-Path $Directory 'mihomo-server.json');front=(Join-Path $Directory 'mihomo-front.json')}
    foreach ($Name in @('prism','mihomo','front')) {
        $Object=switch($Name){'prism'{$Prism};'mihomo'{$Server};'front'{$Front}}
        [IO.File]::WriteAllText($Paths[$Name],($Object|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
    }
    $Authentication=if($Scenario -eq 'tuic'){'uuid-password'}else{'password'}
    $Contract=[ordered]@{protocol=$Scenario;carrier='quic';tls=$true;serverName=$Certificate.serverName;alpn=@('h3');authentication=$Authentication;udp=$true;congestion='bbr';role='inbound';prismWorkers=1;referenceWorkers='runtime-default';certificateVerification='disabled-test-only';certificateSha256=(Get-FileHash -LiteralPath $Certificate.certificate -Algorithm SHA256).Hash}
    $Fingerprint=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($Contract|ConvertTo-Json -Compress))))
    return [pscustomobject]@{scenario=$Scenario;prism=$Paths.prism;mihomo=$Paths.mihomo;front=$Paths.front;contract=$Contract;fingerprint=$Fingerprint;hashes=@{prism=(Get-FileHash -LiteralPath $Paths.prism).Hash;mihomo=(Get-FileHash -LiteralPath $Paths.mihomo).Hash;front=(Get-FileHash -LiteralPath $Paths.front).Hash};equivalence='PARTIAL_CONFIGURED_UNVERIFIED';limits='NOT_ALIGNED';serverNamePolicy='NOT_ALIGNED';otherTimeouts='NOT_VERIFIED';certificate=$Certificate.certificate;certificateMaterial=$Certificate}
}

function Test-HarnessQuicConfigs {
    param([Parameter(Mandatory)]$Configuration)
    $Prism=Get-Content -Raw -LiteralPath $Configuration.prism | ConvertFrom-Json -AsHashtable
    $Server=Get-Content -Raw -LiteralPath $Configuration.mihomo | ConvertFrom-Json -AsHashtable
    $Front=Get-Content -Raw -LiteralPath $Configuration.front | ConvertFrom-Json -AsHashtable
    $Protocol=@($Prism.Protocols | Where-Object Builtin -eq $Configuration.scenario)
    $Bindings=@($Prism.ProtocolBindings | Where-Object ProtocolId -eq 'harness-quic-protocol')
    $Issues=[Collections.Generic.List[string]]::new()
    $Ids=@($Prism.Listeners.Tcp|ForEach-Object Id)+@($Prism.Listeners.Udp|ForEach-Object Id)+@($Prism.Listeners.Quic|ForEach-Object Id)+@($Prism.Protocols|ForEach-Object Id)+@($Prism.ProtocolBindings|ForEach-Object Id)+@($Prism.Carriers|ForEach-Object Id)+@($Prism.Accounts|ForEach-Object Id)
    if (@($Ids|Select-Object -Unique).Count -ne $Ids.Count) { $Issues.Add('duplicate_configuration_id') }
    if ($Protocol.Count -ne 1 -or $Bindings.Count -ne 1 -or @($Prism.Listeners.Quic).Count -ne 1 -or @($Server.listeners).Count -ne 1 -or @($Front.proxies).Count -ne 1 -or $Prism.Runtime.WorkerCount -ne 1 -or $Server.mode -ne 'direct' -or $Front.mode -ne 'rule') {
        $Issues.Add('quic_topology_mismatch')
        return [pscustomobject]@{scenario=$Configuration.scenario;selectedFieldsMatch=$false;configuredEquivalent=$false;issues=@($Issues);wireStatus='NOT_VERIFIED'}
    }
    $Quic=$Protocol[0].Quic; $Binding=$Bindings[0]; $Listener=$Server.listeners[0]; $Proxy=$Front.proxies[0]
    $Reference=$Quic.CredentialSecretRef
    if ($Protocol[0].Id -ne $Binding.ProtocolId -or $Listener.name -ne 'harness' -or $Proxy.name -ne 'harness' -or @($Front.rules).Count -ne 1 -or $Front.rules[0] -ne 'MATCH,harness' -or $Front['mixed-port'] -le 0 -or $Front['mixed-port'] -eq $Proxy.port) { $Issues.Add('routing_mismatch') }
    if ($Listener.type -ne $Configuration.scenario -or $Proxy.type -ne $Configuration.scenario) { $Issues.Add('protocol_mismatch') }
    if ($Prism.Listeners.Quic[0].Port -ne $Listener.port -or $Listener.port -ne $Proxy.port -or $Prism.Listeners.Quic[0].Address -ne '127.0.0.1' -or $Listener.listen -ne '127.0.0.1' -or $Proxy.server -ne '127.0.0.1') { $Issues.Add('endpoint_mismatch') }
    if (-not $Prism.NativeTls.Enabled -or $Prism.NativeTls.CertificateFile -ne $Listener.certificate -or $Prism.NativeTls.PrivateKeyFile -ne $Listener['private-key'] -or $Quic.ServerName -ne $Proxy.sni -or $Quic.ServerName -ne $Configuration.contract.serverName -or $Quic.Alpn -ne 'h3' -or -not $Proxy['skip-cert-verify'] -or @($Listener.alpn).Count -ne 1 -or $Listener.alpn[0] -ne 'h3' -or @($Proxy.alpn).Count -ne 1 -or $Proxy.alpn[0] -ne 'h3') { $Issues.Add('tls_mismatch') }
    if (-not (Test-Path -LiteralPath $Listener.certificate -PathType Leaf) -or -not (Test-Path -LiteralPath $Listener['private-key'] -PathType Leaf)) { $Issues.Add('certificate_missing') }
    elseif ((Get-FileHash -LiteralPath $Listener.certificate -Algorithm SHA256).Hash -ne $Configuration.contract.certificateSha256) { $Issues.Add('certificate_changed') }
    if (-not $Binding.UdpEnabled -or $Binding.TcpEnabled -or $Quic.MaxDatagrams -le 0 -or $Quic.MaxStreams -le 0 -or -not $Proxy.udp -or @($Binding.MuxModes).Count -ne 0) { $Issues.Add('udp_mismatch') }
    if (@($Prism.Accounts).Count -ne 1 -or $Prism.Accounts[0].SecretRef -ne $Reference -or -not $Prism.Secrets.ContainsKey($Reference) -or $Prism.Secrets[$Reference] -cne $Proxy.password) { $Issues.Add('authentication_mismatch') }
    if ($Configuration.scenario -eq 'hysteria2') {
        if ($Listener.users.Count -ne 1 -or $Listener.users['harness'] -cne $Proxy.password) { $Issues.Add('authentication_mismatch') }
        if (-not $Listener['ignore-client-bandwidth'] -or $Listener.ContainsKey('up') -or $Listener.ContainsKey('down') -or $Proxy.ContainsKey('up') -or $Proxy.ContainsKey('down')) { $Issues.Add('congestion_mismatch') }
    } else {
        if ($Quic.Uuid -cne $Proxy.uuid -or $Listener.users.Count -ne 1 -or $Listener.users[$Proxy.uuid] -cne $Proxy.password) { $Issues.Add('authentication_mismatch') }
        if ($Listener['congestion-controller'] -ne 'bbr' -or $Proxy['congestion-controller'] -ne 'bbr') { $Issues.Add('congestion_mismatch') }
        if ($Listener['max-idle-time'] -ne $Quic.IdleTimeoutMs) { $Issues.Add('quic_idle_timeout_mismatch') }
        if ($Proxy['udp-relay-mode'] -ne 'native') { $Issues.Add('udp_mismatch') }
    }
    return [pscustomobject]@{scenario=$Configuration.scenario;selectedFieldsMatch=($Issues.Count -eq 0);configuredEquivalent=$false;issues=@($Issues);limits='NOT_ALIGNED';serverNamePolicy='NOT_ALIGNED';otherTimeouts='NOT_VERIFIED';wireStatus='NOT_VERIFIED'}
}

Export-ModuleMember -Function New-HarnessQuicConfigs, Test-HarnessQuicConfigs
