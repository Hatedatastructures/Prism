Set-StrictMode -Version Latest

function New-HarnessTestCertificate {
    param([Parameter(Mandatory)][string]$Directory)
    $CertificatePath=Join-Path $Directory 'server.pem'
    $KeyPath=Join-Path $Directory 'server-key.pem'
    if ((Test-Path -LiteralPath $CertificatePath) -or (Test-Path -LiteralPath $KeyPath)) { throw 'Certificate output already exists.' }
    $Key=[Security.Cryptography.RSA]::Create(2048)
    try {
        $Request=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=example.org',$Key,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $Names=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new(); $Names.AddDnsName('example.org')
        $Request.CertificateExtensions.Add($Names.Build())
        $Certificate=$Request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5),[DateTimeOffset]::UtcNow.AddDays(1))
        try {
            [IO.File]::WriteAllText($CertificatePath,$Certificate.ExportCertificatePem(),[Text.UTF8Encoding]::new($false))
            [IO.File]::WriteAllText($KeyPath,$Key.ExportPkcs8PrivateKeyPem(),[Text.UTF8Encoding]::new($false))
        } finally { $Certificate.Dispose() }
    } finally { $Key.Dispose() }
    return [pscustomobject]@{certificate=$CertificatePath;privateKey=$KeyPath;serverName='example.org'}
}

function New-HarnessProtocolConfigs {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('trojan','xhttp','ss2022-udp','xudp','trusttunnel')][string]$Scenario,
        [Parameter(Mandatory)][string]$Repository,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][ValidateRange(1,65535)][int]$IngressPort,
        [Parameter(Mandatory)][ValidateRange(1,65535)][int]$FrontPort,
        [Parameter(Mandatory)][string]$Uuid,
        [Parameter(Mandatory)][string]$Password,
        [Parameter(Mandatory)][string]$Psk,
        $SharedCertificate = $null,
        [ValidateSet(1,8)][int]$WorkerCount = 1,
        [switch]$Diagnostic,
        [ValidateSet('normal','old-username','old-username-aligned','fallback-only','aligned-fallback')][string]$TrustVariant='normal'
    )
    if ($IngressPort -eq $FrontPort) { throw 'Ingress and front ports must differ.' }
    if ($WorkerCount -ne 1 -and $Scenario -notin @('trojan','ss2022-udp','xudp')) { throw 'Multiple workers are unsupported for this adapter scenario.' }
    if($TrustVariant -ne 'normal' -and (-not $Diagnostic -or $Scenario -ne 'trusttunnel')) { throw 'Trust credential variants are diagnostic-only.' }
    if (-not [guid]::TryParse($Uuid,[ref][guid]::Empty)) { throw 'Invalid UUID.' }
    try { $PskBytes=[Convert]::FromBase64String($Psk) } catch { throw 'Invalid SS2022 base64 key.' }
    if ($PskBytes.Length -ne 16 -or [string]::IsNullOrWhiteSpace($Password)) { throw 'Invalid test credentials.' }
    $Prism=Get-Content -Raw -LiteralPath (Join-Path $Repository 'Include/Prism/Engine/Application/Configuration/Prism.json') | ConvertFrom-Json -AsHashtable
    $Prism.Runtime.WorkerCount=$WorkerCount
    $Prism.Listeners.Tcp=@(@{Id='harness';Address='127.0.0.1';Port=$IngressPort;Timeout=5000;Recognition=@{Mode='Configured';ConfiguredCandidate=-1}})
    $Prism.Listeners.Udp=@(); $Prism.Listeners.Quic=@(); $Prism.NativeTls.Enabled=$false
    $Prism.Carriers=@(); $Prism.AccountGroups=@(); $Prism.Routes=@(); $Prism.Dns.Servers=@()
    $Prism.Logging.Directory=$Directory.Replace('\','/'); $Prism.Logging.FileName='prism.log'; $Prism.Logging.Level='Warn'; $Prism.Logging.Console=$false
    if($Diagnostic){$Prism.Logging.Level='Info'}
    $Prism.Statistics.Enabled=$false; $Prism.Operations.Enabled=$false; $Prism.HotReload.Enabled=$false
    $Prism.Storage=@{Directory=$Directory.Replace('\','/');HistoryMaxBytes=[uint64]67108864}
    $Policy=@{}; foreach($Name in @('Connections','Streams','TrafficBytes','UploadBytesPerSecond','DownloadBytesPerSecond','AdmissionsPerSecond')) { $Policy[$Name]=@{Mode='Unlimited';Value=0} }
    $Base=@{port=0;'socks-port'=0;'mixed-port'=0;'redir-port'=0;'tproxy-port'=0;'allow-lan'=$false;'bind-address'='127.0.0.1';'log-level'='warning';ipv6=$false;'geo-auto-update'=$false;'geodata-mode'=$false;'external-controller'='';tun=@{enable=$false};dns=@{enable=$false}}
    $Server=$Base.Clone(); $Server.mode='direct'
    $Front=$Base.Clone(); $Front['mixed-port']=$FrontPort; $Front.mode='rule'
    $Listener=@{name='harness';listen='127.0.0.1';port=$IngressPort}
    $Proxy=@{name='harness';server='127.0.0.1';port=$IngressPort;udp=$false}
    $Binding=@{Id='harness-binding';ProtocolId='harness-protocol';TcpEnabled=$true;UdpEnabled=$false;MuxModes=@();Priority=7;Recognition=@{}}
    $Account=@{Id='harness-account';Credential=$Password;Credentials=@{};Policy=$Policy}
    $Certificate=$null
    if ($SharedCertificate -and $Scenario -in @('trojan','xhttp','trusttunnel')) {
        $CertificatePath=Join-Path $Directory 'server.pem'
        $KeyPath=Join-Path $Directory 'server-key.pem'
        Copy-Item -LiteralPath $SharedCertificate.certificate -Destination $CertificatePath
        Copy-Item -LiteralPath $SharedCertificate.privateKey -Destination $KeyPath
        $Certificate=[pscustomobject]@{certificate=$CertificatePath;privateKey=$KeyPath;serverName=$SharedCertificate.serverName}
    }
    switch ($Scenario) {
        'trusttunnel' {
            if (-not $Certificate) { $Certificate=New-HarnessTestCertificate $Directory }
            $User=if($TrustVariant -in @('old-username','old-username-aligned')){'harness'}else{'harness-user'}
            $Protocol='trusttunnel'; $Account.Id=$User; $Account.Credential="${User}:$Password"; $Account.Credentials=@{TrustTunnel=$Account.Credential}
            if($TrustVariant -eq 'old-username'){$Account.Id='harness-account'}
            if($TrustVariant -eq 'old-username-aligned'){$Prism.Listeners.Tcp[0].Id='harness-tcp'}
            if($TrustVariant -eq 'fallback-only'){$Account.Id='harness-account';$Account.Credentials=@{}}
            if($TrustVariant -eq 'aligned-fallback'){$Account.Credentials=@{}}
            $Prism.NativeTls.Enabled=$true; $Prism.NativeTls.CertificateFile=$Certificate.certificate; $Prism.NativeTls.PrivateKeyFile=$Certificate.privateKey
            $Listener.type='trusttunnel'; $Listener.users=@(@{username=$User;password=$Password}); $Listener.certificate=$Certificate.certificate; $Listener['private-key']=$Certificate.privateKey; $Listener.network=@('tcp')
            $Proxy.type='trusttunnel'; $Proxy.username=$User; $Proxy.password=$Password; $Proxy.sni='example.org'; $Proxy['skip-cert-verify']=$true; $Proxy.alpn=@('h2'); $Proxy['max-connections']=1; $Proxy['max-streams']=1
            $Contract=[ordered]@{protocol='trusttunnel';carrier='tls-h2';tls=$true;serverName='example.org';alpn=@('h2');authentication='basic';mux='h2';udp=$false;maxConnections=1;maxStreams=1}
        }
        'trojan' {
            if (-not $Certificate) { $Certificate=New-HarnessTestCertificate $Directory }
            $Protocol='trojan'; $Account.Credentials=@{Trojan=$Password}
            $Prism.NativeTls.Enabled=$true; $Prism.NativeTls.CertificateFile=$Certificate.certificate; $Prism.NativeTls.PrivateKeyFile=$Certificate.privateKey
            $Prism.Carriers=@(@{Id='harness-tls';Name='native';Builtin='native';Requires=@();Match=@{ServerNames=@('example.org');Alpn=@();Priority=7;Fallback=$false};Options=@{Type='NativeTls';CertificateFile=$Certificate.certificate;PrivateKeyFile=$Certificate.privateKey}})
            $Binding.CarrierId='harness-tls'
            $Listener.type='trojan'; $Listener.users=@(@{username='harness';password=$Password}); $Listener.certificate=$Certificate.certificate; $Listener['private-key']=$Certificate.privateKey
            $Proxy.type='trojan'; $Proxy.password=$Password; $Proxy.tls=$true; $Proxy.sni='example.org'; $Proxy['skip-cert-verify']=$true
            $Contract=[ordered]@{protocol='trojan';carrier='tls';tls=$true;serverName='example.org';alpn=@();authentication='password';mux='none';udp=$false}
        }
        'xhttp' {
            if (-not $Certificate) { $Certificate=New-HarnessTestCertificate $Directory }
            $Protocol='vless'; $Account.Credentials=@{Vless=$Uuid}
            $Prism.NativeTls.Enabled=$true; $Prism.NativeTls.CertificateFile=$Certificate.certificate; $Prism.NativeTls.PrivateKeyFile=$Certificate.privateKey
            $Prism.Carriers=@(@{Id='harness-xhttp';Name='xhttp';Builtin='xhttp';Requires=@();Match=@{ServerNames=@('example.org');Alpn=@('h2');Priority=7;Fallback=$false};Options=@{Type='Xhttp';Path='/xhttp';Host='';Mode='StreamOne'}})
            $Binding.CarrierId='harness-xhttp'
            $Listener.type='vless'; $Listener.users=@(@{username='harness';uuid=$Uuid}); $Listener.decryption='none'
            $Listener['xhttp-config']=@{path='/xhttp';mode='stream-one';'x-padding-bytes'='1';'x-padding-method'='repeat-x'}
            $Listener.certificate=$Certificate.certificate; $Listener['private-key']=$Certificate.privateKey
            $Proxy.type='vless'; $Proxy.uuid=$Uuid; $Proxy.tls=$true; $Proxy.servername='example.org'; $Proxy['skip-cert-verify']=$true; $Proxy.alpn=@('h2'); $Proxy.network='xhttp'
            $Proxy['xhttp-opts']=@{path='/xhttp';host='example.org';mode='stream-one';'x-padding-bytes'='1';'x-padding-method'='repeat-x'}
            $Contract=[ordered]@{protocol='vless';carrier='xhttp';tls=$true;serverName='example.org';alpn=@('h2');authentication='uuid';mux='none';udp=$false;path='/xhttp';mode='stream-one'}
        }
        'ss2022-udp' {
            $Protocol='ss2022'; $Account.Credential=$Psk; $Account.Credentials=@{Shadowsocks2022=$Psk}
            $Binding.UdpEnabled=$true
            $Prism.Listeners.Udp=@(@{Id='harness-udp';Address='127.0.0.1';Port=$IngressPort;Timeout=5000})
            $Listener.type='shadowsocks'; $Listener.cipher='2022-blake3-aes-128-gcm'; $Listener.password=$Psk; $Listener.udp=$true
            $Proxy.type='ss'; $Proxy.cipher='2022-blake3-aes-128-gcm'; $Proxy.password=$Psk; $Proxy.udp=$true
            $Contract=[ordered]@{protocol='ss2022';carrier='udp';tls=$false;cipher='2022-blake3-aes-128-gcm';authentication='16-byte-psk';mux='none';udp=$true}
        }
        'xudp' {
            $Protocol='vless'; $Account.Credentials=@{Vless=$Uuid}; $Binding.UdpEnabled=$true
            $Listener.type='vless'; $Listener.users=@(@{username='harness';uuid=$Uuid}); $Listener.decryption='none'; $Listener['allow-insecure']=$true
            $Proxy.type='vless'; $Proxy.uuid=$Uuid; $Proxy.network='tcp'; $Proxy.encryption='none'; $Proxy.udp=$true; $Proxy['packet-encoding']='xudp'
            $Contract=[ordered]@{protocol='vless';carrier='tcp';tls=$false;authentication='uuid';mux='xudp';udp=$true}
        }
    }
    $Prism.Protocols=@(@{Id='harness-protocol';Name=$Protocol;Builtin=$Protocol;Requires=@()})
    $Prism.ProtocolBindings=@($Binding); $Prism.Accounts=@($Account)
    $Server.listeners=@($Listener); $Front.proxies=@($Proxy); $Front.rules=@('MATCH,harness')
    $Paths=@{prism=(Join-Path $Directory 'prism.json');mihomo=(Join-Path $Directory 'mihomo-server.json');front=(Join-Path $Directory 'mihomo-front.json')}
    foreach ($Name in @('prism','mihomo','front')) {
        if (Test-Path -LiteralPath $Paths[$Name]) { throw "Config already exists: $Name" }
        $Object=switch($Name){'prism'{$Prism};'mihomo'{$Server};'front'{$Front}}
        [IO.File]::WriteAllText($Paths[$Name],($Object|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
    }
    if ($Certificate) { $Contract['certificateSha256']=(Get-FileHash -LiteralPath $Certificate.certificate -Algorithm SHA256).Hash }
    $Fingerprint=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($Contract|ConvertTo-Json -Compress))))
    return [pscustomobject]@{
        scenario=$Scenario;prism=$Paths.prism;mihomo=$Paths.mihomo;front=$Paths.front;contract=$Contract;fingerprint=$Fingerprint;trustVariant=$TrustVariant
        hashes=@{prism=(Get-FileHash -LiteralPath $Paths.prism).Hash;mihomo=(Get-FileHash -LiteralPath $Paths.mihomo).Hash;front=(Get-FileHash -LiteralPath $Paths.front).Hash}
        equivalence='CONFIGURED_UNVERIFIED';certificate=if($Certificate){$Certificate.certificate}else{$null}
    }
}

function Test-HarnessProtocolConfigs {
    param([Parameter(Mandatory)]$Configuration)
    $Prism=Get-Content -Raw -LiteralPath $Configuration.prism | ConvertFrom-Json -AsHashtable
    $Server=Get-Content -Raw -LiteralPath $Configuration.mihomo | ConvertFrom-Json -AsHashtable
    $Front=Get-Content -Raw -LiteralPath $Configuration.front | ConvertFrom-Json -AsHashtable
    $Listener=$Server.listeners[0]; $Proxy=$Front.proxies[0]; $Binding=$Prism.ProtocolBindings[0]; $Account=$Prism.Accounts[0]
    $Issues=[Collections.Generic.List[string]]::new()
    $Ids=@($Prism.Listeners.Tcp|ForEach-Object Id)+@($Prism.Listeners.Udp|ForEach-Object Id)+@($Prism.Protocols|ForEach-Object Id)+@($Prism.ProtocolBindings|ForEach-Object Id)+@($Prism.Carriers|ForEach-Object Id)+@($Prism.Accounts|ForEach-Object Id)
    if (@($Ids|Select-Object -Unique).Count -ne $Ids.Count) { $Issues.Add('duplicate_configuration_id') }
    if ($Prism.Listeners.Tcp[0].Port -ne $Listener.port -or $Listener.port -ne $Proxy.port) { $Issues.Add('ingress_port_mismatch') }
    if (@($Binding.MuxModes).Count -ne 0) { $Issues.Add('unexpected_protocol_mux') }
    switch ($Configuration.scenario) {
        'trusttunnel' {
            if ($Prism.Protocols[0].Builtin -ne 'trusttunnel' -or $Listener.type -ne 'trusttunnel' -or $Proxy.type -ne 'trusttunnel') { $Issues.Add('protocol_mismatch') }
            if (-not $Prism.NativeTls.Enabled -or @($Prism.Carriers).Count -ne 0 -or $Proxy.sni -ne 'example.org' -or @($Proxy.alpn).Count -ne 1 -or @($Proxy.alpn)[0] -ne 'h2' -or $Proxy.'max-connections' -ne 1 -or $Proxy.'max-streams' -ne 1) { $Issues.Add('tls_sni_alpn_or_stream_mismatch') }
            if ($Binding.UdpEnabled -or $Proxy.udp -or ($Proxy.ContainsKey('quic') -and $Proxy.quic) -or @($Listener.network).Count -ne 1 -or @($Listener.network)[0] -ne 'tcp') { $Issues.Add('trusttunnel_network_mismatch') }
            $MaterialMatches=if($Configuration.trustVariant -in @('fallback-only','aligned-fallback')){$Account.Credentials.Count -eq 0 -and ($Configuration.trustVariant -eq 'fallback-only' -or $Account.Id -eq $Listener.users[0].username)}else{$Account.Credentials.ContainsKey('TrustTunnel') -and $Account.Credentials.TrustTunnel -eq $Account.Credential -and ($Configuration.trustVariant -eq 'old-username' -or $Account.Id -eq $Listener.users[0].username)}
            if (-not $MaterialMatches -or $Account.Credential -ne ($Listener.users[0].username + ':' + $Listener.users[0].password) -or $Listener.users[0].username -ne $Proxy.username -or $Listener.users[0].password -ne $Proxy.password) { $Issues.Add('authentication_mismatch') }
            if ($Prism.NativeTls.CertificateFile -ne $Listener.certificate -or $Prism.NativeTls.PrivateKeyFile -ne $Listener.'private-key') { $Issues.Add('certificate_mismatch') }
        }
        'trojan' {
            if ($Prism.Protocols[0].Builtin -ne 'trojan' -or $Listener.type -ne 'trojan' -or $Proxy.type -ne 'trojan') { $Issues.Add('protocol_mismatch') }
            if (-not $Prism.NativeTls.Enabled -or -not $Proxy.tls -or $Proxy.sni -ne 'example.org') { $Issues.Add('tls_sni_mismatch') }
            if ($Account.Credentials.Trojan -ne $Listener.users[0].password -or $Listener.users[0].password -ne $Proxy.password) { $Issues.Add('authentication_mismatch') }
            if ($Prism.NativeTls.CertificateFile -ne $Listener.certificate -or $Prism.NativeTls.PrivateKeyFile -ne $Listener.'private-key') { $Issues.Add('certificate_mismatch') }
        }
        'xhttp' {
            if ($Prism.Protocols[0].Builtin -ne 'vless' -or $Listener.type -ne 'vless' -or $Proxy.type -ne 'vless') { $Issues.Add('protocol_mismatch') }
            if (-not $Prism.NativeTls.Enabled -or -not $Proxy.tls -or $Proxy.servername -ne 'example.org' -or @($Proxy.alpn) -notcontains 'h2' -or @($Prism.Carriers[0].Match.Alpn) -notcontains 'h2') { $Issues.Add('tls_sni_alpn_mismatch') }
            if ($Account.Credentials.Vless -ne $Listener.users[0].uuid -or $Listener.users[0].uuid -ne $Proxy.uuid) { $Issues.Add('authentication_mismatch') }
            if ($Prism.Carriers[0].Options.Path -ne $Proxy.'xhttp-opts'.path -or $Listener.'xhttp-config'.path -ne $Proxy.'xhttp-opts'.path -or $Proxy.'xhttp-opts'.mode -ne 'stream-one') { $Issues.Add('xhttp_path_mode_mismatch') }
            if ($Prism.NativeTls.CertificateFile -ne $Listener.certificate -or $Prism.NativeTls.PrivateKeyFile -ne $Listener.'private-key') { $Issues.Add('certificate_mismatch') }
        }
        'ss2022-udp' {
            if ($Prism.Protocols[0].Builtin -ne 'ss2022' -or $Listener.type -ne 'shadowsocks' -or $Proxy.type -ne 'ss') { $Issues.Add('protocol_mismatch') }
            if (-not $Binding.UdpEnabled -or -not $Listener.udp -or -not $Proxy.udp -or $Prism.Listeners.Udp[0].Port -ne $Listener.port) { $Issues.Add('udp_mismatch') }
            if ($Account.Credentials.Shadowsocks2022 -ne $Listener.password -or $Listener.password -ne $Proxy.password -or $Listener.cipher -ne '2022-blake3-aes-128-gcm' -or $Proxy.cipher -ne $Listener.cipher) { $Issues.Add('cipher_authentication_mismatch') }
        }
        'xudp' {
            if ($Prism.Protocols[0].Builtin -ne 'vless' -or $Listener.type -ne 'vless' -or $Proxy.type -ne 'vless') { $Issues.Add('protocol_mismatch') }
            if (-not $Binding.UdpEnabled -or -not $Proxy.udp -or $Proxy.'packet-encoding' -ne 'xudp' -or $Proxy.network -ne 'tcp') { $Issues.Add('xudp_mismatch') }
            if ($Account.Credentials.Vless -ne $Listener.users[0].uuid -or $Listener.users[0].uuid -ne $Proxy.uuid) { $Issues.Add('authentication_mismatch') }
        }
    }
    return [pscustomobject]@{scenario=$Configuration.scenario;configuredEquivalent=($Issues.Count -eq 0);issues=@($Issues);wireStatus='NOT_VERIFIED'}
}

Export-ModuleMember -Function New-HarnessTestCertificate, New-HarnessProtocolConfigs, Test-HarnessProtocolConfigs
