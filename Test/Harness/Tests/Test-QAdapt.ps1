# 检查 QUIC 配置及负向用例；输出明确保留 wire 未验证状态。
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RuntimeDirectory, [Parameter(Mandatory)][string]$OutputPath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:PRISM_GUARD_ACTIVE -ne '1') { throw 'Run adapter checks under the Prism guard.' }
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Adapters/VmessAd.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot '../Adapters/QuicAd.psm1') -Force -DisableNameChecking
$Repository=Get-PrismRepositoryRoot
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json') | ConvertFrom-Json
$Mihomo=Test-HarnessMihomoReference $Repository $Matrix.reference
$Uuid=[guid]::NewGuid().ToString()
$Password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
$Results=[Collections.Generic.List[object]]::new()
foreach ($Scenario in @('hysteria2','tuic')) {
    $Directory=Join-Path $RuntimeDirectory $Scenario
    [void](New-Item -ItemType Directory -Path $Directory)
    $Config=New-HarnessQuicConfigs -Scenario $Scenario -Repository $Repository -Directory $Directory -IngressPort 20001 -FrontPort 20002 -Uuid $Uuid -Password $Password
    $Features=Test-HarnessQuicConfigs $Config
    $SharedDirectory=Join-Path $RuntimeDirectory "$Scenario-shared"
    [void](New-Item -ItemType Directory -Path $SharedDirectory)
    $Shared=New-HarnessQuicConfigs -Scenario $Scenario -Repository $Repository -Directory $SharedDirectory -IngressPort 20001 -FrontPort 20002 -Uuid $Uuid -Password $Password -SharedCertificate $Config.certificateMaterial
    $SharedCertificateMatched=($Shared.fingerprint -eq $Config.fingerprint -and (Test-HarnessQuicConfigs $Shared).selectedFieldsMatch)
    $Checks=[Collections.Generic.List[object]]::new()
    foreach ($Role in @('mihomo','front')) {
        $Info=[Diagnostics.ProcessStartInfo]::new(); $Info.FileName=$Mihomo; $Info.WorkingDirectory=$Directory
        $Info.UseShellExecute=$false; $Info.CreateNoWindow=$true; $Info.RedirectStandardOutput=$true; $Info.RedirectStandardError=$true
        foreach ($Argument in @('-t','-d',$Directory,'-f',[string]$Config.$Role)) { [void]$Info.ArgumentList.Add($Argument) }
        $Process=[Diagnostics.Process]::new(); $Process.StartInfo=$Info
        if (-not $Process.Start()) { throw 'Unable to start mihomo configuration validation.' }
        $Out=$Process.StandardOutput.ReadToEndAsync(); $Err=$Process.StandardError.ReadToEndAsync()
        try {
            if (-not $Process.WaitForExit(15000)) { throw "Config validation timed out for $Scenario/$Role." }
            $Text=($Out.GetAwaiter().GetResult()+$Err.GetAwaiter().GetResult()).Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Uuid,'<credential>').Replace($Password,'<credential>')
            $Checks.Add([pscustomobject]@{role=$Role;pid=$Process.Id;exitCode=$Process.ExitCode;output=$Text})
        } finally { if (-not $Process.HasExited) { $Process.Kill(); [void]$Process.WaitForExit(5000) }; $Process.Dispose() }
    }
    $Negative=[ordered]@{}
    $Cases=@('authentication','udp','alpn','congestion','secret-reference','endpoint','tls-verification','route')
    if ($Scenario -eq 'tuic') { $Cases+=@('uuid','udp-relay-mode','quic-idle-timeout') }
    foreach ($Case in $Cases) {
        $Path=switch($Case){'congestion'{$Config.mihomo};'quic-idle-timeout'{$Config.mihomo};'secret-reference'{$Config.prism};default{$Config.front}}
        $Original=[IO.File]::ReadAllText($Path)
        try {
            $Changed=$Original | ConvertFrom-Json -AsHashtable
            switch ($Case) {
                'authentication' { $Changed.proxies[0].password='incorrect' }
                'udp' { $Changed.proxies[0].udp=$false }
                'alpn' { $Changed.proxies[0].alpn=@('http/1.1') }
                'congestion' { if($Scenario -eq 'tuic'){$Changed.listeners[0]['congestion-controller']='cubic'}else{$Changed.listeners[0]['ignore-client-bandwidth']=$false} }
                'secret-reference' { $Changed.Protocols[1].Quic.CredentialSecretRef='secret/other' }
                'endpoint' { $Changed.proxies[0].port=20003 }
                'tls-verification' { $Changed.proxies[0]['skip-cert-verify']=$false }
                'route' { $Changed.rules=@('MATCH,DIRECT') }
                'uuid' { $Changed.proxies[0].uuid=[guid]::NewGuid().ToString() }
                'udp-relay-mode' { $Changed.proxies[0]['udp-relay-mode']='quic' }
                'quic-idle-timeout' { $Changed.listeners[0]['max-idle-time']=15000 }
            }
            [IO.File]::WriteAllText($Path,($Changed|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
            $Negative[$Case]=-not (Test-HarnessQuicConfigs $Config).selectedFieldsMatch
        } finally { [IO.File]::WriteAllText($Path,$Original,[Text.UTF8Encoding]::new($false)) }
    }
    $DisabledRejected=$false
    try { New-HarnessQuicConfigs -Scenario $Scenario -Repository $Repository -Directory $Directory -IngressPort 20001 -FrontPort 20002 -Uuid $Uuid -Password $Password -UdpEnabled:$false | Out-Null }
    catch { $DisabledRejected=$_.Exception.Message -eq 'Prism QUIC currently requires UDP datagrams.' }
    $Results.Add([pscustomobject]@{scenario=$Scenario;contract=$Config.contract;fingerprint=$Config.fingerprint;configHashes=$Config.hashes;features=$Features;sharedCertificateMatched=$SharedCertificateMatched;negativeRejected=$Negative;udpDisabledRejected=$DisabledRejected;parserChecks=@($Checks)})
}
$Success=@($Results | Where-Object { -not $_.features.selectedFieldsMatch -or $_.features.configuredEquivalent -or -not $_.sharedCertificateMatched -or -not $_.udpDisabledRejected -or @($_.negativeRejected.Values | Where-Object { -not $_ }).Count -gt 0 -or @($_.parserChecks | Where-Object exitCode -ne 0).Count -gt 0 }).Count -eq 0
@{schema='PrismQuicAdapterPreflight/1';status=if($Success){'PASS'}else{'FAIL'};referenceSha256=$Matrix.reference.sha256;results=@($Results);wireStatus='NOT_VERIFIED'} |
    ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding utf8NoBOM
if (-not $Success) { exit 1 }
