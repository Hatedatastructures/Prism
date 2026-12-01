[CmdletBinding()]
param([Parameter(Mandatory)][string]$RuntimeDirectory, [Parameter(Mandatory)][string]$OutputPath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:PRISM_GUARD_ACTIVE -ne '1') { throw 'Run adapter checks under the Prism guard.' }
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Repository=(Get-PrismRepositoryRoot)
$RuntimeDirectory=[IO.Path]::GetFullPath($RuntimeDirectory)
$OutputPath=[IO.Path]::GetFullPath($OutputPath)
if (-not (Test-Path -LiteralPath $RuntimeDirectory -PathType Container) -or (Test-Path -LiteralPath $OutputPath)) { throw 'Runtime must exist and output must not exist.' }
Import-Module (Join-Path $PSScriptRoot '../Adapters/ProtocolAdapters.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Adapters/VmessAdapter.psm1') -Force
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json')|ConvertFrom-Json
$Mihomo=Test-HarnessMihomoReference $Repository $Matrix.reference
$Uuid=[guid]::NewGuid().ToString()
$Password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
$Psk=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
$Results=[Collections.Generic.List[object]]::new()
foreach ($Scenario in @('vmess','trojan','xhttp','ss2022-udp','xudp','trusttunnel')) {
    $Directory=Join-Path $RuntimeDirectory $Scenario
    [void](New-Item -ItemType Directory -Path $Directory)
    $Config=if($Scenario -eq 'vmess'){
        $Vmess=New-HarnessVmessConfigs $Repository $Directory 20001 20002 $Uuid
        [pscustomobject]@{scenario='vmess';prism=$Vmess.prism;mihomo=$Vmess.mihomo;front=$Vmess.front;contract=$Vmess.contract;fingerprint=$Vmess.fingerprint;hashes=@{prism=$Vmess.prismSha256;mihomo=$Vmess.mihomoSha256;front=$Vmess.frontSha256}}
    }else{New-HarnessProtocolConfigs -Scenario $Scenario -Repository $Repository -Directory $Directory -IngressPort 20001 -FrontPort 20002 -Uuid $Uuid -Password $Password -Psk $Psk}
    $Features=if($Scenario -eq 'vmess'){Test-HarnessVmessConfigs $Config}else{Test-HarnessProtocolConfigs $Config}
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
            $Text=($Out.GetAwaiter().GetResult()+$Err.GetAwaiter().GetResult()).Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Uuid,'<credential>').Replace($Password,'<credential>').Replace($Psk,'<credential>')
            $Checks.Add([pscustomobject]@{role=$Role;pid=$Process.Id;exitCode=$Process.ExitCode;output=$Text})
        } finally { if (-not $Process.HasExited) { $Process.Kill(); [void]$Process.WaitForExit(5000) } }
    }
    $MutatedPath=if($Scenario -eq 'ss2022-udp'){$Config.mihomo}else{$Config.front}
    $Original=[IO.File]::ReadAllText($MutatedPath)
    try {
        $Changed=$Original|ConvertFrom-Json -AsHashtable
        switch($Scenario){
            'vmess' { $Changed.proxies[0].uuid=[guid]::NewGuid().ToString() }
            'trojan' { $Changed.proxies[0].password='wrong-test-password' }
            'xhttp' { $Changed.proxies[0].alpn=@('http/1.1') }
            'ss2022-udp' { $Changed.listeners[0].udp=$false }
            'xudp' { $Changed.proxies[0]['packet-encoding']='none' }
            'trusttunnel' { $Changed.proxies[0].password='wrong-test-password' }
        }
        [IO.File]::WriteAllText($MutatedPath,($Changed|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
        $Negative=if($Scenario -eq 'vmess'){Test-HarnessVmessConfigs $Config}else{Test-HarnessProtocolConfigs $Config}
    } finally { [IO.File]::WriteAllText($MutatedPath,$Original,[Text.UTF8Encoding]::new($false)) }
    $PrismCredentialRejected=$true
    $PrismIdentityRejected=$true
    $TrustAlpnRejected=$true
    if($Scenario -eq 'trusttunnel') {
        $OriginalPrism=[IO.File]::ReadAllText($Config.prism)
        try {
            $ChangedPrism=$OriginalPrism|ConvertFrom-Json -AsHashtable
            $ChangedPrism.Accounts[0].Credentials.TrustTunnel='wrong-user:wrong-password'
            [IO.File]::WriteAllText($Config.prism,($ChangedPrism|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
            $PrismCredentialRejected=-not (Test-HarnessProtocolConfigs $Config).configuredEquivalent
            $ChangedPrism=$OriginalPrism|ConvertFrom-Json -AsHashtable
            $ChangedPrism.Accounts[0].Id='other-account'
            [IO.File]::WriteAllText($Config.prism,($ChangedPrism|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
            $PrismIdentityRejected=-not (Test-HarnessProtocolConfigs $Config).configuredEquivalent
        } finally { [IO.File]::WriteAllText($Config.prism,$OriginalPrism,[Text.UTF8Encoding]::new($false)) }
        $OriginalFront=[IO.File]::ReadAllText($Config.front)
        try {
            $ChangedFront=$OriginalFront|ConvertFrom-Json -AsHashtable
            $ChangedFront.proxies[0].alpn=@('h2','http/1.1')
            [IO.File]::WriteAllText($Config.front,($ChangedFront|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
            $TrustAlpnRejected=-not (Test-HarnessProtocolConfigs $Config).configuredEquivalent
        } finally { [IO.File]::WriteAllText($Config.front,$OriginalFront,[Text.UTF8Encoding]::new($false)) }
    }
    $Results.Add([pscustomobject]@{scenario=$Scenario;contract=$Config.contract;fingerprint=$Config.fingerprint;configHashes=$Config.hashes;features=$Features;negativeRejected=(-not $Negative.configuredEquivalent);prismCredentialNegativeRejected=$PrismCredentialRejected;prismIdentityNegativeRejected=$PrismIdentityRejected;trustAlpnNegativeRejected=$TrustAlpnRejected;negativeIssues=$Negative.issues;parserChecks=@($Checks)})
}
$Success=@($Results|Where-Object { -not $_.features.configuredEquivalent -or -not $_.negativeRejected -or -not $_.prismCredentialNegativeRejected -or -not $_.prismIdentityNegativeRejected -or -not $_.trustAlpnNegativeRejected -or @($_.parserChecks|Where-Object exitCode -ne 0).Count -ne 0 }).Count -eq 0
@{schema='PrismAdapterPreflight/1';status=if($Success){'PASS'}else{'FAIL'};referenceSha256=$Matrix.reference.sha256;results=@($Results);wireStatus='NOT_VERIFIED'} |
    ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding utf8NoBOM
if (-not $Success) { exit 1 }
