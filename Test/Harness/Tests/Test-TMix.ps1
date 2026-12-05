# 用合成记录验证混合负载报告和无效结果的展示边界。
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Root=Get-PrismRepositoryRoot
$Tag=[guid]::NewGuid().ToString('N')
$Scratch=Join-Path (Join-Path $Root 'build') ('MeasurementHarness-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),$Tag)
[void](New-Item -ItemType Directory -Path $Scratch)
try {
    $Window=@{t0=1000;t1=2000;qpcFrequency=1000}
    $Events=@(
        @{kind='churn';user=0;offsetMicros=90000;close='after-response';payloadBytes=100},
        @{kind='persistent';user=1;offsetMicros=100000;close='end-of-window';payloadBytes=120},
        @{kind='churn';user=2;offsetMicros=110000;close='after-response';payloadBytes=100},
        @{kind='persistent';user=3;offsetMicros=120000;close='end-of-window';payloadBytes=120}
    )
    $Requests=@(
        @{index=0;kind='churn';user=0;close='after-response';sourcePort=22008;sourceVerified=$true;payloadBytes=100;scheduledQpc=1090;startQpc=1100;dialQpc=1101;tlsReadyQpc=1103;proxyReadyQpc=1104;readyQpc=1105;firstByteQpc=1110;completeQpc=1120},
        @{index=1;kind='persistent';user=1;close='end-of-window';sourcePort=22001;sourceVerified=$true;payloadBytes=120;scheduledQpc=1100;startQpc=1110;firstByteQpc=1115;completeQpc=1120},
        @{index=2;kind='churn';user=2;close='after-response';sourcePort=22009;sourceVerified=$false;payloadBytes=100;scheduledQpc=1110;startQpc=1120;error='failed'},
        @{index=3;kind='persistent';user=3;close='end-of-window';sourcePort=22003;sourceVerified=$true;payloadBytes=120;scheduledQpc=1120;startQpc=1130;firstByteQpc=1135;completeQpc=1140}
    )
    $Good=@{label='prism';implementation='prism';error='';window=$Window;
        workload=@{status='failed';verifiedBytes=340;goodputBytesPerSecond=340;client=@{requests=$Requests};target=@{failures=1}};
        directMixed=@{sourceStart=22000;retentionValidation=@{valid=$false;clientReleases=8;targetReceipts=7}};
        equalLoadCost=@{cpuSeconds=1.5;cpuSecondsPerGiB=2.5;cpuSecondsPer10000Requests=3.5};
        processSamples=@(@{role='ingress';status='ok';peakPrivateBytes=83886080;peakWorkingSetBytes=41943040})}
    $Missing=@{label='mihomo';implementation='mihomo';error='not measured';window=$null;
        workload=@{status='failed';verifiedBytes=0;goodputBytesPerSecond=0;client=$null;target=$null};
        directMixed=@{retentionValidation=$null};equalLoadCost=$null;processSamples=@()}
    $Result=@{schema='PrismMeasurementHarnessSelfTest/1';phase='Mixed';protocol='trojan';matrixVersion='1.7.0';
        qpcFrequency=1000;assessment=@{status='INVALID';valid=$false;reasons=@('fixture')};
        replaySchedule=@{events=$Events};arms=@($Good,$Missing)}
    $InputPath=Join-Path $Scratch 'result.json';$OutputPath=Join-Path $Scratch 'report.md'
    [IO.File]::WriteAllText($InputPath,($Result | ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    & (Join-Path $PSScriptRoot '../Reporting/Export-HRpt.ps1') -ResultPath $InputPath -OutputPath $OutputPath
    $Text=Get-Content -LiteralPath $OutputPath -Raw
    foreach($Expected in @('| prism | 短连接请求 | 2 | 1 | 1 | 200 | 100 |',
        '| prism | 长连接请求 | 2 | 2 | 0 | 240 | 240 |',
        '| mihomo | 短连接请求 | 2 | 未测 | 未测 | 200 | 未测 |',
        'TCP 建连至 TLS 握手结束','混合峰值私有 / 8','仅保留诊断绝对值')) {
        if(-not $Text.Contains($Expected)){throw "Mixed report omitted: $Expected"}
    }
    if($Text.Contains('Prism − mihomo p50')){throw 'Invalid mixed result produced comparison rows.'}
    Write-Host 'Trojan Mixed report synthetic check passed.'
} finally {
    $Cleaner=Join-Path $Root '.codex/scripts/CleanupPrismArtifacts.ps1'
    $Dry=& $Cleaner -Path $Scratch -DryRun | Out-String
    if($Dry -notmatch 'DRY_RUN_ELIGIBLE'){throw 'Report test scratch cleanup refused.'}
    & $Cleaner -Path $Scratch | Out-Null
}
