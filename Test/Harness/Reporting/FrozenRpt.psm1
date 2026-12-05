Set-StrictMode -Version Latest

# 数值只来自有明确分母和窗口的记录；缺失不转换为零。
function Get-FrozenField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $Property = $Object.PSObject.Properties[$Name]
    if ($null -eq $Property) { return $null }
    return $Property.Value
}

function Get-FrozenNumber {
    param($Value)
    if ($null -eq $Value -or $Value -is [bool]) { return $null }
    try {
        $Number = [Convert]::ToDouble($Value, [Globalization.CultureInfo]::InvariantCulture)
        if ([double]::IsFinite($Number)) { return $Number }
    } catch { }
    return $null
}

function Get-FrozenMedian {
    param($Values)
    if ($null -eq $Values -or $Values.Count -eq 0) { return $null }
    $Values.Sort()
    $Middle = [int][Math]::Floor($Values.Count / 2)
    if ($Values.Count % 2 -eq 1) { return [double]$Values[$Middle] }
    return ([double]$Values[$Middle - 1] + [double]$Values[$Middle]) / 2
}

function Get-FrozenCpuCost {
    param($Arm, $Client, $Window, $Ingress)
    $T0 = Get-FrozenNumber (Get-FrozenField $Window 't0')
    $T1 = Get-FrozenNumber (Get-FrozenField $Window 't1')
    if ($null -eq $T0 -or $null -eq $T1 -or $T1 -le $T0) { return $null }
    $PidValue = Get-FrozenNumber (Get-FrozenField $Ingress 'pid')
    if ($null -eq $PidValue -or $PidValue -le 0) { return $null }
    $Samples = @(Get-FrozenField $Arm 'processSamples' | Where-Object {
        (Get-FrozenField $_ 'role') -eq 'ingress' -and (Get-FrozenField $_ 'status') -eq 'ok' -and
        (Get-FrozenNumber (Get-FrozenField $_ 'pid')) -eq $PidValue -and
        $null -ne (Get-FrozenNumber (Get-FrozenField $_ 'qpcBefore')) -and
        $null -ne (Get-FrozenNumber (Get-FrozenField $_ 'qpcAfter')) -and
        $null -ne (Get-FrozenNumber (Get-FrozenField $_ 'cpuSeconds')) -and
        (Get-FrozenNumber (Get-FrozenField $_ 'qpcBefore')) -ge $T0 -and
        (Get-FrozenNumber (Get-FrozenField $_ 'qpcAfter')) -le $T1 -and
        (Get-FrozenNumber (Get-FrozenField $_ 'qpcAfter')) -ge (Get-FrozenNumber (Get-FrozenField $_ 'qpcBefore'))
    } | Sort-Object { Get-FrozenNumber (Get-FrozenField $_ 'qpcBefore') })
    if ($Samples.Count -lt 2) { return $null }
    $First = $Samples[0]
    $Last = $Samples[-1]
    $Start = Get-FrozenNumber (Get-FrozenField $First 'qpcAfter')
    $End = Get-FrozenNumber (Get-FrozenField $Last 'qpcBefore')
    $Seconds = (Get-FrozenNumber (Get-FrozenField $Last 'cpuSeconds')) - (Get-FrozenNumber (Get-FrozenField $First 'cpuSeconds'))
    if ($End - $Start -lt 0.8 * ($T1 - $T0) -or $Seconds -le 0) { return $null }
    $Bytes = 0.0
    $Count = 0
    foreach ($Request in @(Get-FrozenField $Client 'requests')) {
        $Begin = Get-FrozenNumber (Get-FrozenField $Request 'startQpc')
        $Finish = Get-FrozenNumber (Get-FrozenField $Request 'completeQpc')
        $Payload = Get-FrozenNumber (Get-FrozenField $Request 'payloadBytes')
        if ((Get-FrozenField $Request 'error') -or $null -eq $Begin -or $null -eq $Finish -or
            $null -eq $Payload -or $Begin -lt $Start -or $Finish -gt $End -or $Finish -lt $Begin) { continue }
        if ($Payload -ne 4096) { return $null }
        $Bytes += $Payload
        $Count++
    }
    if ($Count -eq 0 -or $Bytes -le 0) { return $null }
    return $Seconds / ($Bytes / 1073741824.0)
}

function Get-HarnessFrozenMetrics {
    param($Arm, [string]$Scenario)
    $Metrics = @{
        Mbps=$null; PacketRate=$null; P50=$null; P95=$null; P99=$null
        CpuPerGiB=$null; PeakMiB=$null; PeakPerConnection=$null; FailurePercent=$null; Recovery=$null
        LatencySamples=0; FailureEvidence='未测'; ConnectionEvidence='未测'
    }
    if ($null -eq $Arm) { return $Metrics }
    $Work = Get-FrozenField $Arm 'workload'
    $Client = Get-FrozenField $Work 'client'
    $Window = Get-FrozenField $Arm 'window'
    $T0 = Get-FrozenNumber (Get-FrozenField $Window 't0')
    $T1 = Get-FrozenNumber (Get-FrozenField $Window 't1')
    $Hz = Get-FrozenNumber (Get-FrozenField $Window 'qpcFrequency')
    $Duration = $null
    if ($null -ne $T0 -and $null -ne $T1 -and $null -ne $Hz -and $Hz -gt 0 -and $T1 -gt $T0) {
        $Duration = ($T1 - $T0) / $Hz
    }
    $Ingress = @(Get-FrozenField $Arm 'processes' | Where-Object { (Get-FrozenField $_ 'role') -eq 'ingress' })
    if ($Ingress.Count -eq 1) {
        $PidValue = Get-FrozenNumber (Get-FrozenField $Ingress[0] 'pid')
        $Peaks = [Collections.Generic.List[double]]::new()
        foreach ($Sample in @(Get-FrozenField $Arm 'processSamples')) {
            $Peak = Get-FrozenNumber (Get-FrozenField $Sample 'peakPrivateBytes')
            if ((Get-FrozenField $Sample 'role') -eq 'ingress' -and (Get-FrozenField $Sample 'status') -eq 'ok' -and
                $null -ne $PidValue -and $PidValue -gt 0 -and (Get-FrozenNumber (Get-FrozenField $Sample 'pid')) -eq $PidValue -and
                $null -ne $Peak -and $Peak -gt 0) { $Peaks.Add($Peak) }
        }
        if ($Peaks.Count -gt 0) { $Metrics.PeakMiB = ($Peaks | Measure-Object -Maximum).Maximum / 1048576.0 }
        if ($Scenario -eq 'trojan-equal' -and $null -ne $Client) {
            $Metrics.CpuPerGiB = Get-FrozenCpuCost $Arm $Client $Window $Ingress[0]
        }
    }
    if ($null -eq $Client) { return $Metrics }
    $Latencies = [Collections.Generic.List[double]]::new()
    if ($Scenario -in @('ss2022-8x8','xudp-8x8')) {
        $ResultsValue = Get-FrozenField $Client 'results'
        $Associations = Get-FrozenNumber (Get-FrozenField $Client 'associations')
        $Payload = Get-FrozenNumber (Get-FrozenField $Client 'payloadBytes')
        $Items = @()
        if ($null -ne $ResultsValue) { $Items = @($ResultsValue) }
        $Shape = $null -ne $Associations -and $Associations -gt 0 -and $Items.Count -eq $Associations -and
                 $null -ne $Payload -and $Payload -gt 0
        $Verified = 0.0; $Accepted = 0.0; $Lost = 0.0; $SendErrors = 0.0
        foreach ($Item in $Items) {
            $V = Get-FrozenNumber (Get-FrozenField $Item 'verified')
            $A = Get-FrozenNumber (Get-FrozenField $Item 'accepted')
            $L = Get-FrozenNumber (Get-FrozenField $Item 'lost')
            $S = Get-FrozenNumber (Get-FrozenField $Item 'sendErrors')
            if ($null -eq $V -or $null -eq $A -or $null -eq $L -or $null -eq $S -or
                $V -lt 0 -or $A -lt $V -or $L -ne $A - $V -or $S -lt 0) { $Shape = $false; continue }
            $Verified += $V; $Accepted += $A; $Lost += $L; $SendErrors += $S
            $Ticks = Get-FrozenField $Item 'rttQpc'
            if ($null -ne $Ticks -and $null -ne $Hz -and $Hz -gt 0) {
                foreach ($Tick in $Ticks) {
                    if ($null -eq $Tick -or $Tick -is [bool]) { continue }
                    try { $Value = [double]$Tick } catch { continue }
                    if ([double]::IsFinite($Value) -and $Value -ge 0) { $Latencies.Add($Value * 1000.0 / $Hz) }
                }
            }
        }
        if ($Shape) {
            $Metrics.ConnectionEvidence = ('{0} UDP 关联' -f $Associations)
            if ($null -ne $Duration -and $Accepted -gt 0 -and (Get-FrozenField $Client 'status') -eq 'complete') {
                $Metrics.PacketRate = $Verified / $Duration
                $Metrics.Mbps = $Verified * $Payload * 8.0 / $Duration / 1000000.0
            }
            if ($Accepted -gt 0) {
                $Metrics.FailurePercent = 100.0 * $Lost / $Accepted
                $Metrics.FailureEvidence = ('{0}/{1} 窗口丢失；发送错误 {2}' -f $Lost,$Accepted,$SendErrors)
            }
        }
    } else {
        $Verified = Get-FrozenNumber (Get-FrozenField $Client 'verifiedBytes')
        $ClientStatus = Get-FrozenField $Client 'status'
        $Connections = Get-FrozenNumber (Get-FrozenField $Client 'connections')
        $SamplesAvailable = $null -ne $Connections -and $Connections -gt 0
        if ($Scenario -eq 'trojan-equal') {
            $RequestsForBytes = Get-FrozenField $Client 'requests'
            $SamplesAvailable = $null -ne $RequestsForBytes -and @($RequestsForBytes).Count -gt 0
        }
        if ($ClientStatus -eq 'complete' -and $SamplesAvailable -and
            $null -ne $Verified -and $Verified -ge 0 -and $null -ne $Duration) {
            $Metrics.Mbps = $Verified * 8.0 / $Duration / 1000000.0
        }
        if ($Scenario -eq 'xhttp-64') {
            $Connections = Get-FrozenNumber (Get-FrozenField (Get-FrozenField $Client 'xhttp') 'physicalConnections')
        }
        if ($ClientStatus -eq 'complete' -and $null -ne $Connections -and $Connections -gt 0) {
            $Kind = if ($Scenario -eq 'trojan-equal') { '基准长连接（另有 churn）' } elseif ($Scenario -eq 'xhttp-64') { 'H2 物理连接' } else { '已建立连接' }
            $Metrics.ConnectionEvidence = ('{0} {1}' -f $Connections,$Kind)
            if ($null -ne $Metrics.PeakMiB) { $Metrics.PeakPerConnection = $Metrics.PeakMiB / $Connections }
        }
        if ($Scenario -eq 'trojan-equal') {
            $RequestsValue = Get-FrozenField $Client 'requests'
            $Requests = @()
            if ($null -ne $RequestsValue) { $Requests = @($RequestsValue) }
            $Failed = 0
            foreach ($Request in $Requests) {
                if (Get-FrozenField $Request 'error') { $Failed++; continue }
                $Begin = Get-FrozenNumber (Get-FrozenField $Request 'startQpc')
                $End = Get-FrozenNumber (Get-FrozenField $Request 'completeQpc')
                if ($null -ne $Begin -and $null -ne $End -and $null -ne $Hz -and $Hz -gt 0 -and
                    $null -ne $T0 -and $null -ne $T1 -and $Begin -ge $T0 -and $End -le $T1 -and $End -ge $Begin) {
                    $Latencies.Add(($End - $Begin) * 1000.0 / $Hz)
                }
            }
            if ($Requests.Count -gt 0) {
                $Metrics.FailurePercent = 100.0 * $Failed / $Requests.Count
                $Metrics.FailureEvidence = ('{0}/{1} 请求' -f $Failed,$Requests.Count)
            }
        } else {
            $Failures = Get-FrozenNumber (Get-FrozenField $Client 'failures')
            $Streams = if ($Scenario -eq 'xhttp-64') { Get-FrozenNumber (Get-FrozenField $Client 'connections') } else { $Connections }
            if ($ClientStatus -eq 'complete' -and $null -ne $Failures -and $null -ne $Streams -and
                $Streams -gt 0 -and $Failures -ge 0 -and $Failures -le $Streams) {
                $Metrics.FailurePercent = 100.0 * $Failures / $Streams
                $Unit = if ($Scenario -eq 'xhttp-64') { '流' } else { '连接' }
                $Metrics.FailureEvidence = ('{0}/{1} {2}' -f $Failures,$Streams,$Unit)
            }
        }
    }
    if ($Latencies.Count -gt 0) {
        $Metrics.LatencySamples = $Latencies.Count
        $Latencies.Sort()
        $Metrics.P50 = $Latencies[[int][Math]::Ceiling(0.50 * $Latencies.Count) - 1]
        $Metrics.P95 = $Latencies[[int][Math]::Ceiling(0.95 * $Latencies.Count) - 1]
        $Metrics.P99 = $Latencies[[int][Math]::Ceiling(0.99 * $Latencies.Count) - 1]
    }
    return $Metrics
}

function Format-FrozenNumber {
    param($Value)
    $Number = Get-FrozenNumber $Value
    if ($null -eq $Number) { return '未测' }
    return $Number.ToString('F4',[Globalization.CultureInfo]::InvariantCulture)
}

function Protect-FrozenCell {
    param($Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return '无' }
    return ([string]$Value).Replace('|','\|').Replace([char]13,' ').Replace([char]10,' ')
}

function ConvertTo-HarnessFrozenRow {
    param([string]$Label, $Prism, $Mihomo, [string]$Note)
    $P = Get-FrozenNumber $Prism
    $M = Get-FrozenNumber $Mihomo
    $Delta = '未测'; $Ratio = '未测'
    if ($null -ne $P -and $null -ne $M) {
        $Delta = Format-FrozenNumber ($P - $M)
        $Ratio = if ($M -ne 0) { Format-FrozenNumber ($P / $M) } else { '不可计算（分母为零）' }
    }
    return ('| {0} | {1} | {2} | {3} | {4} | {5} |' -f
        (Protect-FrozenCell $Label),(Format-FrozenNumber $P),(Format-FrozenNumber $M),$Delta,$Ratio,(Protect-FrozenCell $Note))
}

function Read-HarnessFrozenPair {
    param([string]$Directory, [string]$Scenario, $Entry)
    $Result = @{ sha='未核验'; problem=''; record=$null }
    $Index = Get-FrozenNumber (Get-FrozenField $Entry 'pair')
    $Name = [string](Get-FrozenField $Entry 'archive')
    $Expected = [string](Get-FrozenField $Entry 'archiveSha256')
    if ($null -eq $Index -or $Index -lt 1 -or $Index -gt 6 -or $Index -ne [Math]::Floor($Index) -or
        $Name -cne ('{0}-{1}.zip' -f $Scenario,$Index) -or $Expected -notmatch '^[a-fA-F0-9]{64}$') {
        $Result.problem = 'ZIP 名称、编号或 SHA-256 缺失或无效'
        return $Result
    }
    $Stream = $null; $Zip = $null; $Hasher = $null
    try {
        $Path = Join-Path $Directory $Name
        $Stream = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $Hasher = [Security.Cryptography.SHA256]::Create()
        $Actual = [BitConverter]::ToString($Hasher.ComputeHash($Stream)).Replace('-','')
        if ($Actual -ine $Expected) { $Result.sha='失配'; $Result.problem='ZIP SHA-256 不匹配'; return $Result }
        $Result.sha = '通过'
        $Stream.Position = 0
        $Zip = [IO.Compression.ZipArchive]::new($Stream,[IO.Compression.ZipArchiveMode]::Read,$true)
        $Members = @($Zip.Entries | Where-Object { $_.Name -ceq 'pair.json' })
        if ($Members.Count -ne 1) { $Result.problem='pair.json 缺失或不唯一'; return $Result }
        $Reader = [IO.StreamReader]::new($Members[0].Open())
        try { $Record = $Reader.ReadToEnd() | ConvertFrom-Json -AsHashtable -ErrorAction Stop } finally { $Reader.Dispose() }
        $Schema = Get-FrozenField $Record 'schema'
        if ($Schema -ne 'PrismMeasurementHarnessSelfTest/1') {
            $Result.problem = '无性能样本，记录 schema：' + [string]$Schema
            return $Result
        }
        $Result.record = $Record
    } catch {
        $Result.problem = '证据读取或解析失败：' + $_.Exception.GetType().Name
    } finally {
        if ($null -ne $Zip) { $Zip.Dispose() }
        if ($null -ne $Hasher) { $Hasher.Dispose() }
        if ($null -ne $Stream) { $Stream.Dispose() }
    }
    return $Result
}

function Get-HarnessFrozenPair {
    param([string]$Directory, [string]$Scenario, $Entry)
    $Evidence = Read-HarnessFrozenPair $Directory $Scenario $Entry
    $P = $null; $M = $null
    if ($null -ne $Evidence.record) {
        $Arms = @(Get-FrozenField $Evidence.record 'arms')
        $Prism = @($Arms | Where-Object { (Get-FrozenField $_ 'implementation') -eq 'prism' })
        $Mihomo = @($Arms | Where-Object { (Get-FrozenField $_ 'implementation') -eq 'mihomo' })
        if ($Prism.Count -ne 1 -or $Mihomo.Count -ne 1) { $Evidence.problem = '缺少唯一的 Prism 或 mihomo 记录' }
        if ($Prism.Count -eq 1) {
            try { $P = Get-HarnessFrozenMetrics $Prism[0] $Scenario }
            catch { $Evidence.problem = 'Prism 原始指标无法解析：' + $_.Exception.GetType().Name }
        }
        if ($Mihomo.Count -eq 1) {
            try { $M = Get-HarnessFrozenMetrics $Mihomo[0] $Scenario }
            catch { $Evidence.problem = 'mihomo 原始指标无法解析：' + $_.Exception.GetType().Name }
        }
    }
    return @{
        entry=$Entry; evidence=$Evidence; prism=$P; mihomo=$M
        eligible=((Get-FrozenField $Entry 'status') -eq 'VALID' -and $Evidence.sha -eq '通过' -and
                  [string]::IsNullOrEmpty($Evidence.problem) -and $null -ne $P -and $null -ne $M)
    }
}

function Get-HarnessFrozenSummaryRow {
    param([string]$Label, [string]$Key, $Pairs)
    $Prism = [Collections.Generic.List[double]]::new()
    $Mihomo = [Collections.Generic.List[double]]::new()
    foreach ($Pair in $Pairs) {
        if (-not $Pair.eligible) { continue }
        $P = Get-FrozenNumber (Get-FrozenField $Pair.prism $Key)
        $M = Get-FrozenNumber (Get-FrozenField $Pair.mihomo $Key)
        if ($null -ne $P -and $null -ne $M) { $Prism.Add($P); $Mihomo.Add($M) }
    }
    $N = $Prism.Count
    return ConvertTo-HarnessFrozenRow $Label (Get-FrozenMedian $Prism) (Get-FrozenMedian $Mihomo) ("$N 对")
}

function Get-FrozenEstimateText {
    param($Estimate, [string]$Scenario, [bool]$EvidenceComplete)
    if ($null -eq $Estimate) { return '未计算（batch.json 未记录）' }
    $Ratio = Get-FrozenNumber (Get-FrozenField $Estimate 'geometricRatio')
    $Lower = Get-FrozenNumber (Get-FrozenField $Estimate 'ci95Lower')
    $Upper = Get-FrozenNumber (Get-FrozenField $Estimate 'ci95Upper')
    if ($null -eq $Ratio -or $null -eq $Lower -or $null -eq $Upper) { return '原记录不完整' }
    $Metric = if ($Scenario -eq 'trojan-equal') { 'CPU 秒/GiB，越低越好' } elseif ($Scenario -eq 'trojan-slow') {
        '峰值私有内存，越低越好'
    } else { 'Mbps，越高越好' }
    $Evidence = if ($EvidenceComplete) { 'ZIP 已核验' } else { '部分 ZIP 不可核验，区间无法独立核实' }
    return ('{0}；Prism/mihomo 几何比 {1}，95% CI [{2}, {3}]，{4}；{5}' -f
        $Metric,(Format-FrozenNumber $Ratio),(Format-FrozenNumber $Lower),(Format-FrozenNumber $Upper),
        (Protect-FrozenCell (Get-FrozenField $Estimate 'interpretation')),$Evidence)
}

function Export-HarnessFrozenAbsoluteReport {
    param([Parameter(Mandatory)][string]$OutputDirectory)
    $RetestPath = Join-Path $OutputDirectory 'retest-manifest.json'
    $Retest = Get-Content -Raw -LiteralPath $RetestPath | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    if ((Get-FrozenField (Get-FrozenField $Retest 'plan') 'schema') -ne 'PrismFrozenRetest/2') {
        throw 'Unsupported frozen retest manifest.'
    }
    $Metrics = @(
        @{key='Mbps'; label='校验字节/窗口 Mbps'}, @{key='PacketRate'; label='已校验包/秒'},
        @{key='P50'; label='完成延迟 p50 ms'}, @{key='P95'; label='完成延迟 p95 ms'},
        @{key='P99'; label='完成延迟 p99 ms'}, @{key='CpuPerGiB'; label='ingress CPU 秒/GiB'},
        @{key='PeakMiB'; label='ingress 峰值私有 MiB'}, @{key='PeakPerConnection'; label='峰值私有 MiB/连接'},
        @{key='FailurePercent'; label='失败或窗口丢失率 %'}, @{key='Recovery'; label='恢复'}
    )
    $Lines = [Collections.Generic.List[string]]::new()
    $Lines.Add('# 冻结复测绝对值报告')
    $Lines.Add('')
    $Lines.Add(('- 复测状态：{0}；manifest SHA-256：{1}。' -f
        (Protect-FrozenCell (Get-FrozenField $Retest 'state')),(Get-FileHash -LiteralPath $RetestPath -Algorithm SHA256).Hash))
    $Lines.Add('- 本报告只读取既有记录，不改变资格、有效性、运行顺序或正式区间。数值仅为报告；未测、失格和证据缺失不替换。')
    $Lines.Add('- 汇总仅纳入 batch 标为 VALID 且 ZIP 哈希通过、两侧均有该指标的同一对；各臂显示这些对的中位数，差值与比值由两列中位数计算。逐对结果及现有配对区间另列。')
    $Lines.Add('- UDP 失败列是 accepted 中截至 T1 未校验的窗口丢失，包含迟到包，不含发送错误；Trojan 等负载为请求失败，慢连接为连接失败，XHTTP 为流失败。只有存在分母时才计算。')
    $Lines.Add('- UDP 延迟为已校验包 RTT；等负载延迟为成功请求从开始到完成，分位数使用 nearest-rank。峰值是 ingress 进程观测到的累计私有峰值。UDP 关联不计作物理连接；等负载按已建立的基准长连接相除，另有 churn。')
    $Lines.Add('- CPU/GiB 仅在 Trojan 等负载具有同一区间 CPU 和完整响应字节时计算；慢连接 Mbps 是慢读窗口内已校验字节派生值，并非该场景门禁。当前五个场景没有恢复测量。')
    $Lines.Add('')
    foreach ($Id in @('trojan-equal','ss2022-8x8','xudp-8x8','xhttp-64','trojan-slow')) {
        $Lines.Add("## $Id")
        $Items = @(Get-FrozenField $Retest 'scenarios' | Where-Object { (Get-FrozenField $_ 'id') -eq $Id })
        $Item = if ($Items.Count -eq 1) { $Items[0] } else { $null }
        $Qualification = if ($null -eq $Item) { 'NOT_STARTED' } else { Get-FrozenField $Item 'qualification' }
        $BatchState = if ($null -eq $Item) { 'NOT_STARTED' } else { Get-FrozenField $Item 'batch' }
        $Lines.Add(('- 资格：{0}；原因：{1}；批次状态：{2}。' -f
            (Protect-FrozenCell $Qualification),(Protect-FrozenCell (Get-FrozenField $Item 'qualificationReason')),(Protect-FrozenCell $BatchState)))
        $Directory = Join-Path $OutputDirectory ($Id + '-six')
        $BatchPath = Join-Path $Directory 'batch.json'
        $Scenario = $null; $Issue = ''
        if (Test-Path -LiteralPath $BatchPath -PathType Leaf) {
            try {
                $Batch = Get-Content -Raw -LiteralPath $BatchPath | ConvertFrom-Json -AsHashtable -ErrorAction Stop
                if ((Get-FrozenField $Batch 'schema') -ne 'PrismSixPairs/2') { throw 'Unsupported batch schema.' }
                $Found = @(Get-FrozenField $Batch 'scenarios' | Where-Object { (Get-FrozenField $_ 'id') -eq $Id })
                if ($Found.Count -ne 1) { throw 'Missing or duplicate batch scenario.' }
                $Scenario = $Found[0]
                $Lines.Add(('- batch.json SHA-256：{0}。' -f (Get-FileHash -LiteralPath $BatchPath -Algorithm SHA256).Hash))
            } catch { $Issue = 'batch.json 读取或解析失败：' + $_.Exception.GetType().Name }
        } elseif ($BatchState -ne 'NOT_STARTED') { $Issue = 'batch.json 缺失' }
        $Pairs = [Collections.Generic.List[object]]::new()
        if ($null -ne $Scenario) {
            foreach ($Entry in @(Get-FrozenField $Scenario 'pairs')) {
                if ($null -ne $Entry) { $Pairs.Add((Get-HarnessFrozenPair $Directory $Id $Entry)) }
            }
        }
        $NumberCounts = @{}
        foreach ($Pair in $Pairs) {
            $Key = [string](Get-FrozenField $Pair.entry 'pair')
            if (-not $NumberCounts.ContainsKey($Key)) { $NumberCounts[$Key] = 0 }
            $NumberCounts[$Key]++
        }
        foreach ($Pair in $Pairs) {
            $Key = [string](Get-FrozenField $Pair.entry 'pair')
            if ($NumberCounts[$Key] -gt 1) {
                $Pair.eligible = $false
                $Pair.evidence.problem = '批次内对编号重复'
            }
        }
        $Recorded = @($Pairs | Where-Object { (Get-FrozenField $_.entry 'status') -eq 'VALID' }).Count
        $Verified = @($Pairs | Where-Object { $_.eligible }).Count
        $OriginalCount = Get-FrozenField $Scenario 'validPairs'
        $Lines.Add(('- batch 原有效对数：{0}；记录标记 VALID：{1}；可核验并含两臂：{2}；记录对数：{3}。' -f
            (Protect-FrozenCell $OriginalCount),$Recorded,$Verified,$Pairs.Count))
        if ($Issue) { $Lines.Add('- 证据问题：' + (Protect-FrozenCell $Issue)) }
        $Complete = $Pairs.Count -eq 6 -and $Verified -eq 6
        $Lines.Add(('- 现有正式区间：{0}。' -f (Get-FrozenEstimateText (Get-FrozenField $Scenario 'estimate') $Id $Complete)))
        $Lines.Add('')
        $Lines.Add('| 指标 | Prism | mihomo | Prism − mihomo | Prism / mihomo | 指标可用对数 |')
        $Lines.Add('|---|---:|---:|---:|---:|---:|')
        foreach ($Metric in $Metrics) { $Lines.Add((Get-HarnessFrozenSummaryRow $Metric.label $Metric.key $Pairs)) }
        $Lines.Add('')
        if ($Pairs.Count -eq 0) { $Lines.Add('无批次样本。'); $Lines.Add(''); continue }
        $Lines.Add('<details><summary>逐对证据和绝对值</summary>')
        $Lines.Add('')
        foreach ($Pair in $Pairs) {
            $Entry = $Pair.entry; $Evidence = $Pair.evidence
            $Reasons = @(Get-FrozenField $Entry 'reasons') -join '; '
            $Lines.Add(('### 第 {0} 对：{1}' -f (Protect-FrozenCell (Get-FrozenField $Entry 'pair')),(Protect-FrozenCell (Get-FrozenField $Entry 'status'))))
            $Lines.Add(('- 首臂：{0}；原因：{1}；ZIP：{2}；SHA-256：{3}；核验：{4}；证据问题：{5}。' -f
                (Protect-FrozenCell (Get-FrozenField $Entry 'first')),(Protect-FrozenCell $Reasons),
                (Protect-FrozenCell (Get-FrozenField $Entry 'archive')),(Protect-FrozenCell (Get-FrozenField $Entry 'archiveSha256')),
                (Protect-FrozenCell $Evidence.sha),(Protect-FrozenCell $Evidence.problem)))
            $Lines.Add(('- Prism 延迟样本：{0}，失败分子/分母：{1}，连接：{2}；mihomo 延迟样本：{3}，失败分子/分母：{4}，连接：{5}。' -f
                (Protect-FrozenCell (Get-FrozenField $Pair.prism 'LatencySamples')),(Protect-FrozenCell (Get-FrozenField $Pair.prism 'FailureEvidence')),
                (Protect-FrozenCell (Get-FrozenField $Pair.prism 'ConnectionEvidence')),(Protect-FrozenCell (Get-FrozenField $Pair.mihomo 'LatencySamples')),
                (Protect-FrozenCell (Get-FrozenField $Pair.mihomo 'FailureEvidence')),(Protect-FrozenCell (Get-FrozenField $Pair.mihomo 'ConnectionEvidence'))))
            $Lines.Add('')
            $Lines.Add('| 指标 | Prism | mihomo | Prism − mihomo | Prism / mihomo | 资格 |')
            $Lines.Add('|---|---:|---:|---:|---:|---|')
            foreach ($Metric in $Metrics) {
                $PrismValue = Get-FrozenField $Pair.prism $Metric.key
                $MihomoValue = Get-FrozenField $Pair.mihomo $Metric.key
                $Status = Get-FrozenField $Entry 'status'
                $Lines.Add((ConvertTo-HarnessFrozenRow $Metric.label $PrismValue $MihomoValue $Status))
            }
            $Lines.Add('')
        }
        $Lines.Add('</details>')
        $Lines.Add('')
    }
    $Target = Join-Path $OutputDirectory 'FrozenAbsoluteReport.md'
    [IO.File]::WriteAllText($Target,([string]::Join([char]10,$Lines) + [char]10),[Text.UTF8Encoding]::new($false))
}

Export-ModuleMember -Function Get-HarnessFrozenMetrics, ConvertTo-HarnessFrozenRow, Get-HarnessFrozenSummaryRow, Export-HarnessFrozenAbsoluteReport
