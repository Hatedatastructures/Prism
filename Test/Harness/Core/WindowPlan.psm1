Set-StrictMode -Version Latest

# 根据阶段、矩阵和正式窗口选项确定预热与测量时长。
function Get-HarnessWindowPlan {
    param([Parameter(Mandatory)]$Matrix, [Parameter(Mandatory)][string]$Phase, [switch]$FormalWindow, [int]$OverloadOfferedSeconds=0)
    if ($FormalWindow -and $Matrix.version -ne '1.7.0') { throw 'Formal windows require the frozen matrix version 1.7.0.' }
    $Warmup=1.0; $Measure=3.0
    if ($Phase -in @('Latency','Smoke','DirectSmoke')) { $Warmup=0.0; $Measure=2.25 }
    if ($Phase -eq 'Churn30') { $Warmup=0.0; $Measure=30.25 }
    if ($Phase -eq 'Mixed') {
        $Measure = [double]$Matrix.defaults.mixedReplay.offeredSeconds + [double]$Matrix.defaults.mixedReplay.completionGraceSeconds
    }
    if ($Phase -eq 'Overload') {
        if ($OverloadOfferedSeconds -lt 3 -or $OverloadOfferedSeconds -gt 600) { throw 'Invalid overload offered duration.' }
        $Measure = [double]$OverloadOfferedSeconds + [double]$Matrix.defaults.mixedReplay.completionGraceSeconds
    }
    if ($FormalWindow -and $Phase -in @('CapacityDown','CapacityUp','UdpLadder')) {
        $Warmup=[double]$Matrix.defaults.capacity.warmupSeconds
        $Measure=[double]$Matrix.defaults.capacity.measureSeconds
    }
    if ($FormalWindow -and $Phase -eq 'Slow') { $Measure=[double]$Matrix.defaults.slowMemory.measureSeconds }
    if ($Warmup -lt 0 -or $Measure -le 0) { throw 'Invalid measurement window.' }
    [pscustomobject]@{warmupSeconds=$Warmup;measureSeconds=$Measure;formalWindow=[bool]$FormalWindow;matrixVersion=$Matrix.version}
}
# 根据 QPC 当前值和频率生成窗口，并在预热开始前留出一秒。
function New-HarnessWindow {
    param([long]$Now, [long]$Frequency, [Parameter(Mandatory)]$Plan)
    if ($Frequency -le 0 -or $Plan.warmupSeconds -lt 0 -or $Plan.measureSeconds -le 0) { throw 'Invalid QPC window inputs.' }
    $WarmupQpc=$Now+$Frequency
    $T0=$WarmupQpc+[long]($Plan.warmupSeconds*$Frequency)
    $T1=$T0+[long]($Plan.measureSeconds*$Frequency)
    [pscustomobject]@{warmupQpc=$WarmupQpc;t0=$T0;t1=$T1;qpcFrequency=$Frequency}
}

# 按矩阵生成八用户的短连接与长连接混合回放事件。
function New-HarnessMixedReplay {
    param([Parameter(Mandatory)]$Matrix)

    $Mixed = $Matrix.defaults.mixedReplay
    $Rate = [int]$Matrix.defaults.latency.requestsPerSecond
    $Bytes = [int]$Matrix.defaults.latency.payloadBytes
    $Users = [int]$Mixed.users
    $Total = $Rate * [int]$Mixed.offeredSeconds
    if ($Rate -le 0 -or $Bytes -le 0 -or $Users -ne 8 -or $Total -le 0) {
        throw 'Invalid mixed replay plan.'
    }
    $Events = @(for ($Index = 0; $Index -lt $Total; ++$Index) {
        $Offset = [long][Math]::Floor(1000000.0 * $Index / $Rate)
        $User = $Index % $Users
        @{offsetMicros=$Offset;user=$User;kind='churn';payloadBytes=$Bytes;close='after-response'}
        @{offsetMicros=$Offset;user=$User;kind='persistent';payloadBytes=$Bytes;close='end-of-window'}
    })
    return @{schema='PrismEqualLoadSchedule/1';users=$Users;events=$Events}
}

# 生成稳态、突发、恢复及慢读写组计划，并限制计划规模。
function New-HarnessOverloadReplay {
    param([Parameter(Mandatory)]$Matrix, [int]$SteadyRate, [int]$BurstRate,
        [int]$SteadySeconds, [int]$BurstSeconds, [int]$RecoverySeconds,
        [int]$SlowReaders=1, [int]$SlowWriters=1, [int]$SlowBytes=1024)
    $Users=[int]$Matrix.defaults.mixedReplay.users
    $Bytes=[int]$Matrix.defaults.latency.payloadBytes
    $Duration=[long]$SteadySeconds+$BurstSeconds+$RecoverySeconds
    $Churn=[long]$SteadyRate*($SteadySeconds+$RecoverySeconds)+[long]$BurstRate*$BurstSeconds
    if ($Users -ne 8 -or $Bytes -lt 1 -or $Bytes -gt 65536 -or $SteadyRate -lt 1 -or
        $BurstRate -le $SteadyRate -or $BurstRate -gt 1000 -or
        $SteadySeconds -lt 1 -or $BurstSeconds -lt 1 -or $RecoverySeconds -lt 1 -or
        $SlowReaders -lt 1 -or $SlowReaders -gt 64 -or $SlowWriters -lt 1 -or $SlowWriters -gt 64 -or
        $SlowBytes -lt 1 -or $SlowBytes -gt 65536 -or
        $Duration -gt 600 -or $Churn*2 -gt 120000) { throw 'Invalid or oversized overload replay plan.' }
    $Phases=[Collections.Generic.List[object]]::new()
    $Events=[Collections.Generic.List[object]]::new()
    $Start=[long]0; $Ordinal=[long]0
    foreach($Spec in @(@{name='steady';seconds=$SteadySeconds;rate=$SteadyRate},
                        @{name='burst';seconds=$BurstSeconds;rate=$BurstRate},
                        @{name='recovery';seconds=$RecoverySeconds;rate=$SteadyRate})) {
        $Phases.Add([ordered]@{name=$Spec.name;startMicros=$Start;durationSeconds=$Spec.seconds;ratePerSecond=$Spec.rate})
        for($Second=0;$Second -lt $Spec.seconds;++$Second) {
            for($Tick=0;$Tick -lt $Spec.rate;++$Tick) {
                $Group=[long][Math]::Floor($Tick/$Users)*$Users
                $Offset=$Start+[long]$Second*1000000+[long][Math]::Floor($Group*1000000.0/$Spec.rate)
                $User=[int](($Ordinal+$Tick)%$Users)
                $Events.Add([ordered]@{offsetMicros=$Offset;user=$User;kind='churn';payloadBytes=$Bytes;close='after-response'})
                $Events.Add([ordered]@{offsetMicros=$Offset;user=$User;kind='persistent';payloadBytes=$Bytes;close='end-of-window'})
            }
            $Ordinal+=$Spec.rate
        }
        $Start += [long]$Spec.seconds*1000000
    }
    $SlowGroups=@([ordered]@{kind='read';connections=$SlowReaders;bytesPerTick=$SlowBytes;intervalMillis=1000},
                  [ordered]@{kind='write';connections=$SlowWriters;bytesPerTick=$SlowBytes;intervalMillis=1000})
    return [ordered]@{schema='PrismOverloadReplay/1';users=$Users;phases=$Phases.ToArray();slowGroups=$SlowGroups;events=$Events.ToArray()}
}

Export-ModuleMember -Function Get-HarnessWindowPlan, New-HarnessWindow, New-HarnessMixedReplay, New-HarnessOverloadReplay
