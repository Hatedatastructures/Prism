Set-StrictMode -Version Latest


function Get-HarnessSlowEvidence {
    param($Plan, $Client, $Phases, [long]$Hz)
    $Entries=@(if($Client.PSObject.Properties['slowGroups']){$Client.slowGroups})
    $Groups=[Collections.Generic.List[object]]::new()
    foreach($Spec in $Plan.slowGroups) {
        $Items=@($Entries | Where-Object { $_.kind -eq $Spec.kind })
        $Connections=[Collections.Generic.List[object]]::new(); $Seen=[Collections.Generic.HashSet[int]]::new()
        $Incomplete=($Items.Count -ne [int]$Spec.connections); $Degraded=$false
        foreach($Item in $Items) {
            $Index=[int]$Item.index
            if($Index -lt 0 -or $Index -ge [int]$Spec.connections -or -not $Seen.Add($Index) -or
               [int]$Item.bytesPerTick -ne [int]$Spec.bytesPerTick) { $Incomplete=$true; continue }
            $Parts=@(foreach($Phase in $Phases) {
                @{name=$Phase.name;attempts=0;readBytes=[long]0;writtenBytes=[long]0;verifiedBytes=[long]0;
                  firstVerifiedQpc=[long]0;lastVerifiedQpc=[long]0;missedTicks=0;errors=[Collections.Generic.List[object]]::new()}
            })
            $Crossings=0; $Errors=0; $OutsideBytes=[long]0; $TickKeys=[Collections.Generic.HashSet[string]]::new()
            foreach($Operation in $Item.operations) {
                $Offered=@($Phases | Where-Object { $_.name -eq $Operation.phase })
                if($Offered.Count -ne 1){$Incomplete=$true;continue}
                $PartIndex=if($Operation.phase -eq 'steady'){0}elseif($Operation.phase -eq 'burst'){1}else{2}

                $Part=$Parts[$PartIndex]; $Phase=$Offered[0]; $Scheduled=[long]$Operation.scheduledQpc
                if($PartIndex -eq 1 -or $Scheduled -lt $Phase.startQpc -or $Scheduled -ge $Phase.endQpc -or
                   (($Scheduled-$Phase.startQpc) % $Hz) -ne 0 -or -not $TickKeys.Add("$($PartIndex):$Scheduled")) { $Incomplete=$true }
                $Start=[long]$Operation.startQpc; $End=[long]$Operation.endQpc
                $Part.attempts++
                if($Start -lt $Phase.startQpc -or $Start -ge $Phase.endQpc -or $End -lt $Start -or
                   $End -ge $Phase.endQpc -or $Operation.phase -eq 'burst') { $Crossings++ }
                if($Operation.PSObject.Properties['error'] -and $Operation.error) {
                    $Errors++;$Part.errors.Add(@{startQpc=$Start;endQpc=$End;error=[string]$Operation.error})
                }
                if([int]$Operation.verifiedBytes -lt 0 -or [int]$Operation.readBytes -lt [int]$Operation.verifiedBytes -or
                   [int]$Operation.readBytes -gt [int]$Spec.bytesPerTick -or [int]$Operation.writtenBytes -lt 0 -or
                   [int]$Operation.writtenBytes -gt [int]$Spec.bytesPerTick) { $Incomplete=$true; continue }
                $ReadPhase=-1;$WritePhase=-1
                for($P=0;$P -lt $Phases.Count;++$P) {
                    if($End -ge $Phases[$P].startQpc -and $End -lt $Phases[$P].endQpc){$ReadPhase=$P}
                    if([long]$Operation.writeEndQpc -ge $Phases[$P].startQpc -and [long]$Operation.writeEndQpc -lt $Phases[$P].endQpc){$WritePhase=$P}
                }
                if($ReadPhase -ge 0){
                    $Parts[$ReadPhase].readBytes += [long]$Operation.readBytes
                    $Parts[$ReadPhase].verifiedBytes += [long]$Operation.verifiedBytes
                    if([long]$Operation.verifiedBytes -gt 0){
                        if($Parts[$ReadPhase].firstVerifiedQpc -eq 0){$Parts[$ReadPhase].firstVerifiedQpc=$End}
                        $Parts[$ReadPhase].lastVerifiedQpc=$End
                    }
                } else {$OutsideBytes += [long]$Operation.readBytes}
                if($WritePhase -ge 0){$Parts[$WritePhase].writtenBytes += [long]$Operation.writtenBytes}
                else {$OutsideBytes += [long]$Operation.writtenBytes}
            }

            $Missed=@(if($Item.PSObject.Properties['missedTicks']){$Item.missedTicks}else{$Incomplete=$true})
            foreach($Miss in $Missed) {
                $PartIndex=if($Miss.phase -eq 'steady'){0}elseif($Miss.phase -eq 'recovery'){2}else{-1}
                if($PartIndex -lt 0){$Incomplete=$true;continue}
                $Scheduled=[long]$Miss.scheduledQpc; $Phase=$Phases[$PartIndex]
                if($Scheduled -lt $Phase.startQpc -or $Scheduled -ge $Phase.endQpc -or
                   (($Scheduled-$Phase.startQpc) % $Hz) -ne 0 -or -not $TickKeys.Add("$($PartIndex):$Scheduled") -or
                   -not $Miss.reason) { $Incomplete=$true; continue }
                $Parts[$PartIndex].missedTicks++
            }
            $ExpectedTicks=[int]$Plan.phases[0].durationSeconds+[int]$Plan.phases[2].durationSeconds
            if($TickKeys.Count -ne $ExpectedTicks){$Incomplete=$true}
            $Entered=[long]$Item.pauseEnteredQpc; $Exited=[long]$Item.pauseExitedQpc
            $PauseObserved=($Entered -ge $Phases[1].startQpc -and $Entered -lt $Phases[1].endQpc -and
                            $Exited -ge $Phases[2].startQpc -and $Exited -lt $Phases[2].endQpc -and $Exited -ge $Entered)
            $Recovered=($Parts[2].verifiedBytes -gt 0)
            $Healthy=($PauseObserved -and $Crossings -eq 0 -and $Errors -eq 0 -and $Missed.Count -eq 0 -and
                      $Parts[0].verifiedBytes -gt 0 -and $Recovered -and [long]$Item.completedQpc -ge $Phases[2].endQpc)
            if(-not $Healthy){$Degraded=$true}
            $Connections.Add(@{index=$Index;status=if($Healthy){'OBSERVED'}else{'DEGRADED'};
                pauseEnteredQpc=$Entered;pauseExitedQpc=$Exited;pauseObserved=$PauseObserved;
                crossedPhaseOperations=$Crossings;outsidePhaseBytes=$OutsideBytes;errors=$Errors;missedTicks=$Missed.Count;
                firstRecoveryVerifiedQpc=if($Recovered){$Parts[2].firstVerifiedQpc}else{$null};
                firstRecoveryVerifiedMs=if($Recovered){1000.0*($Parts[2].firstVerifiedQpc-$Phases[2].startQpc)/$Hz}else{$null};
                phases=$Parts})
        }
        $Groups.Add(@{kind=$Spec.kind;plannedConnections=[int]$Spec.connections;observedConnections=$Items.Count;
            status=if($Incomplete){'INCOMPLETE'}elseif($Degraded){'DEGRADED'}else{'OBSERVED'};
            connections=$Connections.ToArray()})
    }
    if($Entries.Count -ne [int](($Plan.slowGroups.connections | Measure-Object -Sum).Sum)) {
        foreach($Group in $Groups){$Group.status='INCOMPLETE'}
    }
    return $Groups.ToArray()
}

function Get-HarnessResourceReturn {
    param($Samples, $Phases)
    $ByPhase=@(foreach($Phase in $Phases){
        ,@($Phase.resourceSampleIndices | ForEach-Object { $Samples[[int]$_] } |
            Where-Object { $_.PSObject.Properties['role'] -and $_.role -eq 'ingress' -and
                $_.PSObject.Properties['status'] -and $_.status -eq 'ok' -and
                $_.PSObject.Properties['privateBytes'] -and $null -ne $_.privateBytes -and
                $_.PSObject.Properties['workingSetBytes'] -and $null -ne $_.workingSetBytes } |
            Sort-Object qpcAfter)
    })
    if($ByPhase.Count -ne 3 -or $ByPhase[0].Count -eq 0 -or $ByPhase[1].Count -eq 0 -or $ByPhase[2].Count -eq 0) {
        return @{status='INCOMPLETE';reason='missing ingress samples in one or more phases'}
    }
    $Steady=$ByPhase[0][-1]; $Recovery=$ByPhase[2][-1]
    $PeakPrivate=@($ByPhase[1] | Sort-Object privateBytes -Descending)[0]
    $PeakWorking=@($ByPhase[1] | Sort-Object workingSetBytes -Descending)[0]
    return @{status='MEASURED';steadyEnd=$Steady;burstPeakPrivate=$PeakPrivate;burstPeakWorkingSet=$PeakWorking;
        recoveryEnd=$Recovery;privateDeltaFromBurstPeak=[long]$Recovery.privateBytes-[long]$PeakPrivate.privateBytes;
        workingSetDeltaFromBurstPeak=[long]$Recovery.workingSetBytes-[long]$PeakWorking.workingSetBytes;
        method='signed differences between sampled burst maxima and final in-phase recovery sample; no claim about unsampled peaks or full resource recovery'}
}

# QPC samples remain in the arm; phase entries refer to their original indices.
function Get-HarnessOverloadMetrics {
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)]$Client,
        [Parameter(Mandatory)]$Window, [AllowEmptyCollection()]$ProcessSamples,
        [double]$MaximumLagPeriods, [int]$RecoveryStableSeconds=5)
    if ($Plan.schema -ne 'PrismOverloadReplay/1' -or @($Plan.phases).Count -ne 3 -or
        [long]$Window.qpcFrequency -le 0 -or $RecoveryStableSeconds -lt 1 -or $MaximumLagPeriods -lt 0) {
        throw 'Invalid overload metric inputs.'
    }
    $Hz=[long]$Window.qpcFrequency; $T0=[long]$Window.t0; $T1=[long]$Window.t1
    $Phases=[Collections.Generic.List[object]]::new()
    foreach($Spec in $Plan.phases) {
        $Start=$T0+[long][Math]::Floor(([decimal]$Spec.startMicros*$Hz)/1000000)
        $End=$Start+[long]$Spec.durationSeconds*$Hz
        $Users=@(for($User=0;$User -lt [int]$Plan.users;++$User) {
            @{user=$User;plannedChurn=0;completedChurn=0;failedChurn=0;
              plannedPersistent=0;completedPersistent=0;failedPersistent=0;
              persistentVerifiedBytes=[long]0;persistentProgressBytes=[long]0;errors=[Collections.Generic.List[object]]::new()}
        })
        $Buckets=@(for($Second=0;$Second -lt [int]$Spec.durationSeconds;++$Second) {
            @{second=$Second;planned=0;completed=0;failures=0;missing=0;late=0;
              lagViolations=0;withinSecond=0;persistentVerifiedBytes=[long]0;persistentProgressBytes=[long]0;usersSeen=[bool[]]::new([int]$Plan.users);qualified=$false}
        })
        $Phases.Add(@{name=$Spec.name;startQpc=$Start;endQpc=$End;ratePerSecond=[int]$Spec.ratePerSecond;
            users=$Users;buckets=$Buckets;resourceSampleIndices=[Collections.Generic.List[int]]::new()})
    }
    $Entries=@{}; $Issues=[Collections.Generic.List[string]]::new()
    $Events=@($Plan.events); $Requests=@($Client.requests)
    if($T1 -lt $Phases[2].endQpc){$Issues.Add('offered_window_exceeds_measurement')}
    foreach($Request in $Requests) {
        $Index=[int]$Request.index
        if($Index -lt 0 -or $Index -ge $Events.Count -or $Entries.ContainsKey($Index)) {
            $Issues.Add("invalid_or_duplicate_index:$Index"); continue
        }
        $Entries[$Index]=$Request
    }
    for($Index=0;$Index -lt $Events.Count;++$Index) {
        $Event=$Events[$Index]; $Offset=[long]$Event.offsetMicros
        $PhaseIndex=if($Offset -lt [long]$Plan.phases[1].startMicros){0}elseif($Offset -lt [long]$Plan.phases[2].startMicros){1}else{2}
        $Phase=$Phases[$PhaseIndex]; $Spec=$Plan.phases[$PhaseIndex]
        $Second=[int][Math]::Floor(($Offset-[long]$Spec.startMicros)/1000000.0)
        if($Second -lt 0 -or $Second -ge $Phase.buckets.Count -or [int]$Event.user -lt 0 -or [int]$Event.user -ge $Phase.users.Count) {
            $Issues.Add("invalid_planned_event:$Index"); continue
        }
        $Bucket=$Phase.buckets[$Second]; $User=$Phase.users[[int]$Event.user]
        $IsPersistent=$Event.kind -eq 'persistent'; $Bucket.planned++; $Bucket.usersSeen[[int]$Event.user]=$true
        if($IsPersistent){$User.plannedPersistent++}else{$User.plannedChurn++}
        $ErrorText=''; $Request=$null
        if(-not $Entries.ContainsKey($Index)) { $ErrorText='client:missing result'; $Bucket.missing++; $Issues.Add("missing_index:$Index") }
        else { $Request=$Entries[$Index]; if($Request.PSObject.Properties['error']){$ErrorText=[string]$Request.error} }
        $Scheduled=$T0+[long][Math]::Floor(([decimal]$Offset*$Hz)/1000000)
        $Start=0L; $End=0L
        if($null -ne $Request) {
            if($Request.PSObject.Properties['startQpc']){$Start=[long]$Request.startQpc}
            if($Request.PSObject.Properties['completeQpc']){$End=[long]$Request.completeQpc}
            if([long]$Request.scheduledQpc -ne $Scheduled) { $Issues.Add("scheduled_qpc_mismatch:$Index"); $ErrorText='client:scheduled QPC mismatch' }
            if($Request.PSObject.Properties['kind'] -and $Request.kind -ne $Event.kind) { $Issues.Add("kind_mismatch:$Index"); $ErrorText='client:kind mismatch' }
            if($Request.PSObject.Properties['kind'] -and [int]$Request.user -ne [int]$Event.user) { $Issues.Add("user_mismatch:$Index"); $ErrorText='client:user mismatch' }
        }
        $Lag=if($Start -ge $Scheduled){([double]($Start-$Scheduled)/$Hz)*[double]$Spec.ratePerSecond}else{-1.0}
        if($Lag -lt 0 -or $Lag -gt $MaximumLagPeriods){$Bucket.lagViolations++}
        if(-not $ErrorText -and ($Start -lt $Scheduled -or $End -lt $Start -or $End -le 0)){$ErrorText='client:invalid completion'}
        if(-not $ErrorText -and $End -gt $T1){$ErrorText='client:completion after window';$Bucket.late++}
        if($ErrorText) {
            $Bucket.failures++
            if($IsPersistent){$User.failedPersistent++}else{$User.failedChurn++}
            $User.errors.Add(@{index=$Index;kind=$Event.kind;offsetMicros=$Offset;error=$ErrorText})
        } else {
            $Bucket.completed++
            if($End -le $Phase.startQpc+([long]$Second+1)*$Hz){$Bucket.withinSecond++}
            if($IsPersistent){
                $User.completedPersistent++;$User.persistentVerifiedBytes += [long]$Event.payloadBytes;$Bucket.persistentVerifiedBytes += [long]$Event.payloadBytes
                foreach($ProgressPhase in $Phases) {
                    if($End -ge $ProgressPhase.startQpc -and $End -lt $ProgressPhase.endQpc) {
                        $ProgressSecond=[int][Math]::Floor(($End-$ProgressPhase.startQpc)/[double]$Hz)
                        $ProgressPhase.buckets[$ProgressSecond].persistentProgressBytes += [long]$Event.payloadBytes
                        $ProgressPhase.users[[int]$Event.user].persistentProgressBytes += [long]$Event.payloadBytes
                        break
                    }
                }
            } else{$User.completedChurn++}
        }
    }
    $Samples=@(if($null -ne $ProcessSamples){$ProcessSamples})
    for($Index=0;$Index -lt $Samples.Count;++$Index) {
        $Sample=$Samples[$Index]
        if($null -eq $Sample){continue}
        foreach($Phase in $Phases) {
            if([long]$Sample.qpcBefore -ge $Phase.startQpc -and [long]$Sample.qpcAfter -le $Phase.endQpc -and
               [long]$Sample.qpcAfter -ge [long]$Sample.qpcBefore) { $Phase.resourceSampleIndices.Add($Index); break }
        }
    }
    foreach($Phase in $Phases) {
        foreach($Bucket in $Phase.buckets) {
            $Bucket.qualified=($Bucket.planned -eq 2*$Phase.ratePerSecond -and $Bucket.completed -eq $Bucket.planned -and
                $Bucket.withinSecond -eq $Bucket.planned -and $Bucket.failures -eq 0 -and $Bucket.lagViolations -eq 0)
        }
    }
    $State='INCOMPLETE'; $RecoveryMs=$null
    if($Issues.Count -eq 0 -and $Requests.Count -eq $Events.Count) {
        $Baseline=@($Phases[0].buckets); $Burst=@($Phases[1].buckets); $Recovery=@($Phases[2].buckets)
        $BaselineUsers=[Collections.Generic.HashSet[int]]::new(); $BaselineConsecutive=0
        for($Index=$Baseline.Count-1;$Index -ge 0 -and $Baseline[$Index].qualified;--$Index) {
            $BaselineConsecutive++
            for($User=0;$User -lt [int]$Plan.users;++$User){if($Baseline[$Index].usersSeen[$User]){[void]$BaselineUsers.Add($User)}}
        }
        if($Baseline.Count -lt $RecoveryStableSeconds -or $Recovery.Count -lt $RecoveryStableSeconds) { $State='INSUFFICIENT_DURATION' }
        elseif($BaselineConsecutive -lt $RecoveryStableSeconds -or $BaselineUsers.Count -ne [int]$Plan.users) { $State='BASELINE_NOT_STABLE' }
        elseif(@($Burst | Where-Object { -not $_.qualified }).Count -eq 0) { $State='NO_OBSERVED_DEGRADATION' }
        else {
            $State='NOT_OBSERVED'; $Consecutive=0; $Seen=[Collections.Generic.HashSet[int]]::new()
            foreach($Bucket in $Recovery) {
                if($Bucket.qualified){
                    $Consecutive++
                    for($User=0;$User -lt [int]$Plan.users;++$User){if($Bucket.usersSeen[$User]){[void]$Seen.Add($User)}}
                } else { $Consecutive=0; $Seen.Clear() }
                if($Consecutive -ge $RecoveryStableSeconds -and $Seen.Count -eq [int]$Plan.users) {
                    $State='OBSERVED_QUIET_WINDOW'; $RecoveryMs=1000*($Bucket.second+1); break
                }
            }
        }
    }
    [pscustomobject]@{schema='PrismOverloadMetrics/1';status=if($Issues.Count){'INCOMPLETE'}else{'MEASURED'};
        requestCount=$Requests.Count;plannedEvents=$Events.Count;issues=$Issues.ToArray();phases=$Phases.ToArray();
        recovery=@{status=$State;elapsedMs=$RecoveryMs;stableSeconds=$RecoveryStableSeconds;
            maxScheduleLagPeriods=$MaximumLagPeriods;criterion='baseline and recovery each have at least the specified consecutive qualified seconds covering all users; burst has an unqualified second; every planned response is verified within its scheduled second with no lag violation'};
        slowGroups=@(Get-HarnessSlowEvidence $Plan $Client $Phases $Hz);
        resourceReturn=Get-HarnessResourceReturn $Samples $Phases;
        resourceCurve='indices into arm.processSamples; only samples wholly inside each phase are indexed';
        attribution='request outcomes use scheduled phase; persistentProgressBytes uses actual completion phase' }
}

Export-ModuleMember -Function Get-HarnessOverloadMetrics
