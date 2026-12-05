Set-StrictMode -Version Latest

function Get-HarnessDynamicRange {
    param([ValidateSet('tcp','udp')][string]$Protocol)
    $Output = & netsh.exe interface ipv4 show dynamicport $Protocol
    if ($LASTEXITCODE -ne 0) { throw "Unable to inspect dynamic $Protocol range." }
    $Numbers = @($Output | ForEach-Object { if ($_ -match ':\s*(\d+)\s*$') { [int]$Matches[1] } })
    if ($Numbers.Count -ne 2 -or $Numbers[0] -lt 1 -or $Numbers[1] -lt 1 -or $Numbers[0]+$Numbers[1] -gt 65536) {
        throw "Invalid dynamic $Protocol range."
    }
    return [pscustomobject]@{protocol=$Protocol;start=$Numbers[0];count=$Numbers[1];end=$Numbers[0]+$Numbers[1]-1}
}

function Get-HarnessPortBudget {
    param([int]$Rate, [int]$DurationSeconds, [int]$DynamicLegs = 3, [long]$PlannedRequests = 0)
    if ($Rate -lt 1 -or $DurationSeconds -lt 1 -or $DynamicLegs -lt 0) { throw 'Invalid churn budget inputs.' }
    $Range=Get-HarnessDynamicRange 'tcp'
    $Properties=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $Ports=[Collections.Generic.HashSet[int]]::new()
    $Connections=@($Properties.GetActiveTcpConnections())
    foreach ($Connection in $Connections) {
        $Endpoints=@($Connection.LocalEndPoint)
        if ([Net.IPAddress]::IsLoopback($Connection.LocalEndPoint.Address) -and [Net.IPAddress]::IsLoopback($Connection.RemoteEndPoint.Address)) { $Endpoints+=@($Connection.RemoteEndPoint) }
        foreach ($Endpoint in $Endpoints) {
            if ($Endpoint.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and $Endpoint.Port -ge $Range.start -and $Endpoint.Port -le $Range.end) { [void]$Ports.Add($Endpoint.Port) }
        }
    }
    foreach ($Endpoint in $Properties.GetActiveTcpListeners()) {
        if ($Endpoint.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and $Endpoint.Port -ge $Range.start -and $Endpoint.Port -le $Range.end) { [void]$Ports.Add($Endpoint.Port) }
    }
    $GrowthLimit=[Math]::Min(4096,[Math]::Floor($Range.count/4))
    $Usable=[Math]::Max(0,[Math]::Min($GrowthLimit,[Math]::Floor($Range.count/2)-$Ports.Count))
    if ($PlannedRequests -lt 0) { throw 'Invalid planned request count.' }
    $Requests=if ($PlannedRequests -gt 0) { $PlannedRequests } else { [long]$Rate*$DurationSeconds }
    $Expected=$Requests*$DynamicLegs
    return [pscustomobject]@{
        tcpRange=$Range; initiallyUsed=$Ports.Count; guardGrowthLimit=$GrowthLimit
        guardRemainingBeforeHalfRange=$Usable; plannedRequests=$Requests
        dynamicLegsPerRequest=$DynamicLegs; conservativeNewPorts=$Expected
        safetyReservePorts=[Math]::Ceiling($Usable*0.2)
        admissible=($Expected -le [Math]::Floor($Usable*0.8))
        assumption='No TIME_WAIT reuse during the requested window; loopback local and remote ports both counted as in Prism guard.'
    }
}

function New-HarnessPortReservations {
    param([Parameter(Mandatory)][AllowEmptyCollection()][Collections.Generic.HashSet[int]]$Used)
    $TcpRange=Get-HarnessDynamicRange 'tcp'; $UdpRange=Get-HarnessDynamicRange 'udp'
    for ($Base=20000; $Base -lt 49150; $Base+=3) {
        $Reservations=[Collections.Generic.List[object]]::new()
        try {
            $Roles=@('target','ingress','front')
            for ($Index=0; $Index -lt $Roles.Count; ++$Index) {
                $Role=$Roles[$Index]; $Port=$Base+$Index
                if ($Used.Contains($Port) -or ($Port -ge $TcpRange.start -and $Port -le $TcpRange.end) -or
                    ($Port -ge $UdpRange.start -and $Port -le $UdpRange.end)) { throw 'Candidate port unavailable.' }
                $Tcp=$null; $Udp=$null
                try {
                    $Tcp=[Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,[Net.Sockets.SocketType]::Stream,[Net.Sockets.ProtocolType]::Tcp)
                    $Tcp.ExclusiveAddressUse=$true; $Tcp.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,$Port)); $Tcp.Listen(1)
                    $Udp=[Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,[Net.Sockets.SocketType]::Dgram,[Net.Sockets.ProtocolType]::Udp)
                    $Udp.ExclusiveAddressUse=$true; $Udp.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,$Port))
                    $Reservations.Add([pscustomobject]@{role=$Role;port=$Port;tcp=$Tcp;udp=$Udp;released=$false})
                } catch {
                    if ($Tcp) { $Tcp.Dispose() }; if ($Udp) { $Udp.Dispose() }
                    throw
                }
            }
            foreach ($Reservation in $Reservations) { [void]$Used.Add($Reservation.port) }
            return @($Reservations)
        } catch {
            foreach ($Reservation in $Reservations) { $Reservation.tcp.Dispose(); $Reservation.udp.Dispose() }
        }
    }
    throw 'No contiguous three-port block supports both TCP and UDP outside the dynamic ranges.'
}

function Release-HarnessPortReservation {
    param([Parameter(Mandatory)]$Reservation)
    if (-not $Reservation.released) {
        $Reservation.tcp.Dispose(); $Reservation.udp.Dispose(); $Reservation.released=$true
    }
}

function New-HarnessSourcePortReservation {
    param([Parameter(Mandatory)][ValidateRange(1,5000)][int]$Count, [Parameter(Mandatory)][AllowEmptyCollection()][Collections.Generic.HashSet[int]]$Used)
    $Range=Get-HarnessDynamicRange 'tcp'
    for ($Start=22000; $Start+$Count-1 -lt 49152; $Start+=$Count) {
        $End=$Start+$Count-1
        if ($End -ge $Range.start -and $Start -le $Range.end) { continue }
        $Sockets=[Collections.Generic.List[Net.Sockets.Socket]]::new()
        try {
            for ($Port=$Start; $Port -le $End; ++$Port) {
                if ($Used.Contains($Port)) { throw 'Port block overlaps a prior task allocation.' }
                $Socket=[Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,[Net.Sockets.SocketType]::Stream,[Net.Sockets.ProtocolType]::Tcp)
                try { $Socket.ExclusiveAddressUse=$true; $Socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,$Port)); $Sockets.Add($Socket) }
                catch { $Socket.Dispose(); throw }
            }
            for ($Port=$Start; $Port -le $End; ++$Port) { [void]$Used.Add($Port) }
            return [pscustomobject]@{start=$Start;end=$End;count=$Count;sockets=$Sockets;released=$false}
        } catch { foreach ($Socket in $Sockets) { $Socket.Dispose() } }
    }
    throw 'No contiguous task-owned TCP source-port range was available.'
}

function Release-HarnessSourcePortReservation {
    param([Parameter(Mandatory)]$Reservation)
    if (-not $Reservation.released) {
        foreach ($Socket in $Reservation.sockets) { $Socket.Dispose() }
        $Reservation.released=$true
    }
}

# Count distinct dynamic ports belonging to the previous arm's loopback target, including TIME_WAIT.
function Get-HarnessTargetPortSnapshot {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Connections,
        [Parameter(Mandatory)][int]$TargetPort, [Parameter(Mandatory)]$Range)
    $Ports=[Collections.Generic.HashSet[int]]::new(); $States=@{}
    foreach ($Connection in $Connections) {
        $Local=$Connection.LocalEndPoint; $Remote=$Connection.RemoteEndPoint
        if ($Local.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
            $Remote.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
            -not $Local.Address.Equals([Net.IPAddress]::Loopback) -or
            -not $Remote.Address.Equals([Net.IPAddress]::Loopback)) { continue }
        $Port=if ($Local.Port -eq $TargetPort) { $Remote.Port } elseif ($Remote.Port -eq $TargetPort) { $Local.Port } else { continue }
        if ($Port -lt $Range.start -or $Port -gt $Range.end) { continue }
        [void]$Ports.Add([int]$Port)
        $State=[string]$Connection.State
        if (-not $States.ContainsKey($State)) { $States[$State]=0 }
        $States[$State]++
    }
    return [pscustomobject]@{targetPort=$TargetPort;dynamicPortCount=$Ports.Count;ports=@($Ports | Sort-Object);stateRows=$States}
}

function Wait-HarnessTargetPortQuiescence {
    param([Parameter(Mandatory)][int]$TargetPort, [Parameter(Mandatory)]$Range,
        [ValidateRange(1,600)][int]$TimeoutSeconds=300)
    if ($TargetPort -lt 1 -or $TargetPort -gt 65535) { throw 'Invalid prior target port.' }
    $Watch=[Diagnostics.Stopwatch]::StartNew(); $Samples=[Collections.Generic.List[object]]::new()
    $Initial=$null; $Last=$null; $Failure=''
    while ($true) {
        try {
            $Connections=@([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections())
            $Last=Get-HarnessTargetPortSnapshot -Connections $Connections -TargetPort $TargetPort -Range $Range
        } catch { $Failure=$_.Exception.Message; break }
        if ($null -eq $Initial) { $Initial=$Last }
        $Samples.Add([pscustomobject]@{elapsedMs=[long]$Watch.ElapsedMilliseconds;dynamicPortCount=$Last.dynamicPortCount;stateRows=$Last.stateRows})
        if ($Last.dynamicPortCount -eq 0 -or $Watch.Elapsed.TotalSeconds -ge $TimeoutSeconds) { break }
        $RemainingMs=[Math]::Max(1,[long]($TimeoutSeconds*1000)-$Watch.ElapsedMilliseconds)
        Start-Sleep -Milliseconds ([int][Math]::Min(2000,$RemainingMs))
    }
    return [pscustomobject]@{targetPort=$TargetPort;range=$Range;timeoutSeconds=$TimeoutSeconds;
        elapsedMs=[long]$Watch.ElapsedMilliseconds;cleared=($null -ne $Last -and $Last.dynamicPortCount -eq 0);
        initial=$Initial;last=$Last;samples=@($Samples);error=$Failure}
}

# A successful mixed result must prove each actual source endpoint against the immutable replay order.
function Test-HarnessTrojanMixedSourceEvidence {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Events,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Requests,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$ReadyPorts, [int]$SourceStart)
    $Issues=[Collections.Generic.List[string]]::new(); $ByIndex=@{}
    $Duplicates=0; $Missing=0; $Mismatch=0; $Unverified=0; $Short=0; $Persistent=0
    if ($SourceStart -lt 1 -or $SourceStart -gt 65536-3008) { $Issues.Add('invalid_source_range') }
    if ($ReadyPorts.Count -ne 8) { $Issues.Add('persistent_source_count') }
    for ($User=0; $User -lt [Math]::Min(8,$ReadyPorts.Count); ++$User) {
        if ([int]$ReadyPorts[$User] -ne $SourceStart+$User) { $Mismatch++ }
    }
    foreach ($Request in $Requests) {
        if ($null -eq $Request -or -not $Request.PSObject.Properties['index']) { $Mismatch++; continue }
        $Index=[int]$Request.index
        if ($ByIndex.ContainsKey($Index)) { $Duplicates++ } else { $ByIndex[$Index]=$Request }
    }
    for ($Index=0; $Index -lt $Events.Count; ++$Index) {
        $Event=$Events[$Index]; $User=[int]$Event.user
        if ($Event.kind -eq 'churn') { $Expected=$SourceStart+8+$Short; $Short++ }
        elseif ($Event.kind -eq 'persistent') { $Expected=$SourceStart+$User; $Persistent++ }
        else { $Mismatch++; continue }
        if ($User -lt 0 -or $User -ge 8) { $Mismatch++ }
        if (-not $ByIndex.ContainsKey($Index)) { $Missing++; continue }
        $Request=$ByIndex[$Index]
        if (-not $Request.PSObject.Properties['sourcePort'] -or [int]$Request.sourcePort -ne $Expected -or
            -not $Request.PSObject.Properties['user'] -or [int]$Request.user -ne $User -or
            -not $Request.PSObject.Properties['kind'] -or [string]$Request.kind -ne [string]$Event.kind) { $Mismatch++ }
        if (-not $Request.PSObject.Properties['sourceVerified'] -or -not [bool]$Request.sourceVerified) { $Unverified++ }
    }
    if ($Events.Count -ne 6000 -or $Short -ne 3000 -or $Persistent -ne 3000) { $Issues.Add('unexpected_replay_plan') }
    if ($Requests.Count -ne $Events.Count -or $Missing -gt 0) { $Issues.Add('missing_request_evidence') }
    if ($Duplicates -gt 0) { $Issues.Add('duplicate_request_index') }
    if ($Mismatch -gt 0) { $Issues.Add('source_or_event_mismatch') }
    if ($Unverified -gt 0) { $Issues.Add('source_not_verified') }
    return [pscustomobject]@{valid=($Issues.Count -eq 0);sourceStart=$SourceStart;sourceEnd=$SourceStart+3007;
        plannedLong=8;plannedShort=$Short;plannedEvents=$Events.Count;observedRequests=$Requests.Count;
        readyLongPorts=@($ReadyPorts);missing=$Missing;mismatched=$Mismatch;unverified=$Unverified;duplicates=$Duplicates;issues=@($Issues)}
}

# Verify the release receipts and the independently observed target EOF times.
function Test-HarnessTrojanMixedRetention {
    param([AllowNull()]$Client, [AllowNull()]$Target, [AllowNull()]$Window, [int]$SourceStart)
    $Issues=[Collections.Generic.List[string]]::new(); $ReleaseUsers=@{}; $TargetUsers=@{}
    $Releases=@(if($null -ne $Client -and $Client.PSObject.Properties['persistentReleases']){$Client.persistentReleases})
    $Ends=@(if($null -ne $Target -and $Target.PSObject.Properties['mixedTargetReceipts']){$Target.mixedTargetReceipts})
    $T0=0L; $T1=0L; $Hz=0L
    if($null -ne $Window -and $Window.PSObject.Properties['t0'] -and $Window.PSObject.Properties['t1'] -and $Window.PSObject.Properties['qpcFrequency']) {
        $T0=[long]$Window.t0; $T1=[long]$Window.t1; $Hz=[long]$Window.qpcFrequency
    }
    if($T0 -le 0 -or $T1 -le $T0 -or $Hz -le 0) { $Issues.Add('invalid_window') }
    foreach($Entry in @($Client,$Target)) {
        if($null -eq $Entry -or -not $Entry.PSObject.Properties['qpcFrequency'] -or [long]$Entry.qpcFrequency -ne $Hz -or
           -not $Entry.PSObject.Properties['window'] -or $null -eq $Entry.window -or
           -not $Entry.window.PSObject.Properties['t0'] -or [long]$Entry.window.t0 -ne $T0 -or
           -not $Entry.window.PSObject.Properties['t1'] -or [long]$Entry.window.t1 -ne $T1) { $Issues.Add('receipt_window_mismatch') }
    }
    if($Releases.Count -ne 8) { $Issues.Add('release_count') }
    if($Ends.Count -ne 8) { $Issues.Add('target_receipt_count') }
    foreach($Receipt in $Releases) {
        if($null -eq $Receipt -or -not $Receipt.PSObject.Properties['user'] -or -not $Receipt.PSObject.Properties['sourcePort'] -or
           -not $Receipt.PSObject.Properties['releaseQpc'] -or -not $Receipt.PSObject.Properties['closeQpc']) { $Issues.Add('release_missing_fields'); continue }
        $User=[int]$Receipt.user
        if($User -lt 0 -or $User -ge 8 -or $ReleaseUsers.ContainsKey($User)) { $Issues.Add('release_user_mismatch'); continue }
        $ReleaseUsers[$User]=$true
        if([int]$Receipt.sourcePort -ne $SourceStart+$User -or [long]$Receipt.releaseQpc -lt $T1 -or
           [long]$Receipt.closeQpc -lt [long]$Receipt.releaseQpc -or
           ($Receipt.PSObject.Properties['error'] -and $Receipt.error)) { $Issues.Add('invalid_release') }
    }
    foreach($Receipt in $Ends) {
        if($null -eq $Receipt -or -not $Receipt.PSObject.Properties['user'] -or -not $Receipt.PSObject.Properties['startQpc'] -or
           -not $Receipt.PSObject.Properties['endQpc'] -or -not $Receipt.PSObject.Properties['earlyEof']) { $Issues.Add('target_missing_fields'); continue }
        $User=[int]$Receipt.user
        if($User -lt 0 -or $User -ge 8 -or $TargetUsers.ContainsKey($User)) { $Issues.Add('target_user_mismatch'); continue }
        $TargetUsers[$User]=$true
        if([long]$Receipt.startQpc -le 0 -or [long]$Receipt.startQpc -gt $T0 -or [long]$Receipt.endQpc -lt $T1 -or
           [bool]$Receipt.earlyEof -or ($Receipt.PSObject.Properties['error'] -and $Receipt.error)) { $Issues.Add('invalid_target_eof') }
    }
    return [pscustomobject]@{valid=($Issues.Count -eq 0);plannedConnections=8;clientReleases=$Releases.Count;
        targetReceipts=$Ends.Count;releaseUsers=$ReleaseUsers.Count;targetUsers=$TargetUsers.Count;t1=$T1;issues=@($Issues)}
}

Export-ModuleMember -Function Get-HarnessDynamicRange, Get-HarnessPortBudget, New-HarnessPortReservations, Release-HarnessPortReservation, New-HarnessSourcePortReservation, Release-HarnessSourcePortReservation, Get-HarnessTargetPortSnapshot, Wait-HarnessTargetPortQuiescence, Test-HarnessTrojanMixedSourceEvidence, Test-HarnessTrojanMixedRetention
