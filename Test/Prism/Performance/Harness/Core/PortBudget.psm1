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
    param([int]$Rate, [int]$DurationSeconds, [int]$DynamicLegs = 3)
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
    $Expected=[long]$Rate*$DurationSeconds*$DynamicLegs
    return [pscustomobject]@{
        tcpRange=$Range; initiallyUsed=$Ports.Count; guardGrowthLimit=$GrowthLimit
        guardRemainingBeforeHalfRange=$Usable; plannedRequests=[long]$Rate*$DurationSeconds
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

Export-ModuleMember -Function Get-HarnessDynamicRange, Get-HarnessPortBudget, New-HarnessPortReservations, Release-HarnessPortReservation, New-HarnessSourcePortReservation, Release-HarnessSourcePortReservation
