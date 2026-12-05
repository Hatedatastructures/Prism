[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Phase,
    [Parameter(Mandatory)][ValidateSet('ss2022-udp','xudp')][string]$Protocol,
    [Parameter(Mandatory)][string]$RuntimeDirectory,
    [Parameter(Mandatory)][string]$ResultPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:PRISM_GUARD_ACTIVE -ne '1') { throw 'Datagram smoke requires the guarded job.' }
Import-Module (Join-Path $PSScriptRoot '../Core/Paths.psm1') -Force
$Repository=(Get-PrismRepositoryRoot)
$RuntimeDirectory=[IO.Path]::GetFullPath($RuntimeDirectory); $ResultPath=[IO.Path]::GetFullPath($ResultPath)
Import-Module (Join-Path $PSScriptRoot '../Platform/WinTrace.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Core/PortBudget.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot '../Adapters/ProtoAds.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../Adapters/VmessAd.psm1') -Force
if (([PrismHarness.Native]::JobCpuFlags() -band 1) -ne 0) { throw 'The guarded job must be uncapped.' }
$Matrix=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../Scenarios/Matrix.v1.json')|ConvertFrom-Json
$Mihomo=Test-HarnessMihomoReference $Repository $Matrix.reference
$Prism=Join-Path $Repository 'build/src/Prism.exe'
$ClientBinary=if($Protocol -eq 'xudp'){Join-Path $RuntimeDirectory 'XudpProbe.exe'}else{Join-Path $RuntimeDirectory 'UdpLadder.exe'}
$TargetBinary=Join-Path $Repository 'build/Test/Prism/Integration/InteropUdpEchoTarget.exe'
foreach ($File in @($Prism,$ClientBinary,$TargetBinary)) { if(-not(Test-Path -LiteralPath $File -PathType Leaf)){throw "Required executable missing: $([IO.Path]::GetFileName($File))"} }
$BinaryHashes=@{prism=(Get-FileHash -LiteralPath $Prism).Hash;mihomo=(Get-FileHash -LiteralPath $Mihomo).Hash;client=(Get-FileHash -LiteralPath $ClientBinary).Hash;target=(Get-FileHash -LiteralPath $TargetBinary).Hash}
$FixtureSources=@{}
if($Protocol -eq 'ss2022-udp') {
    $FixtureSources=@{
        main=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/UdpLadder/Main.go')).Hash
        clock=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/UdpLadder/WinClk.go')).Hash
        goMod=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/go.mod')).Hash
        goSum=(Get-FileHash -LiteralPath (Join-Path $Repository 'Test/Harness/Fixtures/Go/go.sum')).Hash
    }
}
$Roles=@(New-HarnessRoleAssignment @(Get-HarnessTopology))
$Used=[Collections.Generic.HashSet[int]]::new(); $Arms=[Collections.Generic.List[object]]::new()
$Uuid=[guid]::NewGuid().ToString(); $Password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
$Psk=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
$Journal="$ResultPath.journal.jsonl"
function Write-Journal($Value) { [IO.File]::AppendAllText($Journal,(($Value|ConvertTo-Json -Depth 12 -Compress)+"`n"),[Text.UTF8Encoding]::new($false)) }
function Start-Owned([string]$File,[string[]]$Arguments,[string]$Role,[string]$Directory) {
    $Assignment=$Roles|Where-Object role -eq $Role
    $Mask=[uint64]1 -shl [int]$Assignment.logicalProcessors[0].logical
    $Info=[Diagnostics.ProcessStartInfo]::new(); $Info.FileName=$File; $Info.WorkingDirectory=$Directory
    $Info.UseShellExecute=$false; $Info.CreateNoWindow=$true; $Info.RedirectStandardOutput=$true; $Info.RedirectStandardError=$true
    $Info.Environment['GOMAXPROCS']='1'
    if($Role -eq 'client' -and $Protocol -eq 'xudp'){$Info.Environment['PRISM_XUDP_PROBE_UUID']=$Uuid}
    if($Role -eq 'client' -and $Protocol -eq 'ss2022-udp'){$Info.Environment['PRISM_HARNESS_PSK']=$Psk}
    foreach($Argument in $Arguments){[void]$Info.ArgumentList.Add($Argument)}
    $Process=[Diagnostics.Process]::new(); $Process.StartInfo=$Info
    if(-not $Process.Start()){throw "Unable to start $Role."}
    try {
        $Process.ProcessorAffinity=[IntPtr]([int64]$Mask)
        if([uint64]$Process.ProcessorAffinity.ToInt64() -ne $Mask){throw "Affinity mismatch for $Role."}
        $SafeArguments=@($Arguments|ForEach-Object{ $_.Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Psk,'<credential>').Replace($Uuid,'<credential>').Replace($Password,'<credential>') })
        $Owned=[pscustomobject]@{role=$Role;process=$Process;startTicks=$Process.StartTime.ToUniversalTime().Ticks;stdout=$Process.StandardOutput.ReadToEndAsync();stderr=$Process.StandardError.ReadToEndAsync();mask=('0x{0:X}' -f $Mask);executable=[IO.Path]::GetFileName($File);arguments=$SafeArguments}
        Write-Journal @{kind='process_start';role=$Role;pid=$Process.Id;startTicks=$Owned.startTicks;executable=$Owned.executable;arguments=$SafeArguments;affinity=$Owned.mask}
        return $Owned
    } catch { if(-not $Process.HasExited){$Process.Kill();[void]$Process.WaitForExit(5000)}; throw }
}
function Wait-OwnedUdp([int]$Port,$Owned) {
    $Deadline=[DateTime]::UtcNow.AddSeconds(20)
    while([DateTime]::UtcNow -lt $Deadline) {
        if($Owned.process.HasExited){throw "$($Owned.role) exited before UDP readiness ($($Owned.process.ExitCode))."}
        $Endpoint=Get-NetUDPEndpoint -LocalPort $Port -OwningProcess $Owned.process.Id -ErrorAction SilentlyContinue
        if($Endpoint){return}
        Start-Sleep -Milliseconds 100
    }
    throw "$($Owned.role) UDP readiness timed out."
}
function Wait-OwnedTcp([int]$Port,$Owned) {
    $Deadline=[DateTime]::UtcNow.AddSeconds(20)
    while([DateTime]::UtcNow -lt $Deadline) {
        if($Owned.process.HasExited){throw "$($Owned.role) exited before TCP readiness ($($Owned.process.ExitCode))."}
        $Endpoint=Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue|Where-Object OwningProcess -eq $Owned.process.Id
        if($Endpoint){return}
        Start-Sleep -Milliseconds 100
    }
    throw "$($Owned.role) TCP readiness timed out."
}
foreach($Variant in @('prism','mihomo')) {
    $Directory=Join-Path $RuntimeDirectory "$Protocol-$Variant"; [void](New-Item -ItemType Directory -Path $Directory)
    $ServerBinary=if($Variant -eq 'prism'){$Prism}else{$Mihomo}
    $Owned=[Collections.Generic.List[object]]::new(); $Reservations=@(); $Problem=''; $Raw=''; $Verified=$false; $Config=$null; $Feature=$null
    try {
        if((Get-FileHash -LiteralPath $ServerBinary).Hash -ne $BinaryHashes[$Variant]){throw 'Server binary identity changed before arm.'}
        $Reservations=@(New-HarnessPortReservations -Used $Used)
        $TargetReservation=$Reservations|Where-Object role -eq target; $IngressReservation=$Reservations|Where-Object role -eq ingress
        Write-Journal @{kind='port_preflight';arm=$Variant;block=@($Reservations|ForEach-Object{@{role=$_.role;port=$_.port}})}
        $Config=New-HarnessProtocolConfigs -Scenario $Protocol -Repository $Repository -Directory $Directory -IngressPort $IngressReservation.port -FrontPort (($Reservations|Where-Object role -eq front).port) -Uuid $Uuid -Password $Password -Psk $Psk
        $Feature=Test-HarnessProtocolConfigs $Config
        if(-not $Feature.configuredEquivalent){throw "Feature mismatch: $($Feature.issues -join ',')"}
        Release-HarnessPortReservation $TargetReservation
        $Target=Start-Owned $TargetBinary @("$($TargetReservation.port)") 'target' $Directory; $Owned.Add($Target); Wait-OwnedUdp $TargetReservation.port $Target
        Release-HarnessPortReservation $IngressReservation
        if($Variant -eq 'prism'){$Server=Start-Owned $Prism @($Config.prism) 'ingress' $Directory}
        else{$Server=Start-Owned $Mihomo @('-d',$Directory,'-f',$Config.mihomo) 'ingress' $Directory}
        $Owned.Add($Server)
        if($Protocol -eq 'xudp'){Wait-OwnedTcp $IngressReservation.port $Server}else{Wait-OwnedUdp $IngressReservation.port $Server}
        $Arguments=if($Protocol -eq 'xudp'){
            @('-mode','client','-address',"127.0.0.1:$($IngressReservation.port)",'-target',"127.0.0.1:$($TargetReservation.port)",'-warmup','4','-count','64','-size','512')
        }else{
            @('-protocol','ss2022-udp','-server',"127.0.0.1:$($IngressReservation.port)",'-target',"127.0.0.1:$($TargetReservation.port)",'-smoke','-warmup','4','-packets','64','-payload','512','-timeout-ms','2000')
        }
        $Client=Start-Owned $ClientBinary $Arguments 'client' $Directory; $Owned.Add($Client)
        if(-not $Client.process.WaitForExit(30000)){throw 'Datagram client timed out.'}
        $Raw=$Client.stdout.GetAwaiter().GetResult().Replace($Psk,'<credential>').Replace($Uuid,'<credential>')
        $RawError=$Client.stderr.GetAwaiter().GetResult().Replace($Psk,'<credential>').Replace($Uuid,'<credential>')
        if($Protocol -eq 'xudp'){
            $Parsed=$Raw|ConvertFrom-Json -ErrorAction Stop
            $Verified=$Client.process.ExitCode -eq 0 -and $Parsed.packets -eq 64 -and $Parsed.payloadBytes -eq 65536
        }else{
            $Parsed=$Raw|ConvertFrom-Json -ErrorAction Stop
            $Verified=$Client.process.ExitCode -eq 0 -and $Parsed.schema -eq 'PrismUdpSmoke/1' -and $Parsed.status -eq 'complete' -and $Parsed.offered -eq 64 -and $Parsed.completed -eq 64 -and $Parsed.warmup -eq 4 -and $Parsed.payloadBytes -eq 512
        }
        if(-not $Verified){$Problem="Client result failed: $RawError"}
    } catch { $Problem=$_.Exception.Message.Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Psk,'<credential>').Replace($Uuid,'<credential>').Replace($Password,'<credential>') }
    finally {
        foreach($Reservation in $Reservations){Release-HarnessPortReservation $Reservation}
        for($Index=$Owned.Count-1;$Index -ge 0;--$Index){
            $Item=$Owned[$Index]; $Item.process.Refresh()
            if(-not $Item.process.HasExited){
                if($Item.process.StartTime.ToUniversalTime().Ticks -ne $Item.startTicks){throw 'Owned PID identity changed.'}
                $Item.process.Kill(); if(-not $Item.process.WaitForExit(5000)){throw 'Owned process did not exit.'}
            }
        }
    }
    $ProcessRecords=@($Owned|ForEach-Object{[pscustomobject]@{role=$_.role;pid=$_.process.Id;startTicks=$_.startTicks;exitCode=$_.process.ExitCode;affinity=$_.mask;executable=$_.executable;arguments=$_.arguments;stdout=$_.stdout.GetAwaiter().GetResult().Replace($RuntimeDirectory.Replace('\','\\'),'<runtime>').Replace($Repository.Replace('\','\\'),'<workspace>').Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Psk,'<credential>').Replace($Uuid,'<credential>').Replace($Password,'<credential>');stderr=$_.stderr.GetAwaiter().GetResult().Replace($RuntimeDirectory.Replace('\','\\'),'<runtime>').Replace($Repository.Replace('\','\\'),'<workspace>').Replace($RuntimeDirectory,'<runtime>').Replace($Repository,'<workspace>').Replace($Psk,'<credential>').Replace($Uuid,'<credential>').Replace($Password,'<credential>')}})
    try {
        if((Get-FileHash -LiteralPath $ServerBinary).Hash -ne $BinaryHashes[$Variant]){$Verified=$false;$Problem+=' binary_identity_changed_during_arm'}
    } catch { $Verified=$false; $Problem+=' binary_identity_unavailable_after_arm' }
    $Arm=[pscustomobject]@{label="$Protocol-$Variant";implementation=$Variant;error=$Problem;features=$Feature;contract=if($Config){$Config.contract}else{$null};configHashes=if($Config){$Config.hashes}else{@{}};processes=$ProcessRecords;workload=@{status=if($Verified){'verified'}else{'failed'};verifiedBytes=if($Verified){64*512}else{0};raw=$Raw}}
    $Arms.Add($Arm); Write-Journal @{kind='arm_end';arm=$Variant;verified=$Verified;error=$Problem;processes=$ProcessRecords}
}
$Failed=@($Arms|Where-Object {$_.workload.status -ne 'verified'}).Count
$Output=@{schema='PrismMeasurementHarnessSelfTest/1';phase=$Phase;protocol=$Protocol;purpose='interop-diagnostic-only';matrixVersion=$Matrix.version;qpcFrequency=[PrismHarness.Native]::Frequency();assessment=@{status='INTEROP_ONLY';valid=$false;reasons=@('not_a_qpc_aligned_performance_measurement')};arms=@($Arms);binaryHashes=$BinaryHashes;fixtureSourceHashesAtRun=$FixtureSources}
$Output|ConvertTo-Json -Depth 20|Set-Content -LiteralPath $ResultPath -Encoding utf8NoBOM
[pscustomobject]@{phase=$Phase;protocol=$Protocol;interop=if($Failed){'FAIL'}else{'PASS'};arms=$Arms.Count;errors=@($Arms|ForEach-Object error)}|ConvertTo-Json -Compress
