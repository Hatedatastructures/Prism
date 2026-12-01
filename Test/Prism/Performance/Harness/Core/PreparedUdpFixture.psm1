Set-StrictMode -Version Latest
function Get-PreparedUdpSources {
    param([Parameter(Mandatory)][string]$Repository)
    $Files=@('Test/Prism/Performance/Harness/Fixtures/Go/UdpLadder/Main.go','Test/Prism/Performance/Harness/Fixtures/Go/UdpLadder/Clock_windows.go','Test/Prism/Performance/Harness/Fixtures/Go/go.mod','Test/Prism/Performance/Harness/Fixtures/Go/go.sum')
    $Hashes=[ordered]@{}
    foreach($Name in $Files){$Hashes[$Name]=(Get-FileHash -LiteralPath (Join-Path $Repository $Name) -Algorithm SHA256).Hash}
    return $Hashes
}
function Test-PreparedUdpFixture {
    param([Parameter(Mandatory)][string]$Repository,[Parameter(Mandatory)][string]$ManifestPath)
    $Build=[IO.Path]::GetFullPath((Join-Path $Repository 'build'))
    $ManifestPath=[IO.Path]::GetFullPath($ManifestPath)
    $Owner=[IO.Path]::GetDirectoryName($ManifestPath)
    if(-not [IO.Path]::GetDirectoryName($Owner).Equals($Build,[StringComparison]::OrdinalIgnoreCase) -or
       [IO.Path]::GetFileName($Owner) -notmatch '^MeasurementHarness-\d{8}-\d{6}-[a-fA-F0-9]{32}$' -or
       [IO.Path]::GetFileName($ManifestPath) -ne 'prepared-udp.json' -or
       ((Get-Item -LiteralPath $Owner).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Prepared UDP manifest must be in an owned build scratch directory.' }
    $Record=Get-Content -Raw -LiteralPath $ManifestPath | ConvertFrom-Json -AsHashtable
    if($Record.schema -ne 'PrismPreparedUdpFixture/1' -or $Record.executable -ne 'UdpLadder.exe') { throw 'Invalid prepared UDP manifest.' }
    $Exe=Join-Path $Owner $Record.executable
    if(-not(Test-Path -LiteralPath $Exe -PathType Leaf) -or ((Get-Item -LiteralPath $Exe).Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $Exe).Hash -ne $Record.executableSha256) { throw 'Prepared UDP fixture identity mismatch.' }
    $Current=Get-PreparedUdpSources $Repository
    foreach($Name in $Current.Keys){if(-not $Record.sources.ContainsKey($Name) -or $Record.sources[$Name] -ne $Current[$Name]){throw "Prepared UDP source changed: $Name"}}
    [pscustomobject]@{path=$Exe;sha256=$Record.executableSha256;manifestSha256=(Get-FileHash -LiteralPath $ManifestPath).Hash}
}
Export-ModuleMember -Function Get-PreparedUdpSources,Test-PreparedUdpFixture
