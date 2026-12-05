Set-StrictMode -Version Latest

function Get-HarnessSourceIdentity {
    param([Parameter(Mandatory)][string]$Repository)

    $Head = (& git -C $Repository rev-parse HEAD | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $Head -notmatch '^[a-fA-F0-9]{40}$') {
        throw 'Unable to identify the source commit.'
    }
    $Inputs = @(
        'Include/Prism', 'Src/Prism', 'CMakeLists.txt',
        'Scripts/BoostFix.cmake', 'Scripts/SslFix.cmake',
        'Scripts/PatchNgtcp2.cmake', 'Scripts/H3Fix.cmake'
    )
    $FileRecords = & git -C $Repository ls-files -z --cached --others --exclude-standard -- @Inputs
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to list the production inputs.'
    }
    $Files = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($Relative in ($FileRecords -join [char]10).Split([char]0, [StringSplitOptions]::RemoveEmptyEntries)) {
        [void]$Files.Add($Relative)
    }
    if ($Files.Count -eq 0) {
        throw 'No production inputs were found.'
    }
    $Manifest = [Text.StringBuilder]::new()
    foreach ($Relative in $Files) {
        $Path = Join-Path $Repository $Relative
        try {
            $File = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        } catch [Management.Automation.ItemNotFoundException] {
            # 删除后的文件不再出现在内容清单中，暂存状态不影响散列。
            continue
        }
        if ($File -isnot [IO.FileInfo] -or ($File.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unsupported production input: $Relative"
        }
        $Hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
        [void]$Manifest.Append($Relative).Append([char]0).Append($Hash).Append([char]10)
    }
    $Bytes = [Text.Encoding]::UTF8.GetBytes($Manifest.ToString())
    return [pscustomobject]@{
        gitHead = $Head
        sourceSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes))
    }
}

Export-ModuleMember -Function Get-HarnessSourceIdentity
