Set-StrictMode -Version Latest

# 返回 Harness 根目录的绝对路径。
function Get-HarnessRoot {
    [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
}

# 返回 Prism 仓库根目录的绝对路径。
function Get-PrismRepositoryRoot {
    [IO.Path]::GetFullPath((Join-Path (Get-HarnessRoot) '../..'))
}

Export-ModuleMember -Function Get-HarnessRoot,Get-PrismRepositoryRoot
