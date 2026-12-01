Set-StrictMode -Version Latest

function Get-HarnessRoot {
    [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
}

function Get-PrismRepositoryRoot {
    [IO.Path]::GetFullPath((Join-Path (Get-HarnessRoot) '../../../..'))
}

Export-ModuleMember -Function Get-HarnessRoot,Get-PrismRepositoryRoot
