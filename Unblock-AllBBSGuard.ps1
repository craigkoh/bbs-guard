#Requires -Version 5.1
<#
.SYNOPSIS
    Remove every BBS Guard firewall block.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath
)

$root = $PSScriptRoot
$guard = Join-Path $root 'BBSGuard.ps1'
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    & $guard -UnblockAll
}
else {
    & $guard -UnblockAll -ConfigPath $ConfigPath
}
exit $LASTEXITCODE
