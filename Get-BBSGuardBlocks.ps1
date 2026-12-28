#Requires -Version 5.1
<#
.SYNOPSIS
    List IP addresses currently blocked by BBS Guard.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath
)

$root = $PSScriptRoot
$guard = Join-Path $root 'BBSGuard.ps1'
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    & $guard -List
}
else {
    & $guard -List -ConfigPath $ConfigPath
}
exit $LASTEXITCODE
