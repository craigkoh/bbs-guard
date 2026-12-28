#Requires -Version 5.1
<#
.SYNOPSIS
    Remove one BBS Guard firewall block.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$IpAddress,

    [string]$ConfigPath
)

$root = $PSScriptRoot
$guard = Join-Path $root 'BBSGuard.ps1'
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    & $guard -Unblock $IpAddress
}
else {
    & $guard -Unblock $IpAddress -ConfigPath $ConfigPath
}
exit $LASTEXITCODE
