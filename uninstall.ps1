#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Remove the BBS Guard scheduled task and firewall rules, and reset the folder ACL.
#>
[CmdletBinding()]
param(
    [string]$InstallDir,
    [string]$TaskName = 'BBS-Guard',
    [string]$RuleGroup = 'BBS-Guard'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = $PSScriptRoot
}

$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($task) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed scheduled task '$TaskName'."
}
else {
    Write-Host "Scheduled task '$TaskName' was not found."
}

$rules = @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue)
foreach ($rule in $rules) {
    Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
}
Write-Host ("Removed {0} firewall rule(s) in group '{1}'." -f $rules.Count, $RuleGroup)

if (Test-Path -LiteralPath $InstallDir) {
    icacls $InstallDir /reset /T /C | Out-Null
    Write-Host "Reset the folder ACL on $InstallDir."
}

$configPath = Join-Path $InstallDir 'config.json'
if (Test-Path -LiteralPath $configPath) {
    try {
        $loaded = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        if ($loaded.PSObject.Properties['RuleGroup'] -and $loaded.RuleGroup -and $loaded.RuleGroup -ne $RuleGroup) {
            $extra = @(Get-NetFirewallRule -Group $loaded.RuleGroup -ErrorAction SilentlyContinue)
            foreach ($rule in $extra) {
                Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
            }
        }
    }
    catch {
        # Config may already be unreadable; the default group was already cleared.
    }
}

Write-Host 'BBS Guard is uninstalled. Program files, logs, and config were left in place.'
