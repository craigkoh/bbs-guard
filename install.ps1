#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install BBS Guard as a scheduled task and lock the folder to administrators.

.DESCRIPTION
    Copies nothing by default: run this from the folder where BBS Guard lives,
    for example C:\BBSGuard. Creates config.json from the example if needed,
    registers a SYSTEM startup task that is disabled until you enable it, and
    restricts the folder ACL to Administrators and SYSTEM.
#>
[CmdletBinding()]
param(
    [string]$InstallDir,
    [string]$TaskName = 'BBS-Guard'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = $PSScriptRoot
}

$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$scriptPath = Join-Path $InstallDir 'BBSGuard.ps1'
$examplePath = Join-Path $InstallDir 'config.example.json'
$configPath = Join-Path $InstallDir 'config.json'

if (-not (Test-Path -LiteralPath $scriptPath)) {
    throw "BBSGuard.ps1 was not found in $InstallDir"
}

if (-not (Test-Path -LiteralPath $configPath)) {
    if (-not (Test-Path -LiteralPath $examplePath)) {
        throw "config.example.json was not found in $InstallDir"
    }
    Copy-Item -LiteralPath $examplePath -Destination $configPath
    Write-Host "Created config.json from config.example.json. Edit it before enabling the task."
}

$logs = Join-Path $InstallDir 'logs'
$state = Join-Path $InstallDir 'state'
foreach ($dir in @($logs, $state)) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

$arg = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -ConfigPath "{1}"' -f $scriptPath, $configPath
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'BBS Guard connection flood blocker' | Out-Null
Disable-ScheduledTask -TaskName $TaskName | Out-Null

function Set-BbsGuardAdminAcl {
    param([string]$Path)

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)

    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $propagate = [System.Security.AccessControl.PropagationFlags]::None
    $admins = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $system = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'

    foreach ($sid in @($admins, $system)) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,
            $propagate,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($rule)
    }

    Set-Acl -LiteralPath $Path -AclObject $acl
}

Set-BbsGuardAdminAcl -Path $InstallDir

Get-ChildItem -LiteralPath $InstallDir -Force -Recurse | ForEach-Object {
    if ($_.PSIsContainer) {
        Set-BbsGuardAdminAcl -Path $_.FullName
    }
    else {
        $fileAcl = New-Object System.Security.AccessControl.FileSecurity
        $fileAcl.SetAccessRuleProtection($true, $false)
        $admins = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
        $system = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
        foreach ($sid in @($admins, $system)) {
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $sid,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $fileAcl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $_.FullName -AclObject $fileAcl
    }
}

Write-Host "Installed scheduled task '$TaskName' (disabled)."
Write-Host "Folder ACL now allows only Administrators and SYSTEM: $InstallDir"
Write-Host "Review config.json, then enable the task with:"
Write-Host "  Enable-ScheduledTask -TaskName '$TaskName'"
Write-Host "  Start-ScheduledTask -TaskName '$TaskName'"
