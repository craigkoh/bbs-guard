#Requires -Version 5.1
# BBS Guard 1.0.1
<#
.SYNOPSIS
    BBS Guard watches telnet (and other) ports and blocks connection floods.

.DESCRIPTION
    Polls TCP connections to a list of local ports and adds an inbound Windows
    Firewall rule when a remote address connects too often or holds too many
    connections at once. Private, loopback, link-local, and CGNAT/Tailscale
    addresses are never blocked.

.PARAMETER ConfigPath
    Path to config.json. Defaults to config.json next to this script, then
    config.example.json.

.PARAMETER DryRun
    Log blocks without changing the firewall, sending alerts, or calling a webhook.

.PARAMETER SelfTest
    Run built-in logic checks and exit. Touches nothing: no logs, no state,
    no firewall, and no network.

.PARAMETER List
    Print currently tracked blocks and exit.

.PARAMETER Unblock
    Remove the block for one IP address and exit.

.PARAMETER UnblockAll
    Remove every BBS Guard block and exit.

.PARAMETER Once
    Poll once, apply any needed actions, then exit. Useful for a manual check.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$DryRun,
    [switch]$SelfTest,
    [switch]$List,
    [string]$Unblock,
    [switch]$UnblockAll,
    [switch]$Once
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:BbsGuardVersion = '1.0.1'

$root = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($root)) {
    $root = (Get-Location).Path
}

. (Join-Path $root 'lib\BBSGuard.Logic.ps1')

if ($SelfTest) {
    $checks = Invoke-BbsGuardSelfTestChecks
    $failed = 0
    foreach ($check in $checks) {
        if ($check.Passed) {
            Write-Host ('PASS  {0}' -f $check.Name)
        }
        else {
            $failed++
            Write-Host ('FAIL  {0}  {1}' -f $check.Name, $check.Detail)
        }
    }
    if ($failed -gt 0) {
        Write-Host ('Self-test failed: {0} check(s).' -f $failed)
        exit 1
    }
    Write-Host ('Self-test passed: {0} check(s). Nothing was changed.' -f $checks.Count)
    exit 0
}

. (Join-Path $root 'lib\BBSGuard.Runtime.ps1')

function Test-BbsGuardIsWindows {
    return ($env:OS -eq 'Windows_NT')
}

if (-not (Test-BbsGuardIsWindows)) {
    Write-Error 'BBS Guard runs on Windows. Use -SelfTest on other systems to check the logic.'
    exit 1
}

$config = Read-BbsGuardConfig -Root $root -ConfigPath $ConfigPath
$dry = [bool]$DryRun -or [bool]$config.DryRun
$logDir = Resolve-BbsGuardPath -Root $root -Path $config.LogDirectory
$stateFile = Resolve-BbsGuardPath -Root $root -Path $config.StateFile

if ($List) {
    $state = Read-BbsGuardState -StateFile $stateFile
    if (Test-BbsGuardWindowsFirewallAvailable) {
        Sync-BbsGuardStateFromFirewall -State $state -RuleGroup $config.RuleGroup
    }
    if (@($state.Blocks).Count -eq 0) {
        Write-Host 'No BBS Guard blocks are active.'
        exit 0
    }
    Write-Host ('{0,-22} {1,-22} {2,-22} {3}' -f 'IP', 'Blocked (UTC)', 'Expires (UTC)', 'Reason')
    foreach ($block in @($state.Blocks)) {
        Write-Host ('{0,-22} {1,-22} {2,-22} {3}' -f $block.Ip, $block.BlockedAt, $block.ExpiresAt, $block.Reason)
    }
    exit 0
}

if ($UnblockAll) {
    Initialize-BbsGuardDirectories -LogDirectory $logDir -StateFile $stateFile
    $state = Read-BbsGuardState -StateFile $stateFile
    if (-not $dry) {
        Remove-BbsGuardAllFirewallBlocks -RuleGroup $config.RuleGroup
    }
    $count = @($state.Blocks).Count
    $state.Blocks = @()
    Write-BbsGuardState -StateFile $stateFile -State $state
    $verb = $(if ($dry) { 'dry-run-unblock-all' } else { 'unblock-all' })
    Write-BbsGuardLog -LogDirectory $logDir -Kind actions -Message ('{0} count={1}' -f $verb, $count)
    Write-Host ('Removed {0} block(s).' -f $count)
    exit 0
}

if (-not [string]::IsNullOrWhiteSpace($Unblock)) {
    $target = ConvertTo-BbsGuardNormalizedIp -IpAddress $Unblock
    if ($null -eq $target) {
        Write-Error ('Not a valid IP address: {0}' -f $Unblock)
        exit 1
    }
    Initialize-BbsGuardDirectories -LogDirectory $logDir -StateFile $stateFile
    $state = Read-BbsGuardState -StateFile $stateFile
    if (Test-BbsGuardWindowsFirewallAvailable) {
        Sync-BbsGuardStateFromFirewall -State $state -RuleGroup $config.RuleGroup
    }
    $kept = @()
    $removed = $false
    foreach ($block in @($state.Blocks)) {
        if ($block.Ip -eq $target) {
            if (-not $dry) {
                Remove-BbsGuardFirewallBlock -RuleName $block.RuleName
            }
            $removed = $true
            $verb = $(if ($dry) { 'dry-run-unblock' } else { 'unblock' })
            Write-BbsGuardLog -LogDirectory $logDir -Kind actions -Message ('{0} ip={1}' -f $verb, $target)
        }
        else {
            $kept += $block
        }
    }
    if (-not $removed -and -not $dry) {
        $ruleName = Get-BbsGuardRuleName -IpAddress $target -RuleGroup $config.RuleGroup
        $rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
        if ($rule) {
            Remove-BbsGuardFirewallBlock -RuleName $ruleName
            $removed = $true
            Write-BbsGuardLog -LogDirectory $logDir -Kind actions -Message ('unblock ip={0}' -f $target)
        }
    }
    $state.Blocks = $kept
    Write-BbsGuardState -StateFile $stateFile -State $state
    if ($removed) {
        Write-Host ('Unblocked {0}.' -f $target)
        exit 0
    }
    Write-Host ('No block found for {0}.' -f $target)
    exit 1
}

if (-not (Get-Command -Name Get-NetTCPConnection -ErrorAction SilentlyContinue)) {
    Write-Error 'Get-NetTCPConnection is not available. BBS Guard needs Windows with the NetTCPIP module.'
    exit 1
}

if (-not $dry -and -not (Test-BbsGuardWindowsFirewallAvailable)) {
    Write-Error 'Windows Firewall cmdlets are not available. Re-run with -DryRun or install the NetSecurity module.'
    exit 1
}

$mutexName = 'Global\BBS-Guard-Monitor'
$created = $false
$mutex = New-Object System.Threading.Mutex($false, $mutexName, [ref]$created)
$owned = $false
try {
    $owned = $mutex.WaitOne(0)
}
catch [System.Threading.AbandonedMutexException] {
    $owned = $true
}

if (-not $owned) {
    Write-Error 'BBS Guard is already running.'
    exit 1
}

Initialize-BbsGuardDirectories -LogDirectory $logDir -StateFile $stateFile
$state = Read-BbsGuardState -StateFile $stateFile
if (-not $dry) {
    Sync-BbsGuardStateFromFirewall -State $state -RuleGroup $config.RuleGroup
}

Write-BbsGuardLog -LogDirectory $logDir -Kind actions -Message ('start ports={0} dryRun={1} config={2}' -f (($config.Ports -join ',')), $dry, $config['_Path'])

$tracker = New-BbsGuardRateTracker
$seen = @{}
$seeded = $false
$pendingAlerts = New-Object System.Collections.Generic.List[string]
$drySeen = @{}

try {
    while ($true) {
        $loopStart = Get-Date
        $now = [datetime]::UtcNow

        $null = Invoke-BbsGuardExpiry -State $state -Config $config -LogDirectory $logDir -Now $now -DryRun $dry

        $connections = @(Get-BbsGuardWatchedConnections -Ports $config.Ports)
        $currentKeys = @{}
        $openCounts = @{}

        foreach ($conn in $connections) {
            $remote = ConvertTo-BbsGuardNormalizedIp -IpAddress ([string]$conn.RemoteAddress)
            if ($null -eq $remote) {
                continue
            }

            $key = Get-BbsGuardConnectionKey -LocalAddress ([string]$conn.LocalAddress) -LocalPort ([int]$conn.LocalPort) -RemoteAddress $remote -RemotePort ([int]$conn.RemotePort)
            $currentKeys[$key] = $true

            $stateName = [string]$conn.State
            if (Test-BbsGuardIsOpenState -State $stateName) {
                if (-not $openCounts.ContainsKey($remote)) {
                    $openCounts[$remote] = 0
                }
                $openCounts[$remote] = [int]$openCounts[$remote] + 1
            }

            $isNew = -not $seen.ContainsKey($key)
            if ($seeded -and $isNew) {
                Write-BbsGuardLog -LogDirectory $logDir -Kind connections -Message ('connect ip={0} localPort={1} remotePort={2} state={3}' -f $remote, $conn.LocalPort, $conn.RemotePort, $stateName)
                if (-not (Test-BbsGuardShouldSkipBlock -IpAddress $remote -Allowlist $config.Allowlist)) {
                    Add-BbsGuardRateEvent -Tracker $tracker -IpAddress $remote -When $now
                }
            }
        }

        $seen = $currentKeys
        $seeded = $true

        $candidates = @{}
        foreach ($ip in @($openCounts.Keys)) {
            $candidates[$ip] = $true
        }
        foreach ($ip in @($tracker.Events.Keys)) {
            $candidates[$ip] = $true
        }

        foreach ($ip in @($candidates.Keys)) {
            if (Test-BbsGuardShouldSkipBlock -IpAddress $ip -Allowlist $config.Allowlist) {
                continue
            }
            if (Test-BbsGuardIpAlreadyBlocked -State $state -IpAddress $ip) {
                continue
            }
            if ($dry -and $drySeen.ContainsKey($ip)) {
                continue
            }

            $open = 0
            if ($openCounts.ContainsKey($ip)) {
                $open = [int]$openCounts[$ip]
            }
            $rate = Get-BbsGuardRateCount -Tracker $tracker -IpAddress $ip -Now $now -WindowSeconds $config.WindowSeconds

            $reason = $null
            if (Test-BbsGuardConcurrencyExceeded -OpenCount $open -MaxConcurrentConnections $config.MaxConcurrentConnections) {
                $reason = 'concurrency'
            }
            elseif (Test-BbsGuardRateExceeded -Count $rate -MaxConnectionsInWindow $config.MaxConnectionsInWindow) {
                $reason = 'rate'
            }

            if ($null -eq $reason) {
                continue
            }

            try {
                $record = Add-BbsGuardBlockRecord -State $state -Config $config -IpAddress $ip -Reason $reason -Now $now -DryRun $dry -LogDirectory $logDir
                if ($dry) {
                    $drySeen[$ip] = $true
                    # Dry-run records stay in memory for this process so the same
                    # address is not logged every second. They are not written as
                    # real blocks.
                    $state.Blocks = @($state.Blocks | Where-Object { $_.Ip -ne $ip })
                }
                $pendingAlerts.Add(('{0} {1} expires {2}' -f $record.Ip, $record.Reason, $record.ExpiresAt))

                if (-not $dry) {
                    try {
                        Send-BbsGuardWebhook -Webhook $config.Webhook -Payload @{
                            event     = 'block'
                            ip        = $record.Ip
                            reason    = $record.Reason
                            expiresAt = $record.ExpiresAt
                            dryRun    = $false
                        }
                    }
                    catch {
                        Write-BbsGuardLog -LogDirectory $logDir -Kind actions -Message ('webhook-failed error={0}' -f $_.Exception.Message)
                    }
                }
            }
            catch {
                Write-BbsGuardLog -LogDirectory $logDir -Kind actions -Message ('block-failed ip={0} error={1}' -f $ip, $_.Exception.Message)
            }
        }

        if (-not $dry -and $pendingAlerts.Count -gt 0 -and $config.Ntfy.Enabled) {
            if (Test-BbsGuardNtfyDue -LastNtfyUtc $state.LastNtfyUtc -MinIntervalMinutes $config.Ntfy.MinIntervalMinutes -Now $now) {
                $summary = ($pendingAlerts -join '; ')
                try {
                    Send-BbsGuardNtfy -Ntfy $config.Ntfy -Title 'BBS Guard' -Message $summary
                    $state.LastNtfyUtc = ConvertTo-BbsGuardUtcStamp -When $now
                    Write-BbsGuardLog -LogDirectory $logDir -Kind actions -Message ('ntfy-summary count={0}' -f $pendingAlerts.Count)
                    $pendingAlerts.Clear()
                }
                catch {
                    Write-BbsGuardLog -LogDirectory $logDir -Kind actions -Message ('ntfy-failed error={0}' -f $_.Exception.Message)
                }
            }
        }

        if (-not $dry) {
            Write-BbsGuardState -StateFile $stateFile -State $state
        }

        if ($Once) {
            break
        }

        $elapsed = ((Get-Date) - $loopStart).TotalSeconds
        $sleep = [double]$config.PollIntervalSeconds - $elapsed
        if ($sleep -gt 0) {
            Start-Sleep -Milliseconds ([int]($sleep * 1000))
        }
    }
}
finally {
    Write-BbsGuardLog -LogDirectory $logDir -Kind actions -Message 'stop'
    if ($owned) {
        $mutex.ReleaseMutex() | Out-Null
    }
    $mutex.Dispose()
}
