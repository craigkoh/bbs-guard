# BBS Guard 1.0.2 Windows runtime helpers.
# Compatible with Windows PowerShell 5.1. No external modules.

Set-StrictMode -Version 2.0

function Get-BbsGuardRoot {
    if ($PSScriptRoot) {
        $leaf = Split-Path -Leaf $PSScriptRoot
        if ($leaf -eq 'lib') {
            return (Split-Path -Parent $PSScriptRoot)
        }
        return $PSScriptRoot
    }
    return (Get-Location).Path
}

function Resolve-BbsGuardPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Root,

        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if ([System.IO.Path]::IsPathRooted($Path)) {
        return $Path
    }

    return [System.IO.Path]::GetFullPath((Join-Path $Root $Path))
}

function Read-BbsGuardConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Root,

        [Parameter(Mandatory = $false)]
        [string]$ConfigPath
    )

    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
        $candidates += (Resolve-BbsGuardPath -Root $Root -Path $ConfigPath)
    }
    else {
        $candidates += (Join-Path $Root 'config.json')
        $candidates += (Join-Path $Root 'config.example.json')
    }

    foreach ($path in $candidates) {
        if (Test-Path -LiteralPath $path) {
            $raw = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
            $loaded = $raw | ConvertFrom-Json
            $config = Merge-BbsGuardConfig -Loaded $loaded
            $config['_Path'] = $path
            return $config
        }
    }

    $config = Merge-BbsGuardConfig -Loaded $null
    $config['_Path'] = $null
    return $config
}

function Initialize-BbsGuardDirectories {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LogDirectory,

        [Parameter(Mandatory = $true)]
        [string]$StateFile
    )

    if (-not (Test-Path -LiteralPath $LogDirectory)) {
        New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
    }

    $stateDir = Split-Path -Parent $StateFile
    if (-not [string]::IsNullOrWhiteSpace($stateDir) -and -not (Test-Path -LiteralPath $stateDir)) {
        New-Item -ItemType Directory -Path $stateDir -Force | Out-Null
    }
}

function Write-BbsGuardLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LogDirectory,

        [Parameter(Mandatory = $true)]
        [ValidateSet('connections', 'actions')]
        [string]$Kind,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $day = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
    $file = Join-Path $LogDirectory ('{0}-{1}.log' -f $Kind, $day)
    $line = '{0} {1}' -f $stamp, $Message
    Add-Content -LiteralPath $file -Value $line -Encoding UTF8
    Write-Host $line
}

function Read-BbsGuardState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StateFile
    )

    $state = @{
        Blocks      = @()
        LastNtfyUtc = $null
    }

    if (-not (Test-Path -LiteralPath $StateFile)) {
        return $state
    }

    try {
        $raw = Get-Content -LiteralPath $StateFile -Raw -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) {
            return $state
        }
        $loaded = $raw | ConvertFrom-Json
        if ($loaded.PSObject.Properties['LastNtfyUtc'] -and $loaded.LastNtfyUtc) {
            $state.LastNtfyUtc = [string]$loaded.LastNtfyUtc
        }
        $blocks = @()
        if ($loaded.PSObject.Properties['Blocks'] -and $null -ne $loaded.Blocks) {
            foreach ($item in @($loaded.Blocks)) {
                $blocks += @{
                    Ip        = [string]$item.Ip
                    BlockedAt = [string]$item.BlockedAt
                    ExpiresAt = [string]$item.ExpiresAt
                    Reason    = [string]$item.Reason
                    RuleName  = [string]$item.RuleName
                }
            }
        }
        $state.Blocks = $blocks
    }
    catch {
        $state.Blocks = @()
    }

    return $state
}

function Write-BbsGuardState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StateFile,

        [Parameter(Mandatory = $true)]
        [hashtable]$State
    )

    $payload = [ordered]@{
        LastNtfyUtc = $State.LastNtfyUtc
        Blocks      = @()
    }

    foreach ($block in @($State.Blocks)) {
        $payload.Blocks += [ordered]@{
            Ip        = $block.Ip
            BlockedAt = $block.BlockedAt
            ExpiresAt = $block.ExpiresAt
            Reason    = $block.Reason
            RuleName  = $block.RuleName
        }
    }

    $json = $payload | ConvertTo-Json -Depth 5
    $tmp = $StateFile + '.tmp'
    Set-Content -LiteralPath $tmp -Value $json -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $StateFile -Force
}

function Test-BbsGuardWindowsFirewallAvailable {
    return [bool](Get-Command -Name Get-NetFirewallRule -ErrorAction SilentlyContinue)
}

function Get-BbsGuardFirewallRules {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RuleGroup
    )

    if (-not (Test-BbsGuardWindowsFirewallAvailable)) {
        return @()
    }

    $group = ConvertTo-BbsGuardSafeRuleGroup -RuleGroup $RuleGroup
    $rules = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue)
    return $rules
}

function Add-BbsGuardFirewallBlock {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $true)]
        [string]$RuleGroup,

        [Parameter(Mandatory = $true)]
        [string]$RuleName,

        [Parameter(Mandatory = $true)]
        [string]$Description
    )

    $safeName = ConvertTo-BbsGuardSafeFirewallText -Text $RuleName
    $safeGroup = ConvertTo-BbsGuardSafeRuleGroup -RuleGroup $RuleGroup
    $safeDescription = ConvertTo-BbsGuardSafeFirewallText -Text $Description -MaxLength 255
    $safeDisplay = Get-BbsGuardRuleDisplayName -IpAddress $IpAddress

    $existing = Get-NetFirewallRule -Name $safeName -ErrorAction SilentlyContinue
    if ($existing) {
        Set-NetFirewallRule -Name $safeName -Description $safeDescription -Enabled True | Out-Null
        return
    }

    New-NetFirewallRule `
        -Name $safeName `
        -DisplayName $safeDisplay `
        -Group $safeGroup `
        -Direction Inbound `
        -Action Block `
        -RemoteAddress $IpAddress `
        -Protocol Any `
        -Profile Any `
        -Description $safeDescription | Out-Null
}

function Remove-BbsGuardFirewallBlock {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RuleName
    )

    $safeName = ConvertTo-BbsGuardSafeFirewallText -Text $RuleName
    $existing = Get-NetFirewallRule -Name $safeName -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-NetFirewallRule -Name $safeName -ErrorAction Stop
    }
}

function Remove-BbsGuardAllFirewallBlocks {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RuleGroup
    )

    $rules = Get-BbsGuardFirewallRules -RuleGroup $RuleGroup
    foreach ($rule in $rules) {
        Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
    }
}

function Get-BbsGuardWatchedConnections {
    param(
        [Parameter(Mandatory = $true)]
        [int[]]$Ports
    )

    $rows = @()
    foreach ($port in $Ports) {
        $found = @(Get-NetTCPConnection -LocalPort $port -ErrorAction SilentlyContinue)
        foreach ($conn in $found) {
            $rows += $conn
        }
    }
    return $rows
}

function Send-BbsGuardNtfy {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Ntfy,

        [Parameter(Mandatory = $true)]
        [string]$Title,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    if (-not $Ntfy.Enabled) {
        return
    }
    if ([string]::IsNullOrWhiteSpace($Ntfy.ServerUrl) -or [string]::IsNullOrWhiteSpace($Ntfy.Topic)) {
        return
    }

    $base = $Ntfy.ServerUrl.TrimEnd('/')
    $uri = '{0}/{1}' -f $base, $Ntfy.Topic
    $headers = @{
        Title    = $Title
        Priority = 'low'
        Tags     = 'shield'
    }

    Invoke-RestMethod -Uri $uri -Method Post -Body $Message -Headers $headers -TimeoutSec 15 | Out-Null
}

function Send-BbsGuardWebhook {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Webhook,

        [Parameter(Mandatory = $true)]
        [hashtable]$Payload
    )

    if (-not $Webhook.Enabled) {
        return
    }
    if ([string]::IsNullOrWhiteSpace($Webhook.Url)) {
        return
    }

    $json = $Payload | ConvertTo-Json -Depth 5 -Compress
    Invoke-RestMethod -Uri $Webhook.Url -Method Post -Body $json -ContentType 'application/json' -TimeoutSec 15 | Out-Null
}

function Test-BbsGuardNtfyDue {
    param(
        [Parameter(Mandatory = $false)]
        [string]$LastNtfyUtc,

        [Parameter(Mandatory = $true)]
        [int]$MinIntervalMinutes,

        [Parameter(Mandatory = $true)]
        [datetime]$Now
    )

    if ([string]::IsNullOrWhiteSpace($LastNtfyUtc)) {
        return $true
    }

    try {
        $last = ConvertFrom-BbsGuardUtcStamp -Stamp $LastNtfyUtc
    }
    catch {
        return $true
    }

    return ($Now.ToUniversalTime() -ge $last.AddMinutes($MinIntervalMinutes))
}

function Sync-BbsGuardStateFromFirewall {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$State,

        [Parameter(Mandatory = $true)]
        [string]$RuleGroup
    )

    $known = @{}
    foreach ($block in @($State.Blocks)) {
        $known[$block.Ip] = $true
    }

    $rules = Get-BbsGuardFirewallRules -RuleGroup $RuleGroup
    foreach ($rule in $rules) {
        $parsed = ConvertFrom-BbsGuardRuleDescription -Description $rule.Description
        if ($null -eq $parsed) {
            continue
        }
        if ($known.ContainsKey($parsed.Ip)) {
            continue
        }
        $blockedAt = $parsed.BlockedAt
        if ($null -eq $blockedAt) {
            $blockedAt = [datetime]::UtcNow
        }
        $State.Blocks += @{
            Ip        = $parsed.Ip
            BlockedAt = (ConvertTo-BbsGuardUtcStamp -When $blockedAt)
            ExpiresAt = (ConvertTo-BbsGuardUtcStamp -When $parsed.ExpiresAt)
            Reason    = $(if ($parsed.Reason) { $parsed.Reason } else { 'unknown' })
            RuleName  = $rule.Name
        }
        $known[$parsed.Ip] = $true
    }
}

function Invoke-BbsGuardExpiry {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$State,

        [Parameter(Mandatory = $true)]
        [hashtable]$Config,

        [Parameter(Mandatory = $true)]
        [string]$LogDirectory,

        [Parameter(Mandatory = $true)]
        [datetime]$Now,

        [Parameter(Mandatory = $true)]
        [bool]$DryRun
    )

    $kept = @()
    $expired = @()

    foreach ($block in @($State.Blocks)) {
        $expires = ConvertFrom-BbsGuardUtcStamp -Stamp $block.ExpiresAt
        if (Test-BbsGuardBlockExpired -ExpiresAt $expires -Now $Now) {
            $expired += $block
            if (-not $DryRun) {
                try {
                    Remove-BbsGuardFirewallBlock -RuleName $block.RuleName
                }
                catch {
                    Write-BbsGuardLog -LogDirectory $LogDirectory -Kind actions -Message ('expiry-remove-failed ip={0} error={1}' -f $block.Ip, $_.Exception.Message)
                    $kept += $block
                    continue
                }
            }
            Write-BbsGuardLog -LogDirectory $LogDirectory -Kind actions -Message ('expire ip={0} reason={1}' -f $block.Ip, $block.Reason)
        }
        else {
            if (-not $DryRun) {
                $rule = Get-NetFirewallRule -Name $block.RuleName -ErrorAction SilentlyContinue
                if (-not $rule) {
                    $blockedAt = ConvertFrom-BbsGuardUtcStamp -Stamp $block.BlockedAt
                    $desc = ConvertTo-BbsGuardRuleDescription -IpAddress $block.Ip -BlockedAt $blockedAt -ExpiresAt $expires -Reason $block.Reason
                    try {
                        Add-BbsGuardFirewallBlock -IpAddress $block.Ip -RuleGroup $Config.RuleGroup -RuleName $block.RuleName -Description $desc
                        Write-BbsGuardLog -LogDirectory $LogDirectory -Kind actions -Message ('restore-rule ip={0}' -f $block.Ip)
                    }
                    catch {
                        Write-BbsGuardLog -LogDirectory $LogDirectory -Kind actions -Message ('restore-rule-failed ip={0} error={1}' -f $block.Ip, $_.Exception.Message)
                    }
                }
            }
            $kept += $block
        }
    }

    $State.Blocks = $kept
    return $expired
}

function Test-BbsGuardIpAlreadyBlocked {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$State,

        [Parameter(Mandatory = $true)]
        [string]$IpAddress
    )

    $ip = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    foreach ($block in @($State.Blocks)) {
        if ($block.Ip -eq $ip) {
            return $true
        }
    }
    return $false
}

function Add-BbsGuardBlockRecord {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$State,

        [Parameter(Mandatory = $true)]
        [hashtable]$Config,

        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $true)]
        [string]$Reason,

        [Parameter(Mandatory = $true)]
        [datetime]$Now,

        [Parameter(Mandatory = $true)]
        [bool]$DryRun,

        [Parameter(Mandatory = $true)]
        [string]$LogDirectory
    )

    $ip = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    $blockedAt = $Now.ToUniversalTime()
    $expiresAt = $blockedAt.AddHours([double]$Config.BlockDurationHours)
    $ruleName = Get-BbsGuardRuleName -IpAddress $ip -RuleGroup $Config.RuleGroup
    $desc = ConvertTo-BbsGuardRuleDescription -IpAddress $ip -BlockedAt $blockedAt -ExpiresAt $expiresAt -Reason $Reason

    if ($DryRun) {
        Write-BbsGuardLog -LogDirectory $LogDirectory -Kind actions -Message ('dry-run-block ip={0} reason={1} expires={2}' -f $ip, $Reason, (ConvertTo-BbsGuardUtcStamp -When $expiresAt))
    }
    else {
        Add-BbsGuardFirewallBlock -IpAddress $ip -RuleGroup $Config.RuleGroup -RuleName $ruleName -Description $desc
        Write-BbsGuardLog -LogDirectory $LogDirectory -Kind actions -Message ('block ip={0} reason={1} expires={2}' -f $ip, $Reason, (ConvertTo-BbsGuardUtcStamp -When $expiresAt))
    }

    $State.Blocks += @{
        Ip        = $ip
        BlockedAt = (ConvertTo-BbsGuardUtcStamp -When $blockedAt)
        ExpiresAt = (ConvertTo-BbsGuardUtcStamp -When $expiresAt)
        Reason    = $Reason
        RuleName  = $ruleName
    }

    return @{
        Ip        = $ip
        Reason    = $Reason
        ExpiresAt = (ConvertTo-BbsGuardUtcStamp -When $expiresAt)
        DryRun    = $DryRun
    }
}
