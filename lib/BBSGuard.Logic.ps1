# BBS Guard 1.0.2 pure logic. Safe to dot-source on any platform.
# Compatible with Windows PowerShell 5.1. No Windows-only cmdlets.

Set-StrictMode -Version 2.0

function ConvertTo-BbsGuardNormalizedIp {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$IpAddress
    )

    if ([string]::IsNullOrWhiteSpace($IpAddress)) {
        return $null
    }

    $text = $IpAddress.Trim()
    $percent = $text.IndexOf('%')
    if ($percent -ge 0) {
        $text = $text.Substring(0, $percent)
    }

    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($text, [ref]$parsed)) {
        return $null
    }

    if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 -and $parsed.IsIPv4MappedToIPv6) {
        $parsed = $parsed.MapToIPv4()
    }

    return $parsed.ToString()
}

function ConvertTo-BbsGuardIpBytes {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress
    )

    $normalized = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    if ($null -eq $normalized) {
        return $null
    }

    $parsed = [System.Net.IPAddress]::Parse($normalized)
    return , $parsed.GetAddressBytes()
}

function Test-BbsGuardIpInCidr {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $true)]
        [string]$CidrOrIp
    )

    $ipBytes = ConvertTo-BbsGuardIpBytes -IpAddress $IpAddress
    if ($null -eq $ipBytes) {
        return $false
    }

    $spec = $CidrOrIp.Trim()
    if ([string]::IsNullOrWhiteSpace($spec)) {
        return $false
    }

    $networkText = $spec
    $prefix = $null
    $slash = $spec.IndexOf('/')
    if ($slash -ge 0) {
        $networkText = $spec.Substring(0, $slash).Trim()
        $prefixText = $spec.Substring($slash + 1).Trim()
        $parsedPrefix = 0
        if (-not [int]::TryParse($prefixText, [ref]$parsedPrefix)) {
            return $false
        }
        $prefix = $parsedPrefix
    }

    $networkBytes = ConvertTo-BbsGuardIpBytes -IpAddress $networkText
    if ($null -eq $networkBytes) {
        return $false
    }

    if ($ipBytes.Length -ne $networkBytes.Length) {
        return $false
    }

    $maxPrefix = $ipBytes.Length * 8
    if ($null -eq $prefix) {
        $prefix = $maxPrefix
    }

    if ($prefix -lt 0 -or $prefix -gt $maxPrefix) {
        return $false
    }

    $fullBytes = [int][Math]::Floor($prefix / 8)
    $remainBits = $prefix % 8

    for ($i = 0; $i -lt $fullBytes; $i++) {
        if ($ipBytes[$i] -ne $networkBytes[$i]) {
            return $false
        }
    }

    if ($remainBits -gt 0) {
        $mask = [byte](((0xFF -shl (8 - $remainBits)) -band 0xFF))
        if (($ipBytes[$fullBytes] -band $mask) -ne ($networkBytes[$fullBytes] -band $mask)) {
            return $false
        }
    }

    return $true
}

function Test-BbsGuardIsProtectedAddress {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress
    )

    $normalized = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    if ($null -eq $normalized) {
        return $true
    }

    $protected = @(
        '0.0.0.0/8',
        '10.0.0.0/8',
        '100.64.0.0/10',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '224.0.0.0/4',
        '255.255.255.255/32',
        '::/128',
        '::1/128',
        'fc00::/7',
        'fe80::/10',
        'ff00::/8'
    )

    foreach ($range in $protected) {
        if (Test-BbsGuardIpInCidr -IpAddress $normalized -CidrOrIp $range) {
            return $true
        }
    }

    return $false
}

function Test-BbsGuardIsAllowlisted {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $false)]
        [string[]]$Allowlist
    )

    if ($null -eq $Allowlist) {
        return $false
    }

    foreach ($entry in $Allowlist) {
        if ([string]::IsNullOrWhiteSpace($entry)) {
            continue
        }
        if (Test-BbsGuardIpInCidr -IpAddress $IpAddress -CidrOrIp $entry) {
            return $true
        }
    }

    return $false
}

function Test-BbsGuardShouldSkipBlock {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $false)]
        [string[]]$Allowlist
    )

    if (Test-BbsGuardIsProtectedAddress -IpAddress $IpAddress) {
        return $true
    }

    if (Test-BbsGuardIsAllowlisted -IpAddress $IpAddress -Allowlist $Allowlist) {
        return $true
    }

    return $false
}

function Get-BbsGuardConnectionKey {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LocalAddress,

        [Parameter(Mandatory = $true)]
        [int]$LocalPort,

        [Parameter(Mandatory = $true)]
        [string]$RemoteAddress,

        [Parameter(Mandatory = $true)]
        [int]$RemotePort
    )

    $local = ConvertTo-BbsGuardNormalizedIp -IpAddress $LocalAddress
    $remote = ConvertTo-BbsGuardNormalizedIp -IpAddress $RemoteAddress
    if ($null -eq $local) { $local = $LocalAddress }
    if ($null -eq $remote) { $remote = $RemoteAddress }

    return ('{0}|{1}|{2}|{3}' -f $local, $LocalPort, $remote, $RemotePort)
}

function Test-BbsGuardIsOpenState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$State
    )

    # Match the original production Guard: only fully open or handshake
    # connections count toward the concurrency limit. Closing states
    # (CloseWait, FinWait1, FinWait2, LastAck, Closing) do not.
    $open = @(
        'Established',
        'SynReceived'
    )

    foreach ($name in $open) {
        if ([string]::Equals($State, $name, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }

    return $false
}

function New-BbsGuardRateTracker {
    return @{
        Events = @{}
    }
}

function Add-BbsGuardRateEvent {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Tracker,

        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $true)]
        [datetime]$When
    )

    $ip = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    if ($null -eq $ip) {
        $ip = $IpAddress
    }

    if (-not $Tracker.Events.ContainsKey($ip)) {
        $Tracker.Events[$ip] = New-Object 'System.Collections.Generic.List[datetime]'
    }

    $Tracker.Events[$ip].Add($When.ToUniversalTime())
}

function Remove-BbsGuardExpiredRateEvents {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Tracker,

        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $true)]
        [datetime]$Now,

        [Parameter(Mandatory = $true)]
        [int]$WindowSeconds
    )

    $ip = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    if ($null -eq $ip) {
        $ip = $IpAddress
    }

    if (-not $Tracker.Events.ContainsKey($ip)) {
        return
    }

    $cutoff = $Now.ToUniversalTime().AddSeconds(-1 * $WindowSeconds)
    $list = $Tracker.Events[$ip]
    for ($i = $list.Count - 1; $i -ge 0; $i--) {
        if ($list[$i] -lt $cutoff) {
            $list.RemoveAt($i)
        }
    }

    if ($list.Count -eq 0) {
        $Tracker.Events.Remove($ip)
    }
}

function Get-BbsGuardRateCount {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Tracker,

        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $true)]
        [datetime]$Now,

        [Parameter(Mandatory = $true)]
        [int]$WindowSeconds
    )

    Remove-BbsGuardExpiredRateEvents -Tracker $Tracker -IpAddress $IpAddress -Now $Now -WindowSeconds $WindowSeconds

    $ip = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    if ($null -eq $ip) {
        $ip = $IpAddress
    }

    if (-not $Tracker.Events.ContainsKey($ip)) {
        return 0
    }

    return $Tracker.Events[$ip].Count
}

function Test-BbsGuardRateExceeded {
    param(
        [Parameter(Mandatory = $true)]
        [int]$Count,

        [Parameter(Mandatory = $true)]
        [int]$MaxConnectionsInWindow
    )

    return ($Count -gt $MaxConnectionsInWindow)
}

function Test-BbsGuardConcurrencyExceeded {
    param(
        [Parameter(Mandatory = $true)]
        [int]$OpenCount,

        [Parameter(Mandatory = $true)]
        [int]$MaxConcurrentConnections
    )

    return ($OpenCount -gt $MaxConcurrentConnections)
}

function Test-BbsGuardBlockExpired {
    param(
        [Parameter(Mandatory = $true)]
        [datetime]$ExpiresAt,

        [Parameter(Mandatory = $true)]
        [datetime]$Now
    )

    return ($Now.ToUniversalTime() -ge $ExpiresAt.ToUniversalTime())
}

function ConvertTo-BbsGuardUtcStamp {
    param(
        [Parameter(Mandatory = $true)]
        [datetime]$When
    )

    return $When.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function ConvertFrom-BbsGuardUtcStamp {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Stamp
    )

    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    return [datetime]::Parse($Stamp, [System.Globalization.CultureInfo]::InvariantCulture, $styles)
}

function Test-BbsGuardFirewallCharSafe {
    param(
        [Parameter(Mandatory = $true)]
        [char]$Char
    )

    $code = [int][char]$Char
    if ($code -ge 48 -and $code -le 57) { return $true }
    if ($code -ge 65 -and $code -le 90) { return $true }
    if ($code -ge 97 -and $code -le 122) { return $true }

    switch ($Char) {
        ' ' { return $true }
        '.' { return $true }
        ':' { return $true }
        '-' { return $true }
        '=' { return $true }
        '_' { return $true }
        '/' { return $true }
    }

    return $false
}

function ConvertTo-BbsGuardSafeFirewallText {
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Text,

        [Parameter(Mandatory = $false)]
        [int]$MaxLength = 0
    )

    if ($null -eq $Text) {
        return ''
    }

    $builder = New-Object System.Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        if (Test-BbsGuardFirewallCharSafe -Char $ch) {
            [void]$builder.Append($ch)
        }
        else {
            [void]$builder.Append('-')
        }
    }

    $safe = $builder.ToString()
    if ($MaxLength -gt 0 -and $safe.Length -gt $MaxLength) {
        $safe = $safe.Substring(0, $MaxLength)
    }

    return $safe
}

function Test-BbsGuardFirewallTextSafe {
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Text,

        [Parameter(Mandatory = $false)]
        [int]$MaxLength = 0
    )

    if ([string]::IsNullOrEmpty($Text)) {
        return $false
    }

    if ($MaxLength -gt 0 -and $Text.Length -gt $MaxLength) {
        return $false
    }

    foreach ($ch in $Text.ToCharArray()) {
        if (-not (Test-BbsGuardFirewallCharSafe -Char $ch)) {
            return $false
        }
    }

    return $true
}

function Test-BbsGuardRuleDescriptionValid {
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Description
    )

    return (Test-BbsGuardFirewallTextSafe -Text $Description -MaxLength 255)
}

function ConvertTo-BbsGuardSafeRuleGroup {
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$RuleGroup
    )

    $safe = ConvertTo-BbsGuardSafeFirewallText -Text $RuleGroup
    $safe = $safe.Trim()
    if ([string]::IsNullOrWhiteSpace($safe)) {
        return 'BBS-Guard'
    }

    return $safe
}

function Get-BbsGuardRuleName {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $false)]
        [string]$RuleGroup = 'BBS-Guard'
    )

    $normalized = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    if ($null -eq $normalized) {
        $normalized = $IpAddress
    }

    $group = ConvertTo-BbsGuardSafeRuleGroup -RuleGroup $RuleGroup
    $safe = $normalized.Replace(':', '-').Replace('.', '-').Replace('%', '-')
    $safe = ConvertTo-BbsGuardSafeFirewallText -Text $safe
    $name = ConvertTo-BbsGuardSafeFirewallText -Text ('{0}-{1}' -f $group, $safe)
    if ([string]::IsNullOrWhiteSpace($name)) {
        $name = 'BBS-Guard-unknown'
    }

    return $name
}

function Get-BbsGuardRuleDisplayName {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress
    )

    $ip = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    if ($null -eq $ip) {
        $ip = $IpAddress
    }

    $display = ConvertTo-BbsGuardSafeFirewallText -Text ('BBS Guard block {0}' -f $ip)
    if ([string]::IsNullOrWhiteSpace($display)) {
        $display = 'BBS Guard block'
    }

    return $display
}

function ConvertTo-BbsGuardRuleDescription {
    param(
        [Parameter(Mandatory = $true)]
        [string]$IpAddress,

        [Parameter(Mandatory = $true)]
        [datetime]$BlockedAt,

        [Parameter(Mandatory = $true)]
        [datetime]$ExpiresAt,

        [Parameter(Mandatory = $true)]
        [string]$Reason
    )

    $ip = ConvertTo-BbsGuardNormalizedIp -IpAddress $IpAddress
    if ($null -eq $ip) {
        $ip = $IpAddress
    }

    $ip = ConvertTo-BbsGuardSafeFirewallText -Text $ip
    $reason = ConvertTo-BbsGuardSafeFirewallText -Text $Reason
    if ([string]::IsNullOrWhiteSpace($reason)) {
        $reason = 'unknown'
    }

    $prefix = 'BBS-Guard ip={0} blocked={1} expires={2} reason=' -f `
        $ip, `
        (ConvertTo-BbsGuardUtcStamp -When $BlockedAt), `
        (ConvertTo-BbsGuardUtcStamp -When $ExpiresAt)

    $maxReason = 255 - $prefix.Length
    if ($maxReason -lt 1) {
        $clipped = ConvertTo-BbsGuardSafeFirewallText -Text $prefix -MaxLength 255
        return $clipped
    }

    if ($reason.Length -gt $maxReason) {
        $reason = $reason.Substring(0, $maxReason)
    }

    return ($prefix + $reason)
}

function ConvertFrom-BbsGuardRuleDescription {
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$Description
    )

    if ([string]::IsNullOrWhiteSpace($Description)) {
        return $null
    }

    $isOld = $Description.StartsWith('BBS-Guard|')
    $isNew = $Description.StartsWith('BBS-Guard ')
    if (-not $isOld -and -not $isNew) {
        return $null
    }

    $result = @{
        Ip        = $null
        BlockedAt = $null
        ExpiresAt = $null
        Reason    = $null
    }

    try {
        if ($isOld) {
            $parts = $Description.Split('|')
            foreach ($part in $parts) {
                $eq = $part.IndexOf('=')
                if ($eq -lt 1) {
                    continue
                }
                $key = $part.Substring(0, $eq)
                $value = $part.Substring($eq + 1)
                switch ($key) {
                    'ip' { $result.Ip = $value }
                    'blocked' { $result.BlockedAt = ConvertFrom-BbsGuardUtcStamp -Stamp $value }
                    'expires' { $result.ExpiresAt = ConvertFrom-BbsGuardUtcStamp -Stamp $value }
                    'reason' { $result.Reason = $value }
                }
            }
        }
        else {
            if ($Description -match '(?:^| )ip=([^ ]+)') {
                $result.Ip = $Matches[1]
            }
            if ($Description -match '(?:^| )blocked=([^ ]+)') {
                $result.BlockedAt = ConvertFrom-BbsGuardUtcStamp -Stamp $Matches[1]
            }
            if ($Description -match '(?:^| )expires=([^ ]+)') {
                $result.ExpiresAt = ConvertFrom-BbsGuardUtcStamp -Stamp $Matches[1]
            }
            if ($Description -match '(?:^| )reason=(.*)$') {
                $result.Reason = $Matches[1]
            }
        }
    }
    catch {
        return $null
    }

    if ($null -eq $result.Ip -or $null -eq $result.ExpiresAt) {
        return $null
    }

    return $result
}

function Get-BbsGuardDefaultConfig {
    return @{
        Ports                     = @(23)
        PollIntervalSeconds       = 1
        MaxConnectionsInWindow    = 5
        WindowSeconds             = 60
        MaxConcurrentConnections  = 2
        BlockDurationHours        = 24
        RuleGroup                 = 'BBS-Guard'
        Allowlist                 = @()
        DryRun                    = $false
        LogDirectory              = 'logs'
        StateFile                 = 'state\blocks.json'
        Ntfy                      = @{
            Enabled            = $false
            ServerUrl          = 'https://ntfy.sh'
            Topic              = 'your-bbs-guard-topic'
            MinIntervalMinutes = 60
        }
        Webhook                   = @{
            Enabled = $false
            Url     = 'https://example.com/bbs-guard-hook'
        }
    }
}

function Merge-BbsGuardConfig {
    param(
        [Parameter(Mandatory = $false)]
        $Loaded
    )

    $config = Get-BbsGuardDefaultConfig
    if ($null -eq $Loaded) {
        return $config
    }

    $names = @(
        'Ports',
        'PollIntervalSeconds',
        'MaxConnectionsInWindow',
        'WindowSeconds',
        'MaxConcurrentConnections',
        'BlockDurationHours',
        'RuleGroup',
        'Allowlist',
        'DryRun',
        'LogDirectory',
        'StateFile'
    )

    foreach ($name in $names) {
        $prop = $Loaded.PSObject.Properties[$name]
        if ($null -ne $prop -and $null -ne $prop.Value) {
            $config[$name] = $prop.Value
        }
    }

    if ($Loaded.PSObject.Properties['Ntfy'] -and $null -ne $Loaded.Ntfy) {
        foreach ($key in @('Enabled', 'ServerUrl', 'Topic', 'MinIntervalMinutes')) {
            $prop = $Loaded.Ntfy.PSObject.Properties[$key]
            if ($null -ne $prop -and $null -ne $prop.Value) {
                $config.Ntfy[$key] = $prop.Value
            }
        }
    }

    if ($Loaded.PSObject.Properties['Webhook'] -and $null -ne $Loaded.Webhook) {
        foreach ($key in @('Enabled', 'Url')) {
            $prop = $Loaded.Webhook.PSObject.Properties[$key]
            if ($null -ne $prop -and $null -ne $prop.Value) {
                $config.Webhook[$key] = $prop.Value
            }
        }
    }

    if ($config.Ports -isnot [System.Array]) {
        $config.Ports = @([int]$config.Ports)
    }
    else {
        $ports = @()
        foreach ($port in $config.Ports) {
            $ports += [int]$port
        }
        $config.Ports = $ports
    }

    if ($null -eq $config.Allowlist) {
        $config.Allowlist = @()
    }
    elseif ($config.Allowlist -isnot [System.Array]) {
        $config.Allowlist = @([string]$config.Allowlist)
    }
    else {
        $list = @()
        foreach ($entry in $config.Allowlist) {
            $list += [string]$entry
        }
        $config.Allowlist = $list
    }

    $config.PollIntervalSeconds = [int]$config.PollIntervalSeconds
    $config.MaxConnectionsInWindow = [int]$config.MaxConnectionsInWindow
    $config.WindowSeconds = [int]$config.WindowSeconds
    $config.MaxConcurrentConnections = [int]$config.MaxConcurrentConnections
    $config.BlockDurationHours = [double]$config.BlockDurationHours
    $config.DryRun = [bool]$config.DryRun
    $config.Ntfy.Enabled = [bool]$config.Ntfy.Enabled
    $config.Ntfy.MinIntervalMinutes = [int]$config.Ntfy.MinIntervalMinutes
    $config.Webhook.Enabled = [bool]$config.Webhook.Enabled

    if ($config.PollIntervalSeconds -lt 1) {
        $config.PollIntervalSeconds = 1
    }

    $config.RuleGroup = ConvertTo-BbsGuardSafeRuleGroup -RuleGroup ([string]$config.RuleGroup)

    return $config
}

function Invoke-BbsGuardSelfTestChecks {
    $results = New-Object System.Collections.Generic.List[object]

    function Add-Check {
        param($Name, $Passed, $Detail)
        $results.Add([pscustomobject]@{
                Name   = $Name
                Passed = [bool]$Passed
                Detail = $Detail
            })
    }

    Add-Check 'CIDR match inside range' (Test-BbsGuardIpInCidr -IpAddress '203.0.113.10' -CidrOrIp '203.0.113.0/24') '203.0.113.10 should be in 203.0.113.0/24'
    Add-Check 'CIDR miss outside range' (-not (Test-BbsGuardIpInCidr -IpAddress '198.51.100.10' -CidrOrIp '203.0.113.0/24')) '198.51.100.10 should not be in 203.0.113.0/24'
    Add-Check 'Exact IP match' (Test-BbsGuardIpInCidr -IpAddress '203.0.113.10' -CidrOrIp '203.0.113.10') 'bare IP should match itself'
    Add-Check 'Loopback is protected' (Test-BbsGuardIsProtectedAddress -IpAddress '127.0.0.1') '127.0.0.1 must never be blocked'
    Add-Check 'RFC1918 is protected' (Test-BbsGuardIsProtectedAddress -IpAddress '192.168.1.20') '192.168.1.20 must never be blocked'
    Add-Check 'CGNAT is protected' (Test-BbsGuardIsProtectedAddress -IpAddress '100.64.1.8') '100.64.1.8 must never be blocked'
    Add-Check 'Link-local is protected' (Test-BbsGuardIsProtectedAddress -IpAddress '169.254.10.2') '169.254.10.2 must never be blocked'
    Add-Check 'Documentation IP is not protected' (-not (Test-BbsGuardIsProtectedAddress -IpAddress '203.0.113.10')) '203.0.113.10 may be blocked unless allowlisted'
    Add-Check 'Allowlist CIDR' (Test-BbsGuardIsAllowlisted -IpAddress '203.0.113.40' -Allowlist @('203.0.113.0/24')) 'allowlist CIDR should match'
    Add-Check 'Rate threshold is more-than' ((-not (Test-BbsGuardRateExceeded -Count 5 -MaxConnectionsInWindow 5)) -and (Test-BbsGuardRateExceeded -Count 6 -MaxConnectionsInWindow 5)) 'block when count is greater than 5'
    Add-Check 'Concurrency threshold is more-than' ((-not (Test-BbsGuardConcurrencyExceeded -OpenCount 2 -MaxConcurrentConnections 2)) -and (Test-BbsGuardConcurrencyExceeded -OpenCount 3 -MaxConcurrentConnections 2)) 'block when open count is greater than 2'
    Add-Check 'Established counts as open' (Test-BbsGuardIsOpenState -State 'Established') 'Established must count toward the concurrency limit'
    Add-Check 'SynReceived counts as open' (Test-BbsGuardIsOpenState -State 'SynReceived') 'SynReceived must count toward the concurrency limit'
    Add-Check 'CloseWait is not counted as open' (-not (Test-BbsGuardIsOpenState -State 'CloseWait')) 'CloseWait must not count toward the concurrency limit'
    Add-Check 'FinWait1 is not counted as open' (-not (Test-BbsGuardIsOpenState -State 'FinWait1')) 'FinWait1 must not count toward the concurrency limit'
    Add-Check 'FinWait2 is not counted as open' (-not (Test-BbsGuardIsOpenState -State 'FinWait2')) 'FinWait2 must not count toward the concurrency limit'
    Add-Check 'LastAck is not counted as open' (-not (Test-BbsGuardIsOpenState -State 'LastAck')) 'LastAck must not count toward the concurrency limit'
    Add-Check 'Closing is not counted as open' (-not (Test-BbsGuardIsOpenState -State 'Closing')) 'Closing must not count toward the concurrency limit'

    $now = [datetime]::UtcNow
    Add-Check 'Future block is active' (-not (Test-BbsGuardBlockExpired -ExpiresAt $now.AddHours(1) -Now $now)) 'a block that expires later is still active'
    Add-Check 'Past block is expired' (Test-BbsGuardBlockExpired -ExpiresAt $now.AddHours(-1) -Now $now) 'a block that already expired should be removed'

    $tracker = New-BbsGuardRateTracker
    Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-10)
    Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-5)
    Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-90)
    $count = Get-BbsGuardRateCount -Tracker $tracker -IpAddress '203.0.113.10' -Now $now -WindowSeconds 60
    Add-Check 'Rate window drops old events' ($count -eq 2) ('expected 2 events in window, got {0}' -f $count)

    $desc = ConvertTo-BbsGuardRuleDescription -IpAddress '203.0.113.10' -BlockedAt $now -ExpiresAt $now.AddHours(24) -Reason 'rate'
    $parsed = ConvertFrom-BbsGuardRuleDescription -Description $desc
    Add-Check 'Rule description round-trip' ($null -ne $parsed -and $parsed.Ip -eq '203.0.113.10' -and $parsed.Reason -eq 'rate') 'expiry must survive in the firewall rule description'
    Add-Check 'Rule description uses safe characters' (Test-BbsGuardRuleDescriptionValid -Description $desc) 'generated descriptions must use only Windows-safe characters and stay within 255 characters'
    Add-Check 'Rule description uses the space-separated format' ($desc.StartsWith('BBS-Guard ip=') -and ($desc.IndexOf('|') -lt 0)) 'new descriptions must not use the pipe separator Windows rejects'

    $oddReason = 'rate|flood; too many!!'
    $oddDesc = ConvertTo-BbsGuardRuleDescription -IpAddress '203.0.113.10' -BlockedAt $now -ExpiresAt $now.AddHours(24) -Reason $oddReason
    $oddParsed = ConvertFrom-BbsGuardRuleDescription -Description $oddDesc
    Add-Check 'Odd reason characters are sanitized' ((Test-BbsGuardRuleDescriptionValid -Description $oddDesc) -and ($null -ne $oddParsed) -and ($oddParsed.Reason -eq 'rate-flood- too many--')) 'reason text must be rewritten to the safe character set'

    $longReason = ('x' * 400)
    $longDesc = ConvertTo-BbsGuardRuleDescription -IpAddress '203.0.113.10' -BlockedAt $now -ExpiresAt $now.AddHours(24) -Reason $longReason
    Add-Check 'Rule description is capped at 255 characters' ((Test-BbsGuardRuleDescriptionValid -Description $longDesc) -and ($longDesc.Length -le 255)) 'Windows rejects descriptions that are too long'

    $oldDesc = 'BBS-Guard|ip=203.0.113.10|blocked=2026-12-28T08:00:00Z|expires=2026-12-29T08:00:00Z|reason=rate'
    $oldParsed = ConvertFrom-BbsGuardRuleDescription -Description $oldDesc
    Add-Check 'Old pipe description still parses' ($null -ne $oldParsed -and $oldParsed.Ip -eq '203.0.113.10' -and $oldParsed.Reason -eq 'rate') 'restore must still read rules written by 1.0.0 or 1.0.1'

    $ruleName = Get-BbsGuardRuleName -IpAddress '203.0.113.10' -RuleGroup 'BBS-Guard'
    $display = Get-BbsGuardRuleDisplayName -IpAddress '203.0.113.10'
    $group = ConvertTo-BbsGuardSafeRuleGroup -RuleGroup 'BBS-Guard'
    Add-Check 'Rule name uses safe characters' (Test-BbsGuardFirewallTextSafe -Text $ruleName) 'firewall rule names must use only safe characters'
    Add-Check 'Rule display name uses safe characters' (Test-BbsGuardFirewallTextSafe -Text $display) 'firewall display names must use only safe characters'
    Add-Check 'Rule group uses safe characters' (Test-BbsGuardFirewallTextSafe -Text $group) 'the firewall rule group must use only safe characters'

    $unsafeName = Get-BbsGuardRuleName -IpAddress '203.0.113.10' -RuleGroup 'BBS|Guard*'
    $unsafeGroup = ConvertTo-BbsGuardSafeRuleGroup -RuleGroup 'BBS|Guard*'
    Add-Check 'Unsafe rule group is rewritten' ((Test-BbsGuardFirewallTextSafe -Text $unsafeName) -and (Test-BbsGuardFirewallTextSafe -Text $unsafeGroup) -and ($unsafeGroup -eq 'BBS-Guard-')) 'group and name strings must drop characters Windows rejects'

    return $results
}
