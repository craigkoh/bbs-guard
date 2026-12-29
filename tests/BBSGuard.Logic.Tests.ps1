# Pester tests for BBS Guard pure logic.
# Run from the repo root:
#   pwsh -NoProfile -File tests/Invoke-Tests.ps1

BeforeAll {
    $root = Split-Path -Parent $PSScriptRoot
    . (Join-Path $root 'lib\BBSGuard.Logic.ps1')
}

Describe 'CIDR matching' {
    It 'matches an address inside an IPv4 prefix' {
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.10' -CidrOrIp '203.0.113.0/24' | Should -Be $true
    }

    It 'rejects an address outside an IPv4 prefix' {
        Test-BbsGuardIpInCidr -IpAddress '198.51.100.10' -CidrOrIp '203.0.113.0/24' | Should -Be $false
    }

    It 'treats a bare IP as an exact match' {
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.10' -CidrOrIp '203.0.113.10' | Should -Be $true
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.11' -CidrOrIp '203.0.113.10' | Should -Be $false
    }

    It 'matches a /32 only for that host' {
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.10' -CidrOrIp '203.0.113.10/32' | Should -Be $true
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.11' -CidrOrIp '203.0.113.10/32' | Should -Be $false
    }

    It 'matches every IPv4 address for /0' {
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.10' -CidrOrIp '0.0.0.0/0' | Should -Be $true
    }

    It 'honors a prefix that is not on a byte boundary' {
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.10' -CidrOrIp '203.0.113.0/28' | Should -Be $true
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.20' -CidrOrIp '203.0.113.0/28' | Should -Be $false
    }

    It 'matches IPv6 prefixes' {
        Test-BbsGuardIpInCidr -IpAddress '2001:db8::10' -CidrOrIp '2001:db8::/32' | Should -Be $true
        Test-BbsGuardIpInCidr -IpAddress '2001:db9::10' -CidrOrIp '2001:db8::/32' | Should -Be $false
    }

    It 'normalizes IPv4-mapped IPv6 addresses' {
        Test-BbsGuardIpInCidr -IpAddress '::ffff:203.0.113.10' -CidrOrIp '203.0.113.0/24' | Should -Be $true
    }

    It 'rejects invalid CIDR text' {
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.10' -CidrOrIp 'not-a-network' | Should -Be $false
        Test-BbsGuardIpInCidr -IpAddress '203.0.113.10' -CidrOrIp '203.0.113.0/99' | Should -Be $false
    }
}

Describe 'Protected addresses' {
    It 'never blocks loopback' {
        Test-BbsGuardIsProtectedAddress -IpAddress '127.0.0.1' | Should -Be $true
        Test-BbsGuardIsProtectedAddress -IpAddress '127.10.20.30' | Should -Be $true
        Test-BbsGuardIsProtectedAddress -IpAddress '::1' | Should -Be $true
    }

    It 'never blocks RFC1918 private space' {
        Test-BbsGuardIsProtectedAddress -IpAddress '10.0.0.8' | Should -Be $true
        Test-BbsGuardIsProtectedAddress -IpAddress '172.16.5.1' | Should -Be $true
        Test-BbsGuardIsProtectedAddress -IpAddress '172.31.255.254' | Should -Be $true
        Test-BbsGuardIsProtectedAddress -IpAddress '192.168.0.20' | Should -Be $true
    }

    It 'does not treat a documentation address as private' {
        Test-BbsGuardIsProtectedAddress -IpAddress '198.51.100.32' | Should -Be $false
    }

    It 'never blocks link-local addresses' {
        Test-BbsGuardIsProtectedAddress -IpAddress '169.254.10.2' | Should -Be $true
        Test-BbsGuardIsProtectedAddress -IpAddress 'fe80::1' | Should -Be $true
    }

    It 'never blocks CGNAT or Tailscale space' {
        Test-BbsGuardIsProtectedAddress -IpAddress '100.64.0.1' | Should -Be $true
        Test-BbsGuardIsProtectedAddress -IpAddress '100.127.255.254' | Should -Be $true
    }

    It 'does not treat a documentation address as CGNAT' {
        Test-BbsGuardIsProtectedAddress -IpAddress '198.51.100.128' | Should -Be $false
    }

    It 'allows a documentation address to be blocked' {
        Test-BbsGuardIsProtectedAddress -IpAddress '203.0.113.10' | Should -Be $false
    }
}

Describe 'Allowlist' {
    It 'matches a single allowlisted IP' {
        Test-BbsGuardIsAllowlisted -IpAddress '203.0.113.50' -Allowlist @('203.0.113.50') | Should -Be $true
    }

    It 'matches an allowlisted CIDR' {
        Test-BbsGuardIsAllowlisted -IpAddress '203.0.113.77' -Allowlist @('198.51.100.0/24', '203.0.113.0/24') | Should -Be $true
    }

    It 'does not match an address outside the allowlist' {
        Test-BbsGuardIsAllowlisted -IpAddress '198.51.100.9' -Allowlist @('203.0.113.0/24') | Should -Be $false
    }

    It 'skips blocking for protected or allowlisted addresses' {
        Test-BbsGuardShouldSkipBlock -IpAddress '192.168.1.10' -Allowlist @() | Should -Be $true
        Test-BbsGuardShouldSkipBlock -IpAddress '203.0.113.10' -Allowlist @('203.0.113.10') | Should -Be $true
        Test-BbsGuardShouldSkipBlock -IpAddress '203.0.113.10' -Allowlist @() | Should -Be $false
    }
}

Describe 'Rate window' {
    BeforeEach {
        $script:tracker = New-BbsGuardRateTracker
        $script:now = [datetime]::Parse('2026-12-28T12:00:00Z').ToUniversalTime()
    }

    It 'counts only events inside the window' {
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-90)
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-30)
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-5)
        Get-BbsGuardRateCount -Tracker $tracker -IpAddress '203.0.113.10' -Now $now -WindowSeconds 60 | Should -Be 2
    }

    It 'keeps separate counts per address' {
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '198.51.100.10' -When $now
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '198.51.100.10' -When $now.AddSeconds(-1)
        Get-BbsGuardRateCount -Tracker $tracker -IpAddress '203.0.113.10' -Now $now -WindowSeconds 60 | Should -Be 1
        Get-BbsGuardRateCount -Tracker $tracker -IpAddress '198.51.100.10' -Now $now -WindowSeconds 60 | Should -Be 2
    }

    It 'does not trip at the default threshold of 5' {
        Test-BbsGuardRateExceeded -Count 5 -MaxConnectionsInWindow 5 | Should -Be $false
    }

    It 'trips when the count is more than 5' {
        Test-BbsGuardRateExceeded -Count 6 -MaxConnectionsInWindow 5 | Should -Be $true
    }

    It 'drops an address after every event ages out' {
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-120)
        Get-BbsGuardRateCount -Tracker $tracker -IpAddress '203.0.113.10' -Now $now -WindowSeconds 60 | Should -Be 0
    }

    It 'drops old events even when they were recorded out of order' {
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-10)
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-5)
        Add-BbsGuardRateEvent -Tracker $tracker -IpAddress '203.0.113.10' -When $now.AddSeconds(-90)
        Get-BbsGuardRateCount -Tracker $tracker -IpAddress '203.0.113.10' -Now $now -WindowSeconds 60 | Should -Be 2
    }
}

Describe 'Concurrency' {
    It 'does not trip at the default of 2 open connections' {
        Test-BbsGuardConcurrencyExceeded -OpenCount 2 -MaxConcurrentConnections 2 | Should -Be $false
    }

    It 'trips when more than 2 connections are open' {
        Test-BbsGuardConcurrencyExceeded -OpenCount 3 -MaxConcurrentConnections 2 | Should -Be $true
    }

    It 'treats established and syn-received as open' {
        Test-BbsGuardIsOpenState -State 'Established' | Should -Be $true
        Test-BbsGuardIsOpenState -State 'SynReceived' | Should -Be $true
    }

    It 'does not count closing states toward the concurrency limit' {
        Test-BbsGuardIsOpenState -State 'CloseWait' | Should -Be $false
        Test-BbsGuardIsOpenState -State 'FinWait1' | Should -Be $false
        Test-BbsGuardIsOpenState -State 'FinWait2' | Should -Be $false
        Test-BbsGuardIsOpenState -State 'LastAck' | Should -Be $false
        Test-BbsGuardIsOpenState -State 'Closing' | Should -Be $false
    }

    It 'does not treat listen or time-wait as open' {
        Test-BbsGuardIsOpenState -State 'Listen' | Should -Be $false
        Test-BbsGuardIsOpenState -State 'TimeWait' | Should -Be $false
    }
}

Describe 'Expiry' {
    It 'keeps a block whose expiry is still in the future' {
        $now = [datetime]::UtcNow
        Test-BbsGuardBlockExpired -ExpiresAt $now.AddHours(24) -Now $now | Should -Be $false
    }

    It 'expires a block at the expiry instant' {
        $now = [datetime]::Parse('2026-12-29T12:00:00Z').ToUniversalTime()
        Test-BbsGuardBlockExpired -ExpiresAt $now -Now $now | Should -Be $true
    }

    It 'expires a block whose time has passed' {
        $now = [datetime]::UtcNow
        Test-BbsGuardBlockExpired -ExpiresAt $now.AddMinutes(-1) -Now $now | Should -Be $true
    }

    It 'round-trips expiry through a firewall rule description' {
        $blocked = [datetime]::Parse('2026-12-28T08:00:00Z').ToUniversalTime()
        $expires = $blocked.AddHours(24)
        $desc = ConvertTo-BbsGuardRuleDescription -IpAddress '203.0.113.10' -BlockedAt $blocked -ExpiresAt $expires -Reason 'rate'
        $parsed = ConvertFrom-BbsGuardRuleDescription -Description $desc
        $parsed.Ip | Should -Be '203.0.113.10'
        $parsed.Reason | Should -Be 'rate'
        (ConvertTo-BbsGuardUtcStamp -When $parsed.ExpiresAt) | Should -Be '2026-12-29T08:00:00Z'
    }

    It 'returns nothing for a description Guard did not write' {
        ConvertFrom-BbsGuardRuleDescription -Description 'manual block' | Should -Be $null
    }
}

Describe 'Firewall rule description format' {
    BeforeAll {
        $script:blocked = [datetime]::Parse('2026-12-28T08:00:00Z').ToUniversalTime()
        $script:expires = $blocked.AddHours(24)
    }

    It 'writes a space-separated description with only safe characters' {
        $desc = ConvertTo-BbsGuardRuleDescription -IpAddress '203.0.113.10' -BlockedAt $blocked -ExpiresAt $expires -Reason 'rate'
        $desc | Should -Be 'BBS-Guard ip=203.0.113.10 blocked=2026-12-28T08:00:00Z expires=2026-12-29T08:00:00Z reason=rate'
        $desc.Contains('|') | Should -Be $false
        Test-BbsGuardRuleDescriptionValid -Description $desc | Should -Be $true
        $desc.Length | Should -BeLessOrEqual 255
    }

    It 'sanitizes odd characters in the reason' {
        $desc = ConvertTo-BbsGuardRuleDescription -IpAddress '203.0.113.10' -BlockedAt $blocked -ExpiresAt $expires -Reason 'rate|flood; too many!!'
        Test-BbsGuardRuleDescriptionValid -Description $desc | Should -Be $true
        $parsed = ConvertFrom-BbsGuardRuleDescription -Description $desc
        $parsed.Reason | Should -Be 'rate-flood- too many--'
    }

    It 'caps the description at 255 characters' {
        $desc = ConvertTo-BbsGuardRuleDescription -IpAddress '203.0.113.10' -BlockedAt $blocked -ExpiresAt $expires -Reason ('n' * 400)
        $desc.Length | Should -BeLessOrEqual 255
        Test-BbsGuardRuleDescriptionValid -Description $desc | Should -Be $true
        $parsed = ConvertFrom-BbsGuardRuleDescription -Description $desc
        $parsed.Ip | Should -Be '203.0.113.10'
    }

    It 'round-trips the new space-separated format' {
        $desc = ConvertTo-BbsGuardRuleDescription -IpAddress '203.0.113.10' -BlockedAt $blocked -ExpiresAt $expires -Reason 'concurrency'
        $parsed = ConvertFrom-BbsGuardRuleDescription -Description $desc
        $parsed.Ip | Should -Be '203.0.113.10'
        $parsed.Reason | Should -Be 'concurrency'
        (ConvertTo-BbsGuardUtcStamp -When $parsed.BlockedAt) | Should -Be '2026-12-28T08:00:00Z'
        (ConvertTo-BbsGuardUtcStamp -When $parsed.ExpiresAt) | Should -Be '2026-12-29T08:00:00Z'
    }

    It 'still parses the old pipe-separated format' {
        $old = 'BBS-Guard|ip=203.0.113.10|blocked=2026-12-28T08:00:00Z|expires=2026-12-29T08:00:00Z|reason=rate'
        $parsed = ConvertFrom-BbsGuardRuleDescription -Description $old
        $parsed.Ip | Should -Be '203.0.113.10'
        $parsed.Reason | Should -Be 'rate'
        (ConvertTo-BbsGuardUtcStamp -When $parsed.ExpiresAt) | Should -Be '2026-12-29T08:00:00Z'
    }

    It 'does not fail on a broken old or new description' {
        ConvertFrom-BbsGuardRuleDescription -Description 'BBS-Guard|ip=203.0.113.10|expires=not-a-date' | Should -Be $null
        ConvertFrom-BbsGuardRuleDescription -Description 'BBS-Guard ip=203.0.113.10 expires=not-a-date' | Should -Be $null
        ConvertFrom-BbsGuardRuleDescription -Description 'BBS-Guard|' | Should -Be $null
        ConvertFrom-BbsGuardRuleDescription -Description 'BBS-Guard ' | Should -Be $null
    }

    It 'rejects descriptions with unsafe characters or excess length' {
        Test-BbsGuardRuleDescriptionValid -Description 'BBS-Guard|ip=203.0.113.10' | Should -Be $false
        Test-BbsGuardRuleDescriptionValid -Description ('a' * 256) | Should -Be $false
        Test-BbsGuardRuleDescriptionValid -Description 'BBS-Guard ip=203.0.113.10' | Should -Be $true
    }
}

Describe 'Firewall rule names and group' {
    It 'builds a safe rule name for IPv4 and IPv6' {
        $v4 = Get-BbsGuardRuleName -IpAddress '203.0.113.10' -RuleGroup 'BBS-Guard'
        $v6 = Get-BbsGuardRuleName -IpAddress '2001:db8::10' -RuleGroup 'BBS-Guard'
        $v4 | Should -Be 'BBS-Guard-203-0-113-10'
        Test-BbsGuardFirewallTextSafe -Text $v4 | Should -Be $true
        Test-BbsGuardFirewallTextSafe -Text $v6 | Should -Be $true
        $v6.Contains(':') | Should -Be $false
        $v6.Contains('|') | Should -Be $false
    }

    It 'builds a safe display name' {
        $display = Get-BbsGuardRuleDisplayName -IpAddress '203.0.113.10'
        $display | Should -Be 'BBS Guard block 203.0.113.10'
        Test-BbsGuardFirewallTextSafe -Text $display | Should -Be $true
        $v6 = Get-BbsGuardRuleDisplayName -IpAddress '2001:db8::10'
        Test-BbsGuardFirewallTextSafe -Text $v6 | Should -Be $true
    }

    It 'rewrites an unsafe rule group' {
        ConvertTo-BbsGuardSafeRuleGroup -RuleGroup 'BBS-Guard' | Should -Be 'BBS-Guard'
        $safe = ConvertTo-BbsGuardSafeRuleGroup -RuleGroup 'BBS|Guard*'
        $safe | Should -Be 'BBS-Guard-'
        Test-BbsGuardFirewallTextSafe -Text $safe | Should -Be $true
        $name = Get-BbsGuardRuleName -IpAddress '203.0.113.10' -RuleGroup 'BBS|Guard*'
        Test-BbsGuardFirewallTextSafe -Text $name | Should -Be $true
    }

    It 'sanitizes RuleGroup when merging config' {
        $loaded = '{"RuleGroup":"BBS|Guard*"}' | ConvertFrom-Json
        $config = Merge-BbsGuardConfig -Loaded $loaded
        $config.RuleGroup | Should -Be 'BBS-Guard-'
        Test-BbsGuardFirewallTextSafe -Text $config.RuleGroup | Should -Be $true
    }
}

Describe 'Config merge' {
    It 'fills defaults when keys are missing' {
        $loaded = '{"Ports":[23,6400]}' | ConvertFrom-Json
        $config = Merge-BbsGuardConfig -Loaded $loaded
        $config.Ports.Count | Should -Be 2
        $config.Ports[1] | Should -Be 6400
        $config.MaxConnectionsInWindow | Should -Be 5
        $config.WindowSeconds | Should -Be 60
        $config.MaxConcurrentConnections | Should -Be 2
        $config.BlockDurationHours | Should -Be 24
        $config.RuleGroup | Should -Be 'BBS-Guard'
    }

    It 'accepts a single port number' {
        $loaded = '{"Ports":23}' | ConvertFrom-Json
        $config = Merge-BbsGuardConfig -Loaded $loaded
        @($config.Ports).Count | Should -Be 1
        $config.Ports[0] | Should -Be 23
    }
}

Describe 'Self-test checks' {
    It 'passes every built-in check' {
        $results = Invoke-BbsGuardSelfTestChecks
        $failed = @($results | Where-Object { -not $_.Passed })
        $failed.Count | Should -Be 0
        $results.Count | Should -BeGreaterThan 10
    }
}
