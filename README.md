# BBS Guard

Version 1.0.2

BBS Guard is a small connection-flood blocker for Windows-hosted telnet BBSes. It watches one or more local TCP ports and, when a remote address connects too often or holds too many sessions at once, adds an inbound Windows Firewall rule that covers every port. Blocks expire on their own, usually after 24 hours.

It works with any BBS software that listens on a telnet port (Synchronet, Mystic, EleBBS, RemoteAccess, WWIV, and others), because it only counts connections and never looks inside a call.

It was written for [The Windows Source BBS](https://windowssourcebbs.com) and is released here so other sysops can use the same approach.

The documentation site is published at [https://craigkoh.github.io/bbs-guard/](https://craigkoh.github.io/bbs-guard/). The source lives in [`docs/`](docs/index.html).

## What it does

- Polls `Get-NetTCPConnection` about once a second for a configurable list of local ports.
- Blocks a remote IP when it connects **more than 5 times in 60 seconds**, or has **more than 2 connections open at once**. Only `Established` and `SynReceived` connections count toward that concurrent limit; closing connections do not. Both limits are configurable.
- Writes the block as an inbound Windows Firewall rule in the `BBS-Guard` group, covering all ports.
- Expires blocks after a configurable time (default 24 hours). Expiry is stored in the rule description and in `state\blocks.json`, so a restart does not forget it.
- Never blocks private (RFC1918), loopback, link-local, or CGNAT/Tailscale (`100.64.0.0/10`) addresses.
- Honors a configurable allowlist with CIDR support.
- Can run in dry-run mode, which logs what it would do and changes nothing else.
- Writes daily connection and action logs. Optional ntfy alerts send at most one low-priority summary per hour. An optional generic webhook can receive each block.

A block stops **new** connections. A caller who is already connected stays connected until that session ends.

## Requirements

- Windows with PowerShell 5.1 or later
- Administrator rights to install, to change the firewall, and to remove blocks
- No extra PowerShell modules

## Quick start

1. Copy this folder to a path such as `C:\BBSGuard`.
2. Copy `config.example.json` to `config.json` and edit the ports and allowlist.
3. From an elevated PowerShell prompt:

```powershell
cd C:\BBSGuard
powershell -NoProfile -ExecutionPolicy Bypass -File .\BBSGuard.ps1 -SelfTest
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

`install.ps1` creates a scheduled task named `BBS-Guard` that runs as SYSTEM at startup. The task is **disabled** until you enable it. The installer also locks the folder ACL so only Administrators and SYSTEM can read it.

4. After you have checked `config.json`, enable and start the task:

```powershell
Enable-ScheduledTask -TaskName 'BBS-Guard'
Start-ScheduledTask -TaskName 'BBS-Guard'
```

To try it without installing:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\BBSGuard.ps1 -DryRun
```

## Everyday commands

```powershell
# List current blocks
powershell -NoProfile -ExecutionPolicy Bypass -File .\Get-BBSGuardBlocks.ps1

# Remove one block
powershell -NoProfile -ExecutionPolicy Bypass -File .\Unblock-BBSGuard.ps1 203.0.113.10

# Remove every Guard block
powershell -NoProfile -ExecutionPolicy Bypass -File .\Unblock-AllBBSGuard.ps1

# Stop protecting the machine and reset the folder ACL
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```

## Allowlist the addresses that many callers share

If your board offers a web terminal, every browser caller usually arrives from the **same proxy address**. Blocking that address locks out every web login. Add the proxy to `Allowlist` before you enable Guard. The same care applies to any other shared gateway.

If a protocol-translation proxy, such as a Commodore PETSCII front end, connects to the BBS from localhost, Guard will never block that localhost hop. Watch the proxy's **public** port as well, so Guard can see the real caller. A firewall block still applies to every port.

## Tests

The pure logic (CIDR matching, rate window, concurrency, expiry) is covered by Pester tests:

```powershell
Install-Module Pester -Scope CurrentUser
powershell -NoProfile -File .\tests\Invoke-Tests.ps1
```

`-SelfTest` runs a shorter built-in check and does not need Pester:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\BBSGuard.ps1 -SelfTest
```

## License

MIT. See [LICENSE](LICENSE).

Craig Kohler, sysop of The Windows Source BBS  
https://windowssourcebbs.com
