# Changelog

All notable changes to BBS Guard are recorded here.

## [1.0.2] - 2026-12-28

1.0.0 and 1.0.1 could not create firewall rules on Windows because the rule description used a character Windows rejects. Descriptions now use space-separated key=value pairs and only letters, digits, and a small set of punctuation. Guard still reads the older pipe-separated descriptions if a rule already has one.

## [1.0.1] - 2026-12-28

The concurrency limit now counts only connections that are fully open or still completing the handshake (`Established` and `SynReceived`). Connections that are already closing no longer count. Version 1.0.0 treated those closing connections as open, so an address with two live sessions and one hanging-up session could be blocked even though the original Guard would have left it alone.

## [1.0.0] - 2026-12-28

First public release of BBS Guard as a general tool for sysops.

- Watch a list of local TCP ports about once a second.
- Block a remote address in Windows Firewall when it connects more than 5 times in 60 seconds, or holds more than 2 connections open at once.
- Expire blocks after 24 hours, including across restarts.
- Never block private, loopback, link-local, or CGNAT/Tailscale addresses.
- Allowlist individual addresses or CIDR ranges.
- Dry-run mode and a `-SelfTest` switch that changes nothing.
- Daily connection and action logs, optional ntfy summaries, and an optional webhook.
- Install and uninstall scripts, plus helpers to list and remove blocks.
- Documentation site covering install, configuration, usage, troubleshooting, and the history of the tool.
