# Multi-Agent Engineering Guide (`AGENTS.md`)

## Project Overview
`luci-app-openclash-killswitch` is a production-grade Fail-Closed network Kill Switch plugin for OpenWrt + OpenClash.

## Non-Negotiable Security Rules
1. **Fail Closed Always**: Never fall back to direct WAN connectivity to restore network access. Layer 1 anti-direct firewall rules must remain active even if the monitoring daemon crashes or stops.
2. **Zero Command Injection**: Never pass unvalidated UCI, RPC, CLI, DHCP hostname, or HTTP response strings to `eval` or unquoted shell execution. Use `core.sh` validators (`ocks_valid_ipv4`, `ocks_valid_cidr4`, `ocks_valid_ipv6`, `ocks_valid_mac`, `ocks_valid_iface`, `ocks_valid_url`, `ocks_valid_id`).
3. **Mode-Aware Firewall Rules**: Always distinguish `redirect`/`tproxy`, `tun` (`utun` + `0x162`), and `mixed` modes. Never use a single undifferentiated `FORWARD DROP` across all OpenClash modes.
4. **Honest Boundaries**: Never claim L2 single-NIC bypass traffic that skips the soft router is intercepted locally; always report exact protection level and generate upstream main-router firewall rules.
5. **POSIX Shell Compatibility**: All runtime backend scripts under `root/` must run cleanly under BusyBox `ash` / `dash` (`/bin/sh`) and pass `shellcheck`.
