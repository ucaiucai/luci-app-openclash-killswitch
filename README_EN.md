# OpenClash Kill Switch (`luci-app-openclash-killswitch`)

**Production-Grade Two-Layer Fail-Closed Network Kill Switch for OpenWrt & OpenClash**

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)

[简体中文文档](./README.md) | [Architecture](./ARCHITECTURE.md) | [Security Boundaries](./SECURITY.md) | [Compatibility Matrix](./docs/compatibility.md)

---

## Overview

`luci-app-openclash-killswitch` prevents protected LAN devices from accidentally leaking direct unproxied traffic to the internet when OpenClash experiences node dropouts, Mihomo kernel crashes, service restarts, subscription reloads, firewall reloads (eliminating OpenClash's native 5-second reload gap), or router cold boots.

### Key Highlights

1. **Two-Layer Fail-Closed Firewall (`fw4/nftables` & `fw3/iptables+ipset`)**:
   - **Layer 1 (Permanent Anti-Direct Base Layer)**: Resides in an isolated namespace (`table inet ocks` at `priority -5` / `OCKS_FWD`), permanently blocking unauthorized direct WAN forwarding even if the health daemon stops or crashes, and surviving `fw4 reload/restart` with a **0ms leak window**.
   - **Layer 2 (Dynamic Circuit Breaker)**: Blocks local proxy ports (`REDIRECT`/`TProxy`/`SOCKS5`/`Mixed`/`DNS`) and `utun` forwarding during boot or proxy failure, immediately flushing `conntrack` states for protected clients.
2. **Mode-Specific Datapath Enforcement**: Dedicated packet-path rules for `fake-ip`/`redir-host` (REDIRECT + TProxy), `fake-ip-tun`/`redir-host-tun` (`utun` + `0x162`), and `fake-ip-mix`/`redir-host-mix`.
3. **Bypass Router Security Auditor & Main-Router Rule Generator**: Honest L2 boundary reporting for single-NIC bypass routers, with built-in upstream firewall rule generators for **OpenWrt (fw4/fw3), MikroTik RouterOS v7, pfSense, OPNsense, UniFi, and generic routers**.
4. **Modern LuCI Client-Side JS UI & Full CLI**: Located under `Services -> OpenClash Kill Switch`, featuring Simplified Chinese (default) & English localization, online device discovery, AI preset templates, exit IP whitelisting, 9 notification channels, non-destructive fault simulation, and 60-second auto-rollback protection.

## Quick Commands

```sh
./scripts/build.sh            # Build .ipk, .apk, source tarball, and SHA256SUMS
./tests/run_all.sh            # Run lint, unit, integration, security, and netns leak tests
openclash-killswitch --help   # View full CLI reference
```

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
