# Claude / AI Developer Instructions (`CLAUDE.md`)

See [AGENTS.md](./AGENTS.md), [ARCHITECTURE.md](./ARCHITECTURE.md), [DECISIONS.md](./DECISIONS.md), and [SECURITY.md](./SECURITY.md) before modifying any file.

## Build & Test Quick Reference
- Run full lint + unit + integration + security tests: `./tests/run_all.sh`
- Run isolated Linux kernel `netns` + `nftables`/`iptables` + `tcpdump` leak tests (via Docker): `./tests/firewall/run_netns_leak_tests.sh`
- Build `.ipk` and `.apk` packages + SHA256 checksums: `./scripts/build.sh`
- Environment preflight & diagnostics check: `./scripts/doctor.sh`
