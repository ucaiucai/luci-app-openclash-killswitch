#!/bin/sh
# shellcheck shell=sh
# OpenClash Kill Switch - Master Automated Test Runner

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH='' cd -- "${SCRIPT_DIR}/.." && pwd)"

cd "$PROJECT_ROOT"

printf '====================================================================\n'
printf '  OpenClash Kill Switch 全量自动化验证流水线\n'
printf '====================================================================\n\n'

printf '[Stage 1/5] JavaScript & JSON 语法检查...\n'
for js in htdocs/luci-static/resources/openclash-killswitch/*.js htdocs/luci-static/resources/view/openclash-killswitch/*.js; do
	node --check "$js"
done
jq empty root/usr/share/luci/menu.d/luci-app-openclash-killswitch.json
jq empty root/usr/share/rpcd/acl.d/luci-app-openclash-killswitch.json
jq empty root/usr/share/openclash-killswitch/templates/presets.json
printf '[ PASS ] 全部 LuCI JS 与 JSON 语法校验通过\n\n'

printf '[Stage 2/5] 执行单元测试套件...\n'
sh ./tests/unit/test_unit_all.sh
printf '\n'

printf '[Stage 3/5] 执行集成、生命周期与 125 设备性能基准测试...\n'
sh ./tests/integration/test_lifecycle_all.sh
printf '\n'

printf '[Stage 4/5] 执行安全审计与命令注入 Fuzzing 测试...\n'
sh ./tests/security/test_security_audit.sh
printf '\n'

printf '[Stage 5/5] 执行 ShellCheck 与 Docker Linux Netns 抓包防泄漏实测...\n'
sh ./tests/firewall/run_docker_netns_tests.sh
printf '\n'

printf '====================================================================\n'
printf '  全部自动化测试阶段执行通过！\n'
printf '====================================================================\n'
