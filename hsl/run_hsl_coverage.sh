#!/usr/bin/env bash
# HSL layer module coverage + debug framework test.
#
# Run inside the FRR build container (gcc + /src/hsl), e.g.:
#   docker exec frr-dev bash -lc \
#     'cd /src/hsl && ART=/tmp/hsl-coverage ./run_hsl_coverage.sh'
#
# The script compiles every HSL module test with the same object set and
# verifies:
#   - ACL/QoS, IF/SVI, LAG, Mirror, Route/Host/FDB and Packet tests pass;
#   - every HSL module emits its HSL_ENTER trace under "debug hsl <module>";
#   - HSAI debug is ON by default;
#   - per-module HSAI filtering works.
set -euo pipefail

CC=${CC:-gcc}
ART=${ART:-./artifacts}
SRC=${SRC:-$(cd "$(dirname "$0")" && pwd)}
BINDIR=${BINDIR:-/tmp/hsl-coverage-bin}
mkdir -p "$ART" "$BINDIR"

LOG="$ART/hsl-coverage.log"
: >"$LOG"
PASS=0
FAIL=0

ok()  { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$*" | tee -a "$LOG"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$*" | tee -a "$LOG"; }

COMMON="hsl_types.c hsl_acl.c hsl_qos.c hsl_if.c hsl_lag.c hsl_port_map.c hsl_mirror.c hsl_packet.c hsl_route.c hsl_sdk_ctc.c hsl_packet_linux.c"

run_one() {
	local name=$1
	local src=$2
	local bin="$BINDIR/$name"
	local out="$ART/$name.out"
	local err="$ART/$name.err"

	printf '\n[%s]\n' "$name" | tee -a "$LOG"
	(cd "$SRC" && $CC -std=gnu99 -Wall -Wextra -O0 -g -I. -I.. \
		$COMMON "$src" -o "$bin") >"$ART/$name.build" 2>&1 || {
		bad "$name compile"
		return
	}
	if "$bin" >"$out" 2>"$err"; then
		ok "$name exit code 0"
	else
		bad "$name exit code $?"
	fi
	if grep -q '\[Summary\] PASS=[0-9]* FAIL=0' "$out"; then
		ok "$name assertions"
	else
		bad "$name assertions"
	fi
}

run_one test_hsl_acl_qos test_hsl_acl_qos.c
run_one test_hsl_if test_hsl_if.c
run_one test_hsl_lag test_hsl_lag.c
run_one test_hsl_route test_hsl_route.c
run_one test_hsl_mirror test_hsl_mirror.c
run_one test_hsl_packet test_hsl_packet.c
run_one test_hsl_packet_bridge test_hsl_packet_bridge.c
run_one test_hsl_port_mode test_hsl_port_mode.c

# VPP 边界测试：-DHSL_USE_VPP_SDK 下验证 hsl_sdk_ctc_pkt_* 的参数映射。
(
	cd "$SRC" && $CC -std=gnu99 -Wall -O0 -g -DHSL_USE_VPP_SDK \
		-I. -I.. -I../vpp-sdk/include \
		hsl_types.c hsl_if.c hsl_sdk_ctc.c hsl_packet.c hsl_lag.c \
		hsl_port_map.c hsl_laguard.c \
		test_hsl_packet_vpp.c test_hsai_stub.c -o "$BINDIR/test_hsl_packet_vpp"
) >"$ART/test_hsl_packet_vpp.build" 2>&1 || bad "test_hsl_packet_vpp compile"
if "$BINDIR/test_hsl_packet_vpp" >"$ART/test_hsl_packet_vpp.out" 2>"$ART/test_hsl_packet_vpp.err"; then
	ok "test_hsl_packet_vpp exit code 0"
else
	bad "test_hsl_packet_vpp exit code $?"
fi
if grep -q '\[Summary\] PASS=[0-9]* FAIL=0' "$ART/test_hsl_packet_vpp.out"; then
	ok "test_hsl_packet_vpp assertions"
else
	bad "test_hsl_packet_vpp assertions"
fi
# AGG 继承首成员 L2/L3 属性直建与 ARP 规则测试（需 HSL_USE_VPP_SDK + hsai_stub）。
(
	cd "$SRC" && $CC -std=gnu99 -Wall -O0 -g -DHSL_USE_VPP_SDK \
		-I. -I.. -I../vpp-sdk/include \
		hsl_types.c hsl_if.c hsl_lag.c hsl_vlan.c hsl_sdk_ctc.c \
		hsl_packet.c hsl_packet_lacpd.c hsl_packet_lldpd.c \
		hsl_packet_linux.c hsl_port_map.c hsl_route.c hsl_laguard.c \
		test_hsai_stub.c test_hsl_agg_arp.c \
		-o "$BINDIR/test_hsl_agg_arp"
) >"$ART/test_hsl_agg_arp.build" 2>&1 || bad "test_hsl_agg_arp compile"
if "$BINDIR/test_hsl_agg_arp" >"$ART/test_hsl_agg_arp.out" 2>"$ART/test_hsl_agg_arp.err"; then
	ok "test_hsl_agg_arp exit code 0"
else
	bad "test_hsl_agg_arp exit code $?"
fi
if grep -q '\[Summary\] PASS=[0-9]* FAIL=0' "$ART/test_hsl_agg_arp.out"; then
	ok "test_hsl_agg_arp assertions"
else
	bad "test_hsl_agg_arp assertions"
fi

run_one test_hsl_debug test_hsl_debug.c

printf '\n[module coverage]\n' | tee -a "$LOG"
for m in acl if lag mirror packet qos route host fdb; do
	if grep -qi "hsl $m entry trace" "$ART/test_hsl_debug.out"; then
		ok "HSL module covered: $m"
	else
		bad "HSL module covered: $m"
	fi
done

printf '\n[HSAI default / filtering]\n' | tee -a "$LOG"
if grep -q 'HSAI default mask is non-zero' "$ART/test_hsl_debug.out"; then
	ok "HSAI debug default ON"
else
	bad "HSAI debug default ON"
fi
if grep -q 'HSAI qos trace emitted' "$ART/test_hsl_debug.out" &&
   grep -q 'HSAI acl trace emitted' "$ART/test_hsl_debug.out"; then
	ok "HSAI per-module filter"
else
	bad "HSAI per-module filter"
fi
if grep -q 'HSAI-API' "$ART/test_hsl_acl_qos.err"; then
	ok "HSAI boundary trace present"
else
	bad "HSAI boundary trace present"
fi

printf '\n[HSAI LAG/SVI coverage]\n' | tee -a "$LOG"
for api in hsai_agg_module_init hsai_agg_group_get_max_members \
	   hsai_agg_group_create_ex hsai_agg_group_member_port_add \
	   hsai_agg_group_member_port_del hsai_agg_group_destroy \
	   hsai_agg_group_mtu_set hsai_agg_group_load_balance_set \
	   hsai_svi_create hsai_svi_delete; do
	if grep -q "HSAI-API $api" "$ART/test_hsl_lag.err" \
		"$ART/test_hsl_if.err" 2>/dev/null; then
		ok "HSAI LAG/SVI API: $api"
	else
		bad "HSAI LAG/SVI API: $api"
	fi
done

printf '\nResult: PASS=%d FAIL=%d\n' "$PASS" "$FAIL" | tee -a "$LOG"
printf 'Artifacts: %s\n' "$ART" | tee -a "$LOG"
[ "$FAIL" -eq 0 ]
