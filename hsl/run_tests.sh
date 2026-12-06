#!/usr/bin/env bash
# HSL ACL/QoS unit test runner.
#
# Usage:
#   ./run_tests.sh
#   CC=clang ./run_tests.sh
#   ART=/tmp/hsl-art ./run_tests.sh
#
# The test builds the standalone HSL reference module, runs all object/API
# operations, and verifies that every HSAI boundary API was reached.
set -euo pipefail

CC=${CC:-gcc}
ART=${ART:-./artifacts}
SRC=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-/tmp/hsl_acl_qos_test}
PASS=0
FAIL=0

mkdir -p "$ART"
LOG="$ART/hsl-test.log"
ERR="$ART/hsl-sdk.log"
OUT="$ART/hsl-test.out"

ok()  { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$*" | tee -a "$LOG"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$*" | tee -a "$LOG"; }

: >"$LOG"
printf 'HSL ACL/QoS unit test\n' | tee -a "$LOG"
printf 'compiler: %s\n' "$CC" | tee -a "$LOG"

cd "$SRC"
$CC -std=c99 -Wall -Wextra -O0 -g -I. \
	hsl_types.c hsl_acl.c hsl_qos.c hsl_sdk_ctc.c test_hsl_acl_qos.c \
	-o "$BIN" 2>&1 | tee -a "$LOG"

set +e
"$BIN" >"$OUT" 2>"$ERR"
RC=$?
set -e
cat "$OUT" | tee -a "$LOG"

if [ "$RC" -eq 0 ]; then
	ok "unit test binary exit code 0"
else
	bad "unit test binary exit code $RC"
fi

if grep -q '\[Summary\] PASS=[0-9]* FAIL=0' "$OUT"; then
	ok "all C assertions passed"
else
	bad "C assertions failed"
fi

if grep -q 'injected failure' "$ERR"; then
	ok "HSAI failure injection exercised"
else
	bad "HSAI failure injection not exercised"
fi

# Every HSAI call emitted by the HSL ACL/QoS boundary must be visible in the
# simulated trace.  These names are the actual hsai_* / hsai_ext_* APIs.
APIS=(
	hsai_module_init
	hsai_acl_module_init
	hsai_acl_group_add
	hsai_acl_group_install
	hsai_acl_entry_add
	hsai_acl_entry_uninstall
	hsai_acl_entry_del
	hsai_acl_entry_action_field_flow_policer_add
	hsai_acl_entry_action_field_color_priority_add
	hsai_acl_group_uninstall
	hsai_acl_group_del
	hsai_acl_group_node_search
	hsai_acl_entry_node_search
	hsai_acl_port_ipv4_enable
	hsai_acl_port_ipv4_disable
	hsai_acl_port_ipv6_enable
	hsai_acl_port_ipv6_disable
	hsai_ext_acl_entry_add_fields
	hsai_ext_acl_entry_stats_add
	hsai_ext_acl_entry_redirect_nh
	hsai_qos_module_init
	hsai_ext_qos_global_config_set
	hsai_qos_flow_policer_add
	hsai_ext_qos_port_policer_set
	hsai_qos_port_shape_set
	hsai_ext_qos_queue_shape_set
	hsai_qos_domain_set
	hsai_qos_queue_profile_add
	hsai_qos_port_queue_profile_apply
	hsai_qos_port_queue_schedule_shape_set
	hsai_qos_queue_profile_set
	hsai_qos_wred_profile_add
	hsai_qos_port_queue_profile_unapply
	hsai_qos_queue_profile_del
	hsai_qos_port_queuen_map_add
	hsai_ext_qos_port_trust_set
	hsai_ext_qos_port_default_cos_set
	hsai_qos_flow_policer_search
	hsai_qos_port_shape_search
	hsai_ext_qos_get_shape
	hsai_qos_port_queue_search
	hsai_ext_qos_get_sched
	hsai_ext_qos_get_drop
	hsai_ext_qos_get_domain_map
	hsai_ext_qos_queue_stats_get
	hsai_ext_qos_policer_stats_get
	hsai_ext_qos_get_queue_map
	hsai_ext_qos_get_policer
)

for api in "${APIS[@]}"; do
	if grep -q "HSAI-API $api " "$ERR"; then
		ok "HSAI API reached: $api"
	else
		bad "HSAI API missing: $api"
	fi
done

HSL_APIS=(
	hsl_acl_init
	hsl_acl_table_create
	hsl_acl_table_install
	hsl_acl_rule_add
	hsl_acl_bind
	hsl_acl_unbind
	hsl_acl_table_destroy
	hsl_acl_dump
	hsl_qos_init
	hsl_qos_fini
	hsl_qos_policer_create
	hsl_qos_policer_delete
	hsl_qos_policer_lookup
	hsl_qos_policer_stats
	hsl_qos_shape_set
	hsl_qos_domain_set
	hsl_qos_sched_set
	hsl_qos_drop_set
	hsl_qos_port_set_trust
	hsl_qos_port_set_cos
	hsl_qos_port_set_policer
	hsl_qos_port_set_shape
	hsl_qos_port_set_domain
	hsl_qos_port_set_queue_map
	hsl_qos_port_set_queue_red
	hsl_qos_port_set_queue_sched
	hsl_qos_port_set_queue_drop
	hsl_qos_port_stats
	hsl_qos_dump
	hsl_debug_set
)

for api in "${HSL_APIS[@]}"; do
	if grep -q "\b${api}(" test_hsl_acl_qos.c; then
		ok "HSL API covered: $api"
	else
		bad "HSL API missing: $api"
	fi
done

printf '\nResult: PASS=%d FAIL=%d\n' "$PASS" "$FAIL" | tee -a "$LOG"
printf 'Artifacts: %s\n' "$ART" | tee -a "$LOG"
[ "$FAIL" -eq 0 ]
