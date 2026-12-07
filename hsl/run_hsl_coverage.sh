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

COMMON="hsl_types.c hsl_acl.c hsl_qos.c hsl_if.c hsl_lag.c hsl_mirror.c hsl_packet.c hsl_route.c hsl_sdk_ctc.c hsl_packet_linux.c"

run_one() {
	local name=$1
	local src=$2
	local bin="$BINDIR/$name"
	local out="$ART/$name.out"
	local err="$ART/$name.err"

	printf '\n[%s]\n' "$name" | tee -a "$LOG"
	(cd "$SRC" && $CC -std=gnu99 -Wall -Wextra -O0 -g -I. \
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

printf '\nResult: PASS=%d FAIL=%d\n' "$PASS" "$FAIL" | tee -a "$LOG"
printf 'Artifacts: %s\n' "$ART" | tee -a "$LOG"
[ "$FAIL" -eq 0 ]
