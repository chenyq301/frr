#!/usr/bin/env bash
# HSL / HSAI debug framework unit test runner.
#
# Usage:
#   ./run_debug_test.sh
#   CC=clang ./run_debug_test.sh
#   ART=/tmp/hsl-debug-art ./run_debug_test.sh
set -euo pipefail

CC=${CC:-gcc}
ART=${ART:-./artifacts}
SRC=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-/tmp/hsl_debug_test}
LOG="$ART/hsl-debug-test.log"
OUT="$ART/hsl-debug-test.out"
ERR="$ART/hsl-debug-test.err"

mkdir -p "$ART"
: >"$LOG"
printf 'HSL/HSAI debug framework unit test\n' | tee -a "$LOG"
printf 'compiler: %s\n' "$CC" | tee -a "$LOG"

cd "$SRC"
$CC -std=gnu99 -Wall -Wextra -O0 -g -I. \
	hsl_types.c hsl_acl.c hsl_qos.c hsl_if.c hsl_lag.c \
	hsl_mirror.c hsl_packet.c hsl_route.c hsl_sdk_ctc.c \
	test_hsl_debug.c -o "$BIN" 2>&1 | tee -a "$LOG"

set +e
"$BIN" >"$OUT" 2>"$ERR"
RC=$?
set -e
cat "$OUT" | tee -a "$LOG"

if [ "$RC" -eq 0 ]; then
	printf '  PASS  unit test binary exit code 0\n' | tee -a "$LOG"
else
	printf '  FAIL  unit test binary exit code %s\n' "$RC" | tee -a "$LOG"
fi

if grep -q '\[Summary\] PASS=[0-9]* FAIL=0' "$OUT"; then
	printf '  PASS  all C assertions passed\n' | tee -a "$LOG"
else
	printf '  FAIL  C assertions failed\n' | tee -a "$LOG"
	exit 1
fi

# Coverage contract: every HSL module and the HSAI default-on policy must be
# visible in the test output.
MODULES=(acl if lag mirror packet qos route host fdb)
for m in "${MODULES[@]}"; do
	if grep -qi "hsl $m entry trace" "$OUT"; then
		printf '  PASS  HSL module covered: %s\n' "$m" | tee -a "$LOG"
	else
		printf '  FAIL  HSL module missing: %s\n' "$m" | tee -a "$LOG"
		exit 1
	fi
done

if grep -q 'HSAI default mask is non-zero' "$OUT"; then
	printf '  PASS  HSAI default-on verified\n' | tee -a "$LOG"
else
	printf '  FAIL  HSAI default-on not verified\n' | tee -a "$LOG"
	exit 1
fi

if grep -q 'HSAI qos trace emitted' "$OUT" &&
   grep -q 'HSAI acl trace emitted' "$OUT"; then
	printf '  PASS  HSAI per-module enable/disable verified\n' | tee -a "$LOG"
else
	printf '  FAIL  HSAI per-module filter not verified\n' | tee -a "$LOG"
	exit 1
fi

printf 'Artifacts: %s\n' "$ART" | tee -a "$LOG"
