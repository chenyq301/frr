#!/usr/bin/env bash
# HSL Mirror unit test runner.
#
# Usage:
#   ./run_mirror_test.sh
#   CC=clang ./run_mirror_test.sh
#   ART=/tmp/hsl-mirror-art ./run_mirror_test.sh
set -euo pipefail

CC=${CC:-gcc}
ART=${ART:-./artifacts}
SRC=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-/tmp/hsl_mirror_test}

mkdir -p "$ART"
LOG="$ART/hsl-mirror-test.log"
OUT="$ART/hsl-mirror-test.out"
ERR="$ART/hsl-mirror-test.err"

: >"$LOG"
printf 'HSL Mirror unit test\n' | tee -a "$LOG"
printf 'compiler: %s\n' "$CC" | tee -a "$LOG"

cd "$SRC"
$CC -std=c99 -Wall -Wextra -O0 -g -I. \
	hsl_types.c hsl_if.c hsl_mirror.c hsl_sdk_ctc.c test_hsl_mirror.c \
	-o "$BIN" 2>&1 | tee -a "$LOG"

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

if grep -q 'Mirror stats unsupported' "$ERR"; then
	printf '  PASS  HSL stats capability exercised\n' | tee -a "$LOG"
else
	printf '  FAIL  HSL stats capability not exercised\n' | tee -a "$LOG"
	exit 1
fi

if grep -q 'no port map for ifindex=40' "$ERR"; then
	printf '  PASS  port_index fallback exercised\n' | tee -a "$LOG"
else
	printf '  FAIL  port_index fallback not exercised\n' | tee -a "$LOG"
	exit 1
fi

printf 'Artifacts: %s\n' "$ART" | tee -a "$LOG"
