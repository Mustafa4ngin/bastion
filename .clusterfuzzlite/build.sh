#!/bin/bash -eu

# ClusterFuzzLite standard: repo root is $SRC
SRC=${SRC:-$(cd "$(dirname "$0")/.." && pwd)}
OUT=${OUT:-/out}

cd "$SRC"

mkdir -p "$OUT"

# Use/append the flags provided by the platform (includes sanitizers, fuzzer-no-link etc.)
CFLAGS="${CFLAGS:-} -O1 -g -Wall -Iinclude -std=c11 -D_GNU_SOURCE"

SRCS="src/cap.c src/ctx.c src/table.c src/port.c src/trace.c src/rights.c src/validation.c src/epoch.c src/hazard.c src/revocation.c src/region.c src/ns.c src/snapshot.c src/utils.c src/internal_validation.c src/lease.c src/audit.c"

rm -f *.o libbastion.a 2>/dev/null || true

OBJS=""
for s in $SRCS; do
  if [ -f "$s" ]; then
    o=$(basename "$s" .c).o
    "$CC" $CFLAGS -c "$s" -o "$o"
    OBJS="$OBJS $o"
  fi
done

ar rcs libbastion.a $OBJS

LIB_FUZZING_ENGINE=${LIB_FUZZING_ENGINE:- -fsanitize=fuzzer}

for name in epoch_fuzzer growth_fuzzer port_fuzzer snapshot_fuzzer trace_fuzzer; do
  hf="fuzz/${name}.c"
  if [ -f "$hf" ]; then
    "$CC" $CFLAGS $LIB_FUZZING_ENGINE "$hf" libbastion.a -o "$OUT/$name" || echo "Link for $name failed"
    if [ ! -f "$OUT/$name" ]; then
      echo "ERROR: no fuzzer binary produced for $name in $OUT"
      exit 1
    fi
  fi
done

echo "Fuzzers produced:"
ls -l "$OUT"/epoch_fuzzer "$OUT"/growth_fuzzer "$OUT"/port_fuzzer "$OUT"/snapshot_fuzzer "$OUT"/trace_fuzzer 2>/dev/null || true
