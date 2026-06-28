#!/bin/bash -eu
CC=${CC:-clang}
OUT=${OUT:-.}
SRC_DIR="$(dirname "$0")/.."
cd "$SRC_DIR"
mkdir -p "$OUT"
rm -f *.o libbastion.a
CFLAGS="-O1 -g -Wall -Iinclude -std=c11 -D_GNU_SOURCE"
SRCS="src/cap.c src/ctx.c src/table.c src/port.c src/trace.c src/rights.c src/validation.c src/epoch.c src/hazard.c src/revocation.c src/region.c src/ns.c src/snapshot.c src/utils.c src/internal_validation.c src/lease.c src/audit.c"
OBJS=""
for s in $SRCS; do 
  if [ -f "$s" ]; then 
    o=$(basename "$s" .c).o
    $CC $CFLAGS -c "$s" -o "$o" 
    OBJS="$OBJS $o"
  fi
done
ar rcs libbastion.a $OBJS
LIB_FUZZING_ENGINE=${LIB_FUZZING_ENGINE:- -fsanitize=fuzzer}
for f in epoch_fuzzer growth_fuzzer port_fuzzer snapshot_fuzzer trace_fuzzer; do
  hf="fuzz/${f}.c"
  if [ -f "$hf" ]; then
    $CC $CFLAGS $LIB_FUZZING_ENGINE "$hf" libbastion.a -o "$OUT/$f"
  fi
done
echo "Fuzzers produced:"
ls -l "$OUT"/epoch_fuzzer "$OUT"/growth_fuzzer "$OUT"/port_fuzzer "$OUT"/snapshot_fuzzer "$OUT"/trace_fuzzer 2>/dev/null || true
