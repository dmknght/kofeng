#!/bin/sh
# run.sh TREE OUT - the lineage ground truth end to end: build lgprobe.c against TREE's libkgenome.a, compile cases.c (build.sh), dump
# each object with every route the explain run uses (symbol, emulate, lineage; the sweep too) and check it (check.py). Prints the checks
# and a PASS/FAIL/MISSING-NODE count per object, then holds every check to expect.txt (gate.py): its exit status is the gate's. Needs gcc, readelf, nm, python3; clang from the host when the sandbox has none.
set -e
tree=$(cd "$1" && pwd); out=$2; here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
cc -O2 -std=c11 -I"$tree/libkofeng/kofcore" -I"$tree/libgenome" -I"$tree/libuncoat" "$here/lgprobe.c" "$tree/build/temp/libkgenome.a" \
	-o "$out/lgprobe" -pthread -lm
rm -f "$out"/*.check
[ "$out/objs/gcc_O0_dyn" -nt "$here/cases.c" ] && [ "$out/objs/gcc_O0_dyn" -nt "$here/build.sh" ] || sh "$here/build.sh" "$out/objs"
for o in gcc_O0_dyn gcc_O2_dyn clang_O0_dyn clang_O2_dyn gcc_O0_rel.o gcc_O2_rel.o clang_O0_rel.o clang_O2_rel.o gcc_O2_static; do
	[ -f "$out/objs/$o" ] || continue
	"$out/lgprobe" "$out/objs/$o" sys sym emu lin > "$out/$o.txt"
	python3 "$here/check.py" "$out/objs/$o" "$out/$o.txt" > "$out/$o.check"
	echo "$o PASS=$(grep -c ^PASS "$out/$o.check") FAIL=$(grep -c ^FAIL "$out/$o.check") MISSING-NODE=$(grep -c ^MISSING "$out/$o.check") NA=$(grep -c ^NA "$out/$o.check")"
done
python3 "$here/gate.py" "$here/expect.txt" "$out"
