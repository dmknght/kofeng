#!/bin/sh
# build.sh OUTDIR - the ground-truth objects: {gcc,clang} x {-O0,-O2} x {PIE linked to libstub.so, ET_REL object}, and gcc -O2 -static.
# clang is the host's when this runs inside a sandbox that has none (flatpak-spawn --host).
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out"
rm -f "$out"/*
clang_cmd() { if command -v clang >/dev/null 2>&1; then clang "$@"; else flatpak-spawn --host clang "$@"; fi; }
gcc -O2 -fPIC -shared -o "$out/libstub.so" "$here/stub.c"
for cc in gcc clang; do
	for o in O0 O2; do
		run=gcc; fl=-fno-inline-functions-called-once
		if [ $cc = clang ]; then
			run=clang_cmd; fl=
			command -v clang >/dev/null 2>&1 || flatpak-spawn --host clang --version >/dev/null 2>&1 || { echo "build.sh: no clang: the clang objects are not built"; continue; }
		fi
		$run -$o $fl -fpie -pie -o "$out/${cc}_${o}_dyn" "$here/cases.c" -L"$out" -lstub
		$run -$o $fl -c -o "$out/${cc}_${o}_rel.o" "$here/cases.c"
	done
done
gcc -O2 -static -o "$out/gcc_O2_static" "$here/cases.c" "$here/stub.c"
chmod a-w "$out"/*
