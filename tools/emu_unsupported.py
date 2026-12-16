#!/usr/bin/env python3
"""emu_unsupported.py - which calls the emulator has no answer for, over a set of samples.

Owner, 2026-12-16: "auto chạy trên các mẫu payload rồi filter ra các hàm chưa có hỗ trợ để bổ sung tiếp".

Each sample is copied into <out>/s and made read-only (the scanner is never run on an original), then run with
`kofexaminer --emu --no-color --db <db> <copy> --slog <out>/log/<name>.log`, one at a time, each under a 4 GiB address-space
limit and a kill timeout. The logs are read for the rows the report marks `[unmodelled]` (kofinspect_emu.c: a call with no
model, or a system call the interpreter refused), and the result is a table by call name:

    name  kind  samples  calls  first-sample

sorted by the number of samples that reached it (a call one sample makes 5000 times in a loop is one sample's problem), in
<out>/unsupported.tsv and on stdout. `calls` counts printed rows: a folded repeat ("Event repeated n times") is not added, so it
is a floor. A name is the report's spelling: `syscall[NN] name` for a system call, the import's name for a library call.

Needs nothing outside this tree but a built kofexaminer and database (`make`). Not run by `make`.

usage: tools/emu_unsupported.py --out DIR [--examiner PATH] [--db DIR] [--timeout S] [--top N] SAMPLE|DIR...
"""
import argparse
import collections
import hashlib
import os
import re
import resource
import shutil
import stat
import subprocess
import sys

ROW = re.compile(r'^\s*#\d+\s+\S+\s+(\S+)\s+(.*)\[unmodelled\]')
NAME = re.compile(r'^((?:nt-)?syscall\s*\[\d+\]\s*)?([^\s(]+)')


def samples(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for f in sorted(files):
                    full = os.path.join(root, f)
                    if os.path.isfile(full) and not os.path.islink(full):
                        yield full
        elif os.path.isfile(p):
            yield p


def limit():
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))


def copy_ro(src, sdir):
    with open(src, 'rb') as f:
        digest = hashlib.sha256(f.read()).hexdigest()[:16]
    dst = os.path.join(sdir, '%s_%s' % (digest, os.path.basename(src)))
    if not os.path.exists(dst):
        shutil.copyfile(src, dst)
        os.chmod(dst, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    return dst


def run(args, copy, logp):
    cmd = [args.examiner, '--emu', '--no-color', '--db', args.db, copy, '--slog', logp]
    try:
        p = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, preexec_fn=limit,
                           timeout=args.timeout)
        return 'rc=%d' % p.returncode
    except subprocess.TimeoutExpired:
        return 'timeout'            # subprocess.run kills the child (SIGKILL) before raising


def scan_log(logp, rows):
    with open(logp, 'r', errors='replace') as f:
        for line in f:
            m = ROW.match(line)
            if not m:
                continue
            n = NAME.match(m.group(2))
            if not n:
                continue
            name = (re.sub(r'\s+', '', n.group(1)) + ' ' if n.group(1) else '') + n.group(2)
            rows.append((name, m.group(1)))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--out', required=True, help='scratch directory (copies, logs, table)')
    ap.add_argument('--examiner', default='build/release/bin/kofexaminer')
    ap.add_argument('--db', default='build/release/databases')
    ap.add_argument('--timeout', type=int, default=120, help='seconds a sample (killed past it)')
    ap.add_argument('--top', type=int, default=40, help='rows printed (the file has all)')
    ap.add_argument('paths', nargs='+')
    args = ap.parse_args()

    sdir, ldir = os.path.join(args.out, 's'), os.path.join(args.out, 'log')
    os.makedirs(sdir, exist_ok=True)
    os.makedirs(ldir, exist_ok=True)
    by_name = collections.OrderedDict()
    ran, ends = 0, collections.Counter()
    for src in samples(args.paths):
        copy = copy_ro(src, sdir)
        logp = os.path.join(ldir, os.path.basename(copy) + '.log')
        ends[run(args, copy, logp)] += 1
        ran += 1
        if not os.path.exists(logp):
            continue
        rows = []
        scan_log(logp, rows)
        for name, kind in rows:
            e = by_name.setdefault(name, {'kind': kind, 'samples': set(), 'calls': 0, 'first': src})
            e['samples'].add(copy)
            e['calls'] += 1

    table = sorted(by_name.items(), key=lambda kv: (-len(kv[1]['samples']), -kv[1]['calls'], kv[0]))
    tsv = os.path.join(args.out, 'unsupported.tsv')
    with open(tsv, 'w') as f:
        f.write('name\tkind\tsamples\tcalls\tfirst-sample\n')
        for name, e in table:
            f.write('%s\t%s\t%d\t%d\t%s\n' % (name, e['kind'], len(e['samples']), e['calls'], e['first']))
    print('%d samples run (%s); %d distinct unsupported calls; table: %s' %
          (ran, ', '.join('%s %d' % kv for kv in sorted(ends.items())), len(table), tsv))
    print('%-48s %-12s %7s %7s' % ('name', 'kind', 'samples', 'calls'))
    for name, e in table[:args.top]:
        print('%-48s %-12s %7d %7d' % (name[:48], e['kind'], len(e['samples']), e['calls']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
