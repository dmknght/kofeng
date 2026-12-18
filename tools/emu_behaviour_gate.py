#!/usr/bin/env python3
"""emu_behaviour_gate.py - the emulator's behaviour regression gate over a frozen sample table.

Owner, 2026-12-18 ("bổ sung thêm test"): an emulator change must not make a run that showed behaviour stop showing it. The
unit tests cannot see that - it is a property of real samples - so this is a CORPUS gate, run by hand before a merge that
touches the emulator, never by `make unit`.

    tools/emu_behaviour_gate.py run      --list L.tsv --out R.tsv [--examiner P] [--db D] [--chunk 100] [--lock F] [--timeout S] [--jobs J]
    tools/emu_behaviour_gate.py compare  --baseline B.tsv --result R.tsv
    tools/emu_behaviour_gate.py check    --list L.tsv --baseline B.tsv --out R.tsv [run options]   (run, then compare)

THE LIST is one sample per line, tab-separated, the sample's path in the LAST column (the audit's lists/samples.tsv shape:
corpus, format, size, path, original path; a line with one column is a path). The path must be a read-only copy: the gate
refuses a writable sample (CLAUDE.md: scan copies, chmod a-w). Samples are malware: they are only ever given to the
examiner's emulator, never executed.

THE RUN: `kofexaminer --emu --no-color --db D <sample>` per sample, each under a 4 GiB address-space limit and a kill
timeout, `--jobs` at a time, in CHUNKS of at most `--chunk` (100) samples; each chunk takes the machine's heavy-job lock
(`flock -w 7200 <lock>`, default /mnt/games/normtest/heavy.lock) and releases it before the next, so another heavy job can
run between chunks. A run's BEHAVIOUR is the number of event rows of the report whose name is an activity (network, file,
process, thread, registry, credential, descriptor redirection, pipe, namespace, executable memory, port I/O, sleep,
anti-debug: BEHAVIOUR below), counted over every object the examiner reports; the result row is
    path  behaviour  activities  run_end  rc  seconds

THE COMPARE fails (exit 1) when
    - the number of samples with no behaviour is higher in the result than in the baseline, or
    - a sample that had behaviour in the baseline has none in the result (listed, with both rows),
and reports, without failing, the samples that gained behaviour and those whose count went down. A sample missing from
either file is listed and fails the gate (the table is frozen: a lost row is a lost measurement).

The stored baseline is tests/emu_gate/behaviour_baseline.tsv (post-fix, emufix 2026-12-18, the release kofexaminer). It
names the sample paths of the audit corpus under /mnt/games/normtest/audit_emucrash/work/samples, which is outside this
tree: the gate needs that corpus (or a list of the same samples elsewhere and a baseline made from it).

tools/emu_batch.sh is not reused: it walks a directory with no list, no lock and no chunks, and keeps logs, not counts.
"""
import argparse
import os
import re
import resource
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BEHAVIOUR = re.compile(r'^(net-|file-|proc-|thread-|reg-|cred-|fd-redirect|pipe-|namespace-|exec-memory|mem-alloc-exec|io-port|sleep|anti-debug)')
EVENT = re.compile(r'^\s+#\d+\s+(?:0x[0-9a-f]+|-)\s+(\S+)')
HEADER = ['path', 'behaviour', 'activities', 'run_end', 'rc', 'seconds']


def read_list(fn):
    out = []
    with open(fn) as f:
        for line in f:
            line = line.rstrip('\n')
            if line and not line.startswith('#'):
                cols = line.split('\t')
                out.append(cols[3] if len(cols) >= 5 else cols[-1])
    return out


def limit_as():
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def one(args, path):
    st = os.stat(path)
    if st.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
        return [path, '-', '-', 'refused: writable sample (chmod a-w a copy)', '-', '0']
    t0 = time.monotonic()
    try:
        p = subprocess.run(['timeout', '-s', 'KILL', str(args.timeout), args.examiner, '--emu', '--no-color', '--db', args.db, path],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, preexec_fn=limit_as)
        text, rc = p.stdout.decode('utf-8', 'replace'), p.returncode
    except OSError as e:
        text, rc = '', 'oserror:%s' % e.errno
    secs = time.monotonic() - t0
    acts = {}
    run_end = '-'
    for line in text.split('\n'):
        m = EVENT.match(line)
        if not m:
            continue
        if m.group(1) == 'run-end' and run_end == '-':
            run_end = re.sub(r'\s+', ' ', line.split('run-end', 1)[1]).strip()[:120]
        elif BEHAVIOUR.match(m.group(1)):
            acts[m.group(1)] = acts.get(m.group(1), 0) + 1
    return [path, str(sum(acts.values())), ','.join('%s:%d' % kv for kv in sorted(acts.items())) or '-', run_end.replace('\t', ' '),
            str(rc), '%.2f' % secs]


def chunk_main(args):
    """One chunk, already under the lock: the samples of --list from --first, --count of them, appended to --out."""
    paths = read_list(args.list)[args.first:args.first + args.count]
    with ThreadPoolExecutor(max_workers=args.jobs) as ex:
        rows = list(ex.map(lambda p: one(args, p), paths))
    with open(args.out, 'a') as f:
        for r in rows:
            f.write('\t'.join(r) + '\n')
    return 0


def run_main(args):
    paths = read_list(args.list)
    if args.chunk < 1 or args.chunk > 100:
        sys.exit('emu_behaviour_gate: --chunk must be 1..100 (the lock is held per chunk)')
    for need in (args.examiner,):
        if not os.access(need, os.X_OK):
            sys.exit('emu_behaviour_gate: cannot run %s (make)' % need)
    with open(args.out, 'w') as f:
        f.write('\t'.join(HEADER) + '\n')
    for first in range(0, len(paths), args.chunk):
        cmd = ['flock', '-w', '7200', args.lock, sys.executable, os.path.abspath(__file__), '_chunk', '--list', args.list, '--out', args.out,
               '--examiner', args.examiner, '--db', args.db, '--timeout', str(args.timeout), '--jobs', str(args.jobs),
               '--first', str(first), '--count', str(args.chunk)]
        print('chunk %d-%d of %d' % (first, min(first + args.chunk, len(paths)) - 1, len(paths)), flush=True)
        rc = subprocess.call(cmd)
        if rc:
            sys.exit('emu_behaviour_gate: chunk at %d failed (rc %d; the lock not taken in 7200 s?)' % (first, rc))
    return 0


def load(fn):
    rows = {}
    with open(fn) as f:
        hdr = f.readline().rstrip('\n').split('\t')
        for line in f:
            r = dict(zip(hdr, line.rstrip('\n').split('\t')))
            rows[r['path']] = r
    return rows


def beh(r):
    try:
        return int(r['behaviour'])
    except (KeyError, ValueError):
        return 0


def compare_main(args):
    b, t = load(args.baseline), load(args.result)
    bad = 0
    missing = sorted(set(b) ^ set(t))
    for p in missing:
        print('MISSING %s in the %s' % (p, 'result' if p in b else 'baseline'))
    bad += len(missing)
    keys = sorted(set(b) & set(t))
    nb_b = sum(1 for k in keys if not beh(b[k]))
    nb_t = sum(1 for k in keys if not beh(t[k]))
    print('samples %d; no behaviour: baseline %d, result %d' % (len(keys), nb_b, nb_t))
    if nb_t > nb_b:
        print('FAIL the number of runs with no behaviour went up (%d -> %d)' % (nb_b, nb_t))
        bad += 1
    for k in keys:
        x, y = beh(b[k]), beh(t[k])
        if x and not y:
            print('LOST %s: %d -> 0 (baseline end: %s; result end: %s, rc %s)' % (k, x, b[k].get('run_end', '-'), t[k].get('run_end', '-'),
                                                                              t[k].get('rc', '-')))
            bad += 1
        elif not x and y:
            print('gained %s: 0 -> %d (%s)' % (k, y, t[k].get('activities', '-')))
        elif y < x:
            print('fewer %s: %d -> %d' % (k, x, y))
    print('emu_behaviour_gate: %s' % ('FAIL' if bad else 'ok'))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name in ('run', 'check', '_chunk'):
        s = sub.add_parser(name)
        s.add_argument('--list', required=True)
        s.add_argument('--out', required=True)
        s.add_argument('--examiner', default=os.path.join(ROOT, 'build/release/bin/kofexaminer'))
        s.add_argument('--db', default=os.path.join(ROOT, 'build/release/databases'))
        s.add_argument('--timeout', type=int, default=300)
        s.add_argument('--jobs', type=int, default=4)
        if name == '_chunk':
            s.add_argument('--first', type=int, required=True)
            s.add_argument('--count', type=int, required=True)
        else:
            s.add_argument('--chunk', type=int, default=100)
            s.add_argument('--lock', default='/mnt/games/normtest/heavy.lock')
        if name == 'check':
            s.add_argument('--baseline', required=True)
    s = sub.add_parser('compare')
    s.add_argument('--baseline', required=True)
    s.add_argument('--result', required=True)
    args = ap.parse_args()
    if args.cmd == '_chunk':
        return chunk_main(args)
    if args.cmd == 'compare':
        return compare_main(args)
    run_main(args)
    if args.cmd == 'check':
        args.result = args.out
        return compare_main(args)
    return 0


if __name__ == '__main__':
    sys.exit(main())
