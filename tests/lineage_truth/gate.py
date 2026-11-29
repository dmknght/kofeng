#!/usr/bin/env python3
"""gate.py EXPECT OUT - the ground-truth gate: every check of every object built (OUT/<object>.check, check.py) must have the outcome
EXPECT names for it. EXPECT holds one line per check, `<object> <PASS|FAIL|MISSING-NODE|NA> <case> <what> | <why>`; a line that is not
PASS says why (the defect or the scope limit that keeps it: D1 = the value and object identity the owner has not decided, LGC-n = a
defect of the lgcause report). A check that moves either way fails the gate: a new FAIL is a regression, a new PASS is a fix whose line
must be edited in the same change - so the table is the record of what the lineage gets right, judged against the links the cases
declare and never against the engine's own output. An object whose compiler is missing here (no clang) is said and skipped."""
import os, sys
exp, out = sys.argv[1], sys.argv[2]
want, objs = {}, set()
for l in open(exp):
    l = l.rstrip('\n')
    if not l or l.startswith('#'):
        continue
    head = l.split(' | ')[0]
    o, st, case, what = head.split(' ', 3)
    want[(o, case, what.strip())] = st
    objs.add(o)
got, bad, skipped = {}, [], []
for o in sorted(objs):
    p = os.path.join(out, o + '.check')
    if not os.path.exists(p):
        skipped.append(o)
        continue
    for l in open(p):
        st, obj, case, what = l.rstrip('\n').split(' ', 3)
        got[(obj, case, what.split(' | ')[0].strip())] = st
for k, st in sorted(want.items()):
    if k[0] in skipped:
        continue
    g = got.get(k)
    if g != st:
        bad.append('%s %s %s: expected %s, got %s' % (k[0], k[1], k[2], st, g))
for k, st in sorted(got.items()):
    if k not in want:
        bad.append('%s %s %s: %s, and the table has no line for it' % (k[0], k[1], k[2], st))
for o in skipped:
    print('lineage-truth: %s not built here (its compiler is missing): its checks are not run' % o)
n = sum(1 for k in want if k[0] not in skipped)
if bad:
    print('lineage-truth: %d of %d checks moved:' % (len(bad), n))
    for b in bad:
        print('  ' + b)
    sys.exit(1)
print('lineage-truth: %d checks as expected (%d PASS)' % (n, sum(1 for k, s in want.items() if k[0] not in skipped and s == 'PASS')))
