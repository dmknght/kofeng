#!/usr/bin/env python3
"""sum.py FILE... - totals of the lgprobe -q lines of each file (every key=value summed, ms too), and the files where C1 or C2 fired."""
import re, sys
for fn in sys.argv[1:]:
    tot, files, c1f, c2f = {}, 0, 0, 0
    for l in open(fn):
        if '=' not in l or l.startswith(('MISSING', 'RC=')):
            continue
        files += 1
        kv = dict((k, float(v)) for k, v in re.findall(r'(\w+)=([0-9.]+)', l))
        for k, v in kv.items():
            tot[k] = tot.get(k, 0) + v
        c1f += kv.get('C1_proven_with_other', 0) > 0
        c2f += (kv.get('C2_site_at_fn_end', 0) + kv.get('C2_site_in_no_fn', 0) + kv.get('C2_site_starts_undeclared_gap', 0)) > 0
    print(fn, 'files=%d' % files, 'files_C1=%d files_C2=%d' % (c1f, c2f), ' '.join('%s=%g' % (k, round(v, 1)) for k, v in tot.items()))
