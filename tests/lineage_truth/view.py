#!/usr/bin/env python3
"""view.py OBJ PROBE_OUT - the probe's nodes and links grouped by the function (symbol table) that holds each site, in address order.
A site of an ET_REL object is a file offset; the symbol values are section-relative, so .text's file offset is added."""
import re, subprocess, sys
obj, txt = sys.argv[1], sys.argv[2]
hdr = subprocess.run(['readelf', '-hS', obj], capture_output=True, text=True).stdout
rel = 'REL (Relocatable' in hdr
textoff = 0
m = re.search(r'\]\s+\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)', hdr)
if m:
    textoff = int(m.group(2), 16) - (0 if rel else int(m.group(1), 16))
fns = []
for line in subprocess.run(['nm', '-S', '--defined-only', obj], capture_output=True, text=True).stdout.splitlines():
    p = line.split()
    if len(p) == 4 and p[2] in 'tT' and p[3].startswith(('c', 'main')):
        a = int(p[0], 16)
        fns.append((a + textoff, int(p[1], 16), p[3]))
fns.sort()
def fn_of(at):
    for a, n, name in fns:
        if a <= at <= a + n:   # a call-end site may equal the end
            return name
    return '?'
nodes, ins = {}, []
cur = None
for line in open(txt):
    m = re.match(r'N(\d+) at=0x([0-9a-f]+) cap=(\S+) call=(\S+)', line)
    if m:
        cur = int(m.group(1)); nodes[cur] = (int(m.group(2), 16), m.group(3), m.group(4)); continue
    m = re.match(r'\s+in (\S+) -> N(\d+) role=(\S+) param=(\d+) (\S+) (\S+)( UNDRAWN)?', line)
    if m:
        ins.append(m.groups())
def lab(i):
    if not i.startswith('N'):
        return i
    at, cap, call = nodes[int(i[1:])]
    return '%s(%s)@%x' % (call if call != '-' else cap, i, at)
by = {}
for i, (at, cap, call) in nodes.items():
    by.setdefault(fn_of(at), []).append(i)
for f in sorted(by, key=lambda f: min(nodes[i][0] for i in by[f])):
    print('==', f)
    for i in sorted(by[f], key=lambda i: nodes[i][0]):
        print('   node', lab('N%d' % i), nodes[i][1])
        for fr, to, role, param, how, kind, und in ins:
            if int(to) == i:
                print('      <-', lab(fr), role, 'arg%s' % param if param not in ('254', '255') else '', how, kind, 'UNDRAWN' if und else '')
for l in open(txt):
    if l.startswith(('scan', 'lineage', 'why', 'oblig')):
        print(l.rstrip())
