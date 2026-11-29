#!/usr/bin/env python3
"""check.py OBJ PROBE_OUT - the expected links of cases.c (written above each case there) checked against lgprobe's dump of OBJ.

Layout-independent checks (a compiler moves arms, merges two calls into one, turns a call into a tail jump): a node belongs to the
function whose symbol holds its site, or the byte before it (a relocatable object's call site is the END of the call). Prints one line per
check: PASS/FAIL <variant> <case> <what>, and the reason; a check whose nodes do not exist says MISSING-NODE (a coverage gap, not a link)."""
import re, subprocess, sys

obj, txt = sys.argv[1], sys.argv[2]
var = obj.split('/')[-1]
hdr = subprocess.run(['readelf', '-hS', obj], capture_output=True, text=True).stdout
rel = 'REL (Relocatable' in hdr
m = re.search(r'\]\s+\.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)', hdr)
toff = int(m.group(2), 16) - (0 if rel else int(m.group(1), 16))
fns = []
for line in subprocess.run(['nm', '-S', '--defined-only', obj], capture_output=True, text=True).stdout.splitlines():
    p = line.split()
    if len(p) == 4 and p[2] in 'tT' and re.match(r'c\d+_', p[3]):
        fns.append((int(p[0], 16) + toff, int(p[1], 16), p[3]))
def owner(at):
    for a in (at, at - 1):
        for s, n, name in fns:
            if s <= a < s + n:
                return name
    return None
N, IN = {}, []
for line in open(txt):
    mm = re.match(r'N(\d+) at=0x([0-9a-f]+) cap=(\S+) call=(\S+)', line)
    if mm:
        i = int(mm.group(1)); N[i] = dict(at=int(mm.group(2), 16), cap=mm.group(3), call=mm.group(4), fn=owner(int(mm.group(2), 16)))
        continue
    mm = re.match(r'\s+in (\S+) -> N(\d+) role=(\S+) param=(\d+) (\S+) (\S+)( UNDRAWN)?( RETREAT)?', line)
    if mm:
        fr = int(mm.group(1)[1:]) if mm.group(1).startswith('N') else None
        IN.append(dict(fr=fr, to=int(mm.group(2)), role=mm.group(3), how=mm.group(5), kind=mm.group(6), undrawn=bool(mm.group(7)),
                       retreat=bool(mm.group(8))))
def nodes(fn, call):
    return sorted([i for i, n in N.items() if n['fn'] == fn and (n['call'] == call or n['cap'] == call)], key=lambda i: N[i]['at'])
def prod(i, role, kind='PRODUCED'):
    return {x['fr'] for x in IN if x['to'] == i and x['role'] == role and x['kind'] == kind and x['fr'] is not None}
def links(i, role, kind):
    return [x for x in IN if x['to'] == i and x['role'] == role and x['kind'] == kind]
res = []
def ck(case, what, ok, why=''):
    res.append(('PASS' if ok else 'FAIL', case, what, why))
def need(case, what, *lists):
    if all(lists):
        return True
    res.append(('MISSING-NODE', case, what, ''))
    return False
# C1
p, c, st = nodes('c1_giveroot', 'prepare_creds'), nodes('c1_giveroot', 'commit_creds'), nodes('c1_giveroot', 'mem-action-write')
if need('C1', 'prepare/commit nodes', p, c):
    ck('C1', 'commit buffer <- prepare', prod(c[0], 'buffer') == {p[0]}, str(prod(c[0], 'buffer')))
ck('C1', 'stores through the cred are nodes', len(st) >= 2, 'stores=%d' % len(st))
if st and c and p:
    ck('C1', 'every store buffer <- prepare', all(prod(s, 'buffer') == {p[0]} for s in st))
    last = st[-1]
    drawn = [x for x in IN if x['to'] == c[0] and not x['undrawn'] and x['fr'] is not None]
    ck('C1', 'commit drawn from the last store', any(x['fr'] == last for x in drawn), str([(x['fr'], x['kind']) for x in drawn]))
# C2
s, cn = nodes('c2_twofd', 'socket'), nodes('c2_twofd', 'connect')
if need('C2', 'two sockets, two connects', len(s) == 2, len(cn) == 2):
    a, b = prod(cn[0], 'fd'), prod(cn[1], 'fd')
    ck('C2', 'each connect fd has one producer', len(a) == 1 and len(b) == 1, '%s %s' % (a, b))
    ck('C2', 'the two fds are different producers', a.isdisjoint(b), '%s %s' % (a, b))
    ck('C2', 'no SHARED fd connect->connect', not links(cn[1], 'fd', 'SHARED') and not links(cn[0], 'fd', 'SHARED'))
    ck('C2', 'no SHARED link at all between the two connects', not [x for x in IN if {x['fr'], x['to']} == set(cn) and x['kind'] == 'SHARED'],
       str([(x['role']) for x in IN if {x['fr'], x['to']} == set(cn) and x['kind'] == 'SHARED']))
# C3
mlc, rd = nodes('c3_twobuf', 'malloc'), nodes('c3_twobuf', 'read')
if need('C3', 'two mallocs two reads', len(mlc) == 2, len(rd) == 2):
    a, b = prod(rd[0], 'buffer'), prod(rd[1], 'buffer')
    ck('C3', 'read buffers from distinct single mallocs', len(a) == 1 and len(b) == 1 and a != b and (a | b) == set(mlc), '%s %s' % (a, b))
    ck('C3', 'no SHARED buffer read->read', not links(rd[1], 'buffer', 'SHARED'))
# C4
sk = nodes('c4_mk', 'socket') or nodes('c4_twice', 'socket')
cn, wr = nodes('c4_twice', 'connect'), nodes('c4_twice', 'write')
if need('C4', 'socket, connect, write', sk, cn, wr):
    ck('C4', 'connect fd <- socket', bool(prod(cn[0], 'fd') & set(sk)), str(prod(cn[0], 'fd')))
    ck('C4', 'write fd <- socket', bool(prod(wr[0], 'fd') & set(sk)), str(prod(wr[0], 'fd')))
    ck('C4', 'no SHARED fd connect->write (two calls, two sockets)', not [x for x in links(wr[0], 'fd', 'SHARED') if x['fr'] == cn[0]])
    ck('C4', 'no SHARED link of any role connect->write', not [x for x in IN if x['to'] == wr[0] and x['fr'] == cn[0]],
       str([(x['role'], x['kind']) for x in IN if x['to'] == wr[0] and x['fr'] == cn[0]]))
# C5 C6
for case, fn in (('C5', 'c5_copy'), ('C6', 'c6_spill')):
    s, cn = nodes(fn, 'socket'), nodes(fn, 'connect')
    if need(case, 'socket, connect', s, cn):
        ck(case, 'connect fd <- socket PROVEN', any(x['fr'] == s[0] and x['how'] == 'PROVEN' for x in links(cn[0], 'fd', 'PRODUCED')),
           str([(x['fr'], x['how']) for x in links(cn[0], 'fd', 'PRODUCED')]))
# C7
s, cn, wr, rd = nodes('c7_branch', 'socket'), nodes('c7_branch', 'connect'), nodes('c7_branch', 'write'), nodes('c7_branch', 'read')
if need('C7', 'sockets, connect, write, read', s, cn, wr, rd):
    pw, pr, pc = prod(wr[0], 'fd'), prod(rd[0], 'fd'), prod(cn[0], 'fd')
    ck('C7', 'read and write: the same one producer', len(pw) == 1 and pw == pr, '%s %s' % (pw, pr))
    ck('C7', 'connect producers are not the read/write socket', pc.isdisjoint(pr), '%s %s' % (pc, pr))
    ck('C7', 'connect: every socket of the arms (2 calls -> 2 MAY, 1 call -> PROVEN)',
       (len(s) == 3 and len(pc) == 2 and all(x['how'] == 'MAY' for x in links(cn[0], 'fd', 'PRODUCED'))) or (len(s) == 2 and len(pc) == 1),
       'sockets=%d %s' % (len(s), [(x['fr'], x['how']) for x in links(cn[0], 'fd', 'PRODUCED')]))
    ck('C7', 'no chain write->read (write is on one arm)', not [x for x in IN if x['to'] == rd[0] and x['fr'] == wr[0]])
    ck('C7', 'no link of the case comes round a loop (an arm laid after its join is not a loop)',
       not [x for x in IN if x.get('retreat') and N[x['to']]['fn'] == 'c7_branch'])
# C8
s, cn, rd, mlc = nodes('c8_loop', 'socket'), nodes('c8_loop', 'connect'), nodes('c8_loop', 'read'), nodes('c8_loop', 'malloc')
if need('C8', 'socket connect read malloc', s, cn, rd, mlc):
    ck('C8', 'connect fd <- socket', prod(cn[0], 'fd') == {s[0]})
    ck('C8', 'every read buffer <- malloc PROVEN', all(any(x['fr'] == mlc[0] and x['how'] == 'PROVEN' for x in links(r, 'buffer', 'PRODUCED')) for r in rd),
       str([[(x['fr'], x['how']) for x in links(r, 'buffer', 'PRODUCED')] for r in rd]))
# C9
s = nodes('c9_caller', 'socket')
cn = nodes('c9_conn', 'connect') or nodes('c9_caller', 'connect')
wr = nodes('c9_tail', 'write') or nodes('c9_caller', 'write')
if need('C9', 'socket connect write', s, cn, wr):
    ck('C9', 'connect fd <- socket (through the parameter)', prod(cn[0], 'fd') == {s[0]}, str(prod(cn[0], 'fd')))
    ck('C9', 'write fd <- socket (tail helper)', prod(wr[0], 'fd') == {s[0]}, str(prod(wr[0], 'fd')))
# C10
s, cn = nodes('c10_wrap', 'net-open'), nodes('c10_wrap', 'net-connect')
if need('C10', 'socket and connect through syscall(2)', s, cn):
    ck('C10', 'connect fd <- socket', prod(cn[0], 'fd') == {s[0]})
# C11
pp, wr, rd = nodes('c11_pipe', 'pipe'), nodes('c11_pipe', 'write'), nodes('c11_pipe', 'read')
if need('C11', 'pipe write read', pp, wr, rd):
    ck('C11', 'write fd <- pipe (out parameter)', prod(wr[0], 'fd') == {pp[0]})
    ck('C11', 'read fd <- pipe (out parameter)', prod(rd[0], 'fd') == {pp[0]})
# C12
mlc, wr, st = nodes('c12_field', 'malloc'), nodes('c12_field', 'write'), nodes('c12_field', 'mem-action-write')
if need('C12', 'malloc write', mlc, wr):
    ck('C12', 'write source <- malloc', prod(wr[0], 'source') == {mlc[0]})
ck('C12', 'the store r->a is a node', bool(st))
# C13
s, wr = nodes('c13_loop', 'socket'), nodes('c13_loop', 'write')
if len(s) > 2 and len(wr) == len(s) - 1:
    res.append(('NA', 'C13', 'the compiler unrolled the loop: no value comes round it', ''))
elif need('C13', 'two sockets, a write', len(s) == 2, wr):
    ins = [x for x in links(wr[0], 'fd', 'PRODUCED')]
    ck('C13', 'write fd <- both sockets (MAY)', {x['fr'] for x in ins} == set(s) and all(x['how'] == 'MAY' for x in ins), str([(x['fr'], x['how']) for x in ins]))
    # the socket made in the loop reaches the write at the loop's top only on the next turn: that link, and only it, comes round
    rt = {x['fr'] for x in ins if x.get('retreat')}
    ck('C13', 'only the in-loop socket\'s link comes round the loop', len(rt) == 1 and len(ins) == 2, str([(x['fr'], x.get('retreat')) for x in ins]))
# object-wide: where the sites are
for i, n in N.items():
    if n['fn'] is None and n['call'] != '-' and any(s <= n['at'] - 1 < s + l for s, l, _ in [(a, b, c) for a, b, c in fns]) is False:
        pass
out_of = [i for i, n in N.items() if n['call'] != '-' and not any(s <= n['at'] < s + l for s, l, _ in fns) and any(s <= n['at'] - 1 < s + l for s, l, _ in fns)]
ck('ALL', 'no call node sits past the end of its function (the viewer extent drops it)', not out_of, '%d nodes' % len(out_of))
for r in res:
    print(r[0], var, r[1], r[2].strip() + ((' | got ' + r[3]) if r[3] and r[0] != 'PASS' else ''))
