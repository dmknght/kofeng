#!/usr/bin/env python3
"""dupvar.py - find ONE fact carried by SEVERAL variables or fields (owner rule, 2026-12-01: one fact, one carrier).

Needs gcc (any version that has -fdump-tree-ssa-lineno; developed on GCC 15.2) and Python 3, nothing else. Linux only.
It is a developer tool: not part of `make`, not part of `make check-rules`. Its output is a list of CANDIDATES to read, not
verdicts: each row is a place where the code keeps a value that another place already keeps.

    dupvar.py dump --cc CC --out DIR [-j N] [--timeout S] [--flag F]... [--exclude SUBSTR]... ROOT SRCDIR...
        compile every .c under ROOT/SRCDIR... at -O0 with -fdump-tree-ssa-lineno, objects to /dev/null, the dumps under DIR
        (DIR/files.txt lists the sources, DIR/fails.txt the ones that did not compile)
    dupvar.py analyze DIR [--all] [--out FILE] [--kinds K,K...]
        read the dumps, print one TSV row per candidate: kind, class, a, b, functions, sites, note
    dupvar.py carriers DIR PATTERN [--out FILE]
        every place a value of a field whose name contains PATTERN is copied to or derived from (one fact's carriers)

THE METHOD DOES NOT READ NAMES. It reads value flow (GIMPLE in SSA form: every temporary has a type and one definition),
write sites, basic blocks and types. A field is identified by the struct type that holds it and its member path, made
canonical through the types the compiler gives to addresses: `&sc->obj.diag` typed `struct kof_scan_diag *` makes
`sc->obj.diag.walk_charged` and `d->walk_charged` one field, `struct kof_scan_diag.walk_charged`. Names are only printed.

KINDS (each is one definition; class `report` rows are the candidates, the others are printed with --all):
  MIRROR    field F is assigned a plain copy of field G (through temporaries, casts, a whole-struct copy, memcpy, a fixed
            size copy the compiler folded to MEM, a getter R whose return value is one field of its argument, or a setter S
            that stores one of its arguments into one field). MIRROR_SAME when F and G live in one struct type, MIRROR_X else.
  DERIVED   F is assigned an expression of ONE other field G and constants only (F = G * 8, F = G - 1, F = min(G, 64)):
            a value derived from G and stored, which G already answers (item 1).
  SAMEFN    two different fields are each assigned the same expression over fields and constants (calls included, by
            callee), in the same function or in two: one fact computed twice from the same inputs (item 2). It cannot see two
            computations that differ in form (a+b vs b+a is normalised for + * & | ^ only) or that read the inputs through
            different access paths the canonicalisation does not join.
  SAMEVAL   one value that is not a field and not a constant (an argument, a call result, a local) is stored into two
            fields of one struct type in one function, in at least --samesrc-min functions (prototype SAMESRC); a chained
            assignment `a = b = x` is this kind.
  COUPLED   two counters (F = F + d) changed in the SAME basic block with the same d, in >= 2 blocks and in >= 80% of the
            blocks where either changes (item 2: incremented under the same condition). `apart=` lists where one moves alone.
  SUMCTR    a counter C whose block dominates the blocks of >= 2 other counters X1..Xn of its struct type with the same d,
            no path through two of them, C in no loop: C = X1 + .. + Xn (exact) or >= (partial) on every path, a sum kept
            as a counter of its own. `apart=` lists functions that change an Xi with no C (the sum goes wrong there).
  STALE     a named local L is a copy of field F, F is written after it on a path, and L is read after that write: the
            local is a second carrier that went stale (item 4, long-lived locals). Class `snapshot` when L is compared to
            a fresh read of F or written back into F (a deliberate save).
  TEXTFACT  a field is written from, or under a condition on, a string search or compare (strstr, strrchr, strcmp,
            memcmp ...): a fact re-derived from text (item 3). Class `field-text` when the text searched is itself a
            field (a stored name: the `norm` in a name of rule 3), `text` otherwise.
  CONSTMAP  two fields of one struct written together in one block with constants, at >= 2 sites with >= 2 different
            pairs, and the value of one always determines the other: one fact in two representations (item 3, an enum and
            a bool written together).
  COTEST    a condition on field A whose branch goes straight to a condition on field B of the same struct, each compared
            to a constant, in >= 2 functions (item 3, an enum value and a bool tested together).
Suppression classes: hwm (F = G under F < G, or F = max(F, G): a high-water mark is history, not a copy), chain (G was
assigned a constant in the same block just before: `a = b = 0`), transient (either side is a field of a stack local: a
request or result struct being filled), snapshot (STALE above).

WHAT IT CANNOT SEE: a copy through more than one call level, through memory the compiler addresses by offset only
(MEM[p + 8B] with no type), a fact whose two carriers are filled from different inputs that only mean the same thing (a
child object and a PLACE record of the same island), or two struct types that hold the same field without an address ever
taken between them. Those stay manual review.
"""
import collections, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

# ---------------------------------------------------------------------------------------------------------------- dump

def cmd_dump(argv):
	import argparse
	ap = argparse.ArgumentParser(prog='dupvar.py dump')
	ap.add_argument('--cc', required=True)
	ap.add_argument('--out', required=True)
	ap.add_argument('-j', type=int, default=2)
	ap.add_argument('--timeout', type=int, default=120)
	ap.add_argument('--flag', action='append', default=[])
	ap.add_argument('--exclude', action='append', default=[])
	ap.add_argument('root')
	ap.add_argument('srcdirs', nargs='+')
	a = ap.parse_args(argv)
	root = os.path.abspath(a.root)
	out = os.path.abspath(a.out)
	os.makedirs(out, exist_ok=True)
	files = []
	for d in a.srcdirs:
		base = os.path.join(root, d)
		if os.path.isfile(base) and base.endswith('.c'):
			files.append(os.path.relpath(base, root))
			continue
		for dp, dn, fn in os.walk(base):
			dn.sort()
			for n in sorted(fn):
				if n.endswith('.c'):
					rel = os.path.relpath(os.path.join(dp, n), root)
					if not any(x in rel for x in a.exclude):
						files.append(rel)
	cc = a.cc.split()
	flags = []
	for f in a.flag:
		flags.extend(f.split())

	def one(rel):
		dd = os.path.join(out, os.path.dirname(rel))
		os.makedirs(dd, exist_ok=True)
		cmd = cc + ['-O0', '-w', '-fdump-tree-ssa-lineno', '-dumpdir', dd + '/'] + flags + ['-c', rel, '-o', os.devnull]
		try:
			r = subprocess.run(cmd, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=a.timeout)
			return rel, r.returncode, r.stderr.decode(errors='replace')[-2000:]
		except subprocess.TimeoutExpired:
			return rel, -9, 'timeout'

	fails = []
	with ThreadPoolExecutor(max_workers=max(1, a.j)) as ex:
		for rel, rc, err in ex.map(one, files):
			if rc != 0:
				fails.append('%s\t%d\t%s' % (rel, rc, err.replace('\n', ' ')[:400]))
	with open(os.path.join(out, 'files.txt'), 'w') as f:
		f.write(''.join(x + '\n' for x in files))
	with open(os.path.join(out, 'fails.txt'), 'w') as f:
		f.write(''.join(x + '\n' for x in fails))
	print('dupvar dump: %d sources, %d failed (%s)' % (len(files), len(fails), os.path.join(out, 'fails.txt')))
	return 0


# --------------------------------------------------------------------------------------------------------------- parse

LOC_RE = re.compile(r'\[([^\[\]\s]+):(\d+):\d+(?: discrim \d+)?\] ?')
LOC_STRIP = re.compile(r'\[(?:[^\[\]\s]+:\d+:\d+(?: discrim \d+)?|0:0)\] ?')
BB_RE = re.compile(r'^<bb (\d+)>')
GOTO_BB = re.compile(r'goto <bb (\d+)>')
LABEL_RE = re.compile(r'^(<[^<>]+>|[A-Za-z_]\w*):$')
SWITCH_RE = re.compile(r'^switch \((.*?)\) <(.*)>$')
SW_TARGET = re.compile(r'(?:default|case [^:<]+): <([^<>]+)>')
IF_RE = re.compile(r'^if \((.*)\)$')
PHI_RE = re.compile(r'^# (\S+) = PHI <(.*)>$')
CALL_RE = re.compile(r'^([A-Za-z_][\w.]*|\*?_\d+|\(\*\w+\)) \((.*)\)$')
NUM_RE = re.compile(r'^-?\d[\w.+\-]*$')
SSA_TMP = re.compile(r'^(_\d+|[A-Za-z_][\w]*\.\d+_\d+|[A-Za-z_]\w*\.\d+)$')
BASE_TOK = re.compile(r'^([A-Za-z_]\w*(?:\.\d+)?(?:_\d+)?(?:\(D\))?)')
CMP_OPS = ('==', '!=', '<', '>', '<=', '>=')
BIN_OPS = set(['+', '-', '*', '/', '%', '>>', '<<', '&', '|', '^', '==', '!=', '<', '>', '<=', '>=', '&&', '||',
               'r>>', 'r<<', 'w*', 'h*', '/[fl]', '/[cl]', '/[rd]', '/[ex]', '%[fl]', '%[cl]', '%[rd]', 'pos+'])
COMMUTE = set(['+', '*', '&', '|', '^', '==', '!=', 'min', 'max'])
COPY_FNS = {'memcpy', '__builtin_memcpy', 'memmove', '__builtin_memmove', 'strcpy', '__builtin_strcpy', 'strncpy',
            '__builtin_strncpy', '__builtin___memcpy_chk', '__builtin___strcpy_chk', '__builtin___strncpy_chk'}
STR_FNS = {'strstr', 'strrchr', 'strchr', 'strcmp', 'strncmp', 'strcasecmp', 'strncasecmp', 'memcmp', 'memmem',
           'strcasestr', 'strpbrk', 'strspn', 'strcspn', 'memchr', 'memrchr', 'strchrnul'}
STR_FNS |= {'__builtin_' + x for x in list(STR_FNS)}


def split_top(s, sep=','):
	"""split on sep outside (), [], <> and quotes"""
	out, depth, cur, q = [], 0, [], None
	i = 0
	while i < len(s):
		c = s[i]
		if q:
			cur.append(c)
			if c == '\\' and i + 1 < len(s):
				cur.append(s[i + 1])
				i += 2
				continue
			if c == q:
				q = None
		elif c in '"\'':
			q = c
			cur.append(c)
		elif c in '([' or c == '<' and i + 1 < len(s) and s[i + 1] not in ' =<':
			depth += 1                  # `MEM <T>` opens, the operators `a < b`, `<=`, `<<` do not
			cur.append(c)
		elif c in ')]' or c == '>' and depth > 0 and i > 0 and s[i - 1] not in ' >r-':
			depth -= 1
			cur.append(c)
		elif c == sep and depth <= 0:
			out.append(''.join(cur).strip())
			cur = []
		else:
			cur.append(c)
		i += 1
	if ''.join(cur).strip():
		out.append(''.join(cur).strip())
	return out


def norm_type(t):
	t = re.sub(r'\{ref-all\}', '', t)
	t = re.sub(r'\b(const|volatile|restrict|__restrict)\b', '', t)
	return re.sub(r'\s+', ' ', t).strip()


def pointee(t):
	t = norm_type(t)
	if t.endswith('*'):
		return t[:-1].strip()
	m = re.match(r'^(.*)\[[^\]]*\]$', t)
	if m:
		return m.group(1).strip()
	return None


def is_struct(t):
	return t is not None and re.match(r'^(struct|union) \w+$', t) is not None


class Stmt(object):
	__slots__ = ('op', 'a', 'b', 'c', 'line', 'bb', 'idx')

	def __init__(self, op, a=None, b=None, c=None):
		self.op, self.a, self.b, self.c = op, a, b, c
		self.line = 0
		self.bb = 0
		self.idx = 0


class Func(object):
	def __init__(self, name, file):
		self.name, self.file = name, file
		self.params = []           # [(name, type)]
		self.ptype = {}
		self.decl = {}             # name -> type
		self.static = set()
		self.stmts = []
		self.bbs = collections.OrderedDict()   # bb -> [stmt idx]
		self.succ = collections.defaultdict(list)
		self.cond_of = {}          # bb -> (stmt idx, true bb, false bb)
		self.labels = {}
		self.defs = {}             # ssa name -> stmt idx
		self.ret = []              # values returned
		self.line = 0

	@property
	def fid(self):
		return '%s@%s' % (self.name, os.path.basename(self.file))


def parse_dump(path):
	funcs = []
	f = None
	state = None
	cur_bb = None
	pend_if = None
	ends = False
	srcfile = None
	with open(path, errors='replace') as fh:
		lines = fh.read().split('\n')
	i = 0
	while i < len(lines):
		raw = lines[i]
		i += 1
		if raw.startswith(';; Function '):
			f = None
			state = 'sig'
			continue
		if state == 'sig':
			s = raw.strip()
			if not s or s.startswith('__attribute__'):
				continue
			m = re.match(r'^(.*?)([A-Za-z_][\w.$]*) \((.*)\)$', s)
			if not m:
				continue
			f = Func(m.group(2), path)
			for p in split_top(m.group(3)):
				pm = re.match(r'^(.*?)([A-Za-z_]\w*)$', p.strip())
				if pm and pm.group(1).strip():
					f.params.append((pm.group(2), pm.group(1).strip()))
					f.ptype[pm.group(2)] = pm.group(1).strip()
			funcs.append(f)
			state = 'decl'
			cur_bb = None
			pend_if = None
			continue
		if f is None or state is None:
			continue
		if raw.startswith('}'):
			state = None
			if cur_bb is not None and not ends:
				pass
			continue
		loc = LOC_RE.search(raw)
		s = LOC_STRIP.sub('', raw).strip()
		if loc and srcfile is None:
			srcfile = loc.group(1)
		if loc:
			f.file = loc.group(1)
			if not f.line:
				f.line = int(loc.group(2))
		line = int(loc.group(2)) if loc else 0
		if not s or s == '{' or s.startswith('//') or s.startswith(';;'):
			continue
		m = BB_RE.match(s)
		if m:
			nb = int(m.group(1))
			if cur_bb is not None and not ends:
				f.succ[cur_bb].append(nb)
			cur_bb = nb
			f.bbs.setdefault(nb, [])
			ends = False
			state = 'body'
			continue
		if state == 'decl':
			if s.endswith(';'):
				d = s[:-1]
				st = d.startswith('static ')
				d = re.sub(r'\s*=.*$', '', d)
				dm = re.match(r'^(.*?)([A-Za-z_][\w.]*)((?:\[[^\]]*\])*)$', d.strip())
				if dm:
					t = dm.group(1).strip() + dm.group(3)
					f.decl[dm.group(2)] = t
					if st:
						f.static.add(dm.group(2))
			continue
		if cur_bb is None:
			continue
		ml = LABEL_RE.match(s)
		if ml:
			f.labels[ml.group(1).strip('<>')] = cur_bb
			continue
		if pend_if is not None:
			mg = GOTO_BB.search(s)
			if s == 'else':
				continue
			if mg:
				pend_if.append(int(mg.group(1)))
				if len(pend_if) == 3:
					idx, t, e = pend_if
					f.cond_of[cur_bb] = (idx, t, e)
					f.succ[cur_bb].extend([t, e])
					pend_if = None
					ends = True
			continue
		st = None
		m = IF_RE.match(s)
		if m:
			st = Stmt('if', m.group(1))
			pend_if = None
		elif s.startswith('goto '):
			mg = GOTO_BB.search(s)
			if mg:
				f.succ[cur_bb].append(int(mg.group(1)))
			else:
				mg = re.match(r'^goto <?([^<>;]+)>?;', s)
				if mg:
					f.succ[cur_bb].append(('L', mg.group(1)))
			ends = True
			continue
		elif s.startswith('switch '):
			ms = SWITCH_RE.match(s)
			if ms:
				st = Stmt('switch', ms.group(1), SW_TARGET.findall(ms.group(2)))
				ends = True
		elif s.startswith('return'):
			v = s[len('return'):].strip().rstrip(';').strip()
			st = Stmt('return', v or None)
			ends = True
		elif s.startswith('# '):
			mp = PHI_RE.match(s)
			if mp:
				args = []
				for x in split_top(mp.group(2)):
					am = re.match(r'^(.*)\((\d+)\)$', x.strip())
					if am:
						args.append((am.group(1).strip(), int(am.group(2))))
				st = Stmt('phi', mp.group(1), args)
		elif s.endswith(';'):
			body = s[:-1].strip()
			body = re.sub(r'\s*\[(?:tail call|return slot optimization|must tail call)\]\s*', '', body)
			m2 = re.match(r'^(.+?) ={v} (.+)$', body) or re.match(r'^(.+?) = (.+)$', body)
			if m2 and not body.startswith('"'):
				lhs, rhs = m2.group(1).strip(), m2.group(2).strip()
				if 'CLOBBER' in rhs:
					continue
				st = Stmt('assign', lhs, rhs)
			else:
				mc = CALL_RE.match(body)
				if mc:
					st = Stmt('call', None, mc.group(1), split_top(mc.group(2)))
		if st is None:
			continue
		st.line = line
		st.bb = cur_bb
		st.idx = len(f.stmts)
		f.stmts.append(st)
		f.bbs[cur_bb].append(st.idx)
		if st.op == 'if':
			pend_if = [st.idx]
		if st.op == 'assign':
			lhs = st.a
			if BASE_TOK.match(lhs) and BASE_TOK.match(lhs).group(1) == lhs:
				f.defs[lhs] = st.idx
		elif st.op == 'phi':
			f.defs[st.a] = st.idx
		if st.op == 'return' and st.a:
			f.ret.append(st.idx)
	for f in funcs:
		for b, ss in list(f.succ.items()):
			f.succ[b] = [f.labels.get(x[1], None) if isinstance(x, tuple) else x for x in ss]
			f.succ[b] = [x for x in f.succ[b] if x is not None]
		for b in f.bbs:
			for k in f.bbs[b]:
				st = f.stmts[k]
				if st.op == 'switch':
					f.succ[b].extend(f.labels[l] for l in st.b if l in f.labels)
		if f.file.endswith('.ssa'):
			f.file = os.path.basename(f.file).split('.c.')[0] + '.c'
		f.file = os.path.normpath(f.file)
	return funcs


# ---------------------------------------------------------------------------------------------------------- analysis

class Key(object):
	"""helpers on field keys: ('f', type, path) | ('g', name, path) | ('l', fid, name, path)"""

	@staticmethod
	def show(k):
		if k[0] == 'f':
			return '%s%s%s' % (k[1], '.' if k[2] else '', k[2])
		if k[0] == 'g':
			return 'global %s%s%s' % (k[1], '.' if k[2] else '', k[2])
		return 'local %s:%s%s%s' % (k[1], k[2], '.' if k[3] else '', k[3])

	@staticmethod
	def comps(path):
		return [c for c in re.split(r'\.|->', path) if c] if path else []


class Program(object):
	def __init__(self, funcs):
		self.funcs = funcs
		self.by_name = collections.defaultdict(list)
		for f in funcs:
			self.by_name[f.name].append(f)
		self.inner = {}
		self.canon_memo = {}
		self.getter = {}
		self.setter = {}
		self.memo = {}

	# --- names and places -------------------------------------------------------------------------------------------
	def var(self, f, tok):
		"""('ssa', name, type) | ('param', name, type) | ('mem', name, type) | ('global', name, None)"""
		dflt = tok.endswith('(D)')
		t = tok[:-3] if dflt else tok
		if t in f.decl and (SSA_TMP.match(t) or t in f.defs):
			return ('ssa', t, f.decl[t])
		m = re.match(r'^(.*)_(\d+)$', t)
		if m and (m.group(1) in f.decl or m.group(1) in f.ptype):
			b = m.group(1)
			if dflt and b in f.ptype:
				return ('param', b, f.ptype[b])
			return ('ssa', t, f.decl.get(b) or f.ptype.get(b))
		if t in f.decl:
			if t in f.static:
				return ('global', f.name + '::' + t, f.decl[t])
			return ('mem', t, f.decl[t])
		if t in f.ptype:
			return ('mem', t, f.ptype[t])
		return ('global', t, None)

	def place(self, f, e, depth=0):
		"""parse an lvalue/rvalue reference into a raw key, or None. Raw keys: ('f', type, path), ('g', name, path),
		('l', fid, name, path); a second element says the base came from a parameter."""
		e = e.strip()
		if e.startswith('MEM'):
			m = re.match(r'^MEM(?: <[^<>]*(?:<[^<>]*>[^<>]*)*>)? ?\[\((.*?)\)(.+?)(?: \+ (\d+)B)?\](.*)$', e)
			if not m:
				return None
			ptyp, base, off, rest = m.group(1), m.group(2).strip(), m.group(3), m.group(4)
			if base.startswith('&'):
				pl = self.place(f, base[1:], depth + 1)
				if pl and not off:
					return self.extend(pl, rest)
				return None
			if BASE_TOK.match(base) and BASE_TOK.match(base).group(1) == base:
				v = self.value(f, base, depth + 1)
				if v[0] == 'addr' and not off:
					return self.extend(v[1], rest)
			t = pointee(ptyp)
			if is_struct(norm_type(t or '')) and not off:
				return (('f', norm_type(t), ''), None) if not rest else self.extend((('f', norm_type(t), ''), None), rest)
			return None
		if e.startswith('*'):
			inner = e[1:].strip()
			v = self.value(f, inner, depth + 1)
			if v[0] == 'addr':
				return v[1]
			vv = self.var(f, inner) if BASE_TOK.match(inner) else None
			if vv and vv[2]:
				t = pointee(vv[2])
				if t and is_struct(norm_type(t)):
					return (('f', norm_type(t), ''), vv[0] == 'param' and vv[1])
			return None
		if e.startswith('(*'):
			m = re.match(r'^\(\*([^()]+)\)(.*)$', e)
			if m:
				return self.place(f, m.group(1) + '->' + m.group(2).lstrip('.'), depth + 1) if m.group(2) else None
		m = BASE_TOK.match(e)
		if not m:
			return None
		btok = m.group(1)
		rest = e[len(btok):]
		if not rest or rest[0] not in '.-[':
			if rest:
				return None
			vv = self.var(f, btok)
			if vv[0] == 'mem':
				return (('l', f.fid, btok, ''), None)
			if vv[0] == 'global':
				return (('g', vv[1], ''), None)
			return None
		path = self.path_of(rest)
		if path is None:
			return None
		vv = self.var(f, btok)
		if vv[0] == 'global':
			return (('g', vv[1], path.lstrip('.').replace('->', '.', 0)), None)
		if vv[0] == 'mem' and not rest.startswith('->'):
			t = norm_type(vv[2] or '')
			if is_struct(t) and vv[1] in f.ptype:
				return (('f', t, path.lstrip('.')), None)
			return (('l', f.fid, btok, path.lstrip('.')), None)
		if rest.startswith('->'):
			if vv[0] == 'ssa' and btok in f.defs:
				dv = self.value(f, btok, depth + 1)
				if dv[0] == 'addr' and dv[1][0][0] in ('f', 'g', 'l'):
					return self.extend(dv[1], path)
			t = pointee(vv[2] or '')
			if t is None:
				return None
			t = norm_type(t)
			if not is_struct(t):
				return None
			return (('f', t, path[2:]), vv[1] if vv[0] == 'param' else None)
		if rest.startswith('['):
			t = pointee(vv[2] or '')
			if t and is_struct(norm_type(t)):
				return (('f', norm_type(t), path.lstrip('[]').lstrip('.')), None)
			if vv[0] == 'mem':
				return (('l', f.fid, btok, path), None)
			return None
		return None

	@staticmethod
	def path_of(rest):
		out = []
		i = 0
		while i < len(rest):
			if rest.startswith('->', i):
				m = re.match(r'->([A-Za-z_]\w*)', rest[i:])
				if not m:
					return None
				out.append('->' + m.group(1))
				i += len(m.group(0))
			elif rest[i] == '.':
				m = re.match(r'\.([A-Za-z_]\w*)', rest[i:])
				if not m:
					return None
				out.append('.' + m.group(1))
				i += len(m.group(0))
			elif rest[i] == '[':
				d = 0
				j = i
				while j < len(rest):
					if rest[j] == '[':
						d += 1
					elif rest[j] == ']':
						d -= 1
						if d == 0:
							break
					j += 1
				out.append('[]')
				i = j + 1
			else:
				return None
		return ''.join(out)

	@staticmethod
	def extend(pl, rest):
		(k, root) = pl
		rest = rest or ''
		if not rest:
			return pl
		r = Program.path_of(rest)
		if r is None:
			return None
		r = r.replace('->', '.', 1) if r.startswith('->') else r
		if k[0] == 'l':
			return (('l', k[1], k[2], (k[3] + r).lstrip('.')), root)
		return ((k[0], k[1], (k[2] + r).lstrip('.')), root)

	def canon(self, k):
		if k[0] != 'f':
			return k
		got = self.canon_memo.get(k)
		if got:
			return got
		t, path = k[1], k[2]
		seen = 0
		while seen < 16:
			seen += 1
			cs = Key.comps(path)
			hit = None
			for n in range(len(cs) - 1, 0, -1):      # never to an empty rest: a whole embedded struct keeps its container's name
				pre = '.'.join(cs[:n])
				s = self.inner.get((t, pre))
				if s:
					hit = (s, '.'.join(cs[n:]))
					break
			if not hit:
				break
			t, path = hit
		r = ('f', t, path.replace('[].', '[].'))
		self.canon_memo[k] = r
		return r

	# --- values -----------------------------------------------------------------------------------------------------
	def value(self, f, e, depth=0):
		"""resolve an operand or rhs to a value tree (see the kinds at the top of the file)"""
		key = (id(f), e)
		if key in self.memo:
			return self.memo[key]
		self.memo[key] = ('u',)
		v = self._value(f, e.strip(), depth)
		self.memo[key] = v
		return v

	def _value(self, f, e, depth):
		if depth > 48:
			return ('u',)
		if not e:
			return ('u',)
		if e[0] == '"' or NUM_RE.match(e) or e in ('0B', '{}'):
			return ('c', e)
		if e.startswith('&'):
			x = e[1:].strip()
			if x.startswith('"'):
				return ('c', x)
			pl = self.place(f, x, depth + 1)
			if pl:
				return ('addr', pl)
			m = BASE_TOK.match(x)
			if m and m.group(1) == x:
				vv = self.var(f, x)
				if vv[0] == 'mem':
					return ('addr', (('l', f.fid, x, ''), None))
				if vv[0] == 'global':
					return ('addr', (('g', vv[1], ''), None))
			return ('u',)
		m = re.match(r'^(MIN_EXPR|MAX_EXPR) <(.*)>$', e)
		if m:
			ps = split_top(m.group(2))
			if len(ps) == 2:
				return self.op('min' if m.group(1) == 'MIN_EXPR' else 'max', [self.value(f, x, depth + 1) for x in ps])
		m = re.match(r'^(ABS_EXPR|ABSU_EXPR|REALPART_EXPR|IMAGPART_EXPR|VIEW_CONVERT_EXPR<[^>]*>|PAREN_EXPR) ?[<(](.*)[>)]$', e)
		if m:
			if m.group(1).startswith('VIEW') or m.group(1).startswith('PAREN'):
				return self.value(f, m.group(2), depth + 1)
			return self.op(m.group(1).lower(), [self.value(f, m.group(2), depth + 1)])
		if e.startswith('('):
			d, j = 0, 0
			while j < len(e):
				if e[j] == '(':
					d += 1
				elif e[j] == ')':
					d -= 1
					if d == 0:
						break
				j += 1
			if j < len(e) - 1 and e[j + 1] == ' ':
				return self.value(f, e[j + 2:], depth + 1)          # a cast is the value it converts
		mc = CALL_RE.match(e)
		if mc and not e.startswith('MEM'):
			fn = mc.group(1)
			args = [self.value(f, a, depth + 1) for a in split_top(mc.group(2))]
			g = self.getter.get(self.resolve_fn(f, fn))
			if g:
				return ('f', g[0], ('getter', fn))
			return ('call', fn, tuple(args))
		parts = split_top(e, ' ')
		if len(parts) == 3 and parts[1] in BIN_OPS:
			return self.op(parts[1], [self.value(f, parts[0], depth + 1), self.value(f, parts[2], depth + 1)])
		if len(parts) == 2 and parts[0] in ('-', '~', '!'):
			return self.op('neg' if parts[0] == '-' else parts[0], [self.value(f, parts[1], depth + 1)])
		if e[0] in '-~!' and len(e) > 1 and BASE_TOK.match(e[1:]):
			return self.op('neg' if e[0] == '-' else e[0], [self.value(f, e[1:], depth + 1)])
		m = BASE_TOK.match(e)
		if m and m.group(1) == e:
			vv = self.var(f, e)
			if vv[0] == 'param':
				return ('p', f.fid, vv[1])
			if vv[0] == 'ssa':
				if e.endswith('(D)'):
					return ('u',)
				k = f.defs.get(e)
				if k is None:
					return ('u',)
				st = f.stmts[k]
				if st.op == 'phi':
					vals = set()
					for a, _ in st.b:
						vals.add(self.value(f, a, depth + 1))
					vals.discard(('u',))
					if len(vals) == 1:
						return vals.pop()
					return ('phi', frozenset(vals))
				return self.value(f, st.b, depth + 1)
			if vv[0] == 'mem':
				return ('l', f.fid, e, '')
			return ('g', vv[1], '')
		pl = self.place(f, e, depth + 1)
		if pl:
			k = pl[0]
			if k[0] == 'f':
				# the indices are part of the VALUE (t[i] and t[i + 1] are two values) and not of the field
				idx = tuple(self.value(f, x, depth + 1) for x in re.findall(r'\[([^\[\]]*)\]', re.sub(r'^MEM[^\[]*\[[^\]]*\]', '', e)))
				return ('f', self.canon(k), None, idx) if idx else ('f', self.canon(k), None)
			if k[0] == 'g':
				return ('g', k[1], k[2])
			return ('l',) + k[1:]
		return ('u',)

	@staticmethod
	def op(o, args):
		args = list(args)
		if o in COMMUTE:
			args.sort(key=repr)
		return ('op', o, tuple(args))

	def resolve_fn(self, f, name):
		cands = self.by_name.get(name)
		if not cands:
			return None
		for c in cands:
			if c.file == f.file:
				return c
		files = set(c.file for c in cands)
		return cands[0] if len(files) == 1 else None

	# --- tables built before resolution ------------------------------------------------------------------------------
	def build_inner(self):
		for f in self.funcs:
			for st in f.stmts:
				call = None
				if st.op == 'call':
					call = (st.b, st.c)
				elif st.op == 'assign' and CALL_RE.match(st.b) and not st.b.startswith('MEM'):
					mc = CALL_RE.match(st.b)
					call = (mc.group(1), split_top(mc.group(2)))
				if call:
					# `g(&sc->st)`: the callee's parameter type names the struct at that address
					tf = self.resolve_fn(f, call[0])
					for j, arg in enumerate(call[1]):
						if tf is None or j >= len(tf.params) or not arg.startswith('&'):
							continue
						s = pointee(tf.params[j][1])
						pl = self.place(f, arg[1:])
						if s and is_struct(norm_type(s)) and pl and pl[0][0] == 'f' and pl[0][2]:
							self.inner.setdefault((pl[0][1], pl[0][2]), norm_type(s))
				if st.op != 'assign':
					continue
				lt = None
				lp = self.place(f, st.a)
				if lp and lp[0][0] == 'f' and lp[0][2]:
					rp = self.place(f, st.b)
					if rp and rp[0][0] == 'f' and rp[0][2] == '':
						self.inner.setdefault((lp[0][1], lp[0][2]), rp[0][1])
				if BASE_TOK.match(st.a) and BASE_TOK.match(st.a).group(1) == st.a:
					vv = self.var(f, st.a)
					lt = vv[2]
				if not lt:
					continue
				lt = norm_type(lt)
				rhs = st.b
				if rhs.startswith('&'):
					s = pointee(lt)
					if s and is_struct(norm_type(s)):
						pl = self.place(f, rhs[1:])
						if pl and pl[0][0] == 'f' and pl[0][2]:
							self.inner.setdefault((pl[0][1], pl[0][2]), norm_type(s))
				elif is_struct(lt):
					pl = self.place(f, rhs)
					if pl and pl[0][0] == 'f' and pl[0][2]:
						self.inner.setdefault((pl[0][1], pl[0][2]), lt)
		self.memo.clear()
		self.canon_memo.clear()

	def leaves(self, v, out):
		if v[0] == 'phi':
			for x in v[1]:
				self.leaves(x, out)
		elif v[0] == 'op':
			for x in v[2]:
				self.leaves(x, out)
		elif v[0] == 'call':
			out.append(v)
			for x in v[2]:
				self.leaves(x, out)
		elif v[0] == 'deref':
			out.append(v)
			self.leaves(v[1], out)
			self.leaves(v[2], out)
		else:
			out.append(v)
		return out

	def build_getters(self):
		for f in self.funcs:
			if not f.ret:
				continue
			fields = set()
			ok = True
			for k in f.ret:
				st = f.stmts[k]
				v = self.value(f, st.a)
				for lf in self.leaves(v, []):
					if lf[0] == 'f' and lf[2] is None and v[0] in ('f', 'phi'):
						fields.add(lf[1])
					elif lf[0] == 'c':
						continue
					else:
						ok = False
				if v[0] not in ('f', 'phi', 'c'):
					ok = False
			if ok and len(fields) == 1:
				self.getter[f] = (fields.pop(),)
		self.memo.clear()

	def build_setters(self):
		for f in self.funcs:
			stores = collections.defaultdict(list)
			for st in f.stmts:
				if st.op != 'assign':
					continue
				pl = self.place(f, st.a)
				if not pl or pl[0][0] != 'f' or not pl[1]:
					continue
				v = self.value(f, st.b)
				stores[self.canon(pl[0])].append(v)
			out = []
			pnames = [p for p, _ in f.params]
			for k, vs in stores.items():
				if len(vs) == 1 and vs[0][0] == 'p' and vs[0][2] in pnames:
					out.append((k, pnames.index(vs[0][2])))
			if out:
				self.setter[f] = out
		self.memo.clear()


class Event(object):
	__slots__ = ('kind', 'key', 'val', 'f', 'st', 'via', 'raw')

	def __init__(self, kind, key, val, f, st, via=None, raw=None):
		self.kind, self.key, self.val, self.f, self.st, self.via, self.raw = kind, key, val, f, st, via, raw


def site(f, st):
	return '%s@%s:%d' % (f.name, f.file, st.line)


def vkey(v):
	"""a field key from a resolved value (canonical), or None"""
	if v[0] == 'f':
		return v[1]
	if v[0] == 'g':
		return ('g', v[1], v[2])
	if v[0] == 'l' and len(v) == 4 and v[3]:
		return ('l', v[1], v[2], v[3])
	return None


def contains(v, pred):
	if pred(v):
		return True
	if v[0] == 'op':
		return any(contains(x, pred) for x in v[2])
	if v[0] == 'phi':
		return any(contains(x, pred) for x in v[1])
	if v[0] == 'call':
		return any(contains(x, pred) for x in v[2])
	if v[0] == 'deref':
		return contains(v[1], pred) or contains(v[2], pred)
	return False


class Analysis(object):
	def __init__(self, prog):
		self.p = prog
		self.stores = []       # Event('store', key, val)
		self.counters = []     # Event('count', key, delta)
		self.rows = []
		self.raw_text = {}

	# -- collect ------------------------------------------------------------------------------------------------------
	def collect(self):
		p = self.p
		for f in p.funcs:
			for st in f.stmts:
				if st.op == 'assign':
					pl = p.place(f, st.a)
					if pl:
						k = p.canon(pl[0])
						self.raw_text.setdefault(k, st.a)
						v = p.value(f, st.b)
						via = None
						if v[0] == 'f' and v[2] and v[2][0] == 'getter':
							via = 'getter ' + v[2][1]
						elif st.b.startswith('*') or st.b.startswith('MEM'):
							via = 'copy'
						self.add_store(k, v, f, st, via)
				elif st.op == 'call':
					fn = st.b
					args = st.c
					if fn in COPY_FNS and len(args) >= 2:
						dv = p.value(f, args[0])
						sv = p.value(f, args[1])
						if dv[0] == 'addr':
							k = p.canon(dv[1][0])
							if sv[0] == 'addr':
								val = self.as_read(sv[1][0])
							else:
								val = ('deref', sv, p.value(f, args[2]) if len(args) > 2 else ('u',))
							self.add_store(k, val, f, st, fn)
					tf = p.resolve_fn(f, fn)
					if tf in p.setter:
						for (k, j) in p.setter[tf]:
							if j < len(args):
								self.add_store(k, p.value(f, args[j]), f, st, 'setter ' + fn)
				if st.op == 'assign' and st.b and CALL_RE.match(st.b):
					mc = CALL_RE.match(st.b)
					tf = p.resolve_fn(f, mc.group(1))
					if tf in p.setter:
						args = split_top(mc.group(2))
						for (k, j) in p.setter[tf]:
							if j < len(args):
								self.add_store(k, p.value(f, args[j]), f, st, 'setter ' + mc.group(1))

	def as_read(self, k):
		k = self.p.canon(k)
		if k[0] == 'f':
			return ('f', k, None)
		if k[0] == 'g':
			return ('g', k[1], k[2])
		return ('l',) + tuple(k[1:])

	def add_store(self, k, v, f, st, via):
		# a counter: F = F +/- d
		if v[0] == 'op' and v[1] in ('+', '-') and len(v[2]) == 2:
			a, b = v[2]
			for x, d in ((a, b), (b, a)):
				if vkey(x) == k and not contains(d, lambda y: vkey(y) == k):
					self.counters.append(Event('count', k, (v[1], d), f, st))
					return
		self.stores.append(Event('store', k, v, f, st, via))

	# -- helpers ------------------------------------------------------------------------------------------------------
	def preds(self, f):
		pr = getattr(f, '_preds', None)
		if pr is None:
			pr = collections.defaultdict(list)
			for b, ss in f.succ.items():
				for s in ss:
					pr[s].append(b)
			f._preds = pr
		return pr

	def guards(self, f, bb, steps=4):
		out = []
		pr = self.preds(f)
		b = bb
		for _ in range(steps):
			ps = set(pr.get(b, []))
			if len(ps) != 1:
				break
			q = ps.pop()
			if q in f.cond_of:
				idx, t, e = f.cond_of[q]
				out.append((idx, b == t))
			b = q
		return out

	def cond_vals(self, f, idx):
		st = f.stmts[idx]
		parts = split_top(st.a, ' ')
		if len(parts) == 3:
			return parts[1], self.p.value(f, parts[0]), self.p.value(f, parts[2])
		return None, self.p.value(f, st.a), ('c', '0')

	def reach(self, f, a):
		cache = getattr(f, '_reach', None)
		if cache is None:
			cache = f._reach = {}
		r = cache.get(a)
		if r is None:
			r = set()
			stack = list(f.succ.get(a, []))
			while stack:
				x = stack.pop()
				if x in r:
					continue
				r.add(x)
				stack.extend(f.succ.get(x, []))
			cache[a] = r
		return r

	def after(self, f, st1, st2):
		"""st2 can run after st1"""
		if st1.bb == st2.bb and st2.idx > st1.idx:
			return True
		return st2.bb in self.reach(f, st1.bb)

	def dominators(self, f):
		d = getattr(f, '_dom', None)
		if d is not None:
			return d
		order = []
		seen = set()
		entry = next(iter(f.bbs)) if f.bbs else None
		if entry is None:
			f._dom = {}
			return f._dom
		stack = [(entry, iter(f.succ.get(entry, [])))]
		seen.add(entry)
		while stack:
			n, it = stack[-1]
			nx = next(it, None)
			if nx is None:
				order.append(n)
				stack.pop()
			elif nx not in seen:
				seen.add(nx)
				stack.append((nx, iter(f.succ.get(nx, []))))
		rpo = list(reversed(order))
		num = {b: i for i, b in enumerate(rpo)}
		idom = {entry: entry}
		pr = self.preds(f)
		changed = True
		while changed:
			changed = False
			for b in rpo[1:]:
				ps = [q for q in pr.get(b, []) if q in idom]
				if not ps:
					continue
				new = ps[0]
				for q in ps[1:]:
					x, y = q, new
					while x != y:
						while num[x] > num[y]:
							x = idom[x]
						while num[y] > num[x]:
							y = idom[y]
					new = x
				if idom.get(b) != new:
					idom[b] = new
					changed = True
		f._dom = idom
		return idom

	def dominates(self, f, a, b):
		idom = self.dominators(f)
		if b not in idom:
			return False
		while True:
			if a == b:
				return True
			n = idom[b]
			if n == b:
				return False
			b = n

	# -- kinds --------------------------------------------------------------------------------------------------------
	def emit(self, kind, cls, a, b, sites, note=''):
		self.rows.append((kind, cls, a, b, sites, note))

	def is_transient(self, k):
		return k[0] == 'l'

	def hwm_pairs(self):
		h = set()
		for ev in self.stores:
			v = ev.val
			if v[0] == 'op' and v[1] == 'max':
				ks = [vkey(x) for x in v[2]]
				if ev.key in ks:
					for x in ks:
						if x and x != ev.key:
							h.add((ev.key, x))
			g = vkey(v)
			if g and g != ev.key:
				# F = G only where G > F: F grows to G and never follows it down (a store under G < F is a copy that
				# follows G down, the diag.charged shape, and stays a MIRROR)
				for idx, taken in self.guards(ev.f, ev.st.bb, 2):
					o, a, b = self.cond_vals(ev.f, idx)
					if o not in ('<', '>', '<=', '>='):
						continue
					if not taken:
						o = {'<': '>=', '>': '<=', '<=': '>', '>=': '<'}[o]
					ka, kb = vkey(a), vkey(b)
					if (ka, kb) == (g, ev.key) and o in ('>', '>=') or (ka, kb) == (ev.key, g) and o in ('<', '<='):
						h.add((ev.key, g))
		return h

	def chained(self, ev, g):
		"""`a = b = x`: the store reads G that was stored on the same source line just before, in the same block: the
		value of that store, else None (two statements `b = x; a = b;` are a copy and stay a MIRROR)"""
		f, st = ev.f, ev.st
		for k in reversed(f.bbs[st.bb]):
			if k >= st.idx:
				continue
			s2 = f.stmts[k]
			if s2.op == 'assign':
				pl = self.p.place(f, s2.a)
				if pl and self.p.canon(pl[0]) == g:
					return self.p.value(f, s2.b) if s2.line == st.line and st.line else None
		return None

	def k_mirror_derived(self):
		hwm = self.hwm_pairs()
		self.stored = set(ev.key for ev in self.stores + self.counters)
		mir = collections.defaultdict(list)
		der = collections.defaultdict(list)
		sameval_chain = []
		for ev in self.stores:
			v = ev.val
			g = vkey(v)
			if g is not None and g[0] == 'g' and g not in self.stored:
				continue                    # a global nothing writes is a constant (a table, a function's address)
			if g is not None:
				if g == ev.key or g[0] == ev.key[0] == 'f' and (g[1] == ev.key[1] and (g[2] == '' or ev.key[2] == '')):
					continue
				cls = 'report'
				if (ev.key, g) in hwm or (g, ev.key) in hwm:
					cls = 'hwm'
				elif self.is_transient(ev.key) or self.is_transient(g):
					cls = 'transient'
				else:
					prev = self.chained(ev, g)
					if prev is not None:
						cls = 'chain'
						if prev[0] not in ('c',):
							sameval_chain.append((ev, g, prev))
				mir[(ev.key, g, cls)].append(ev)
				continue
			if v[0] == 'op':
				ls = self.p.leaves(v, [])
				fk = [vkey(x) for x in ls if vkey(x) is not None]
				other = [x for x in ls if vkey(x) is None and x[0] != 'c']
				if len(set(fk)) == 1 and not other and fk[0] != ev.key:
					g = fk[0]
					cls = 'report'
					if (ev.key, g) in hwm or (g, ev.key) in hwm:
						cls = 'hwm'
					elif self.is_transient(ev.key) or self.is_transient(g):
						cls = 'transient'
					der[(ev.key, g, cls)].append(ev)
		# a function that copies three or more fields into one struct type from mirrors is filling a record (a result for
		# the host, a request, a public lineage row): class marshal, the record as a whole is the one carrier
		per = collections.defaultdict(set)
		for (a, b, cls), evs in mir.items():
			if cls == 'report' and a[0] == 'f':
				for e in evs:
					per[(e.f.fid, a[1])].add(a)
		regroup = collections.defaultdict(list)
		for (a, b, cls), evs in mir.items():
			if cls == 'report' and a[0] == 'f':
				keep = [e for e in evs if len(per[(e.f.fid, a[1])]) < 3]
				gone = [e for e in evs if len(per[(e.f.fid, a[1])]) >= 3]
				if keep:
					regroup[(a, b, cls)].extend(keep)
				if gone:
					regroup[(a, b, 'marshal')].extend(gone)
			else:
				regroup[(a, b, cls)].extend(evs)
		mir = regroup
		for (a, b, cls), evs in mir.items():
			kind = 'MIRROR_SAME' if a[0] == b[0] == 'f' and a[1] == b[1] else 'MIRROR_X'
			vias = sorted(set(e.via for e in evs if e.via))
			self.emit(kind, cls, a, b, evs, ('via ' + ','.join(vias)) if vias else '')
		for (a, b, cls), evs in der.items():
			self.emit('DERIVED', cls, a, b, evs, 'expr ' + show_val(evs[0].val)[:120])
		self.chain_sameval = sameval_chain

	def k_samefn(self):
		by = collections.defaultdict(lambda: collections.defaultdict(list))
		for ev in self.stores:
			v = ev.val
			if v[0] not in ('op', 'call'):
				continue
			if self.is_transient(ev.key):
				continue
			ls = self.p.leaves(v, [])
			if not any(vkey(x) for x in ls):
				continue
			if any(x[0] in ('p', 'u', 'l', 'deref') or (x[0] == 'f' and x[2] is not None) for x in ls):
				continue
			if any(vkey(x) == ev.key for x in ls):
				continue
			by[v][ev.key].append(ev)
		for v, fields in by.items():
			ks = sorted(fields, key=repr)
			for i in range(len(ks)):
				for j in range(i + 1, len(ks)):
					evs = fields[ks[i]] + fields[ks[j]]
					self.emit('SAMEFN', 'report', ks[i], ks[j], evs, 'expr ' + show_val(v)[:120])

	def k_sameval(self, minfn):
		pairs = collections.defaultdict(list)
		byfv = collections.defaultdict(lambda: collections.defaultdict(list))
		for ev in self.stores:
			v = ev.val
			if v[0] in ('c', 'u', 'f', 'g', 'addr') or vkey(v) is not None:
				continue
			if self.is_transient(ev.key):
				continue
			byfv[(ev.f, v)][ev.key].append(ev)
		for (f, v), fields in byfv.items():
			ks = sorted(fields, key=repr)
			for i in range(len(ks)):
				for j in range(i + 1, len(ks)):
					a, b = ks[i], ks[j]
					if a[0] == b[0] == 'f' and a[1] != b[1]:
						continue
					pairs[(a, b)].extend(fields[a] + fields[b])
		for ev, g, prev in getattr(self, 'chain_sameval', []):
			pairs[tuple(sorted((ev.key, g), key=repr))].append(ev)
		for (a, b), evs in pairs.items():
			nf = len(set(e.f.fid for e in evs))
			self.emit('SAMEVAL', 'report' if nf >= minfn else 'single', a, b, evs, '%d functions' % nf)

	def k_counters(self):
		byblock = collections.defaultdict(list)
		sites = collections.defaultdict(set)
		for ev in self.counters:
			bk = (ev.f.fid, ev.st.bb)
			byblock[bk].append(ev)
			sites[(ev.key, ev.val)].add(bk)
		co = collections.defaultdict(set)
		evmap = collections.defaultdict(list)
		for bk, evs in byblock.items():
			for i in range(len(evs)):
				for j in range(len(evs)):
					a, b = evs[i], evs[j]
					if repr(a.key) >= repr(b.key) or a.key == b.key or a.val != b.val:
						continue
					if a.key[0] == b.key[0] == 'f' and a.key[1] != b.key[1]:
						continue
					co[(a.key, b.key, a.val)].add(bk)
					evmap[(a.key, b.key, a.val)].extend([a, b])
		for (a, b, d), blocks in co.items():
			na, nb = len(sites[(a, d)]), len(sites[(b, d)])
			ratio = len(blocks) / float(max(na, nb))
			if len(blocks) < 2 or ratio < 0.8:
				continue
			apart = sorted((sites[(a, d)] ^ sites[(b, d)]))
			cls = 'transient' if self.is_transient(a) or self.is_transient(b) else 'report'
			self.emit('COUPLED', cls, a, b, evmap[(a, b, d)], 'co=%d/%d,%d d=%s%s' % (
				len(blocks), na, nb, d[0], show_val(d[1])) + (' apart=' + ','.join(x[0] for x in apart[:8]) if apart else ''))

	def k_sumctr(self):
		byf = collections.defaultdict(list)
		for ev in self.counters:
			byf[ev.f].append(ev)
		fn_keys = collections.defaultdict(set)
		for ev in self.counters:
			fn_keys[(ev.key, ev.val)].add(ev.f.fid)
		seen = set()
		for f, evs in byf.items():
			if len(evs) < 3:
				continue
			for c in evs:
				if c.key[0] != 'f':
					continue
				xs = {}
				for x in evs:
					if x.key == c.key or x.val != c.val or x.key[0] != 'f' or x.key[1] != c.key[1]:
						continue
					if x.st.bb == c.st.bb:
						continue
					xs.setdefault(x.key, []).append(x)
				if len(xs) < 2:
					continue
				if c.st.bb in self.reach(f, c.st.bb):
					continue
				ok = []
				for k, l in xs.items():
					if all(self.dominates(f, c.st.bb, x.st.bb) and x.st.bb not in self.reach(f, x.st.bb) for x in l):
						ok.append(k)
				if len(ok) < 2:
					continue
				blocks = [x.st.bb for k in ok for x in xs[k]]
				excl = all(b2 not in self.reach(f, b1) for b1 in blocks for b2 in blocks if b1 != b2)
				if not excl:
					continue
				sig = (c.key, tuple(sorted(ok, key=repr)), f.fid)
				if sig in seen:
					continue
				seen.add(sig)
				# exact when no path from C's block reaches an exit without an Xi block
				bset = set(blocks)
				stack, vis, exact = [c.st.bb], set(), True
				while stack:
					n = stack.pop()
					if n in vis:
						continue
					vis.add(n)
					if n in bset and n != c.st.bb:
						continue
					s = f.succ.get(n, [])
					if not s:
						exact = False
						break
					stack.extend(s)
				apart = set()
				for k in ok:
					for fid in fn_keys[(k, c.val)]:
						if fid not in fn_keys[(c.key, c.val)]:
							apart.add(fid)
				ok.sort(key=Key.show)
				evs2 = [c] + [x for k in ok for x in xs[k]]
				self.emit('SUMCTR', 'report', c.key, ok, evs2, '%s n=%d%s' % (
					'exact' if exact else 'partial', len(ok), (' apart=' + ','.join(sorted(apart)[:8])) if apart else ''))

	def k_stale(self):
		p = self.p
		writes = collections.defaultdict(list)
		for ev in self.stores + self.counters:
			writes[(ev.f, ev.key)].append(ev)
		for f in p.funcs:
			uses = None
			for st in f.stmts:
				if st.op != 'assign' or SSA_TMP.match(st.a):
					continue
				m = BASE_TOK.match(st.a)
				if not m or m.group(1) != st.a:
					continue
				vv = p.var(f, st.a)
				if vv[0] != 'ssa' or not re.match(r'^[A-Za-z]\w*_\d+$', st.a):
					continue
				v = p.value(f, st.b)
				k = vkey(v)
				if k is None or v[0] == 'f' and v[2]:
					continue
				ws = [w for w in writes.get((f, k), []) if w.st.idx != st.idx and self.after(f, st, w.st)]
				if not ws:
					continue
				if uses is None:
					uses = collections.defaultdict(list)
					tokre = re.compile(r'[A-Za-z_][\w.]*_\d+')
					for s2 in f.stmts:
						txt = ' '.join(x for x in (s2.b if isinstance(s2.b, str) else '',
						                            s2.a if s2.op in ('if', 'return', 'switch') else '',
						                            ' '.join(s2.c) if isinstance(s2.c, list) else '') if x)
						if s2.op == 'phi':
							txt = ' '.join(a for a, _ in s2.b)
						for t in set(tokre.findall(txt)):
							uses[t].append(s2)
				late = []
				for w in ws:
					for u in uses.get(st.a, []):
						if u.idx != w.st.idx and self.after(f, w.st, u):
							late.append((w, u))
				if not late:
					continue
				snap = False
				for w, u in late:
					if u.op == 'if':
						o, a, b = self.cond_vals(f, u.idx)
						if k in (vkey(a), vkey(b)):
							snap = True
					elif u.op == 'assign':
						uv = p.value(f, u.b)
						if uv[0] == 'op' and uv[1] in CMP_OPS and k in [vkey(x) for x in uv[2]]:
							snap = True
					if w.st is u:
						snap = True
				for w in ws:
					if p.value(f, w.st.b if w.st.op == 'assign' else '') == v or (w.st.op == 'assign' and w.st.b == st.a):
						snap = True
				evs = [Event('def', k, v, f, st)] + [w for w, _ in late[:3]] + [Event('use', k, v, f, u) for _, u in late[:3]]
				self.emit('STALE', 'snapshot' if snap else 'report', ('l', f.fid, st.a.rsplit('_', 1)[0], ''), k, evs,
				          'local copied, field written, local read after')

	def k_textfact(self):
		p = self.p

		def strcall(v):
			return v[0] == 'call' and v[1] in STR_FNS

		def subj(v):
			out = []
			for x in self.p.leaves(v, []):
				if x[0] == 'call' and x[1] in STR_FNS and x[2]:
					a = x[2][0]
					out.append('field-text' if vkey(a) or (a[0] == 'addr' and a[1][0][0] in ('f', 'g')) else 'text')
					out.append(x[1])
			return out

		rows = collections.defaultdict(list)
		for ev in self.stores:
			if self.is_transient(ev.key):
				continue
			why = []
			if contains(ev.val, strcall):
				why = subj(ev.val)
			else:
				for idx, _ in self.guards(ev.f, ev.st.bb, 3):
					o, a, b = self.cond_vals(ev.f, idx)
					for x in (a, b):
						if contains(x, strcall):
							why = subj(x)
							break
					if why:
						break
			if why:
				cls = 'field-text' if 'field-text' in why else 'text'
				fn = [w for w in why if w not in ('text', 'field-text')][0]
				rows[(ev.key, cls, fn)].append(ev)
		for (k, cls, fn), evs in rows.items():
			self.emit('TEXTFACT', cls, k, fn, evs, 'written from or under ' + fn)

	def k_constmap(self):
		byblk = collections.defaultdict(list)
		for ev in self.stores:
			if ev.key[0] != 'f' or ev.val[0] != 'c':
				continue
			byblk[(ev.f.fid, ev.st.bb)].append(ev)
		pairs = collections.defaultdict(list)
		for bk, evs in byblk.items():
			if len(set(e.key for e in evs)) > 8:
				continue
			last = {}
			for e in evs:
				last[e.key] = e
			ks = sorted(last, key=repr)
			for i in range(len(ks)):
				for j in range(len(ks)):
					if i != j and ks[i][1] == ks[j][1]:
						pairs[(ks[i], ks[j])].append((last[ks[i]], last[ks[j]]))
		allw = collections.defaultdict(int)
		for ev in self.stores:
			allw[ev.key] += 1
		done = set()
		for (a, b), lst in pairs.items():
			if len(lst) < 2:
				continue
			m = {}
			ok = True
			for ea, eb in lst:
				if m.setdefault(ea.val, eb.val) != eb.val:
					ok = False
					break
			if not ok or len(set(m.items())) < 2 or len(set(m.values())) < 2:
				continue
			sym = tuple(sorted((a, b), key=repr))
			# both directions functional: report once, as A <-> B
			inv = {}
			bij = all(inv.setdefault(vb, va) == va for va, vb in m.items())
			if sym in done:
				continue
			if bij:
				done.add(sym)
			alone = allw[b] - len(lst)
			self.emit('CONSTMAP', 'report', a, b, [x for pr in lst for x in pr],
			          '%s pairs=%s %s-written-apart=%d' % ('bijective' if bij else 'a-determines-b',
			                                             ','.join('%s:%s' % (x[1], y[1]) for x, y in sorted(m.items())[:6]),
			                                             'b', alone))

	def k_cotest(self):
		p = self.p
		cnt = collections.defaultdict(list)
		for f in p.funcs:
			for bb, (idx, t, e) in f.cond_of.items():
				o, a, b = self.cond_vals(f, idx)
				ka = vkey(a) if b[0] == 'c' else (vkey(b) if a[0] == 'c' else None)
				if not ka or ka[0] != 'f':
					continue
				for nb in (t, e):
					if nb not in f.cond_of:
						continue
					if [s for s in f.bbs[nb] if f.stmts[s].op not in ('if',) and not SSA_TMP.match(f.stmts[s].a or '')]:
						continue
					o2, a2, b2 = self.cond_vals(f, f.cond_of[nb][0])
					kb = vkey(a2) if b2[0] == 'c' else (vkey(b2) if a2[0] == 'c' else None)
					if not kb or kb[0] != 'f' or kb == ka or kb[1] != ka[1]:
						continue
					pair = tuple(sorted((ka, kb), key=repr))
					cnt[pair].append(Event('test', ka, None, f, f.stmts[idx]))
		for (a, b), evs in cnt.items():
			nf = len(set(e.f.fid for e in evs))
			if nf >= 2:
				self.emit('COTEST', 'report', a, b, evs, '%d functions' % nf)


def show_val(v):
	if v[0] == 'c':
		return v[1]
	if v[0] == 'f':
		return Key.show(v[1])
	if v[0] == 'g':
		return Key.show(('g', v[1], v[2]))
	if v[0] == 'l':
		return 'local ' + ':'.join(str(x) for x in v[1:])
	if v[0] == 'p':
		return 'arg ' + v[2]
	if v[0] == 'op':
		if len(v[2]) == 2 and v[1] not in ('min', 'max'):
			return '(%s %s %s)' % (show_val(v[2][0]), v[1], show_val(v[2][1]))
		return '%s(%s)' % (v[1], ', '.join(show_val(x) for x in v[2]))
	if v[0] == 'call':
		return '%s(%s)' % (v[1], ', '.join(show_val(x) for x in v[2]))
	if v[0] == 'phi':
		return 'phi(%s)' % ', '.join(sorted(show_val(x) for x in v[1]))
	if v[0] == 'addr':
		return '&' + Key.show(v[1][0])
	if v[0] == 'deref':
		return '*' + show_val(v[1])
	return '?'


def show_key(k):
	if isinstance(k, list):
		return ' + '.join(show_key(x) for x in k)
	if isinstance(k, str):
		return k
	return Key.show(k)


def load(d):
	funcs = []
	for root, dn, files in os.walk(d):
		dn.sort()
		for n in sorted(files):
			if re.search(r'\.c\.\d+t\.ssa$', n):
				funcs.extend(parse_dump(os.path.join(root, n)))
	return funcs


ALL_KINDS = ('MIRROR', 'DERIVED', 'SAMEFN', 'SAMEVAL', 'COUPLED', 'SUMCTR', 'STALE', 'TEXTFACT', 'CONSTMAP', 'COTEST')


def run_analysis(d, kinds=ALL_KINDS, samesrc_min=2):
	prog = Program(load(d))
	prog.build_inner()
	prog.build_getters()
	prog.build_setters()
	an = Analysis(prog)
	an.collect()
	if 'MIRROR' in kinds or 'DERIVED' in kinds or 'SAMEVAL' in kinds:
		an.k_mirror_derived()
	if 'SAMEFN' in kinds:
		an.k_samefn()
	if 'SAMEVAL' in kinds:
		an.k_sameval(samesrc_min)
	if 'COUPLED' in kinds:
		an.k_counters()
	if 'SUMCTR' in kinds:
		an.k_sumctr()
	if 'STALE' in kinds:
		an.k_stale()
	if 'TEXTFACT' in kinds:
		an.k_textfact()
	if 'CONSTMAP' in kinds:
		an.k_constmap()
	if 'COTEST' in kinds:
		an.k_cotest()
	rows = []
	for kind, cls, a, b, evs, note in an.rows:
		if not any(kind.startswith(k) for k in kinds):
			continue
		ss = []
		seen = set()
		for e in evs:
			s = site(e.f, e.st)
			if s not in seen:
				seen.add(s)
				ss.append(s)
		nf = len(set(e.f.fid for e in evs))
		sites = ';'.join(ss[:12]) + (';+%d' % (len(ss) - 12) if len(ss) > 12 else '')
		rows.append((kind, cls, show_key(a), show_key(b), nf, sites, note))
	rows.sort(key=lambda r: (r[0], r[1] != 'report', -r[4], r[2], r[3]))
	return prog, an, rows


def cmd_analyze(argv):
	import argparse
	ap = argparse.ArgumentParser(prog='dupvar.py analyze')
	ap.add_argument('dir')
	ap.add_argument('--all', action='store_true', help='print the suppressed classes too')
	ap.add_argument('--out')
	ap.add_argument('--kinds', default=','.join(ALL_KINDS))
	ap.add_argument('--samesrc-min', type=int, default=2)
	a = ap.parse_args(argv)
	_, _, rows = run_analysis(a.dir, tuple(a.kinds.split(',')), a.samesrc_min)
	out = open(a.out, 'w') if a.out else sys.stdout
	out.write('kind\tclass\ta\tb\tfunctions\tsites\tnote\n')
	keep = ('report', 'field-text', 'text')
	n = collections.Counter()
	for r in rows:
		if a.all or r[1] in keep:
			out.write('\t'.join(str(x) for x in r) + '\n')
			n[(r[0], r[1])] += 1
	if a.out:
		out.close()
	for (k, c), v in sorted(n.items()):
		sys.stderr.write('%-12s %-10s %d\n' % (k, c, v))
	return 0


def cmd_carriers(argv):
	import argparse
	ap = argparse.ArgumentParser(prog='dupvar.py carriers')
	ap.add_argument('dir')
	ap.add_argument('pattern')
	ap.add_argument('--out')
	a = ap.parse_args(argv)
	prog = Program(load(a.dir))
	prog.build_inner()
	prog.build_getters()
	prog.build_setters()
	an = Analysis(prog)
	an.collect()
	edges = collections.defaultdict(list)
	for ev in an.stores:
		for x in prog.leaves(ev.val, []):
			g = vkey(x)
			if g is not None and g != ev.key:
				edges[g].append(ev)
	start = set()
	for ev in an.stores + an.counters:
		if a.pattern in Key.show(ev.key):
			start.add(ev.key)
	out = open(a.out, 'w') if a.out else sys.stdout
	todo = list(start)
	seen = set(start)
	printed = set()                 # a static inline of a header is dumped once per unit that uses it: one line per site
	while todo:
		k = todo.pop()
		for ev in edges.get(k, []):
			kind = 'copy' if vkey(ev.val) == k else 'derived'
			ln = '%s\t%s\t%s\t%s\t%s\n' % (Key.show(k), kind, Key.show(ev.key), site(ev.f, ev.st), show_val(ev.val)[:120])
			if ln not in printed:
				printed.add(ln)
				out.write(ln)
			if ev.key not in seen:
				seen.add(ev.key)
				todo.append(ev.key)
	if a.out:
		out.close()
	return 0


def main():
	if len(sys.argv) < 2 or sys.argv[1] not in ('dump', 'analyze', 'carriers'):
		sys.stderr.write(__doc__)
		return 2
	return {'dump': cmd_dump, 'analyze': cmd_analyze, 'carriers': cmd_carriers}[sys.argv[1]](sys.argv[2:])


if __name__ == '__main__':
	sys.exit(main())
