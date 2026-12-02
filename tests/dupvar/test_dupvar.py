#!/usr/bin/env python3
"""Self-test of tools/dupvar.py: every fixture under tests/dupvar/fixtures is dumped with the compiler given and analysed
alone, and its expectation lines are checked against the rows the tool prints (with --all, so a suppressed class is
checked too). Scratch goes beside the build output (build/kof_dupvar_<fixture>), never under /tmp.

    python3 tests/dupvar/test_dupvar.py [--cc CC] [fixture.c ...]

Lines a fixture may carry (in a comment, one per line):
    EXPECT KIND CLASS A B [note~TEXT]        a row with this kind, class (* = any), a, b (* = any) and a note holding TEXT
    EXPECT-NOT KIND CLASS A B [note~TEXT]    no such row
    MUTANT "OLD" "NEW" GONE KIND CLASS A B   replace OLD by NEW in the fixture (a mutant that removes the pattern): the row
                                             must be gone, which proves the row is caused by that pattern and nothing else
A and B are the tool's own display of a field: `struct T.member.path`, `global NAME`, `local FUNC@FILE:NAME.path`.
"""
import os, re, shlex, shutil, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, 'tests', 'dupvar', 'fixtures')
TOOL = os.path.join(ROOT, 'tools', 'dupvar.py')
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import dupvar  # noqa: E402

SPEC = re.compile(r'^\s*/?\*?\s*(EXPECT-NOT|EXPECT)\s+(\S+)\s+(\S+)\s+(.+?)\s*(?:\*/)?\s*$')
MUT = re.compile(r'MUTANT\s+"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)"\s+GONE\s+(\S+)\s+(\S+)\s+(.+?)\s*(?:\*/)?\s*$')


def split_ab(rest):
	"""`A B [note~X]`: A and B may hold spaces (`struct T.x`, `a + b`); they are split at the struct/global/local words"""
	note = None
	m = re.search(r'\s+note~(.*)$', rest)
	if m:
		note = m.group(1)
		rest = rest[:m.start()]
	parts = re.split(r'\s+(?=(?:struct|union|global|local)\s|\*$|\*\s|[a-z_]\w*$)', rest.strip(), maxsplit=1)
	if len(parts) != 2:
		return None
	return parts[0].strip(), parts[1].strip(), note


def match(row, kind, cls, a, b, note):
	if row[0] != kind or (cls != '*' and row[1] != cls):
		return False
	if a != '*' and row[2] != a:
		return False
	if b != '*' and row[3] != b:
		return False
	if note is not None and note not in row[6]:
		return False
	return True


def analyse(cc, src_text, name):
	work = os.path.join(ROOT, 'build', 'kof_dupvar_' + name)
	shutil.rmtree(work, ignore_errors=True)
	os.makedirs(work)
	with open(os.path.join(work, name + '.c'), 'w') as f:
		f.write(src_text)
	r = subprocess.run([sys.executable, '-B', TOOL, 'dump', '--cc', cc, '--out', os.path.join(work, 'out'), work, name + '.c'],
	                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
	fails = open(os.path.join(work, 'out', 'fails.txt')).read() if os.path.exists(os.path.join(work, 'out', 'fails.txt')) else ''
	if r.returncode or fails.strip():
		raise RuntimeError('dump failed: %s %s' % (r.stdout.decode(errors='replace'), fails))
	_, _, rows = dupvar.run_analysis(os.path.join(work, 'out'))
	shutil.rmtree(work, ignore_errors=True)
	return rows


def main():
	args = sys.argv[1:]
	cc = 'cc'
	if args[:1] == ['--cc']:
		cc = args[1]
		args = args[2:]
	names = args or sorted(n for n in os.listdir(FIX) if n.endswith('.c'))
	bad = 0
	checked = 0
	for n in names:
		path = n if os.path.isabs(n) else os.path.join(FIX, os.path.basename(n))
		text = open(path).read()
		base = os.path.basename(path)[:-2]
		rows = analyse(cc, text, base)
		for line in text.split('\n'):
			m = SPEC.match(line)
			if not m:
				continue
			ab = split_ab(m.group(4))
			if ab is None:
				print('FAIL %s: cannot read the line: %s' % (base, line.strip()))
				bad += 1
				continue
			hit = [r for r in rows if match(r, m.group(2), m.group(3), ab[0], ab[1], ab[2])]
			ok = bool(hit) if m.group(1) == 'EXPECT' else not hit
			checked += 1
			if not ok:
				bad += 1
				print('FAIL %s: %s' % (base, line.strip()))
				for r in (hit or [r for r in rows if r[0] == m.group(2)])[:6]:
					print('      row: ' + ' | '.join(str(x) for x in r))
		for line in text.split('\n'):
			m = MUT.search(line)
			if not m:
				continue
			old = m.group(1).encode().decode('unicode_escape')
			new = m.group(2).encode().decode('unicode_escape')
			checked += 1
			if old not in text:
				bad += 1
				print('FAIL %s: mutant text not found: %s' % (base, old))
				continue
			mtext = text.replace(old, new, 1)
			mrows = analyse(cc, mtext, base + '_mut')
			ab = split_ab(m.group(5))
			hit = [r for r in mrows if match(r, m.group(3), m.group(4), ab[0], ab[1], ab[2])]
			if hit:
				bad += 1
				print('FAIL %s: the mutant still gives the row: %s' % (base, line.strip()))
	print('dupvar self-test: %d checks, %d failed' % (checked, bad))
	return 1 if bad else 0


if __name__ == '__main__':
	sys.exit(main())
