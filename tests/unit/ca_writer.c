/*
 * ca_writer - the CA report written ON THE GO (ca_report.c, the model's sink) and read back (ca_load.c).
 *
 *   on the go   a row is in report.jsonl after the flush that follows it, not at the end; a row changed after it was
 *               written is written again with the same id and the reader keeps the last; a finding is written when it
 *               is added, with the rows it cites before it; a stage writes a begin and an end with the row counts
 *   killed      a writer killed (SIGKILL) after N records leaves N whole JSON lines and the N records' text in
 *               report.txt, neither with the trailer; the reader takes the N and says the report is incomplete
 *   round trip  every record type (header, stage, every entity incl. note and obf with doubles, trailer) read back and
 *               written again gives the same bytes; strings with controls and bytes that are not UTF-8 survive
 *   stop        a stopped model begins no stage and says so in a gap row "stopped"
 *   files       the report goes to a NEW kofca-<host>-<UTC> directory, report.jsonl and report.txt both written as
 *               the run goes; an existing directory is refused (EEXIST)
 *   skip        the inventory does not walk the run's own report directory, and a gap row says so
 *   utc         the UTC spelling against known dates (leap day, before 1970, 2100 not a leap year)
 *
 * WHY THE OLD TESTS MISSED IT: (a) none of this existed - the report was written once, at the end, from memory: a run
 * killed or stopped before its end left no report at all, which no test looked at.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ca.h"
#include "aca.h"
#include "cautil.h"

static int fails, checks;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		fails++;
		printf("  FAIL %s\n", what);
	}
}

static unsigned count_lines(const char *a, size_t n)
{
	unsigned k = 0;
	size_t i;

	for (i = 0; i < n; i++)
		k += a[i] == '\n';
	return k;
}

/* The last line of a memstream buffer. */
static const char *last_line(const char *a, size_t n)
{
	const char *p;

	if (!n)
		return "";
	p = a + n - 1;
	while (p > a && p[-1] != '\n')
		p--;
	return p;
}

static void load_mem(const char *a, size_t n, struct kof_ca_model *m, struct kof_ca_load_res *ld)
{
	FILE *f = fmemopen((void *)(uintptr_t)a, n ? n : 1, "rb");

	if (!n) {
		/* fmemopen of 0 bytes is refused: an empty stream is a file with nothing in it. */
		if (f)
			fclose(f);
		f = fopen("/dev/null", "rb");
	}
	ok(f != NULL && kof_ca_report_load(f, m, ld) == 0, "the reader reads a stream");
	if (f)
		fclose(f);
}

static void case_onthego(void)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL), *r;
	struct kof_ca_writer w;
	struct kof_ca_report_head h;
	struct kof_ca_load_res ld;
	struct kof_ca_finding_req fr;
	struct kof_ca_ev ev;
	char *a = NULL, *t = NULL;
	size_t an = 0, tn = 0;
	uint32_t f0;
	FILE *f = open_memstream(&a, &an), *tf = open_memstream(&t, &tn);

	printf("\non the go:\n");
	memset(&w, 0, sizeof w);
	w.jsonl = f;
	w.txt = tf;
	kof_ca_writer_attach(&w, m);
	memset(&h, 0, sizeof h);
	h.host = "h";
	h.started = 951782400;
	kof_ca_report_head(&w, m, &h);
	fflush(f);
	ok(count_lines(a, an) == 1 && !strncmp(a, "{\"t\":\"header\",\"format\":\"" KOF_CA_REPORT_FORMAT "\"",
								 sizeof "{\"t\":\"header\",\"format\":\"" KOF_CA_REPORT_FORMAT "\"" - 1),
	   "the header is the first record, written at once");
	f0 = kof_ca_file_of(m, "/bin/x", "t");
	((struct kof_ca_file *)kof_ca_row_mut(m, KOF_CA_E_FILE, f0))->size = 11;
	fflush(f);
	ok(count_lines(a, an) == 1, "a row is not written while it is being made");
	kof_ca_flush(m);
	ok(count_lines(a, an) == 2 && strstr(last_line(a, an), "\"id\":\"file:0\"") && strstr(last_line(a, an), "\"size\":11"),
	   "the flush after it writes it (RED: before ca3 nothing was written before the end)");
	ok(!strcmp(last_line(t, tn), "file:0 /bin/x\n"), "and its text line, at the same moment");
	kof_ca_flush(m);
	ok(count_lines(a, an) == 2, "a flush with nothing new writes nothing");
	((struct kof_ca_file *)kof_ca_row_mut(m, KOF_CA_E_FILE, f0))->size = 12;
	kof_ca_flush(m);
	ok(count_lines(a, an) == 3 && strstr(last_line(a, an), "\"id\":\"file:0\"") && strstr(last_line(a, an), "\"size\":12"),
	   "a row changed after it was written is written again under its id");
	ok(!strcmp(last_line(t, tn), "file:0 (again) /bin/x\n"), "its text says it is the same row again");
	(void)kof_ca_row(m, KOF_CA_E_FILE, f0);
	kof_ca_flush(m);
	ok(count_lines(a, an) == 3, "a row only read is not written again");
	ok(kof_ca_begin(m, "users") == 1, "a stage begins");
	ok(count_lines(a, an) == 4 && strstr(last_line(a, an), "\"t\":\"stage\",\"stage\":\"users\",\"end\":0"),
	   "its begin record");
	ok(!strcmp(last_line(t, tn), "--- users begins\n"), "its text");
	(void)kof_ca_gap(m, "users", "x", KOF_CA_GAP_EPERM, 1, "d");
	kof_ca_stage(m, "users", 1);
	ok(count_lines(a, an) == 6 && strstr(last_line(a, an), "\"end\":1,\"rows\":{") &&
		   strstr(last_line(a, an), "\"gap\":1"),
	   "its end flushes what it made, then the counts");
	ev.entity = KOF_CA_E_FILE;
	ev.id = f0;
	ev.field = "size";
	memset(&fr, 0, sizeof fr);
	fr.rule = "T-9";
	fr.title = "t";
	fr.why = "w";
	fr.technique = "";
	fr.cls = 3;
	fr.entity = KOF_CA_E_FILE;
	fr.id = f0;
	fr.ev = &ev;
	fr.n_ev = 1;
	(void)kof_ca_finding_add(m, &fr);
	ok(count_lines(a, an) == 7 && strstr(last_line(a, an), "\"t\":\"finding\""), "a finding is written when it is added");
	ok(strstr(t, "FINDING finding:0 T-9 [class 3] t") && strstr(t, "      file:0.size = 12"),
	   "its text with the evidence, at once");
	kof_ca_report_tail(&w, m);
	fclose(f);
	fclose(tf);
	ok(!strcmp(last_line(t, tn), "=== end: complete ===\n") && strstr(t, "findings 1: T-9 x1"),
	   "the text ends with the summary and its last line");
	ok(!strncmp(t, "=== compromise assessment: host h, started 2000-02-29T00:00:00Z", 63), "the text starts with the header");
	ok(strstr(last_line(a, an), "\"t\":\"trailer\",\"complete\":true,\"records\":7") != NULL, "the trailer counts the records");
	r = kof_ca_model_new(NULL, NULL);
	load_mem(a, an, r, &ld);
	ok(ld.complete && ld.header && ld.bad == 0 && ld.records == 8 && ld.lines == 8, "read back whole");
	ok(kof_ca_count(r, KOF_CA_E_FILE) == 1 && ((const struct kof_ca_file *)kof_ca_row(r, KOF_CA_E_FILE, 0))->size == 12,
	   "the reader keeps the last record of an id");
	ok(kof_ca_count(r, KOF_CA_E_FINDING) == 1 && kof_ca_count(r, KOF_CA_E_GAP) == 1 && !strcmp(ld.host, "h") &&
		   !strcmp(ld.started, "2000-02-29T00:00:00Z") && !strcmp(ld.stage, "users") && ld.stage_end,
	   "the finding, the gap, the header and the last stage");
	kof_ca_model_free(r);
	kof_ca_model_free(m);
	free(a);
	free(t);
}

/* A model with a row of every entity, with values that are hard to carry (escapes, non-UTF-8, doubles). */
static struct kof_ca_model *every_row(void)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_ca_finding_req fr;
	struct kof_ca_ev ev;
	struct kof_ca_note *n;
	struct kof_ca_obf *o;
	struct kof_ca_eres *e;
	struct kof_ca_region *g;
	uint32_t e_id, f0, k;

	for (k = 0; k < KOF_CA_E_COUNT; k++)
		if (k != KOF_CA_E_FINDING && k != KOF_CA_E_FILE)
			(void)kof_ca_add(m, (enum kof_ca_entity)k, "t", NULL);
	f0 = kof_ca_file_of(m, "/t/q\"\\\x01\xff\xfe\xc3\xa9\n", "t");
	e = kof_ca_add(m, KOF_CA_E_ERESULT, "t", &e_id);
	e->entity = KOF_CA_E_FILE;
	e->id = f0;
	e->depth = 2;
	e->anomalies = 0x8000000000002001ull;
	e->anomaly_names = kof_ca_str(m, "SEC_WRITE_EXEC,bit63");
	e->broken = 2;
	e->broken_name = kof_ca_str(m, "limit");
	e->entry_kind = 6;
	e->moot = 1;
	e->obf_n = 2;
	o = kof_ca_add(m, KOF_CA_E_OBF, "t", NULL);
	o->eres = e_id;
	o->malewo = 0.1;
	o->jsd3 = -1e-300;
	o->line = 3;
	o->col = 4;
	o = kof_ca_add(m, KOF_CA_E_OBF, "t", NULL);
	o->eres = e_id;
	o->malewo = 1.0 / 3.0;
	o->jsd3 = 123456789.123456789;
	n = kof_ca_add(m, KOF_CA_E_NOTE, "t", NULL);
	n->entity = KOF_CA_E_PROCESS;
	n->id = 0;
	n->object = kof_ca_str(m, "pid:1/sh");
	n->what = kof_ca_str(m, "Proc.shell.\x7f\"x\"");
	n->fact = 0xdeadbeef;
	n->value = 0xffffffffffffffffull;
	g = kof_ca_row_mut(m, KOF_CA_E_REGION, 0);
	g->plat_flags = 0x5089;
	g->base = 0x7fff00001000ull;
	ev.entity = KOF_CA_E_ERESULT;
	ev.id = e_id;
	ev.field = "anomaly_names";
	memset(&fr, 0, sizeof fr);
	fr.rule = "E-2";
	fr.title = "format anomaly";
	fr.why = "w\tx";
	fr.technique = "T1027";
	fr.cls = 2;
	fr.entity = KOF_CA_E_ERESULT;
	fr.id = e_id;
	fr.ev = &ev;
	fr.n_ev = 1;
	(void)kof_ca_finding_add(m, &fr);
	m->gap_lost = 5;
	m->params.rare_max = 7;
	return m;
}

static char *dump(const struct kof_ca_model *m, size_t *n)
{
	struct kof_ca_report_req rq;
	char *a = NULL;
	FILE *f = open_memstream(&a, n);

	memset(&rq, 0, sizeof rq);
	rq.m = m;
	rq.out = f;
	(void)kof_ca_report_json(&rq);
	fclose(f);
	return a;
}

static void case_roundtrip(void)
{
	struct kof_ca_model *m = every_row(), *r = kof_ca_model_new(NULL, NULL);
	struct kof_ca_load_res ld;
	size_t an, bn;
	char *a = dump(m, &an), *b;
	uint32_t e;
	int same = 1;

	printf("\nthe round trip of every record:\n");
	load_mem(a, an, r, &ld);
	ok(ld.complete && ld.bad == 0 && ld.unknown == 0, "every record is known and read");
	for (e = 0; e < KOF_CA_E_COUNT; e++)
		if (kof_ca_count(r, (enum kof_ca_entity)e) != kof_ca_count(m, (enum kof_ca_entity)e)) {
			printf("  %s: %u read, %u written\n", kof_ca_entity_name((enum kof_ca_entity)e),
			       kof_ca_count(r, (enum kof_ca_entity)e), kof_ca_count(m, (enum kof_ca_entity)e));
			same = 0;
		}
	ok(same, "every table has its rows back");
	b = dump(r, &bn);
	/* The trailer carries the ledger (the arena of the reader is its own): compared up to it. */
	ok(last_line(a, an) - a == last_line(b, bn) - b && !memcmp(a, b, (size_t)(last_line(a, an) - a)),
	   "written again, the records are the same bytes: strings, non-UTF-8 bytes, doubles, refs, evidence");
	ok(r->gap_lost == 5 && r->params.rare_max == 7, "the trailer's and the header's model values come back");
	ok(((const struct kof_ca_obf *)kof_ca_row(r, KOF_CA_E_OBF, 1))->jsd3 == -1e-300 &&
		   ((const struct kof_ca_obf *)kof_ca_row(r, KOF_CA_E_OBF, 2))->malewo == 1.0 / 3.0,
	   "a double comes back bit for bit");
	ok(!strcmp(((const struct kof_ca_file *)kof_ca_row(r, KOF_CA_E_FILE, 0))->path, "/t/q\"\\\x01\xff\xfe\xc3\xa9\n"),
	   "a path of any bytes comes back byte for byte");
	ok(strstr(a, "\"about_entity\":") && !strstr(a, "\"id\":0,") && !strstr(a, ",\"id\":3,"),
	   "a row's subject is about_entity/about_id: no record carries the key \"id\" twice (RED: before ca3 it did)");
	free(a);
	free(b);
	kof_ca_model_free(m);
	kof_ca_model_free(r);
}

/* The text a file holds, read whole (NULL when it cannot be read). */
static char *slurp(const char *path, size_t *n)
{
	FILE *f = fopen(path, "rb");
	char *b = NULL;
	long sz;

	*n = 0;
	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) == 0 && (sz = ftell(f)) >= 0 && fseek(f, 0, SEEK_SET) == 0) {
		b = malloc((size_t)sz + 1);
		if (b) {
			*n = fread(b, 1, (size_t)sz, f);
			b[*n] = 0;
		}
	}
	fclose(f);
	return b;
}

/* A writer killed outright after `n` records: on disk are n whole JSON lines, and the text of the n records. */
static void case_killed(const char *dir)
{
	char path[512], tpath[512];
	unsigned n, bad = 0;

	printf("\na run killed after N records:\n");
	for (n = 1; n <= 7; n++) {
		struct kof_ca_model *r = kof_ca_model_new(NULL, NULL);
		struct kof_ca_load_res ld;
		char *t, *p;
		size_t tn = 0;
		unsigned rows = 0;
		pid_t pid;
		int st = 0;
		FILE *f;

		snprintf(path, sizeof path, "%s/killed_%u.jsonl", dir, n);
		snprintf(tpath, sizeof tpath, "%s/killed_%u.txt", dir, n);
		pid = fork();
		if (pid == 0) {
			struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
			struct kof_ca_writer w;
			struct kof_ca_report_head h;
			unsigned k;

			memset(&w, 0, sizeof w);
			w.jsonl = fopen(path, "w");
			w.txt = fopen(tpath, "w");
			kof_ca_writer_attach(&w, m);
			memset(&h, 0, sizeof h);
			kof_ca_report_head(&w, m, &h);
			for (k = 1; w.records < n; k++) {
				char nm[32];

				snprintf(nm, sizeof nm, "/f%u", k);
				(void)kof_ca_file_of(m, nm, "t");
				kof_ca_flush(m);
			}
			raise(SIGKILL);
			_exit(0);
		}
		ok(pid > 0 && waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "the writer was killed");
		f = fopen(path, "rb");
		ok(f && kof_ca_report_load(f, r, &ld) == 0, "what it left is read");
		if (f)
			fclose(f);
		if (ld.lines != n || ld.records != n || ld.bad || ld.complete || !ld.header ||
		    kof_ca_count(r, KOF_CA_E_FILE) != n - 1)
			bad++;
		{
			/* Replayed from the JSON it left, the text has no trailer either. */
			struct kof_ca_report_req rq;
			char *rt = NULL;
			size_t rtn = 0;
			FILE *rf = open_memstream(&rt, &rtn);

			memset(&rq, 0, sizeof rq);
			rq.m = r;
			rq.load = &ld;
			rq.out = rf;
			(void)kof_ca_report_text(&rq);
			fclose(rf);
			if (!rt || (rtn >= 23 && !memcmp(rt + rtn - 23, "\n=== end: complete ===\n", 23)))
				bad++;
			free(rt);
		}
		t = slurp(tpath, &tn);
		for (p = t; p && *p; p = strchr(p, '\n') ? strchr(p, '\n') + 1 : p + strlen(p))
			rows += !strncmp(p, "file:", 5);
		if (!t || strncmp(t, "=== compromise assessment:", 26) || rows != n - 1 ||
		    (tn >= 23 && !memcmp(t + tn - 23, "\n=== end: complete ===\n", 23)) || tn == 0 || t[tn - 1] != '\n') {
			printf("  n %u: text rows %u of %u\n", n, rows, n - 1);
			bad++;
		}
		free(t);
		unlink(path);
		unlink(tpath);
		kof_ca_model_free(r);
	}
	ok(bad == 0, "N whole JSON lines and the N records' text, neither with the trailer (RED: before ca3 nothing was on "
		     "disk before the end)");
	{
		/* Half a line at the end (the kill fell inside a write): one bad line, the rest kept. */
		static const char txt[] = "{\"t\":\"header\",\"format\":\"kofca/1\"}\n{\"t\":\"file\",\"id\":\"file:0\",\"pa";
		struct kof_ca_model *r = kof_ca_model_new(NULL, NULL);
		struct kof_ca_load_res ld;

		load_mem(txt, sizeof txt - 1, r, &ld);
		ok(ld.header && ld.records == 1 && ld.bad == 1 && !ld.complete, "a cut line is one bad line, nothing more");
		kof_ca_model_free(r);
	}
}

/* Lines the reader must refuse one by one (bad), skip (unknown) or take, each alone after a valid file row. */
static void case_hostile(void)
{
	static const struct { const char *line; unsigned bad, unknown; const char *what; } v[] = {
		{ "", 1, 0, "an empty line" },
		{ "not json", 1, 0, "not an object" },
		{ "{\"t\":\"file\",\"id\":\"file:0\"} trailing", 1, 0, "bytes after the object" },
		{ "{\"t\":\"file\",\"id\":\"file:5\"}", 1, 0, "an id past the next new one" },
		{ "{\"t\":\"file\",\"id\":\"process:0\"}", 1, 0, "an id of another entity" },
		{ "{\"t\":\"file\",\"id\":\"file:x\"}", 1, 0, "an id that is not a number" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"size\":\"x\"}", 1, 0, "a number field holding a string" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"size\":12x}", 1, 0, "a number with junk" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"mtime_ns\":1.5}", 1, 0, "a fraction in an integer" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"path\":\"\\u00\"}", 1, 0, "a short \\u escape" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"path\":\"\\u0000\"}", 1, 0, "a NUL by escape" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"path\":\"\\q\"}", 1, 0, "an unknown escape" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"path\":\"a\",\"path_hex\":\"6\"}", 1, 0, "an odd hex twin" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"path\":\"a\",\"path_hex\":\"00\"}", 1, 0, "a hex twin holding a NUL" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"eres\":\"file:1\"}", 1, 0, "a ref to another entity" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"flags\":\"7\"}", 1, 0, "a hex field without 0x" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"magic\":\"00\"}", 1, 0, "16 bytes in two digits" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"source\":300}", 1, 0, "a byte field over 255" },
		{ "{\"t\":\"finding\",\"id\":\"finding:0\",\"cls\":9,\"evidence\":[]}", 1, 0, "a finding of class 9" },
		{ "{\"t\":\"finding\",\"id\":\"finding:0\",\"cls\":1,\"evidence\":[{\"row\":\"file:99\",\"field\":\"path\"}]}", 1, 0,
		  "evidence naming no row" },
		{ "{\"t\":\"finding\",\"id\":\"finding:0\",\"cls\":1,\"evidence\":[{\"row\":\"file:0\",\"field\":\"nope\"}]}", 1, 0,
		  "evidence naming no field" },
		{ "{\"t\":\"finding\",\"id\":\"finding:0\",\"cls\":1,\"evidence\":[{\"row\":\"file:0\",\"field\":\"path\"]}", 1, 0,
		  "a broken evidence array" },
		{ "{\"t\":\"newer-kind\",\"x\":1}", 0, 1, "a record of a newer writer" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"newer_field\":1}", 0, 0, "a field this reader does not know" },
		{ "{\"t\":\"file\",\"id\":\"file:0\",\"eres\":null,\"path\":\"\\u00e9\\u4e2d\\/\\b\\f\\r\\t\"}", 0, 0,
		  "escapes of every kind" },
		{ "{\"t\":\"finding\",\"id\":\"finding:0\",\"rule\":\"X-1\",\"cls\":2,\"evidence\":[{\"row\":\"file:0\",\"field\":\"path\"},"
		  "{\"row\":\"file:0\",\"field\":\"size\"}],\"about_entity\":3,\"about_id\":0}", 0, 0, "a finding with two pointers" },
		{ "{\"t\":\"stage\",\"stage\":\"x\",\"end\":true}", 0, 0, "a stage end" },
	};
	size_t i;
	int bad = 0;

	printf("\nhostile lines:\n");
	for (i = 0; i < sizeof v / sizeof v[0]; i++) {
		struct kof_ca_model *r = kof_ca_model_new(NULL, NULL);
		struct kof_ca_load_res ld;
		char buf[1024];
		int n = snprintf(buf, sizeof buf, "{\"t\":\"file\",\"id\":\"file:0\",\"path\":\"/a\"}\n%s\n", v[i].line);

		load_mem(buf, (size_t)n, r, &ld);
		if (ld.bad != v[i].bad || ld.unknown != v[i].unknown || kof_ca_count(r, KOF_CA_E_FILE) != 1) {
			printf("  %s: bad %llu unknown %llu files %u\n", v[i].what, (unsigned long long)ld.bad,
			       (unsigned long long)ld.unknown, kof_ca_count(r, KOF_CA_E_FILE));
			bad++;
		}
		kof_ca_model_free(r);
	}
	ok(bad == 0, "every hostile line is one bad line (or one unknown record) and the row before it stays");
	{
		/* A finding written again with a class the model refuses: refused like a new one. */
		static const char t[] = "{\"t\":\"file\",\"id\":\"file:0\"}\n"
					"{\"t\":\"finding\",\"id\":\"finding:0\",\"rule\":\"X\",\"cls\":2,\"evidence\":[]}\n"
					"{\"t\":\"finding\",\"id\":\"finding:0\",\"rule\":\"X\",\"cls\":9,\"evidence\":[]}\n";
		struct kof_ca_model *r = kof_ca_model_new(NULL, NULL);
		struct kof_ca_load_res ld;

		load_mem(t, sizeof t - 1, r, &ld);
		ok(ld.bad == 1 && ((const struct kof_ca_finding *)kof_ca_row(r, KOF_CA_E_FINDING, 0))->cls == 2,
		   "a finding written again with class 9 is refused and keeps its class");
		kof_ca_model_free(r);
	}
	{
		/* A trailer that counted other records than the reader saw: lines were lost between. */
		static const char t[] = "{\"t\":\"header\"}\n{\"t\":\"trailer\",\"records\":5}\n";
		struct kof_ca_model *r = kof_ca_model_new(NULL, NULL);
		struct kof_ca_load_res ld;

		load_mem(t, sizeof t - 1, r, &ld);
		ok(ld.complete && ld.bad == 4, "a trailer counting 5 records after 1: 4 lost");
		kof_ca_model_free(r);
	}
	{
		/* A line over the reader's bound (16 MiB) is one bad line; the next line is read. */
		size_t big = (16u << 20) + 10, n;
		char *b = malloc(big + 64);
		struct kof_ca_model *r = kof_ca_model_new(NULL, NULL);
		struct kof_ca_load_res ld;

		if (b) {
			memset(b, 'x', big);
			b[big] = '\n';
			n = big + 1 + (size_t)snprintf(b + big + 1, 63, "{\"t\":\"file\",\"id\":\"file:0\",\"path\":\"/a\"}\n");
			load_mem(b, n, r, &ld);
			ok(ld.bad == 1 && kof_ca_count(r, KOF_CA_E_FILE) == 1, "a line over the bound is one bad line");
			free(b);
		}
		kof_ca_model_free(r);
	}
}

/* The text of a model with every engine fact, read back from its own report. */
static void case_text(void)
{
	struct kof_ca_model *m = every_row(), *r = kof_ca_model_new(NULL, NULL);
	struct kof_ca_load_res ld;
	struct kof_ca_report_req rq;
	size_t an, tn = 0;
	char *a = dump(m, &an), *t = NULL;
	FILE *f;

	printf("\nthe text from the records:\n");
	load_mem(a, an, r, &ld);
	f = open_memstream(&t, &tn);
	memset(&rq, 0, sizeof rq);
	rq.m = r;
	rq.load = &ld;
	rq.out = f;
	(void)kof_ca_report_text(&rq);
	fclose(f);
	ok(t && tn > 22 && !strcmp(t + tn - 22, "=== end: complete ===\n"), "a whole report replays to its last line");
	ok(t && strstr(t, "\nfile:0 /t/q\"\\\\x01\xff\xfe\xc3\xa9\\x0a\n"),
	   "a control byte in a value is written as \\xNN: a value cannot start a line of its own");
	ok(t && strstr(t, "not finished: limit") && strstr(t, "analysis moot"), "an object not finished, and a moot one");
	ok(t && strstr(t, "obf:2 ") && strstr(t, "malewo=0.3333"), "the obfuscation scores as the engine gave them");
	ok(t && strstr(t, "note:1 pid:1/sh: Proc.shell."), "a module's note");
	ok(t && strstr(t, "kof_result.anomalies") && strstr(t, "KOFA_RGF_* / KOFW_RGF_*"), "the fact -> row -> rule table");
	ok(t && strstr(t, "FINDING finding:0 E-2 [class 2] format anomaly (T1027)"), "the finding");
	free(a);
	free(t);
	kof_ca_model_free(m);
	kof_ca_model_free(r);
}

/* The Linux collect writes a stage begin and end per collector; a stop between two collectors runs no more of them. */
struct stages {
	char     seen[16][24];
	unsigned n;
	int      stop;
};

static void st_row(void *u, const struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id)
{
	(void)u;
	(void)m;
	(void)e;
	(void)id;
}

static void st_stage(void *u, const struct kof_ca_model *m, const char *stage, int end)
{
	struct stages *s = u;

	(void)m;
	if (s->n < 16)
		snprintf(s->seen[s->n++], sizeof s->seen[0], "%s%c", stage, end ? '1' : '0');
	if (end && !strcmp(stage, "users"))
		s->stop = 1;
}

static int st_stop(void *u)
{
	return ((struct stages *)u)->stop;
}

static void case_collect_stages(const char *dir)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_ca_plan plan;
	struct kof_ca_collect_req cq;
	struct kof_ca_collect_res cres;
	struct kof_ca_sink sink;
	struct stages st;
	char proc[600], sys[600];
	uint32_t i, stopped = 0;

	printf("\nstages of the collect, and a stop between two collectors:\n");
	memset(&st, 0, sizeof st);
	sink.user = &st;
	sink.row = st_row;
	sink.stage = st_stage;
	kof_ca_model_set_sink(m, &sink);
	kof_ca_model_set_stop(m, st_stop, &st);
	memset(&plan, 0, sizeof plan);
	plan.strategies = KOF_CA_S_INVENTORY | KOF_CA_S_USERS | KOF_CA_S_PACKAGES | KOF_CA_S_STARTUP | KOF_CA_S_FILES;
	snprintf(proc, sizeof proc, "%s/proc", dir);
	snprintf(sys, sizeof sys, "%s/sys", dir);
	memset(&cq, 0, sizeof cq);
	cq.plan = &plan;
	cq.roots.fs = dir;
	cq.roots.proc = proc;
	cq.roots.sys = sys;
	cq.m = m;
	cq.plat = kof_ca_platform_native();
	ok(kof_ca_collect(&cq, &cres) == 0, "collect runs");
	ok(st.n == 4 && !strcmp(st.seen[0], "host0") && !strcmp(st.seen[1], "host1") && !strcmp(st.seen[2], "users0") &&
		   !strcmp(st.seen[3], "users1"),
	   "a begin and an end per collector, in order, and none after the stop");
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_GAP); i++) {
		const struct kof_ca_gap *g = kof_ca_row(m, KOF_CA_E_GAP, i);

		stopped += g->reason == KOF_CA_GAP_STOPPED;
	}
	ok(stopped == 3 && !(cres.ran & (KOF_CA_S_PACKAGES | KOF_CA_S_STARTUP | KOF_CA_S_FILES)),
	   "packages, startup and files: not run, one gap row \"stopped\" each");
	kof_ca_model_free(m);
}

static int stop_now(void *u)
{
	return *(int *)u;
}

static void case_stop(void)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	const struct kof_ca_gap *g;
	int flag = 0;

	printf("\nstop:\n");
	kof_ca_model_set_stop(m, stop_now, &flag);
	ok(!kof_ca_stopped(m) && kof_ca_begin(m, "a") == 1, "not stopped: the stage begins");
	flag = 1;
	ok(kof_ca_stopped(m) && kof_ca_begin(m, "files") == 0, "stopped: no stage begins");
	g = kof_ca_row(m, KOF_CA_E_GAP, 0);
	ok(g && g->reason == KOF_CA_GAP_STOPPED && !strcmp(g->collector, "files") && !strcmp(kof_ca_gap_name(g->reason), "stopped"),
	   "a gap row \"stopped\" names it");
	kof_ca_model_free(m);
}

static void case_files(const char *dir)
{
	struct kof_ca_report_files rf, rf2;
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_ca_writer w, w2;
	struct kof_ca_report_head h;
	char cwd[1024], *t, *j;
	size_t tn = 0, jn = 0;

	printf("\nthe report files:\n");
	ok(getcwd(cwd, sizeof cwd) && chdir(dir) == 0, "into the scratch directory");
	ok(kof_ca_report_open("my host/1", 1795424707, &rf, &w) == 0 && !strcmp(rf.dir, "kofca-my_host_1-20261123T090507Z"),
	   "a new kofca-<host>-<UTC> directory, the host made safe (RED: before ca3 a run with no flag wrote no file)");
	ok(kof_ca_report_open("my host/1", 1795424707, &rf2, &w2) == -1 && errno == EEXIST, "an existing directory is refused");
	if (w.jsonl) {
		kof_ca_writer_attach(&w, m);
		memset(&h, 0, sizeof h);
		h.host = "my host/1";
		kof_ca_report_head(&w, m, &h);
		(void)kof_ca_file_of(m, "/x", "t");
		kof_ca_flush(m);
		/* Before the end, both files already hold the row. */
		t = slurp(rf.txt, &tn);
		j = slurp(rf.jsonl, &jn);
		ok(t && j && strstr(t, "file:0 /x\n") && strstr(j, "\"id\":\"file:0\""), "both files hold the row before the end");
		free(t);
		free(j);
		kof_ca_report_tail(&w, m);
		ok(kof_ca_report_close(&w) == 0, "closed");
		t = slurp(rf.txt, &tn);
		ok(t && tn > 22 && !strcmp(t + tn - 22, "=== end: complete ===\n"), "report.txt ends with its last line");
		free(t);
		unlink(rf.txt);
		unlink(rf.jsonl);
		rmdir(rf.dir);
	}
	ok(chdir(cwd) == 0, "back");
	kof_ca_model_free(m);
}

/* Stops once the walk has made rows beyond its root. */
static int files_seen(void *u)
{
	return kof_ca_count((const struct kof_ca_model *)u, KOF_CA_E_FILE) > 1;
}

static void case_skip(const char *dir)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kofa_ca_files_req fq;
	char root[512], rep[600], abs_rep[4096], other[600];
	uint32_t i, gap = 0;

	printf("\nthe report directory is not walked:\n");
	snprintf(root, sizeof root, "%s/root", dir);
	snprintf(rep, sizeof rep, "%s/kofca-x", root);
	snprintf(other, sizeof other, "%s/etc", root);
	ok(mkdir(root, 0700) == 0 && mkdir(rep, 0700) == 0 && mkdir(other, 0700) == 0, "a tree");
	ok(realpath(rep, abs_rep) != NULL, "its absolute path");
	memset(&fq, 0, sizeof fq);
	fq.base.m = m;
	fq.base.roots.fs = "/";
	{
		const char *paths[1];
		char abs_root[4096];

		ok(realpath(root, abs_root) != NULL, "the root's absolute path");
		paths[0] = abs_root;
		fq.paths = paths;
		fq.n_paths = 1;
		fq.skip = abs_rep;
		(void)kofa_ca_files(&fq);
		ok(kof_ca_file_find(m, abs_rep) == KOF_CA_NONE, "the report directory is not a row");
		snprintf(abs_root + strlen(abs_root), sizeof abs_root - strlen(abs_root), "/etc");
		ok(kof_ca_file_find(m, abs_root) != KOF_CA_NONE, "its sibling is");
	}
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_GAP); i++) {
		const struct kof_ca_gap *g = kof_ca_row(m, KOF_CA_E_GAP, i);

		gap += g->reason == KOF_CA_GAP_SELF && strstr(g->detail, "report directory") != NULL;
	}
	ok(gap == 1, "a gap row says it was left out");
	{
		/* A stop seen between two directories: the walk ends there and says how many it did not walk. */
		struct kof_ca_model *m2 = kof_ca_model_new(NULL, NULL);
		const char *paths[1];
		char abs_root[4096];
		uint32_t stopped = 0;

		kof_ca_model_set_stop(m2, files_seen, m2);
		ok(realpath(root, abs_root) != NULL, "the root again");
		paths[0] = abs_root;
		fq.base.m = m2;
		fq.paths = paths;
		fq.skip = NULL;
		(void)kofa_ca_files(&fq);
		for (i = 0; i < kof_ca_count(m2, KOF_CA_E_GAP); i++) {
			const struct kof_ca_gap *g = kof_ca_row(m2, KOF_CA_E_GAP, i);

			stopped += g->reason == KOF_CA_GAP_STOPPED && g->count == 2;
		}
		ok(stopped == 1 && kof_ca_count(m2, KOF_CA_E_FILE) == 3, "the root listed, its two directories not walked");
		kof_ca_model_free(m2);
	}
	rmdir(rep);
	rmdir(other);
	rmdir(root);
	kof_ca_model_free(m);
}

static void case_utc(void)
{
	static const struct { int64_t s; const char *full, *compact; } v[] = {
		{ 0, "1970-01-01T00:00:00Z", "19700101T000000Z" },
		{ -1, "1969-12-31T23:59:59Z", "19691231T235959Z" },
		{ 951782400, "2000-02-29T00:00:00Z", "20000229T000000Z" },
		{ 1795424707, "2026-11-23T09:05:07Z", "20261123T090507Z" },
		{ 4107542400, "2100-03-01T00:00:00Z", "21000301T000000Z" },
		{ 4107542399, "2100-02-28T23:59:59Z", "21000228T235959Z" },
	};
	char b[24];
	size_t i;
	int bad = 0;

	printf("\nUTC:\n");
	for (i = 0; i < sizeof v / sizeof v[0]; i++) {
		kof_ca_utc(v[i].s, 0, b, sizeof b);
		bad += strcmp(b, v[i].full) != 0;
		kof_ca_utc(v[i].s, 1, b, sizeof b);
		bad += strcmp(b, v[i].compact) != 0;
	}
	ok(bad == 0, "known dates, both spellings");
	ok(kof_ca_utc(0, 0, b, 20) == 0 && b[0] == 0, "a buffer one byte short: nothing");
}

int main(void)
{
	char dir[] = "build/kof_ca_writer_XXXXXX";

	if (!mkdtemp(dir))
		return 2;
	case_onthego();
	case_roundtrip();
	case_killed(dir);
	case_hostile();
	case_text();
	case_stop();
	case_collect_stages(dir);
	case_files(dir);
	case_skip(dir);
	case_utc();
	rmdir(dir);
	printf("\nca_writer: %d/%d checks passed\n", checks - fails, checks);
	return fails ? 1 : 0;
}
