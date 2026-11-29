/*
 * ca_model - the CA model (camodel.h), the shared readers (cautil.h), the decision table (ca_select.c), resolve's
 * command line reader and the report (ca_report.c).
 *
 *   model     rows, strings, the path index, the socket index, the budget refusals as gap rows with counts, a finding
 *             refused when its evidence names a row or a field that does not exist
 *   readers   lines with CR LF and no final newline, words with quotes, join / path2 at the cap, a file longer than the
 *             cap is cut and says so, a directory is listed sorted
 *   select    every row of the decision table, and the same probe twice gives the same plan
 *   cmdline   quoted, unquoted with spaces resolved the way the OS resolves them (shortest existing prefix), empty
 *   report    the same model gives the same JSON bytes twice; every line is one object; a string with controls and
 *             bytes that are not UTF-8 is escaped
 *
 * Why earlier tests could not have caught a fault here: none of this existed (class (a), never executed).
 */
#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ca.h"
#include "ca_anom.h"
#include "cautil.h"
#include "kofevt.h"

static int fails, checks;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		fails++;
		printf("  FAIL %s\n", what);
	}
}

static void case_model(void)
{
	struct kof_ca_budget b;
	struct kof_ca_model *m;
	uint32_t id, id2, i, f1, f2;
	struct kof_ca_socket *s;
	const struct kof_ca_gap *g;
	struct kof_ca_ev ev[2];
	struct kof_ca_finding_req fr;
	char buf[64];

	printf("\nmodel:\n");
	memset(&b, 0, sizeof b);
	b.max_rows = 5;
	m = kof_ca_model_new(&b, NULL);
	ok(m && m->budget.max_rows == 5 && m->budget.max_files == 2000000u, "a zero field of the budget takes its default");
	ok(m->params.rare_max == 1 && m->params.sib_share_pct == 80, "the parameters' defaults");
	f1 = kof_ca_file_of(m, "/a", "t");
	f2 = kof_ca_file_of(m, "/b", "t");
	ok(f1 == 0 && f2 == 1 && kof_ca_file_of(m, "/a", "t") == f1, "file_of finds the row it made");
	ok(kof_ca_file_find(m, "/c") == KOF_CA_NONE, "find does not add");
	ok(((const struct kof_ca_file *)kof_ca_row(m, KOF_CA_E_FILE, f1))->package == KOF_CA_NONE &&
	   ((const struct kof_ca_file *)kof_ca_row(m, KOF_CA_E_FILE, f1))->owner_sid[0] == 0,
	   "a fresh row: index fields NONE, strings empty");
	for (i = 0; i < 5; i++)
		(void)kof_ca_add(m, KOF_CA_E_USER, "users", NULL);
	ok(kof_ca_count(m, KOF_CA_E_USER) == 3, "the row bound refuses past max_rows");
	g = kof_ca_row(m, KOF_CA_E_GAP, 0);
	ok(g && g->reason == KOF_CA_GAP_BUDGET && g->count == 2 && !strcmp(g->collector, "users"),
	   "the refusals are ONE gap row with their count");
	ok(kof_ca_row(m, KOF_CA_E_USER, 3) == NULL && kof_ca_row(m, KOF_CA_E_COUNT, 0) == NULL, "out of range rows are NULL");
	kof_ca_model_free(m);

	m = kof_ca_model_new(NULL, NULL);
	for (i = 0; i < 2000; i++) {
		char p[32];

		snprintf(p, sizeof p, "/f%u", i);
		(void)kof_ca_file_of(m, p, "t");
	}
	ok(kof_ca_file_find(m, "/f1999") == 1999 && kof_ca_file_find(m, "/f0") == 0, "the path index across its growth");
	for (i = 0; i < 300; i++) {
		s = kof_ca_add(m, KOF_CA_E_SOCKET, "t", &id);
		s->inode = 1000 - i % 150;
	}
	ok(kof_ca_socket_by_inode(m, 1000) == 0 && kof_ca_socket_by_inode(m, 851) == 149, "the socket index: the first row of an inode");
	ok(kof_ca_socket_by_inode(m, 5) == KOF_CA_NONE && kof_ca_socket_by_inode(m, 0) == KOF_CA_NONE, "an absent inode, inode 0");
	s = kof_ca_add(m, KOF_CA_E_SOCKET, "t", &id);
	s->inode = 7;
	ok(kof_ca_socket_by_inode(m, 7) == id, "the index is rebuilt when the table grew");

	/* A finding is refused when its evidence cannot be shown. */
	memset(&fr, 0, sizeof fr);
	fr.rule = "X";
	fr.cls = 1;
	fr.entity = KOF_CA_E_FILE;
	fr.id = 0;
	ev[0].entity = KOF_CA_E_FILE;
	ev[0].id = 0;
	ev[0].field = "mode";
	ev[1].entity = KOF_CA_E_FILE;
	ev[1].id = 0;
	ev[1].field = "no_such_field";
	fr.ev = ev;
	fr.n_ev = 2;
	ok(kof_ca_finding_add(m, &fr) == KOF_CA_NONE, "a finding citing a field the entity lacks is refused");
	ev[1].field = "path";
	ev[1].id = 999999;
	ok(kof_ca_finding_add(m, &fr) == KOF_CA_NONE, "a finding citing a row that does not exist is refused");
	ev[1].id = 1;
	fr.cls = 5;
	ok(kof_ca_finding_add(m, &fr) == KOF_CA_NONE, "class 5 is refused");
	fr.cls = 2;
	id2 = kof_ca_finding_add(m, &fr);
	ok(id2 == 0 && kof_ca_finding_ev(m, kof_ca_row(m, KOF_CA_E_FINDING, id2))[1].id == 1, "a valid finding keeps its evidence");
	ok(kof_ca_field_text(m, KOF_CA_E_FILE, 0, kof_ca_field_find(KOF_CA_E_FILE, "package"), buf, sizeof buf) == 1 &&
	   !strcmp(buf, "-"), "a NONE reference reads '-'");
	ok(kof_ca_field_text(m, KOF_CA_E_FILE, 0, kof_ca_field_find(KOF_CA_E_FILE, "path"), buf, 3) == 2 && !strcmp(buf, "/f"),
	   "field text is cut at its cap");
	kof_ca_model_free(m);

	memset(&b, 0, sizeof b);
	b.max_arena = 10;
	m = kof_ca_model_new(&b, NULL);
	ok(kof_ca_str(m, "0123456789") == NULL && kof_ca_str(m, "abc") != NULL, "the arena bound refuses a string");
	{
		struct kof_ca_persist_in in;

		memset(&in, 0, sizeof in);
		in.mech = "mech";
		in.location = "a very long location that cannot fit";
		in.cfg_file = KOF_CA_NONE;
		id = kof_ca_persist_add(m, &in);
		ok(id != KOF_CA_NONE && ((const struct kof_ca_persist *)kof_ca_row(m, KOF_CA_E_PERSIST, id))->location[0] == 0,
		   "a persistence row stands with what fitted");
		ok(kof_ca_count(m, KOF_CA_E_GAP) >= 1, "and the refusal is a gap row");
	}
	kof_ca_model_free(m);
}

static void case_readers(void)
{
	const char *t = "a b\r\n\"q w\" e\n\nlast", *cur = t, *end = t + strlen(t), *s, *w;
	size_t n, wn;
	char out[8], j[16], dir[] = "build/kof_ca_model_XXXXXX", p[256];
	struct kof_ca_text tx;
	struct kof_ca_dir d;
	FILE *f;

	printf("\nreaders:\n");
	ok(kof_ca_next_line(&cur, end, &s, &n) && n == 3 && !memcmp(s, "a b", 3), "CR before LF is dropped");
	ok(kof_ca_next_line(&cur, end, &s, &n) && kof_ca_next_word(&s, s + n, &w, &wn) && wn == 5 && w[0] == '"',
	   "a quoted word keeps its quotes");
	ok(kof_ca_next_line(&cur, end, &s, &n) && n == 0, "an empty line");
	ok(kof_ca_next_line(&cur, end, &s, &n) && n == 4 && !kof_ca_next_line(&cur, end, &s, &n), "no final newline");
	ok(kof_ca_copy(out, sizeof out, "0123456789", 10) == 7 && !strcmp(out, "0123456"), "copy cut at cap - 1");
	ok(kof_ca_join(j, sizeof j, "/root/", "etc") == 9 && !strcmp(j, "/root/etc"), "join adds one separator");
	ok(kof_ca_join(j, sizeof j, "/", "/etc") == 4 && !strcmp(j, "/etc"), "a root of / leaves the path");
	ok(kof_ca_join(j, sizeof j, "/rootrootroot", "/etc") == 0 && j[0] == 0, "a join that does not fit answers 0");
	ok(kof_ca_path2(j, 6, "/a", "bc") == 5 && kof_ca_path2(j, 5, "/a", "bc") == 0, "path2 at its cap");
	ok(kof_ca_is_comment("  # x", 5) && kof_ca_is_comment("   ", 3) && !kof_ca_is_comment(" x", 2), "comments and blanks");
	ok(!strcmp(kof_ca_basename("C:\\a\\b.exe"), "b.exe") && !strcmp(kof_ca_basename("/x/y"), "y"), "basename, both separators");
	ok(mkdtemp(dir) != NULL, "scratch directory beside the build");
	snprintf(p, sizeof p, "%s/f", dir);
	f = fopen(p, "w");
	if (f) {
		fputs("0123456789", f);
		fclose(f);
	}
	ok(kof_ca_read_file(p, 4, &tx) == 0 && tx.n == 4 && tx.truncated && !strcmp(tx.p, "0123"), "a file past the cap is cut and says so");
	kof_ca_text_free(&tx);
	ok(kof_ca_read_file(p, 10, &tx) == 0 && tx.n == 10 && !tx.truncated, "exactly the cap is whole");
	kof_ca_text_free(&tx);
	ok(kof_ca_read_file("build/no/such/file", 10, &tx) == -1 && tx.err == ENOENT, "a missing file: ENOENT");
	snprintf(p, sizeof p, "%s/b", dir);
	(void)mkdir(p, 0700);
	snprintf(p, sizeof p, "%s/a", dir);
	(void)mkdir(p, 0700);
	ok(kof_ca_list_dir(dir, &d) == 0 && d.n == 3 && !strcmp(d.names[0], "a") && !strcmp(d.names[2], "f"), "a sorted listing");
	kof_ca_dir_free(&d);
	snprintf(p, sizeof p, "%s/a", dir);
	rmdir(p);
	snprintf(p, sizeof p, "%s/b", dir);
	rmdir(p);
	snprintf(p, sizeof p, "%s/f", dir);
	unlink(p);
	rmdir(dir);
}

static void case_select(void)
{
	struct kof_ca_probe pr;
	struct kof_ca_plan a, b;

	printf("\nselect:\n");
	memset(&pr, 0, sizeof pr);
	pr.platform = KOF_PLAT_LINUX;
	kof_ca_select(&pr, &a);
	ok(a.profiles == KOF_CA_P_LX_ENDPOINT && (a.strategies & KOF_CA_S_PID_PROBE) && a.n_why == 1 && !strcmp(a.why[0], "L1"),
	   "L1: Linux endpoint with the pid probe");
	pr.n_listen = 3;
	snprintf(pr.listen[0].service, sizeof pr.listen[0].service, "https");
	snprintf(pr.listen[1].service, sizeof pr.listen[1].service, "ssh");
	snprintf(pr.listen[2].service, sizeof pr.listen[2].service, "httpsx");
	kof_ca_select(&pr, &a);
	ok(a.profiles == (KOF_CA_P_LX_ENDPOINT | KOF_CA_P_SV_WEB | KOF_CA_P_SV_SSH), "S1 and S4 from the host's service names");
	ok(a.n_why == 3, "a name that only starts like one does not match");
	kof_ca_select(&pr, &b);
	ok(!memcmp(&a, &b, sizeof a), "the same probe gives the same plan");
	memset(&pr, 0, sizeof pr);
	pr.platform = KOF_PLAT_WINDOWS;
	pr.iis = 1;
	kof_ca_select(&pr, &a);
	ok(a.profiles == (KOF_CA_P_W_ENDPOINT | KOF_CA_P_SV_WEB) && !(a.strategies & KOF_CA_S_PID_PROBE), "W1 + S6");
	kof_ca_select(NULL, &a);
	ok(a.profiles == 0 && a.strategies == 0, "no probe, no plan");
	ok(!strcmp(kof_ca_profile_name(KOF_CA_P_SV_FILE), "SV_FILE") && !kof_ca_profile_name(1u << 20)[0], "profile names");
	ok(!strcmp(kof_ca_strategy_name(KOF_CA_S_STARTUP), "startup") && !kof_ca_strategy_name(1u << 20)[0], "strategy names");
}

static int exists_list(void *u, const char *p)
{
	(void)u;
	return !strcmp(p, "C:\\Program") || !strcmp(p, "C:\\Program Files\\A B\\run.exe") || !strcmp(p, "/bin/sh");
}

static void case_cmdline(void)
{
	char out[256];
	size_t args = 0;

	printf("\ncommand lines:\n");
	ok(kof_ca_cmd_program("\"C:\\a b\\c.exe\" -x", NULL, NULL, out, sizeof out, &args) == 12 &&
	   !strcmp(out, "C:\\a b\\c.exe") && args == 14, "a quoted program");
	ok(kof_ca_cmd_program("C:\\Program Files\\A B\\run.exe /s", exists_list, NULL, out, sizeof out, &args) &&
	   !strcmp(out, "C:\\Program"), "unquoted: the SHORTEST existing prefix, as the OS runs it (T1574.009)");
	ok(kof_ca_cmd_program("C:\\Program Files\\A B\\run.exe /s", NULL, NULL, out, sizeof out, &args) &&
	   !strcmp(out, "C:\\Program"), "unquoted with no existence answer: the first word");
	ok(kof_ca_cmd_program("  /bin/sh -c 'x'", exists_list, NULL, out, sizeof out, &args) && !strcmp(out, "/bin/sh") &&
	   args == 9, "leading blanks, the argument offset");
	ok(kof_ca_cmd_program("   ", NULL, NULL, out, sizeof out, &args) == 0 && !out[0], "an empty command");
	ok(kof_ca_cmd_program("\"unterminated", NULL, NULL, out, sizeof out, &args) && !strcmp(out, "unterminated"), "an unterminated quote");
}

/* ---- a small JSON reader: the report must round-trip (owner, 2026-11-23) ------------------------------------ */

struct jv {
	char key[64];
	char val[1024];      /* a string decoded (UTF-8), or the literal of a number / null */
	size_t vn;
	int  is_str;
};

static const char *jws(const char *p)
{
	while (*p == ' ')
		p++;
	return p;
}

static int hexd(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* A JSON string at p (after the quote); decoded into out (UTF-8). Returns the char after the closing quote. */
static const char *jstr_rd(const char *p, char *out, size_t cap, size_t *n)
{
	size_t k = 0;

	while (*p && *p != '"') {
		unsigned c = (unsigned char)*p++;

		if (c == '\\') {
			char e = *p++;

			if (e == 'u') {
				unsigned v = 0;
				int i;

				for (i = 0; i < 4; i++)
					v = v * 16u + (unsigned)hexd(*p++);
				if (v < 0x80) {
					if (k + 1 < cap) out[k++] = (char)v;
				} else if (k + 2 < cap) {
					out[k++] = (char)(0xc0 | (v >> 6));
					out[k++] = (char)(0x80 | (v & 0x3f));
				}
				continue;
			}
			c = (unsigned char)(e == 'n' ? '\n' : e == 't' ? '\t' : e);
		}
		if (k + 1 < cap)
			out[k++] = (char)c;
	}
	out[k] = 0;
	*n = k;
	return *p == '"' ? p + 1 : p;
}

/* Skip one value (an array of objects included): to the ',' or '}' that ends it at this level. */
static const char *jskip(const char *p)
{
	int depth = 0;
	char tmp[1024];
	size_t n;

	p = jws(p);
	while (*p) {
		if (*p == '"') {
			p = jstr_rd(p + 1, tmp, sizeof tmp, &n);
			continue;
		}
		if (!depth && (*p == ',' || *p == '}'))
			return p;
		if (*p == '[' || *p == '{')
			depth++;
		else if (*p == ']' || *p == '}')
			depth--;
		p++;
	}
	return p;
}

/* The top-level members of one line, in order. Returns how many; -1 when the line is not one object. */
static int jline(const char *p, struct jv *v, int cap)
{
	int n = 0;

	p = jws(p);
	if (*p++ != '{')
		return -1;
	for (;;) {
		size_t kn;

		p = jws(p);
		if (*p == '}')
			return n;
		if (*p++ != '"' || n >= cap)
			return -1;
		p = jstr_rd(p, v[n].key, sizeof v[n].key, &kn);
		p = jws(p);
		if (*p++ != ':')
			return -1;
		p = jws(p);
		v[n].is_str = *p == '"';
		if (v[n].is_str) {
			p = jstr_rd(p + 1, v[n].val, sizeof v[n].val, &v[n].vn);
		} else {
			const char *e = jskip(p);

			v[n].vn = (size_t)(e - p) < sizeof v[n].val ? (size_t)(e - p) : sizeof v[n].val - 1;
			memcpy(v[n].val, p, v[n].vn);
			v[n].val[v[n].vn] = 0;
			p = e;
		}
		n++;
		p = jws(p);
		if (*p == ',')
			p++;
		else if (*p != '}')
			return -1;
	}
}

static const struct jv *jget(const struct jv *v, int n, const char *key)
{
	int i;

	for (i = 0; i < n; i++)
		if (!strcmp(v[i].key, key))
			return &v[i];
	return NULL;
}

/* A field's text as the model holds it, from its JSON: a string (from its _hex twin when the bytes are not UTF-8). */
static void jfield(const struct jv *v, int n, const char *key, char *out, size_t cap)
{
	char hk[80];
	const struct jv *h, *x;

	out[0] = 0;
	snprintf(hk, sizeof hk, "%s_hex", key);
	h = jget(v, n, hk);
	if (h) {
		size_t i, k = 0;

		for (i = 0; h->val[i] && h->val[i + 1] && k + 1 < cap; i += 2)
			out[k++] = (char)(hexd(h->val[i]) * 16 + hexd(h->val[i + 1]));
		out[k] = 0;
		return;
	}
	x = jget(v, n, key);
	if (x)
		snprintf(out, cap, "%s", x->val);
}

static void case_roundtrip(void)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_ca_report_req rq;
	static const char *const paths[] = { "/tmp/plain", "/tmp/q\"uote\\back", "/tmp/ctl\x01\x1f\x7f",
					     "/tmp/bad\xff\xfe", "/tmp/caf\xc3\xa9", "/tmp/rtl\xe2\x80\xae" "fdp.exe",
					     "/tmp/tab\tnl\n" };
	char *a = NULL, *line, *save = NULL;
	size_t an = 0, i;
	FILE *f;
	uint32_t ids[8], matched = 0, lines = 0, objects = 0, fields_ok = 1;

	printf("\nthe JSON lines round-trip:\n");
	for (i = 0; i < sizeof paths / sizeof paths[0]; i++) {
		struct kof_ca_file *fr;

		ids[i] = kof_ca_file_of(m, paths[i], "t");
		fr = kof_ca_row_mut(m, KOF_CA_E_FILE, ids[i]);
		fr->flags = KOF_CA_FF_EXISTS;
		fr->size = 1000u + (uint32_t)i;
		fr->mtime_ns = -5;
		fr->magic[0] = 0x7f;
	}
	memset(&rq, 0, sizeof rq);
	rq.m = m;
	rq.plan = NULL;
	f = open_memstream(&a, &an);
	rq.out = f;
	(void)kof_ca_report_json(&rq);
	fclose(f);
	for (line = strtok_r(a, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		struct jv v[48];
		int n = jline(line, v, 48);
		const struct jv *t;

		lines++;
		if (n < 0) {
			printf("  not one object: %.160s\n", line);
			continue;
		}
		objects++;
		t = jget(v, n, "t");
		if (t && !strcmp(t->val, "file")) {
			char path[1024], idv[64];
			const struct jv *id = jget(v, n, "id"), *sz = jget(v, n, "size"), *mt = jget(v, n, "mtime_ns");
			uint32_t k;

			jfield(v, n, "path", path, sizeof path);
			for (k = 0; k < sizeof paths / sizeof paths[0]; k++) {
				snprintf(idv, sizeof idv, "file:%u", (unsigned)ids[k]);
				if (id && !strcmp(id->val, idv)) {
					if (!strcmp(path, paths[k]))
						matched++;
					else
						printf("  path of %s read back as [%s]\n", idv, path);
					if (!sz || strtoull(sz->val, NULL, 10) != 1000u + (unsigned long long)k || !mt || strcmp(mt->val, "-5"))
						fields_ok = 0;
				}
			}
		}
	}
	ok(objects == lines && lines > 0, "every line is one JSON object");
	ok(matched == sizeof paths / sizeof paths[0], "every path reads back byte for byte: quotes, backslash, controls, "
						      "UTF-8, bytes that are not UTF-8, bidi, tab and newline");
	ok(fields_ok != 0, "numbers read back (size, a negative time)");
	free(a);
	kof_ca_model_free(m);
}

static void case_report(void)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_ca_report_req rq;
	struct kof_ca_plan plan;
	struct kof_ca_probe pr;
	char *a = NULL, *b = NULL, *t = NULL;
	size_t an = 0, bn = 0, tn = 0, i;
	FILE *f;
	uint32_t id;
	struct kof_ca_persist_in in;
	struct kof_ca_anom_req ar;
	uint64_t lines;
	int ok_lines = 1;

	printf("\nreport:\n");
	memset(&pr, 0, sizeof pr);
	pr.platform = KOF_PLAT_LINUX;
	kof_ca_select(&pr, &plan);
	id = kof_ca_file_of(m, "/tmp/a\x01\"b\xff", "t");
	((struct kof_ca_file *)kof_ca_row_mut(m, KOF_CA_E_FILE, id))->flags |= KOF_CA_FF_EXISTS;
	memset(&in, 0, sizeof in);
	in.att = KOF_ATT_CRON;
	in.mech = "m";
	in.location = "/etc/crontab";
	in.cmdline = "x";
	in.cfg_file = KOF_CA_NONE;
	(void)kof_ca_persist_add(m, &in);
	kof_ca_gap(m, "c", "o", KOF_CA_GAP_EPERM, 3, "d");
	ar.m = m;
	kof_ca_anom_file(&ar);
	memset(&rq, 0, sizeof rq);
	rq.m = m;
	rq.plan = &plan;
	f = open_memstream(&a, &an);
	rq.out = f;
	lines = kof_ca_report_json(&rq);
	fclose(f);
	f = open_memstream(&b, &bn);
	rq.out = f;
	(void)kof_ca_report_json(&rq);
	fclose(f);
	ok(an == bn && !memcmp(a, b, an), "the same model gives the same JSON bytes");
	for (i = 0; i < an; i++)
		if (a[i] == '\n' && (i + 1 < an && a[i + 1] != '{'))
			ok_lines = 0;
	ok(ok_lines && a[0] == '{' && a[an - 1] == '\n', "one object per line");
	ok(strstr(a, "\\u0001\\\"b\\u00ff") != NULL, "controls, quotes and a non-UTF-8 byte are escaped");
	ok(strstr(a, "\"technique_id\":\"T1053.003\"") != NULL, "a persistence row carries its technique");
	ok(strstr(a, "\"t\":\"finding\"") != NULL && strstr(a, "\"evidence\":[{\"row\":\"file:0\",\"field\":\"path\"}]") != NULL,
	   "a finding carries its evidence pointers");
	ok(lines >= 5, "the line count");
	f = open_memstream(&t, &tn);
	rq.out = f;
	(void)kof_ca_report_text(&rq);
	fclose(f);
	ok(strstr(t, " F-3 [class ") != NULL && strstr(t, "file name hides characters") != NULL && strstr(t, "gap:0 eperm c o x3 d") &&
		   strstr(t, "sib_share_pct 80"),
	   "the text has the finding, the gap and the parameters used");
	free(a);
	free(b);
	free(t);
	kof_ca_model_free(m);
}

int main(void)
{
	case_model();
	case_readers();
	case_select();
	case_cmdline();
	case_report();
	case_roundtrip();
	printf("\nca_model: %d/%d checks passed\n", checks - fails, checks);
	return fails ? 1 : 0;
}
