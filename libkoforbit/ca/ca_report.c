/*
 * ca_report.c - P6: the report, written ON THE GO (owner, 2026-11-23: "report là write on the go chứ không phải chạy
 * xong mới có"). Every record - the header, a row as it is made or changed, a stage's begin and end, the trailer - goes
 * to ONE sink, which writes its JSON line to report.jsonl and its text to report.txt and flushes both. The JSON comes
 * from one function (jrecord) and the text from one function (trecord), each for every kind of record; nothing is
 * composed a second time and nothing waits for the end of the run. A killed run leaves both files readable up to the
 * last record and without the trailer, whose text is the last line of a whole report.
 *
 * The report computes no finding: it prints rows. A finding's evidence follows the rows' own index fields one level
 * (a startup entry's target file, that file's engine result).
 */
#ifndef _WIN32
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kofplatform.h>

#include "ca.h"
#include "cautil.h"
#include "kofevt.h"

/* A JSON string: quotes, backslash and controls escaped; a byte that is not valid UTF-8 as \u00XX. */
static void jstr(FILE *out, const char *s)
{
	const unsigned char *p = (const unsigned char *)s;

	fputc('"', out);
	while (*p) {
		size_t n = 0, i;

		if (*p == '"' || *p == '\\') {
			fputc('\\', out);
			fputc(*p++, out);
			continue;
		}
		if (*p < 0x20 || *p == 0x7f) {
			fprintf(out, "\\u%04x", *p++);
			continue;
		}
		if (*p < 0x80) {
			fputc(*p++, out);
			continue;
		}
		if ((*p & 0xe0) == 0xc0)
			n = 2;
		else if ((*p & 0xf0) == 0xe0)
			n = 3;
		else if ((*p & 0xf8) == 0xf0)
			n = 4;
		for (i = 1; n && i < n; i++)
			if ((p[i] & 0xc0) != 0x80)
				n = 0;
		if (!n) {
			fprintf(out, "\\u%04x", *p++);
			continue;
		}
		fwrite(p, 1, n, out);
		p += n;
	}
	fputc('"', out);
}

/* 1 when every byte of s is part of a well-formed UTF-8 sequence. */
static int utf8_ok(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;

	while (*p) {
		size_t n = 0, i;

		if (*p < 0x80) {
			p++;
			continue;
		}
		if ((*p & 0xe0) == 0xc0)
			n = 2;
		else if ((*p & 0xf0) == 0xe0)
			n = 3;
		else if ((*p & 0xf8) == 0xf0)
			n = 4;
		if (!n)
			return 0;
		for (i = 1; i < n; i++)
			if ((p[i] & 0xc0) != 0x80)
				return 0;
		p += n;
	}
	return 1;
}

static void jrow(FILE *out, const struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id)
{
	const struct kof_ca_field *f;
	char buf[128];

	fprintf(out, "{\"t\":\"%s\",\"id\":\"%s:%" PRIu32 "\"", kof_ca_entity_name(e), kof_ca_entity_name(e), id);
	for (f = kof_ca_fields(e); f && f->name; f++) {
		fprintf(out, ",\"%s\":", f->name);
		if (f->type == KOF_CA_F_STR) {
			const char *r = kof_ca_row(m, e, id);
			const char *sv = *(const char *const *)(r + f->off);

			jstr(out, sv);
			/*
			 * BYTES THAT ARE NOT UTF-8 (a path is bytes on Linux) cannot be a JSON string: the string above shows
			 * them as \u00XX, which reads back as other bytes. The exact bytes follow as <field>_hex, so a reader
			 * gets the path back byte for byte.
			 */
			if (!utf8_ok(sv)) {
				const unsigned char *q;

				fprintf(out, ",\"%s_hex\":\"", f->name);
				for (q = (const unsigned char *)sv; *q; q++)
					fprintf(out, "%02x", *q);
				fputc('"', out);
			}
		} else if (f->type == KOF_CA_F_REF) {
			kof_ca_field_text(m, e, id, f, buf, sizeof buf);
			if (!strcmp(buf, "-"))
				fputs("null", out);
			else
				jstr(out, buf);
		} else if (f->type == KOF_CA_F_HEX32 || f->type == KOF_CA_F_HEX64 || f->type == KOF_CA_F_BYTES16 ||
			   f->type == KOF_CA_F_ADDR16) {
			kof_ca_field_text(m, e, id, f, buf, sizeof buf);
			jstr(out, buf);
		} else {
			kof_ca_field_text(m, e, id, f, buf, sizeof buf);
			fputs(buf, out);
		}
	}
	if (e == KOF_CA_E_FINDING) {
		const struct kof_ca_finding *fd = kof_ca_row(m, e, id);
		const struct kof_ca_ev *ev = kof_ca_finding_ev(m, fd);
		uint32_t k;

		fprintf(out, ",\"technique_id\":");
		jstr(out, fd->technique[0] ? fd->technique : kof_attack_id(fd->att));
		fputs(",\"evidence\":[", out);
		for (k = 0; ev && k < fd->ev_n; k++)
			fprintf(out, "%s{\"row\":\"%s:%" PRIu32 "\",\"field\":\"%s\"}", k ? "," : "",
				kof_ca_entity_name((enum kof_ca_entity)ev[k].entity), ev[k].id, ev[k].field);
		fputc(']', out);
	}
	if (e == KOF_CA_E_PERSIST) {
		const struct kof_ca_persist *p = kof_ca_row(m, e, id);

		fprintf(out, ",\"technique_id\":");
		jstr(out, kof_attack_id(p->att));
		fprintf(out, ",\"technique\":");
		jstr(out, kof_attack_name(p->att));
	}
	fputs("}\n", out);
}

/* ---- the text of a row ------------------------------------------------------------------------------- */

/* The one line a row is known by: its own words for the rows people read most, every field that holds a value for
 * the rest (from the field table, so a new field is shown without a line here). */
static void row_line(const struct kof_ca_model *m, uint8_t e, uint32_t id, char *buf, size_t cap)
{
	const void *r = kof_ca_row(m, (enum kof_ca_entity)e, id);

	buf[0] = 0;
	if (!r)
		return;
	switch (e) {
	case KOF_CA_E_FILE:
		snprintf(buf, cap, "%s", ((const struct kof_ca_file *)r)->path);
		return;
	case KOF_CA_E_PROCESS: {
		const struct kof_ca_process *p = r;

		snprintf(buf, cap, "pid %u %s (%s)", p->pid, p->comm, p->exe);
		return;
	}
	case KOF_CA_E_REGION: {
		const struct kof_ca_region *g = r;

		snprintf(buf, cap, "0x%llx +%llu %s %s", (unsigned long long)g->base, (unsigned long long)g->size,
			 g->label, g->path);
		return;
	}
	case KOF_CA_E_PERSIST: {
		const struct kof_ca_persist *p = r;

		snprintf(buf, cap, "%s %s [%s] %s", kof_attack_name(p->att), p->location, p->name, p->cmdline);
		return;
	}
	case KOF_CA_E_ERESULT: {
		const struct kof_ca_eres *x = r;

		snprintf(buf, cap, "%s depth %u %s%s%s%s%s%s", x->object, x->depth, x->verdict[0] ? x->verdict : "(no verdict)",
			 x->anomaly_names[0] ? "  anomalies " : "", x->anomaly_names, x->broken ? "  not finished: " : "",
			 x->broken ? (x->broken_name[0] ? x->broken_name : "?") : "", x->moot ? "  analysis moot (it opened)" : "");
		return;
	}
	case KOF_CA_E_GAP: {
		const struct kof_ca_gap *g = r;

		snprintf(buf, cap, "%s %s %s x%llu %s", kof_ca_gap_name(g->reason), g->collector, g->object,
			 (unsigned long long)g->count, g->detail);
		return;
	}
	case KOF_CA_E_NOTE: {
		const struct kof_ca_note *t = r;

		snprintf(buf, cap, "%s: %s = %llu", t->object, t->what, (unsigned long long)t->value);
		return;
	}
	default: {
		const struct kof_ca_field *f;
		size_t n = 0;

		for (f = kof_ca_fields((enum kof_ca_entity)e); f && f->name && n + 1 < cap; f++) {
			char v[256];
			int w;

			kof_ca_field_text(m, (enum kof_ca_entity)e, id, f, v, sizeof v);
			if (!v[0] || !strcmp(v, "-") || !strcmp(v, "0") || !strcmp(v, "0x0"))
				continue;
			w = snprintf(buf + n, cap - n, "%s%s=%s", n ? " " : "", f->name, v);
			if (w < 0)
				break;
			n += (size_t)w < cap - n ? (size_t)w : cap - n - 1;
		}
		return;
	}
	}
}

/*
 * ONE LINE OF TEXT, built then written: every byte below 0x20 and 0x7f in it is written as \xNN, so a value (a path is
 * bytes) can never start a line of its own - a file named "x\n=== end: complete ===" must not forge the last line of
 * a report. A line longer than the buffer is cut and ends with "[cut]"; the record's JSON line holds it whole.
 */
struct tl {
	char   b[8192];
	size_t n;
	int    cut;
};

#if defined(__GNUC__)
static void tl_add(struct tl *t, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#endif
static void tl_add(struct tl *t, const char *fmt, ...)
{
	va_list ap;
	int w;

	if (t->n + 1 >= sizeof t->b) {
		t->cut = 1;
		return;
	}
	va_start(ap, fmt);
	w = vsnprintf(t->b + t->n, sizeof t->b - t->n, fmt, ap);
	va_end(ap);
	if (w < 0)
		return;
	if ((size_t)w >= sizeof t->b - t->n) {
		t->n = sizeof t->b - 1;
		t->cut = 1;
	} else {
		t->n += (size_t)w;
	}
}

static void tl_put(FILE *out, struct tl *t)
{
	size_t i;

	for (i = 0; i < t->n; i++) {
		unsigned char c = (unsigned char)t->b[i];

		if (c < 0x20 || c == 0x7f)
			fprintf(out, "\\x%02x", c);
		else
			fputc(c, out);
	}
	fputs(t->cut ? " [cut]\n" : "\n", out);
	t->n = 0;
	t->cut = 0;
	t->b[0] = 0;
}

static void ev_line(FILE *out, const struct kof_ca_model *m, const struct kof_ca_ev *ev)
{
	const struct kof_ca_field *f = kof_ca_field_find((enum kof_ca_entity)ev->entity, ev->field);
	char val[512], line[1024];
	struct tl t;

	t.n = 0;
	t.cut = 0;
	kof_ca_field_text(m, (enum kof_ca_entity)ev->entity, ev->id, f, val, sizeof val);
	row_line(m, ev->entity, ev->id, line, sizeof line);
	tl_add(&t, "      %s:%u.%s = %s    [%s]", kof_ca_entity_name((enum kof_ca_entity)ev->entity), ev->id, ev->field, val,
	       line);
	tl_put(out, &t);
	/* One step further along the row's own links: the file it names, and the engine's word on that file. */
	if (ev->entity == KOF_CA_E_PERSIST || ev->entity == KOF_CA_E_PROCESS) {
		uint32_t fid = ev->entity == KOF_CA_E_PERSIST
			? ((const struct kof_ca_persist *)kof_ca_row(m, KOF_CA_E_PERSIST, ev->id))->target_file
			: ((const struct kof_ca_process *)kof_ca_row(m, KOF_CA_E_PROCESS, ev->id))->exe_file;
		const struct kof_ca_file *fr = fid != KOF_CA_NONE ? kof_ca_row(m, KOF_CA_E_FILE, fid) : NULL;

		if (fr) {
			const struct kof_ca_eres *er = fr->eres != KOF_CA_NONE ? kof_ca_row(m, KOF_CA_E_ERESULT, fr->eres)
									   : NULL;
			/* A report read back may end before the row a link names (a killed run): the link is then "none". */
			const struct kof_ca_package *pk = fr->package != KOF_CA_NONE ? kof_ca_row(m, KOF_CA_E_PACKAGE, fr->package)
									      : NULL;

			tl_add(&t, "        -> file:%u %s%s (package %s)%s%s", fid, fr->path,
			       (fr->flags & KOF_CA_FF_EXISTS) ? "" : " [missing]", pk ? pk->name : "none", er ? " engine: " : "",
			       er ? (er->verdict[0] ? er->verdict : "no verdict") : "");
			tl_put(out, &t);
		}
	}
}

/*
 * WHERE EACH FACT GOES: every field the engine reports about an object, and the collectors' own flag words,
 * with the row that carries it and the rule that reads it. Part of the header's text, so a reader can see what the
 * model holds without the source; a fact no rule reads is still a row (evidence), never dropped.
 */
static const struct { const char *from, *row, *rule; } fact_rows[] = {
	{ "kof_result.verdict.name",        "eres.verdict",                           "E-1" },
	{ "kof_result.n_infected",          "eres.marks",                             "E-1" },
	{ "kof_result.anomalies, anomaly_fmt", "eres.anomalies, anomaly_names (kverdict_anomaly_name), every depth", "E-2" },
	{ "kof_result.broken",              "eres.broken, broken_name (kverdict_broken_name)", "row only" },
	{ "kof_result.entry_kind",          "eres.entry_kind",                        "row only" },
	{ "kof_result.analysis_moot",       "eres.moot",                              "row only" },
	{ "kof_result.obf[] (MaLeWo, Jen-Shannon, state, flags)", "obf rows; eres.obf_n, obf_status", "row only (no threshold of CA's)" },
	{ "object name (\"//\" per level)",   "eres.depth",                             "E-2 why" },
	{ "module note (kscan_on_debug)",   "note rows (fact id, text, value; the scan request, not the child)", "row only" },
	{ "KOFA_PF_* / KOFW_PF_*",          "process.plat_flags (whole word); EXE_GONE, EXE_MEMFD, ELEVATED, WOW64 also in process.flags", "P rules" },
	{ "KOFA_RGF_* / KOFW_RGF_*",        "region.plat_flags (whole word); R/W/X, WX, UNBACKED, DELETED, MEMFD, DIRTY, PE, DATA_EXEC, UNLINKED, THREAD also in region.flags", "M rules" },
	{ "walk refusals (KOFA/KOFW_PF_REFUSED)", "gap row eperm \"refused by the OS\"",   "gap" },
};

/* ---- one record, two spellings ------------------------------------------------------------------------ */

enum { REC_HEADER = 1, REC_ROW, REC_STAGE, REC_TRAILER };

struct rec {
	int                              kind;
	enum kof_ca_entity               e;      /* REC_ROW */
	uint32_t                         id;
	int                              again;  /* REC_ROW: the row was written before and changed */
	const char                      *stage;  /* REC_STAGE */
	int                              end;
	const struct kof_ca_report_head *head;   /* REC_HEADER */
	uint64_t                         before; /* REC_TRAILER: the records written before it */
};

/* "rows":{"host":1,...} - the count of every table. */
static void jcounts(FILE *out, const struct kof_ca_model *m)
{
	uint32_t e;

	fputs("\"rows\":{", out);
	for (e = 0; e < KOF_CA_E_COUNT; e++)
		fprintf(out, "%s\"%s\":%" PRIu32, e ? "," : "", kof_ca_entity_name((enum kof_ca_entity)e),
			kof_ca_count(m, (enum kof_ca_entity)e));
	fputc('}', out);
}

/* THE JSON of a record. */
static void jrecord(FILE *out, const struct kof_ca_model *m, const struct rec *r)
{
	const struct kof_ca_params *p = &m->params;

	switch (r->kind) {
	case REC_HEADER: {
		const struct kof_ca_report_head *h = r->head;
		char when[24];
		uint32_t i;

		kof_ca_utc(h->started, 0, when, sizeof when);
		fputs("{\"t\":\"header\",\"format\":\"" KOF_CA_REPORT_FORMAT "\",\"host\":", out);
		jstr(out, h->host ? h->host : "");
		fputs(",\"started\":", out);
		jstr(out, when);
		fputs(",\"tool\":", out);
		jstr(out, h->tool ? h->tool : "");
		fputs(",\"db\":", out);
		jstr(out, h->db ? h->db : "");
		if (h->plan) {
			fprintf(out, ",\"profiles\":\"0x%" PRIx32 "\",\"strategies\":\"0x%" PRIx32 "\",\"why\":[",
				h->plan->profiles, h->plan->strategies);
			for (i = 0; i < h->plan->n_why; i++) {
				if (i)
					fputc(',', out);
				jstr(out, h->plan->why[i]);
			}
			fputc(']', out);
		}
		fprintf(out, ",\"rare_max\":%u,\"ts_slack_s\":%u,\"future_slack_s\":%u,\"sib_min\":%u,\"sib_share_pct\":%u,"
			"\"ext_min\":%u,\"ext_exec_pct_max\":%u,\"edit_max\":%u}\n",
			p->rare_max, p->ts_slack_s, p->future_slack_s, p->sib_min, p->sib_share_pct, p->ext_min,
			p->ext_exec_pct_max, p->edit_max);
		return;
	}
	case REC_ROW:
		jrow(out, m, r->e, r->id);
		return;
	case REC_STAGE:
		fputs("{\"t\":\"stage\",\"stage\":", out);
		jstr(out, r->stage ? r->stage : "");
		fprintf(out, ",\"end\":%d", r->end ? 1 : 0);
		if (r->end) {
			fputc(',', out);
			jcounts(out, m);
		}
		fprintf(out, ",\"stopped\":%d}\n", kof_ca_stopped(m) ? 1 : 0);
		return;
	case REC_TRAILER:
		/* "records" is the count before this line: a reader that counted another number lost lines. */
		fprintf(out, "{\"t\":\"trailer\",\"complete\":true,\"records\":%" PRIu64 ",", r->before);
		jcounts(out, m);
		fprintf(out, ",\"ledger_rows\":%" PRIu64 ",\"ledger_arena\":%" PRIu64 ",\"ledger_files\":%" PRIu64
			",\"ledger_magic\":%" PRIu64 ",\"gap_lost\":%" PRIu64 ",\"sock_owner_incomplete\":%u}\n",
			m->ledger.rows, m->ledger.arena, m->ledger.files, m->ledger.magic, m->gap_lost,
			m->sock_owner_incomplete);
		return;
	default:
		return;
	}
}

/* The rows of each table that hold something, as "name=count". */
static void tcounts(struct tl *t, const struct kof_ca_model *m)
{
	uint32_t e;

	for (e = 0; e < KOF_CA_E_COUNT; e++)
		if (kof_ca_count(m, (enum kof_ca_entity)e))
			tl_add(t, " %s=%u", kof_ca_entity_name((enum kof_ca_entity)e), kof_ca_count(m, (enum kof_ca_entity)e));
}

static int cmp_rule(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* The last line of a whole report.txt: a report that does not end with it was cut short. */
#define CA_TEXT_END "=== end: complete ==="

/* THE TEXT of a record: one function for every kind, the one the sink calls and the one a report is replayed with. */
static void trecord(FILE *out, const struct kof_ca_model *m, const struct rec *r)
{
	char line[1024];
	uint32_t i;
	struct tl t;

	t.n = 0;
	t.cut = 0;
	t.b[0] = 0;
	switch (r->kind) {
	case REC_HEADER: {
		const struct kof_ca_report_head *h = r->head;
		const struct kof_ca_params *p = &m->params;
		char when[24];

		kof_ca_utc(h->started, 0, when, sizeof when);
		tl_add(&t, "=== compromise assessment: host %s, started %s, %s, database %s ===", h->host ? h->host : "", when,
		       h->tool ? h->tool : "", h->db ? h->db : "");
		tl_put(out, &t);
		tl_add(&t, "Written as the run goes, one record at a time. The report is whole only when its last line is \""
		       CA_TEXT_END "\"; without it the run was cut short, and what is not below was not looked at.");
		tl_put(out, &t);
		if (h->plan) {
			uint32_t b;

			tl_add(&t, "profiles ");
			for (b = 1; b; b <<= 1)
				if (h->plan->profiles & b)
					tl_add(&t, " %s", kof_ca_profile_name(b));
			tl_add(&t, "   (decision rows:");
			for (i = 0; i < h->plan->n_why; i++)
				tl_add(&t, " %s", h->plan->why[i]);
			tl_add(&t, ")");
			tl_put(out, &t);
		}
		tl_add(&t, "parameters (TODO(owner): defaults, not measured): rare_max %u ts_slack_s %u future_slack_s %u "
		       "sib_min %u sib_share_pct %u ext_min %u ext_exec_pct_max %u edit_max %u",
		       p->rare_max, p->ts_slack_s, p->future_slack_s, p->sib_min, p->sib_share_pct, p->ext_min,
		       p->ext_exec_pct_max, p->edit_max);
		tl_put(out, &t);
		tl_add(&t, "where each engine and collector fact goes (fact -> row -> rule):");
		tl_put(out, &t);
		for (i = 0; i < sizeof fact_rows / sizeof fact_rows[0]; i++) {
			tl_add(&t, "  %-40s -> %s -> %s", fact_rows[i].from, fact_rows[i].row, fact_rows[i].rule);
			tl_put(out, &t);
		}
		return;
	}
	case REC_ROW:
		if (r->e == KOF_CA_E_FINDING) {
			const struct kof_ca_finding *f = kof_ca_row(m, KOF_CA_E_FINDING, r->id);
			const struct kof_ca_ev *ev = f ? kof_ca_finding_ev(m, f) : NULL;

			if (!f)
				return;
			row_line(m, f->entity, f->id, line, sizeof line);
			tl_add(&t, "FINDING finding:%u %s [class %u] %s (%s)%s", r->id, f->rule, f->cls, f->title,
			       f->technique[0] ? f->technique : kof_attack_id(f->att), r->again ? "  (again: joint counted)" : "");
			tl_put(out, &t);
			tl_add(&t, "    about %s:%u %s", kof_ca_entity_name((enum kof_ca_entity)f->entity), f->id, line);
			tl_put(out, &t);
			tl_add(&t, "    why: %s", f->why);
			if (f->prevalence)
				tl_add(&t, " (prevalence on this host: %u)", f->prevalence);
			if (f->joint)
				tl_add(&t, "; joint %u", f->joint);
			tl_put(out, &t);
			for (i = 0; ev && i < f->ev_n; i++)
				ev_line(out, m, &ev[i]);
			return;
		}
		row_line(m, (uint8_t)r->e, r->id, line, sizeof line);
		tl_add(&t, "%s:%u%s %s", kof_ca_entity_name(r->e), r->id, r->again ? " (again)" : "", line);
		tl_put(out, &t);
		return;
	case REC_STAGE:
		tl_add(&t, "--- %s %s", r->stage ? r->stage : "", r->end ? "done; rows" : "begins");
		if (r->end)
			tcounts(&t, m);
		if (kof_ca_stopped(m))
			tl_add(&t, "  (the run was asked to stop)");
		tl_put(out, &t);
		return;
	case REC_TRAILER: {
		uint32_t n = kof_ca_count(m, KOF_CA_E_FINDING), j;
		const char **v = malloc((size_t)(n ? n : 1) * sizeof *v);

		tl_add(&t, "--- summary");
		tl_put(out, &t);
		tl_add(&t, "rows");
		tcounts(&t, m);
		tl_put(out, &t);
		tl_add(&t, "findings %u", n);
		/* By rule, counted from the finding rows written above (sorted names, n log n). */
		if (v) {
			for (i = 0; i < n; i++)
				v[i] = ((const struct kof_ca_finding *)kof_ca_row(m, KOF_CA_E_FINDING, i))->rule;
			qsort(v, n, sizeof *v, cmp_rule);
			for (i = 0; i < n; i = j) {
				for (j = i; j < n && !strcmp(v[j], v[i]); j++)
					;
				tl_add(&t, "%s %s x%u", i ? "," : ":", v[i], j - i);
			}
			free(v);
		}
		tl_put(out, &t);
		tl_add(&t, "gaps %u row(s)", kof_ca_count(m, KOF_CA_E_GAP));
		if (m->gap_lost)
			tl_add(&t, "; %llu refusal(s) not recorded: the gap table itself was full", (unsigned long long)m->gap_lost);
		tl_put(out, &t);
		tl_add(&t, CA_TEXT_END);
		tl_put(out, &t);
		return;
	}
	default:
		return;
	}
}

/* ---- the sink ------------------------------------------------------------------------------------------ */

/* Every record to both files, then a flush: a record is on disk when the next one is made. */
static void w_emit(struct kof_ca_writer *w, const struct kof_ca_model *m, const struct rec *r)
{
	if (w->jsonl) {
		jrecord(w->jsonl, m, r);
		if (fflush(w->jsonl) != 0 || ferror(w->jsonl))
			w->err = 1;
	}
	if (w->txt) {
		trecord(w->txt, m, r);
		if (fflush(w->txt) != 0 || ferror(w->txt))
			w->err = 1;
	}
	/* Progress: the stage lines and the summary, the same text. */
	if (w->progress && (r->kind == REC_STAGE || r->kind == REC_TRAILER)) {
		trecord(w->progress, m, r);
		fflush(w->progress);
	}
	w->records++;
}

static void w_row(void *user, const struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id)
{
	struct kof_ca_writer *w = user;
	struct rec r;

	memset(&r, 0, sizeof r);
	r.kind = REC_ROW;
	r.e = e;
	r.id = id;
	/* The model writes a table's rows in id order; a lower id than the next one is a row that changed. */
	r.again = id < w->seen[e];
	if (!r.again)
		w->seen[e] = id + 1;
	w_emit(w, m, &r);
}

static void w_stage(void *user, const struct kof_ca_model *m, const char *stage, int end)
{
	struct rec r;

	memset(&r, 0, sizeof r);
	r.kind = REC_STAGE;
	r.stage = stage;
	r.end = end;
	w_emit(user, m, &r);
}

void kof_ca_writer_attach(struct kof_ca_writer *w, struct kof_ca_model *m)
{
	struct kof_ca_sink s;

	s.user = w;
	s.row = w_row;
	s.stage = w_stage;
	kof_ca_model_set_sink(m, &s);
}

void kof_ca_report_head(struct kof_ca_writer *w, const struct kof_ca_model *m, const struct kof_ca_report_head *h)
{
	struct rec r;

	memset(&r, 0, sizeof r);
	r.kind = REC_HEADER;
	r.head = h;
	w_emit(w, m, &r);
}

void kof_ca_report_tail(struct kof_ca_writer *w, const struct kof_ca_model *m)
{
	struct rec r;

	memset(&r, 0, sizeof r);
	r.kind = REC_TRAILER;
	r.before = w->records;
	w_emit(w, m, &r);
}

/* A whole model through the same two functions (a test's reference, a report read back): header, every row, and the
 * trailer when the run it came from ended. */
static uint64_t replay(const struct kof_ca_report_req *rq, FILE *json, FILE *txt)
{
	struct kof_ca_writer w;
	struct kof_ca_report_head h;
	uint32_t e, i;

	memset(&w, 0, sizeof w);
	w.jsonl = json;
	w.txt = txt;
	memset(&h, 0, sizeof h);
	h.plan = rq->plan;
	if (rq->load) {
		h.host = rq->load->host;
		h.tool = rq->load->tool;
		h.db = rq->load->db;
		h.plan = rq->plan ? rq->plan : rq->load->have_plan ? &rq->load->plan : NULL;
	}
	kof_ca_report_head(&w, rq->m, &h);
	for (e = 0; e < KOF_CA_E_COUNT; e++)
		for (i = 0; i < kof_ca_count(rq->m, (enum kof_ca_entity)e); i++)
			w_row(&w, rq->m, (enum kof_ca_entity)e, i);
	if (!rq->load || rq->load->complete)
		kof_ca_report_tail(&w, rq->m);
	return w.records;
}

uint64_t kof_ca_report_json(const struct kof_ca_report_req *rq)
{
	return replay(rq, rq->out, NULL);
}

uint64_t kof_ca_report_text(const struct kof_ca_report_req *rq)
{
	return replay(rq, NULL, rq->out);
}

/* ---- the files ---------------------------------------------------------------------------------------- */

int kof_ca_report_open(const char *host, int64_t started, struct kof_ca_report_files *out, struct kof_ca_writer *w)
{
	char h[64], stamp[24];
	size_t i;

	memset(out, 0, sizeof *out);
	memset(w, 0, sizeof *w);
	kof_ca_copy(h, sizeof h, host ? host : "", host ? strlen(host) : 0);
	for (i = 0; h[i]; i++)
		if (!((h[i] >= 'a' && h[i] <= 'z') || (h[i] >= 'A' && h[i] <= 'Z') || (h[i] >= '0' && h[i] <= '9') ||
		      h[i] == '-' || h[i] == '.' || h[i] == '_'))
			h[i] = '_';
	kof_ca_utc(started, 1, stamp, sizeof stamp);
	snprintf(out->dir, sizeof out->dir, "kofca-%s-%s", h[0] ? h : "host", stamp);
	snprintf(out->jsonl, sizeof out->jsonl, "%s%c%s", out->dir, KOF_PATH_SEP, "report.jsonl");
	snprintf(out->txt, sizeof out->txt, "%s%c%s", out->dir, KOF_PATH_SEP, "report.txt");
	if (kof_mkdir(out->dir, 0700) != 0)
		return -1;
	/* Created, never opened through a link someone placed: the directory is new and owned by this user. */
	w->jsonl = kof_fopen_new(out->jsonl);
	w->txt = w->jsonl ? kof_fopen_new(out->txt) : NULL;
	if (!w->jsonl || !w->txt) {
		int e = errno;

		if (w->jsonl)
			fclose(w->jsonl);
		w->jsonl = NULL;
		errno = e;
		return -1;
	}
	return 0;
}

int kof_ca_report_close(struct kof_ca_writer *w)
{
	if (w->jsonl && fclose(w->jsonl) != 0)
		w->err = 1;
	if (w->txt && fclose(w->txt) != 0)
		w->err = 1;
	w->jsonl = w->txt = NULL;
	return w->err ? -1 : 0;
}
