/*
 * kofinspect_emu.c - the forced run's behaviour profile (kof_result.emu_profile) as lines a person reads, for both front ends:
 * kofviewer keeps them for its Dashboard (kv_emu.c), kofexaminer prints them (--emu). One spelling of the report; how a
 * line is shown (a panel row, a printed line) is the caller's. Only printable text is handed out.
 */
#define _GNU_SOURCE
#include "kofinspect.h"
#include <celllysis/nucleo.h>
#include <phenotype/emu.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define REP_WIDTH 176u
#define REP_RAW   512u                  /* the formatted line with its field marks, before they are taken out */

/* A FIELD is marked in a format as MARK(kind) ... END: the marks are taken out of the text and become spans
 * (struct kof_inspect_span). A mark is "\x01" and a letter, so neither may come from the guest: every guest text is
 * cleaned (clean()) before it is formatted. A mark passed as a %s argument is the same mark. */
#define MK(c)      "\x01" c
#define END        "\x02"
#define F_SEQ      MK("A")
#define F_ADDR     MK("B")
#define F_AIMG     MK("C")
#define F_AALLOC   MK("D")
#define F_ASTACK   MK("E")
#define F_PROT     MK("F")
#define F_PROTX    MK("G")
#define F_PROTWX   MK("H")
#define F_FLAG     MK("I")
#define F_NAME     MK("J")
#define F_CAP      MK("K")
#define F_STR      MK("L")
#define F_BAD      MK("M")
#define F_MINOR    MK("N")
_Static_assert(KOF_INSPECT_F_SEQ == 1 && KOF_INSPECT_F_MINOR == 14, "a mark's letter is 'A' + field - 1");

struct rep {
	kof_inspect_line_fn line;
	void *u;
	int stop;                       /* the caller took no more */
};

static void report_line(struct rep *r, enum kof_inspect_emu_role role, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
static void report_line(struct rep *r, enum kof_inspect_emu_role role, const char *fmt, ...)
{
	char raw[REP_RAW], s[REP_WIDTH];
	struct kof_inspect_span sp[KOF_INSPECT_SPANS];
	struct kof_inspect_line ln;
	const char *c;
	va_list ap;
	size_t o = 0;
	unsigned ns = 0;
	int n, open = 0, cut;

	if (r->stop)
		return;
	va_start(ap, fmt);
	n = vsnprintf(raw, sizeof raw, fmt, ap);
	va_end(ap);
	cut = n < 0 || (unsigned)n >= sizeof raw;
	for (c = raw; *c; c++) {
		const unsigned char u = (unsigned char)*c;

		if (u == 1u || u == 2u) {
			if (open) {
				sp[ns].len = (uint16_t)(o - sp[ns].off);
				ns += sp[ns].len != 0;
				open = 0;
			}
			if (u == 1u && c[1]) {
				const unsigned f = (unsigned)((unsigned char)*++c - 'A') + 1u;

				if (f >= KOF_INSPECT_F_SEQ && f <= KOF_INSPECT_F_MINOR && ns < KOF_INSPECT_SPANS) {
					sp[ns].off = (uint16_t)o;
					sp[ns].field = (uint8_t)f;
					open = 1;
				}
			}
			continue;
		}
		if (o == REP_WIDTH - 1u) {
			cut = 1;
			break;
		}
		s[o++] = u < 32u || u > 126u ? '?' : (char)u;
	}
	if (open) {
		sp[ns].len = (uint16_t)(o - sp[ns].off);
		ns += sp[ns].len != 0;
	}
	s[o] = 0;
	ln.text = s;
	ln.cut = cut;
	ln.role = role;
	ln.span = sp;
	ln.n_span = ns;
	if (!r->line(r->u, &ln))
		r->stop = 1;
}

/* Guest text as it may be formatted: printable, so it can hold no field mark. */
static const char *clean(const char *t, char out[KOF_EMU_PROF_TEXT])
{
	size_t i;

	for (i = 0; i + 1u < KOF_EMU_PROF_TEXT && t[i]; i++)
		out[i] = (unsigned char)t[i] < 32u || (unsigned char)t[i] > 126u ? '?' : t[i];
	out[i] = 0;
	return out;
}

/* The mark of an address the engine placed (an EXEC's region kind, a mapping, the stack), or the plain one. */
static const char *addr_mark(uint32_t xflags)
{
	return xflags & KOF_EMU_X_STACK ? F_ASTACK : xflags & KOF_EMU_X_DYNAMIC ? F_AALLOC : xflags & KOF_EMU_X_IMAGE ? F_AIMG : F_ADDR;
}

static const char *prot_mark(uint32_t prot)
{
	return !(prot & KGENOME_EMU_X) ? F_PROT : prot & KGENOME_EMU_W ? F_PROTWX : F_PROTX;
}

static const char *model_name(uint32_t m)
{
	switch (m) {
	case KOF_EMU_MODELLED: return "modelled";
	case KOF_EMU_PARTIAL: return "partial";
	case KOF_EMU_STUB: return "stub";
	case KOF_EMU_UNMODELLED: return "unmodelled";
	default: return "unknown";
	}
}

static const char *prot_name(uint32_t prot, char out[4])
{
	out[0] = prot & KGENOME_EMU_R ? 'R' : '-';
	out[1] = prot & KGENOME_EMU_W ? 'W' : '-';
	out[2] = prot & KGENOME_EMU_X ? 'X' : '-';
	out[3] = 0;
	return out;
}

static const char *kind_name(uint32_t k)
{
	static const char *const n[KOF_EMU_OBS_KINDS] = { "?", "call", "memory", "exec", "image", "io", "segment", "exception", "end" };

	return k < KOF_EMU_OBS_KINDS ? n[k] : "?";
}

/* The outcomes a call group was told, only those that happened: "ok", "ok 3 fail 1". */
static void outcomes(const struct kof_emu_obs_group *g, char *out, size_t cap)
{
	const uint32_t v[4] = { g->n_success, g->n_failed, g->n_unknown, g->n_noret };
	static const char *const w[4] = { "ok", "fail", "unknown", "no-return" };
	size_t used = 0;
	unsigned i, kinds = 0;

	out[0] = 0;
	for (i = 0; i < 4; i++)
		kinds += v[i] != 0;
	for (i = 0; i < 4; i++) {
		int n;

		if (!v[i])
			continue;
		n = kinds == 1 && g->count == v[i] ? snprintf(out + used, cap - used, "%s%s", used ? " " : "", w[i]) :
			snprintf(out + used, cap - used, "%s%s %u", used ? " " : "", w[i], v[i]);
		if (n < 0 || (size_t)n >= cap - used)
			return;
		used += (size_t)n;
	}
}

/* The row's head in columns: "#seq" (7), "xN" (6), the pc (16, none for an act of the environment). Padded outside the
 * field marks, so the width is what is shown. */
static void tag_of(const struct kof_emu_obs_group *g, const char *pcmark, char *tag, size_t cap)
{
	char seq[24], cnt[16] = "", pc[24] = "";
	int a, b, c;

	a = snprintf(seq, sizeof seq, "#%llu", (unsigned long long)g->first_seq);
	if (g->count > 1 || g->saturated)
		snprintf(cnt, sizeof cnt, "x%u%s", g->count, g->saturated ? "+" : "");
	b = (int)strlen(cnt);
	c = g->pc ? snprintf(pc, sizeof pc, "%#llx", (unsigned long long)g->pc) : 0;
	snprintf(tag, cap, F_SEQ "%s" END "%*s%s%*s%s%s" END "%*s", seq, a < 7 ? 7 - a : 1, "", cnt, b < 6 ? 6 - b : 1, "",
		pcmark, pc, c < 14 ? 16 - c : 2, "");
}

/* Words joined by one space: the flags of a row. */
static void join(char *out, size_t cap, const char *const *w, unsigned n)
{
	size_t used = 0;
	unsigned i;

	out[0] = 0;
	for (i = 0; i < n; i++) {
		int k;

		if (!w[i])
			continue;
		k = snprintf(out + used, cap - used, "%s%s", used ? " " : "", w[i]);
		if (k < 0 || (size_t)k >= cap - used)
			return;
		used += (size_t)k;
	}
}

static void group_row(struct rep *r, const struct kof_emu_obs_group *g, const uint8_t *caps)
{
	char tag[96], pr[4], tx[KOF_EMU_PROF_TEXT];
	const char *stop = g->stopped ? kgenome_emu_stop_name((enum kgenome_emu_stop)g->stop) : NULL;

	tag_of(g, g->kind == KOF_EMU_OBS_EXEC ? addr_mark(g->flags) : F_ADDR, tag, sizeof tag);
	switch (g->kind) {
	case KOF_EMU_OBS_CALL: {
		char out[64], ret[48] = "";

		outcomes(g, out, sizeof out);
		if (g->n_success + g->n_failed + g->n_unknown) {
			if (g->count > 1 && g->ret_last != g->ret_first)
				snprintf(ret, sizeof ret, "  -> %#llx..%#llx", (unsigned long long)g->ret_first, (unsigned long long)g->ret_last);
			else
				snprintf(ret, sizeof ret, "  -> %#llx", (unsigned long long)g->ret_first);
		}
		report_line(r, KOF_INSPECT_EMU_CALL, "%s" F_NAME "%s%s%s" END " [%u] %s%s" END "  %s%s" END "%s%s" F_CAP "%s" END "%s%s%s" END, tag,
			g->module ? g->module : "", g->module ? "!" : "", g->name ? g->name : "call", g->id,
			g->model == KOF_EMU_STUB || g->model == KOF_EMU_UNMODELLED ? F_BAD : "", model_name(g->model),
			g->n_failed || g->n_noret ? F_BAD : "", out, ret,
			g->cap ? "  " : "", g->cap ? kgenome_nucleo_cap_name(g->cap) : "",
			g->cap && caps[g->cap >> 3] & (1u << (g->cap & 7u)) ? " (also in static lineage)" : "",
			stop ? "  " F_BAD "run stopped: " : "", stop ? stop : "");
		if (g->n_arg) {
			char args[122] = "";
			size_t i, used = 0;

			for (i = 0; i < g->n_arg && i < sizeof g->arg / sizeof g->arg[0]; i++) {
				int k = snprintf(args + used, sizeof args - used, " %#llx", (unsigned long long)g->arg[i]);

				if (k < 0 || (size_t)k >= sizeof args - used)
					break;
				used += (size_t)k;
			}
			/* Without the interface's count these are the argument registers as they were, not arguments. */
			report_line(r, KOF_INSPECT_EMU_DETAIL, "  %s%s", g->arg_count_known ? (g->count > 1 ? "first args" : "args") :
				"registers", args);
		}
		if (g->text[0])
			report_line(r, KOF_INSPECT_EMU_STRING, "  " F_MINOR "string arg%u" END " " F_STR "\"%s%s\"" END "%s%s" END, g->code,
				clean(g->text, tx), g->text_cut ? "..." : "", g->flags & KOF_EMU_C_WIDE ? " utf-16" : "",
				g->flags & KOF_EMU_C_WRITTEN ? "  " F_FLAG "written by the run" : "");
		return;
	}
	case KOF_EMU_OBS_EXEC: {
		char from[40] = "", fl[48];

		if (g->src)
			snprintf(from, sizeof from, "  from " F_ADDR "%#llx" END, (unsigned long long)g->src);
		{
			const char *const w[3] = { g->flags & KOF_EMU_X_IMAGE_HEAD ? "image-header" : NULL,
						   g->flags & KOF_EMU_X_WRITTEN ? "written" : NULL,
						   g->flags & KOF_EMU_X_SELF_MODIFIED ? "self-modified" : NULL };
			join(fl, sizeof fl, w, 3);
		}
		report_line(r, KOF_INSPECT_EMU_EXEC, "%s%s %s %s%#llx" END " +%llu  %s%s" END "%s" F_FLAG "%s" END "%s%s%s" END, tag,
			g->subkind == KOF_EMU_OBS_EXEC_LAYER ? "layer" : g->subkind == KOF_EMU_OBS_EXEC_HANDOFF ?
			"handoff" : g->subkind == KOF_EMU_OBS_EXEC_REWRITTEN ? "re-entry" : "entry",
			g->flags & KOF_EMU_X_STACK ? "stack" : g->flags & KOF_EMU_X_DYNAMIC ? "allocation" :
			g->flags & KOF_EMU_X_IMAGE ? "image" : "other", addr_mark(g->flags), (unsigned long long)g->va,
			(unsigned long long)g->span, g->prot ? prot_mark(g->prot) : "", g->prot ? prot_name(g->prot, pr) : "",
			fl[0] ? "  " : "", fl, from,
			stop ? "  " F_BAD "run stopped: " : "", stop ? stop : "");
		return;
	}
	case KOF_EMU_OBS_MEMORY: {
		/* Where the engine said what the range is: a mapping it made, the run's stack. */
		const char *am = g->subkind == KOF_EMU_OBS_MEM_ALLOC ? F_AALLOC : g->flags & KOF_EMU_M_STACK ? F_ASTACK : F_ADDR;
		const int pshow = g->prot && g->subkind != KOF_EMU_OBS_MEM_WRITE;

		char fl[64], mn[48];
		const char *const w[3] = { g->flags & KOF_EMU_M_EXEC_NOW ? "now-executable" : NULL,
					   g->flags & KOF_EMU_M_WRITTEN_BEFORE ? "over-written-pages" : NULL,
					   g->flags & KOF_EMU_M_IMAGE_HEAD ? "image-header" : NULL };
		const char *const m[3] = { g->flags & KOF_EMU_M_FILE ? "file-view" : NULL,
					   g->flags & KOF_EMU_M_HOST ? "by-environment" : NULL, g->in_call ? "inside a call" : NULL };

		join(fl, sizeof fl, w, 3);
		join(mn, sizeof mn, m, 3);
		report_line(r, KOF_INSPECT_EMU_MEMORY, "%s%s %s%#llx" END " +%llu%s%s%s" END "%s" F_FLAG "%s" END "%s" F_MINOR "%s" END, tag,
			g->subkind == KOF_EMU_OBS_MEM_WRITE ? "write" : g->subkind == KOF_EMU_OBS_MEM_ALLOC ?
			"allocate" : g->subkind == KOF_EMU_OBS_MEM_PROTECT ? "protect" :
			g->subkind == KOF_EMU_OBS_MEM_DECOMP ? "decompress" : g->subkind == KOF_EMU_OBS_MEM_COPY ? "copy" : "free",
			am, (unsigned long long)g->va, (unsigned long long)g->span,
			pshow ? "  " : "", pshow ? prot_mark(g->prot) : "", pshow ? prot_name(g->prot, pr) : "",
			fl[0] ? "  " : "", fl, mn[0] ? "  " : "", mn);
		break;
	}
	case KOF_EMU_OBS_IO:
		if (g->subkind == KOF_EMU_OBS_IO_EXPORT)
			report_line(r, KOF_INSPECT_EMU_IO, "%sexport request " F_ADDR "%#llx" END " +%llu" F_MINOR "%s" END, tag,
				(unsigned long long)g->buf, (unsigned long long)g->len, g->in_call ? "  inside a call" : "");
		else
			report_line(r, KOF_INSPECT_EMU_IO, "%sport %s %#x  width %llu B " F_BAD "(fault)" END, tag,
				g->subkind == KOF_EMU_OBS_IO_PORT_IN ? "in" : "out", g->code, (unsigned long long)g->span);
		break;
	case KOF_EMU_OBS_IMAGE:
		report_line(r, KOF_INSPECT_EMU_IMAGE, "%s%s " F_STR "%s%s" END "  return " F_ADDR "%#llx" END "  %s%s" END, tag,
			g->subkind == KOF_EMU_OBS_IMG_LOAD ? "load request" : g->subkind == KOF_EMU_OBS_IMG_QUERY ? "query" : "resolve",
			clean(g->text, tx), g->text_cut ? "..." : "", (unsigned long long)g->target,
			g->mech == KOF_EMU_I_MISS || g->mech == KOF_EMU_I_ABSENT ? F_BAD : F_MINOR,
			g->mech == KOF_EMU_I_RESIDENT ? "resident model" : g->mech == KOF_EMU_I_NO_IMAGE ?
			"handle only" : g->mech == KOF_EMU_I_SELF ? "self" : g->mech == KOF_EMU_I_MISS ?
			"missing import" : "absent");
		break;
	case KOF_EMU_OBS_EXCEPTION: {
		char code[24] = "";

		if (g->code)
			snprintf(code, sizeof code, "  code %#x", g->code);
		report_line(r, KOF_INSPECT_EMU_EXCEPTION, "%s" F_BAD "exception %u" END "%s  %s %s at " F_ADDR "%#llx" END "%s%s" END,
			tag, g->exc_id, code,
			g->subkind == KOF_EMU_OBS_EXC_RAISED ? "raised" : g->subkind == KOF_EMU_OBS_EXC_HANDLER ?
			"handler" : g->subkind == KOF_EMU_OBS_EXC_RESUMED ? "resumed" :
			g->subkind == KOF_EMU_OBS_EXC_DECLINED ? "declined" : "fault", clean(g->text, tx), (unsigned long long)g->va,
			stop ? "  " F_BAD "run stopped: " : "", stop ? stop : "");
		break;
	}
	case KOF_EMU_OBS_SEGMENT: {
		static const char *const seg[6] = { "es", "cs", "ss", "ds", "fs", "gs" };

		report_line(r, KOF_INSPECT_EMU_SEGMENT, "%s%s %s %#llx", tag, g->code < 6 ? seg[g->code] : "segment?",
			g->subkind == KOF_EMU_OBS_SEG_BASE ? "base" : g->subkind == KOF_EMU_OBS_SEG_SELECTOR ?
			"selector" : "access", (unsigned long long)g->va);
		break;
	}
	}
	if (stop && g->kind != KOF_EMU_OBS_EXCEPTION)
		report_line(r, KOF_INSPECT_EMU_WARN, "  run stopped here: %s", stop);
}

/* One use can cross several revisions. Stop at the display budget even for
 * fragmented ranges. Never look beyond the first missing observation. */
static void uses(struct rep *r, const struct kof_emu_profile *p)
{
	unsigned i, lines = 0;

	for (i = 0; i < p->n_trace; i++) {
		const struct kof_emu_trace *t = &p->trace[i];
		uint64_t va = t->buf, len = t->len, before = t->seq;

		if (t->kind == KOF_EMU_OBS_EXEC) {
			va = t->pc;
			len = 1;
		} else if (t->kind == KOF_EMU_OBS_MEMORY && (t->subkind == KOF_EMU_OBS_MEM_DECOMP || t->subkind == KOF_EMU_OBS_MEM_COPY)) {
			/* The model may already have overwritten its input at completion. */
			unsigned j = i;

			while (j && t->call_id) {
				const struct kof_emu_trace *c = &p->trace[--j];

				if (c->kind == KOF_EMU_OBS_CALL && c->phase == KOF_EMU_CALL_ENTER && c->call_id == t->call_id) {
					before = c->seq;
					break;
				}
			}
			if (before == t->seq)
				continue;
		} else if (t->kind != KOF_EMU_OBS_IO || t->subkind != KOF_EMU_OBS_IO_EXPORT) {
			continue;
		}
		while (len) {
			uint64_t n = len;
			const struct kof_emu_trace *a;

			if (lines++ >= 16u) {
				report_line(r, KOF_INSPECT_EMU_WARN, "More data uses in the run trace");
				return;
			}
			a = kof_emu_source_before(p, before, va, &n);
			if (lines == 1 && (a || t->kind != KOF_EMU_OBS_EXEC))
				report_line(r, KOF_INSPECT_EMU_RUN, "Data uses (where the bytes came from)");
			else if (!a && t->kind == KOF_EMU_OBS_EXEC)
				lines--;	/* nothing printed: the heading waits for a line */
			if (a)
				report_line(r, KOF_INSPECT_EMU_DETAIL, "  " F_SEQ "#%llu" END " uses " F_ADDR "%#llx" END " +%llu from " F_SEQ "#%llu" END " (%s)", (unsigned long long)t->seq,
					(unsigned long long)va, (unsigned long long)n, (unsigned long long)a->seq,
					a->subkind == KOF_EMU_OBS_MEM_ALLOC ? "mapping" :
					a->subkind == KOF_EMU_OBS_MEM_DECOMP ? "decompression" : a->subkind == KOF_EMU_OBS_MEM_COPY ? "copy" : "write");
			else if (t->kind != KOF_EMU_OBS_EXEC)
				report_line(r, KOF_INSPECT_EMU_DETAIL, "  " F_SEQ "#%llu" END " uses " F_ADDR "%#llx" END " +%llu origin unknown", (unsigned long long)t->seq,
					(unsigned long long)va, (unsigned long long)n);
			len -= n;
			va += n;
		}
	}
}

void kof_inspect_emu_report(const struct kof_result *res, const uint8_t *caps, kof_inspect_line_fn line, void *u)
{
	static const uint8_t none[8192];
	struct rep rr, *r = &rr;
	uint32_t i, k;

	if (!res || !res->n_emu_profile || !res->emu_profile || !line)
		return;
	rr.line = line;
	rr.u = u;
	rr.stop = 0;
	if (!caps)
		caps = none;
	for (k = 0; k < res->n_emu_profile; k++) {
		const struct kof_emu_profile *p = &res->emu_profile[k];
		uint64_t stack_groups = 0, stack_events = 0;

		if (r->stop)
			break;
		report_line(r, KOF_INSPECT_EMU_RUN, "Run %u  %s  %llu instructions  %llu events  %llu repeats", p->run,
			p->ended ? kgenome_emu_stop_name((enum kgenome_emu_stop)p->stop) : "incomplete", (unsigned long long)p->insn,
			(unsigned long long)p->events_seen, (unsigned long long)p->repeats);
		{
			char inc[48] = "", um[48] = "";

			if (p->calls_incomplete)
				snprintf(inc, sizeof inc, "  incomplete %llu", (unsigned long long)p->calls_incomplete);
			if (p->unmodelled)
				snprintf(um, sizeof um, "  stub or unmodelled %llu", (unsigned long long)p->unmodelled);
			report_line(r, KOF_INSPECT_EMU_RUN, "Calls %llu/%llu%s%s", (unsigned long long)p->calls_completed,
				(unsigned long long)p->calls_started, inc, um);
		}
		if (p->first_missing_seq)
			report_line(r, KOF_INSPECT_EMU_WARN, "Trace incomplete from #%llu", (unsigned long long)p->first_missing_seq);
		if (p->overflow) {
			char lost[160] = "";
			size_t used = 0;

			for (i = 1; i < KOF_EMU_OBS_KINDS; i++) {
				int n;

				if (!p->dropped[i])
					continue;
				n = snprintf(lost + used, sizeof lost - used, " %s %llu", kind_name(i), (unsigned long long)p->dropped[i]);
				if (n < 0 || (size_t)n >= sizeof lost - used)
					break;
				used += (size_t)n;
			}
			report_line(r, KOF_INSPECT_EMU_WARN, "Events dropped:%s", used ? lost : " (kinds not counted)");
		}
		/* Leads for a human reader, never a diagnosis. A forced run alone has
		 * no evidence that static unpackers tried and failed. */
		for (i = 0; i < p->n_group; i++) {
			const struct kof_emu_obs_group *g = &p->group[i];
			if (g->kind == KOF_EMU_OBS_EXEC && (g->subkind == KOF_EMU_OBS_EXEC_LAYER ||
			    g->subkind == KOF_EMU_OBS_EXEC_HANDOFF)) {
				report_line(r, KOF_INSPECT_EMU_LEAD, "Lead: written code ran at #%llu (%s)",
					(unsigned long long)g->first_seq, g->subkind == KOF_EMU_OBS_EXEC_LAYER ? "layer" : "handoff");
				break;
			}
		}
		for (i = 0; i < p->n_group; i++)
			if (p->group[i].cap == KGENOME_NUCLEO_ANTI_DEBUG) {
				report_line(r, KOF_INSPECT_EMU_LEAD, "Lead: debugger query at #%llu",
					(unsigned long long)p->group[i].first_seq);
				break;
			}
		/* The run's own stack frames and spills are most of the writes and say nothing of the program:
		 * one line for them (the engine marks them, KOF_EMU_M_STACK), the other groups as they came. */
		for (i = 0; i < p->n_group; i++) {
			const struct kof_emu_obs_group *g = &p->group[i];

			if (g->kind == KOF_EMU_OBS_MEMORY && g->subkind == KOF_EMU_OBS_MEM_WRITE && (g->flags & KOF_EMU_M_STACK) &&
			    !g->stopped) {
				stack_groups++;
				stack_events += g->count;
			}
		}
		if (stack_groups)
			report_line(r, KOF_INSPECT_EMU_DETAIL, "Stack writes: %llu in %llu groups " F_MINOR "(not listed)" END,
				(unsigned long long)stack_events, (unsigned long long)stack_groups);
		for (i = 0; i < p->n_group && !r->stop; i++) {
			const struct kof_emu_obs_group *g = &p->group[i];

			if (g->kind == KOF_EMU_OBS_MEMORY && g->subkind == KOF_EMU_OBS_MEM_WRITE && (g->flags & KOF_EMU_M_STACK) &&
			    !g->stopped)
				continue;
			group_row(r, g, caps);
		}
		uses(r, p);
	}
}
