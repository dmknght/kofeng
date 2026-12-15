/* kv_emu.c - materialize the forced run while its profile is still borrowed.
 * Only printable text reaches the terminal. The full trace belongs to the engine.
 */
#include "kv_props_private.h"
#include <celllysis/nucleo.h>

#define REPORT_ROWS 128u
#define REPORT_WIDTH 176u
struct kv_emu_report {
	unsigned n, cut;
	char row[REPORT_ROWS][REPORT_WIDTH];
};

static void report_line(struct kv_emu_report *r, const char *fmt, ...)
{
	va_list ap;
	char *s;
	int n;

	if (r->n == REPORT_ROWS) {
		r->cut = 1;
		return;
	}
	s = r->row[r->n++];
	va_start(ap, fmt);
	n = vsnprintf(s, REPORT_WIDTH, fmt, ap);
	va_end(ap);
	if (n < 0 || (unsigned)n >= REPORT_WIDTH)
		r->cut = 1;
	for (; *s; s++)
		if ((unsigned char)*s < 32 || (unsigned char)*s > 126)
			*s = '?';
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

static void group_row(struct kv_emu_report *r, const struct kof_emu_obs_group *g, const uint8_t *caps)
{
	char tag[72];

	snprintf(tag, sizeof tag, "#%llu x%u @%#llx", (unsigned long long)g->first_seq, g->count, (unsigned long long)g->pc);
	switch (g->kind) {
	case KOF_EMU_OBS_CALL:
		report_line(r, "%s  %s%s%s [%u] %s  ok %u fail %u unknown %u no-return %u", tag,
			g->module ? g->module : "", g->module ? "!" : "", g->name ? g->name : "call",
			g->id, model_name(g->model), g->n_success, g->n_failed, g->n_unknown, g->n_noret);
		if (g->n_arg) {
			char args[122] = "";
			size_t i, used = 0;

			for (i = 0; i < g->n_arg && i < sizeof g->arg / sizeof g->arg[0]; i++) {
				int n = snprintf(args + used, sizeof args - used, " %#llx", (unsigned long long)g->arg[i]);

				if (n < 0 || (size_t)n >= sizeof args - used)
					break;
				used += (size_t)n;
			}
			report_line(r, "  first args%s", args);
			if (g->cap)
				report_line(r, "  %s%s", kgenome_nucleo_cap_name(g->cap),
					caps[g->cap >> 3] & (1u << (g->cap & 7u)) ? " (also in static lineage)" : "");
		}
		break;
	case KOF_EMU_OBS_EXEC:
		report_line(r, "%s  %s %s %u%s%s  from %#llx", tag,
			g->subkind == KOF_EMU_OBS_EXEC_LAYER ? "layer" : g->subkind == KOF_EMU_OBS_EXEC_HANDOFF ?
			"handoff" : g->subkind == KOF_EMU_OBS_EXEC_REWRITTEN ? "re-entry" : "entry",
			g->flags & KOF_EMU_X_STACK ? "stack" : g->flags & KOF_EMU_X_DYNAMIC ? "allocation" :
			g->flags & KOF_EMU_X_IMAGE ? "image" : "other", g->region,
			g->flags & KOF_EMU_X_WRITTEN ? " written" : "",
			g->flags & KOF_EMU_X_SELF_MODIFIED ? " self-modified" : "", (unsigned long long)g->src);
		break;
	case KOF_EMU_OBS_MEMORY:
		report_line(r, "%s  %s %#llx +%llu  call %u", tag,
			g->subkind == KOF_EMU_OBS_MEM_WRITE ? "write" : g->subkind == KOF_EMU_OBS_MEM_ALLOC ?
			"allocate" : g->subkind == KOF_EMU_OBS_MEM_PROTECT ? "protect" :
			g->subkind == KOF_EMU_OBS_MEM_DECOMP ? "decompress" : g->subkind == KOF_EMU_OBS_MEM_COPY ? "copy" : "free",
			(unsigned long long)g->va, (unsigned long long)g->span, g->in_call);
		break;
	case KOF_EMU_OBS_IO:
		if (g->subkind == KOF_EMU_OBS_IO_EXPORT)
			report_line(r, "%s  export request %#llx +%llu  call %u", tag,
				(unsigned long long)g->buf, (unsigned long long)g->len, g->in_call);
		else
			report_line(r, "%s  port %s %#x  width %llu B (fault)", tag,
				g->subkind == KOF_EMU_OBS_IO_PORT_IN ? "in" : "out", g->code, (unsigned long long)g->span);
		break;
	case KOF_EMU_OBS_IMAGE:
		report_line(r, "%s  %s %s%s  return %#llx  %s", tag, g->subkind == KOF_EMU_OBS_IMG_LOAD ?
			"load request" : g->subkind == KOF_EMU_OBS_IMG_QUERY ? "query" : "resolve",
			g->text, g->text_cut ? "..." : "", (unsigned long long)g->target,
			g->mech == KOF_EMU_I_RESIDENT ? "resident model" : g->mech == KOF_EMU_I_NO_IMAGE ?
			"handle only" : g->mech == KOF_EMU_I_SELF ? "self" : g->mech == KOF_EMU_I_MISS ?
			"missing import" : "absent");
		break;
	case KOF_EMU_OBS_EXCEPTION:
		report_line(r, "%s  exception %u  code %#x  %s %s", tag, g->exc_id, g->code,
			g->subkind == KOF_EMU_OBS_EXC_RAISED ? "raised" : g->subkind == KOF_EMU_OBS_EXC_HANDLER ?
			"handler" : g->subkind == KOF_EMU_OBS_EXC_RESUMED ? "resumed" :
			g->subkind == KOF_EMU_OBS_EXC_DECLINED ? "declined" : "fault", g->text);
		break;
	case KOF_EMU_OBS_SEGMENT:
		report_line(r, "%s  segment %u %s %#llx", tag, g->code,
			g->subkind == KOF_EMU_OBS_SEG_BASE ? "base" : g->subkind == KOF_EMU_OBS_SEG_SELECTOR ?
			"selector" : "access", (unsigned long long)g->va);
		break;
	}
}

/* One use can cross several revisions. Stop at the display budget even for
 * fragmented ranges. Never look beyond the first missing observation. */
static void uses(struct kv_emu_report *r, const struct kof_emu_profile *p)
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
				report_line(r, "More data uses in the run trace");
				return;
			}
			a = kof_emu_source_before(p, before, va, &n);
			if (a)
				report_line(r, "  #%llu uses %#llx +%llu from #%llu (%s)", (unsigned long long)t->seq,
					(unsigned long long)va, (unsigned long long)n, (unsigned long long)a->seq,
					a->subkind == KOF_EMU_OBS_MEM_ALLOC ? "mapping" :
					a->subkind == KOF_EMU_OBS_MEM_DECOMP ? "decompression" : a->subkind == KOF_EMU_OBS_MEM_COPY ? "copy" : "write");
			else if (t->kind != KOF_EMU_OBS_EXEC)
				report_line(r, "  #%llu uses %#llx +%llu origin unknown", (unsigned long long)t->seq,
					(unsigned long long)va, (unsigned long long)n);
			len -= n;
			va += n;
		}
	}
}

void kv_emu_keep(struct object *o, const struct kof_result *res)
{
	struct kv_emu_report *r;
	uint32_t i, k;
	uint8_t caps[8192];  /* a bit for each 16-bit Nucleo capability */

	if (!res->n_emu_profile || !res->emu_profile)
		return;
	/* Compare only positive evidence in the selected row's existing lineage.
	 * Empty or partial static results cannot establish a dynamic-only claim. */
	memset(caps, 0, sizeof caps);
	for (i = 0; o->lineage && i < o->n_lineage; i++) {
		const uint16_t cap = o->lineage[i].cap;

		caps[cap >> 3] |= (uint8_t)(1u << (cap & 7u));
	}
	r = calloc(1, sizeof *r);
	if (!r)
		return;
	free(o->emu_report);
	o->emu_report = r;
	for (k = 0; k < res->n_emu_profile; k++) {
		const struct kof_emu_profile *p = &res->emu_profile[k];

		if (r->cut)
			break;
		report_line(r, "Run %u  %s  %llu instructions  %llu events  %llu repeats", p->run,
			p->ended ? kgenome_emu_stop_name((enum kgenome_emu_stop)p->stop) : "incomplete", (unsigned long long)p->insn,
			(unsigned long long)p->events_seen, (unsigned long long)p->repeats);
		report_line(r, "Calls %llu/%llu  incomplete %llu  stub or unmodelled %llu",
			(unsigned long long)p->calls_completed, (unsigned long long)p->calls_started,
			(unsigned long long)p->calls_incomplete, (unsigned long long)p->unmodelled);
		if (p->first_missing_seq)
			report_line(r, "Trace incomplete from #%llu", (unsigned long long)p->first_missing_seq);
		if (p->overflow)
			report_line(r, "Some event groups were dropped");
		/* Leads for a human reader, never a diagnosis. A forced run alone has
		 * no evidence that static unpackers tried and failed. */
		for (i = 0; i < p->n_group; i++) {
			const struct kof_emu_obs_group *g = &p->group[i];
			if (g->kind == KOF_EMU_OBS_EXEC && (g->subkind == KOF_EMU_OBS_EXEC_LAYER ||
			    g->subkind == KOF_EMU_OBS_EXEC_HANDOFF)) {
				report_line(r, "Review possible code transformation at #%llu. Packer attribution unavailable.",
					(unsigned long long)g->first_seq);
				break;
			}
		}
		uses(r, p);
		for (i = 0; i < p->n_group && !r->cut; i++) {
			const struct kof_emu_obs_group *g = &p->group[i];

			if (g->cap == KGENOME_NUCLEO_ANTI_DEBUG)
				report_line(r, "Debugger query observed at #%llu", (unsigned long long)g->first_seq);
			group_row(r, g, caps);
		}
	}
}

void kv_emu_rows(const struct object *o)
{
	const struct kv_emu_report *r = o->emu_report;
	unsigned i;

	if (!r)
		return;
	prop_head("Emulator behaviour");
	for (i = 0; i < r->n; i++)
		prop_add("  %s", r->row[i]);
	if (r->cut)
		prop_say(A_WARN, "Display limit reached");
}
