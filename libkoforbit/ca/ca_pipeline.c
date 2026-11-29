/*
 * ca_pipeline.c - the stages of ca.h that are the same on every platform: probe dispatch, collect with the
 * live sweep, the engine scan of files, resolve and assess.
 *
 * THE LIVE SWEEP IS kof_procscan_run, the one walk `--scan-procs` uses. CA hands it callbacks that make a
 * process row for each process, a region row for each region (the walk announces them because CA asks:
 * kof_walk_option.want_regions), a module row for each mapped file, record every engine answer against the
 * row it is about, and judge each region with the memory anomaly API as soon as its bytes have passed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ca.h"
#include "ca_anom.h"
#include "ca_int.h"
#include "cautil.h"
#include "kofprocscan.h"
#include "kofproc.h"
#include "kofevt.h"

int kof_ca_probe(const struct kof_ca_probe_req *rq, struct kof_ca_probe *out)
{
	memset(out, 0, sizeof *out);
	if (!rq || !rq->plat || !rq->plat->probe)
		return -1;
	return rq->plat->probe(rq, out);
}

/* ---- recording the engine's answers ----------------------------------------------------------------- */

/* What the next engine answers are about. */
struct ca_ctx {
	struct kof_ca_model *m;
	uint8_t              ent;
	uint32_t             id;
	char                 name[4096];
	kof_on_object        host_cb;
	void                *host_user;
	uint64_t             objects;
	uint32_t             notes;      /* notes kept for the scan in hand (CA_NOTES_PER_SCAN) */
	uint32_t             diag_fact;  /* kverdict_fact_id("diag"): the engine's own trace of a diagnose it asked */
	uint64_t             notes_cut;
};

/*
 * A DoS BOUND, NOT A FILTER: the notes one scan request may add. A module may leave a note per object and a
 * container may hold a million objects; without it one archive could spend the model's whole row budget and
 * leave no room for the rows of everything after it. What is cut is said: one gap row per scan with the count.
 * TODO(owner): the number (a default, not measured).
 */
#define CA_NOTES_PER_SCAN 256u

static void ctx_note_cut(struct ca_ctx *c)
{
	if (c->notes_cut) {
		char det[160];

		snprintf(det, sizeof det, "notes of one scan over %u: %llu not kept", CA_NOTES_PER_SCAN,
			 (unsigned long long)c->notes_cut);
		kof_ca_gap(c->m, "scan", "note", KOF_CA_GAP_BUDGET, c->notes_cut, det);
	}
	c->notes = 0;
	c->notes_cut = 0;
}

static void ctx_set(struct ca_ctx *c, uint8_t ent, uint32_t id, const char *name)
{
	ctx_note_cut(c);
	c->ent = ent;
	c->id = id;
	kof_ca_copy(c->name, sizeof c->name, name ? name : "", name ? strlen(name) : 0);
}

/* A module's note (kof_debug, delivered by kscan_on_debug): a row, evidence and not a verdict. The engine's
 * callback names no object, so the row says which scan request it came in (its top object), not which child. */
static void ca_on_debug(uint32_t fact, const char *what, uint64_t value, void *user)
{
	struct ca_ctx *c = user;
	struct kof_ca_note *n;

	/*
	 * The engine's trace line of a diagnose it asked (objctx_diag_trace.c) is on the same channel: one per diagnose
	 * per object. Its answer "no" (value 0) is an absence and is not kept (measured: 96 rows for two regions with the
	 * test database's twelve diagnoses); "yes" (1) and "unknown" (2, a limit) are evidence and are kept.
	 */
	if (fact == c->diag_fact && value == 0)
		return;
	if (c->notes >= CA_NOTES_PER_SCAN) {
		c->notes_cut++;
		return;
	}
	n = kof_ca_add(c->m, KOF_CA_E_NOTE, "scan", NULL);
	if (!n)
		return;
	c->notes++;
	n->entity = c->ent;
	n->id = c->id;
	n->object = kof_ca_str(c->m, c->name);
	n->what = kof_ca_str(c->m, what ? what : "");
	n->object = n->object ? n->object : "";
	n->what = n->what ? n->what : "";
	n->fact = fact;
	n->value = value;
}

/* The engine result row field of a row, so the row points at its scan. */
static uint32_t *eres_slot(struct kof_ca_model *m, uint8_t ent, uint32_t id)
{
	void *r = kof_ca_row_mut(m, (enum kof_ca_entity)ent, id);

	if (!r)
		return NULL;
	switch (ent) {
	case KOF_CA_E_FILE:    return &((struct kof_ca_file *)r)->eres;
	case KOF_CA_E_PROCESS: return &((struct kof_ca_process *)r)->eres;
	case KOF_CA_E_REGION:  return &((struct kof_ca_region *)r)->eres;
	default:               return NULL;
	}
}

/* How deep a child is: the engine joins the names of an object's ancestors with "//" (verdict.h). */
static uint8_t depth_of(const char *name, size_t top_len)
{
	const char *p = name + top_len;
	uint32_t d = 0;

	while ((p = strstr(p, "//")) != NULL) {
		d++;
		p += 2;
	}
	return (uint8_t)(d > 0xff ? 0xff : d);
}

/* Every set bit of the anomaly word by the engine's own name (kverdict_anomaly_name), "," separated; a bit the
 * format names nothing for is "bit<n>", so no bit is lost. */
static const char *anomaly_names(struct kof_ca_model *m, uint8_t fmt, uint64_t word)
{
	char buf[1024];
	size_t n = 0;
	uint32_t b;

	buf[0] = 0;
	for (b = 0; b < 64; b++) {
		const char *nm;
		int w;

		if (!(word >> b & 1u))
			continue;
		nm = kverdict_anomaly_name(fmt, b);
		w = nm && nm[0] ? snprintf(buf + n, sizeof buf - n, "%s%s", n ? "," : "", nm)
				: snprintf(buf + n, sizeof buf - n, "%sbit%u", n ? "," : "", b);
		if (w < 0 || (size_t)w >= sizeof buf - n)
			break;
		n += (size_t)w;
	}
	return kof_ca_str(m, buf);
}

static void eres_fill(struct kof_ca_model *m, struct kof_ca_eres *e, const char *name, const struct kof_result *res)
{
	const char *bn = res->broken ? kverdict_broken_name(res->broken) : "";

	e->object = kof_ca_str(m, name ? name : "");
	e->verdict = kof_ca_str(m, res->has_verdict ? res->verdict.name : "");
	e->anomaly_names = res->anomalies ? anomaly_names(m, res->anomaly_fmt, res->anomalies) : "";
	e->broken_name = kof_ca_str(m, bn ? bn : "");
	e->object = e->object ? e->object : "";
	e->verdict = e->verdict ? e->verdict : "";
	e->anomaly_names = e->anomaly_names ? e->anomaly_names : "";
	e->broken_name = e->broken_name ? e->broken_name : "";
	e->anomalies = res->anomalies;
	e->anomaly_fmt = res->anomaly_fmt;
	e->broken = res->broken;
	e->marks = res->n_infected;
	e->entry_kind = res->entry_kind;
	e->moot = res->analysis_moot;
	e->obf_n = res->obf.n;
	e->obf_status = res->obf.status;
}

/* The engine's obfuscation scores of a script object, one row each, as the engine gave them. */
static void obf_rows(struct kof_ca_model *m, uint32_t eres, const struct kof_obf_set *s)
{
	uint32_t i;

	for (i = 0; s->v && i < s->n; i++) {
		struct kof_ca_obf *o = kof_ca_add(m, KOF_CA_E_OBF, "scan", NULL);

		if (!o)
			return;
		o->eres = eres;
		o->kind = s->v[i].kind;
		o->state = s->v[i].state;
		o->flags = s->v[i].flags;
		o->at = s->v[i].at;
		o->len = s->v[i].len;
		o->line = s->v[i].line;
		o->col = s->v[i].col;
		o->malewo = s->v[i].malewo;
		o->jsd3 = s->v[i].jsd3;
	}
}

/*
 * One engine answer. The object itself (its name is the name the scan was asked under) is always kept; a
 * child at ANY depth whenever the engine said anything about it - a verdict, an anomaly word, a module's mark,
 * a reason it was not finished, a route that ran out, obfuscation scores - so a container of ten thousand
 * clean members is not ten thousand rows, and no fact the engine reported about a member is dropped.
 */
static int ca_on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct ca_ctx *c = user;
	size_t tl = strlen(c->name);
	int top = name && !strcmp(name, c->name);

	c->objects++;
	if (res && (top || res->has_verdict || res->anomalies || res->n_infected || res->broken || res->analysis_moot ||
		    res->obf.n)) {
		uint32_t id;
		struct kof_ca_eres *e = kof_ca_add(c->m, KOF_CA_E_ERESULT, "scan", &id);

		if (e) {
			e->entity = c->ent;
			e->id = c->id;
			/* 0 the object, else its depth by name; a child whose name does not extend the top's is 1. */
			e->depth = top ? 0 : name && !strncmp(name, c->name, tl) ? depth_of(name, tl) : 1;
			if (!top && !e->depth)
				e->depth = 1;
			eres_fill(c->m, e, name, res);
			obf_rows(c->m, id, &res->obf);
			if (top) {
				uint32_t *slot = eres_slot(c->m, c->ent, c->id);

				if (slot && *slot == KOF_CA_NONE)
					*slot = id;
			}
		}
	}
	return c->host_cb ? c->host_cb(name, bytes, len, res, c->host_user) : 0;
}

/* ---- the live sweep ------------------------------------------------------------------------------- */

struct sweep {
	const struct kof_ca_collect_req *rq;
	struct kof_ca_collect_res       *res;
	struct ca_ctx                    ctx;
	uint32_t                         proc, region, module;
};

/* The region in hand has passed: judge it (memory anomalies, through their API). */
static void judge_region(struct sweep *s)
{
	if (s->region != KOF_CA_NONE) {
		struct kof_ca_region_anom_req ar;

		ar.m = s->rq->m;
		ar.region = s->region;
		s->res->mem_findings += kof_ca_anom_region(&ar);
	}
	s->region = KOF_CA_NONE;
}

static int sw_proc(void *user, const struct kof_proc_build *b)
{
	struct sweep *s = user;
	struct kof_ca_proc_req pr;
	char who[256];

	judge_region(s);
	/* A process is an item: what the previous one made is written now, and a stop is seen between two. */
	kof_ca_flush(s->rq->m);
	if (kof_ca_stopped(s->rq->m)) {
		kof_ca_gap(s->rq->m, "proc", "process", KOF_CA_GAP_STOPPED, 1, "not swept: the run was asked to stop");
		return 0;
	}
	pr.m = s->rq->m;
	pr.roots = s->rq->roots;
	pr.b = b;
	s->proc = s->rq->plat->proc_row(&pr);
	/* The record is scanned under this name (kof_procscan_run's own). */
	snprintf(who, sizeof who, "pid:%u/%s", b->pid, b->comm && b->comm[0] ? b->comm : "?");
	ctx_set(&s->ctx, KOF_CA_E_PROCESS, s->proc, who);
	return 1;
}

static int sw_item(void *user, const struct kof_walk_item *it, const char *name)
{
	struct sweep *s = user;
	struct kof_ca_model *m = s->rq->m;

	if (kof_ca_stopped(m))
		return 0;
	if (it->kind == KOF_WALK_REGION) {
		struct kof_ca_region_req rr;

		judge_region(s);
		rr.m = m;
		rr.proc = s->proc;
		rr.it = it;
		s->region = s->rq->plat->region_row(&rr);
		return 1;
	}
	if (it->kind == KOF_WALK_FILE) {
		uint32_t f = kof_ca_file_of(m, it->path, "proc");
		const struct kof_ca_file *fr = ca_file(m, f);
		struct kof_ca_module *md = kof_ca_add(m, KOF_CA_E_MODULE, "proc", &s->module);

		if (md) {
			md->source = KOF_CA_SRC_PROCFS;
			md->proc = s->proc;
			md->file = f;
			md->path = fr ? fr->path : "";
		}
		/* A file this run already scanned is not scanned again: one scan per distinct file. */
		if (fr && fr->eres != KOF_CA_NONE)
			return 0;
		ctx_set(&s->ctx, KOF_CA_E_FILE, f, it->path);
		return 1;
	}
	if (it->kind == KOF_WALK_BYTES) {
		struct kof_ca_region *g = kof_ca_row_mut(m, KOF_CA_E_REGION, s->region);

		/* The first bytes of the region are an executable's header: read here, where the bytes are. */
		if (g && it->addr == g->base && it->len >= 2) {
			const uint8_t *b = it->p;

			if ((it->len >= 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') ||
			    (b[0] == 'M' && b[1] == 'Z'))
				g->flags |= KOF_CA_RG_HDR_EXEC;
		}
		ctx_set(&s->ctx, KOF_CA_E_REGION, s->region, name);
		return 1;
	}
	return 1;
}

static void sw_after(void *user, const struct kof_walk_item *it, int cached)
{
	struct sweep *s = user;

	if (it->kind == KOF_WALK_FILE && s->module != KOF_CA_NONE) {
		struct kof_ca_module *md = kof_ca_row_mut(s->rq->m, KOF_CA_E_MODULE, s->module);

		if (md)
			md->cached = cached ? 1 : 0;
	}
}

/* The scanner itself was met and not scanned: one gap row per skip, with the identity that decided it. */
static void sw_skip(void *user, const struct kof_proc_build *b, const struct kof_walk_item *it)
{
	struct sweep *s = user;
	char id[600], det[900];

	kof_self_describe(s->rq->self, id, sizeof id);
	if (it)
		snprintf(det, sizeof det, "pid %u maps the scanner's own image %s; self = %s", b->pid, it->path, id);
	else
		snprintf(det, sizeof det, "pid %u start %llu is the scanner's own process; self = %s", b->pid,
			 (unsigned long long)b->start_time, id);
	kof_ca_gap(s->rq->m, "proc", it ? "file" : "process", KOF_CA_GAP_SELF, 1, det);
}

/* The walk hands every callback the sweep; the engine's answers are recorded through its context. */
static int sw_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct sweep *s = user;

	return ca_on_object(name, bytes, len, res, &s->ctx);
}

static int run_sweep(const struct kof_ca_collect_req *rq, struct kof_ca_collect_res *res)
{
	struct sweep s;
	struct kof_procscan_req pr;
	struct kof_procscan_res pres;
	int rc;

	memset(&s, 0, sizeof s);
	s.rq = rq;
	s.res = res;
	s.proc = s.region = s.module = KOF_CA_NONE;
	s.ctx.m = rq->m;
	s.ctx.diag_fact = kverdict_fact_id("diag");
	s.ctx.host_cb = rq->eng.on_object;
	s.ctx.host_user = rq->eng.user;
	memset(&pr, 0, sizeof pr);
	pr.sc = rq->eng.sc;
	pr.opt = rq->eng.opt;
	pr.walk.pids = rq->pids;
	pr.walk.n_pids = rq->n_pids;
	pr.walk.want_regions = 1;
	pr.open = rq->walk_open;
	pr.cb.user = &s;
	pr.cb.on_proc = sw_proc;
	pr.cb.on_item = sw_item;
	pr.cb.after_item = sw_after;
	pr.cb.on_object = sw_object;
	pr.cb.on_skip = sw_skip;
	pr.self = rq->self;
	kscan_on_debug(rq->eng.sc, ca_on_debug, &s.ctx);
	rc = kof_procscan_run(&pr, &pres);
	kscan_on_debug(rq->eng.sc, NULL, NULL);
	ctx_note_cut(&s.ctx);
	judge_region(&s);
	if (rc != 0) {
		kof_ca_gap(rq->m, "proc", "process table", KOF_CA_GAP_ERROR, 1, "the walk could not be opened");
		return -1;
	}
	res->procs = pres.procs;
	res->refused = pres.refused;
	res->regions = pres.regions;
	memcpy(res->walk_note, pres.note, sizeof res->walk_note);
	/* A process the walk could not open holds sockets nobody can attribute. */
	rq->m->sock_owner_incomplete += (uint32_t)(pres.refused > 0xffffffffu ? 0xffffffffu : pres.refused);
	if (pres.refused)
		kof_ca_gap(rq->m, "proc", "process", KOF_CA_GAP_EPERM, pres.refused, "refused by the OS");
	res->ran |= KOF_CA_S_PROC;
	return 0;
}

int kof_ca_collect(const struct kof_ca_collect_req *rq, struct kof_ca_collect_res *res)
{
	struct kof_ca_collect_req r = *rq;
	uint32_t want;

	memset(res, 0, sizeof *res);
	if (!rq->plan || !rq->plat || !rq->m)
		return -1;
	want = rq->plan->strategies;
	/* The order of volatility (collect_spec.md 0.1): the host and the sockets, then what is running, then
	 * everything that lasts. */
	r.only = KOF_CA_S_INVENTORY | KOF_CA_S_NET;
	rq->plat->collect(&r, res);
	if ((want & KOF_CA_S_PROC) && rq->eng.sc && rq->eng.opt) {
		if (kof_ca_begin(rq->m, "sweep")) {
			(void)run_sweep(rq, res);
			kof_ca_stage(rq->m, "sweep", 1);
		}
	} else if (want & KOF_CA_S_PROC)
		kof_ca_gap(rq->m, "proc", "process table", KOF_CA_GAP_UNSUPPORTED, 1, "no engine given");
	r.only = want & ~(uint32_t)(KOF_CA_S_INVENTORY | KOF_CA_S_NET);
	rq->plat->collect(&r, res);
	return 0;
}

/* ---- P4: the files the model points at, through the engine -------------------------------------------- */

static int scan_file(const struct kof_ca_scan_req *rq, struct ca_ctx *c, uint32_t f_id, struct kof_ca_scan_res *res)
{
	const struct kof_ca_file *fr = ca_file(rq->m, f_id);
	char full[4096];

	/* A file is an item: what the previous scan made is written now, and a stop is seen between two. */
	kof_ca_flush(rq->m);
	if (fr && kof_ca_stopped(rq->m)) {
		kof_ca_gap(rq->m, "scan", "file", KOF_CA_GAP_STOPPED, 1, "not scanned: the run was asked to stop");
		return 0;
	}
	if (!fr || fr->eres != KOF_CA_NONE || !(fr->flags & KOF_CA_FF_EXISTS) || (fr->flags & KOF_CA_FF_DIR) ||
	    !kof_ca_join(full, sizeof full, rq->roots.fs, fr->path))
		return 0;
	/* The fridge decides what is the scanner itself (kofself.h); this only reports its answer. */
	if (rq->self) {
		int who = kof_self_is_file(rq->self, full);
		char id[600], det[900];

		if (who == KOF_SELF_YES) {
			kof_self_describe(rq->self, id, sizeof id);
			snprintf(det, sizeof det, "%s is the scanner's own image; self = %s", fr->path, id);
			kof_ca_gap(rq->m, "scan", "file", KOF_CA_GAP_SELF, 1, det);
			res->self_skipped++;
			return 0;
		}
		if (who == KOF_SELF_REPLACED) {
			struct ca_fd f;

			memset(&f, 0, sizeof f);
			f.rule = "SELF-1";
			f.title = "the scanner's path holds another file than the one running";
			f.cls = 1;
			f.ent = KOF_CA_E_FILE;
			f.id = f_id;
			kof_self_describe(rq->self, id, sizeof id);
			snprintf(f.why, sizeof f.why, "%s is not the running image (replaced or deleted); scanned; self = %.300s",
				 fr->path, id);
			ca_fd_ev(&f, KOF_CA_E_FILE, f_id, "path");
			ca_fd_ev(&f, KOF_CA_E_FILE, f_id, "ino");
			(void)ca_fd_add(rq->m, &f);
			res->self_replaced++;
		}
	}
	fr = ca_file(rq->m, f_id);
	ctx_set(c, KOF_CA_E_FILE, f_id, full);
	if (kscan_path(rq->eng.sc, full, rq->eng.opt, ca_on_object, c) < 0)
		res->refused++;
	res->files++;
	return 1;
}

int kof_ca_scan_files(const struct kof_ca_scan_req *rq, struct kof_ca_scan_res *res)
{
	struct kof_ca_model *m = rq->m;
	struct ca_ctx c;
	uint32_t i, n;

	memset(res, 0, sizeof *res);
	if (!m || !rq->eng.sc || !rq->eng.opt)
		return -1;
	if (!kof_ca_begin(m, "scan"))
		return 0;
	memset(&c, 0, sizeof c);
	c.m = m;
	c.diag_fact = kverdict_fact_id("diag");
	c.host_cb = rq->eng.on_object;
	c.host_user = rq->eng.user;
	kscan_on_debug(rq->eng.sc, ca_on_debug, &c);
	/* Persistence first: what it runs, what it runs it with, the file that holds it, and its command line as
	 * a script (the engine's text route judges an inline command: obfuscation, diagnoses). */
	n = kof_ca_count(m, KOF_CA_E_PERSIST);
	for (i = 0; i < n; i++) {
		const struct kof_ca_persist *p = kof_ca_row(m, KOF_CA_E_PERSIST, i);
		char nm[64];

		scan_file(rq, &c, p->target_file, res);
		scan_file(rq, &c, p->payload_file, res);
		scan_file(rq, &c, p->cfg_file, res);
		if (p->cmdline[0] && !kof_ca_stopped(m)) {
			snprintf(nm, sizeof nm, "persist:%u", i);
			ctx_set(&c, KOF_CA_E_PERSIST, i, nm);
			(void)kscan_bytes(rq->eng.sc, p->cmdline, strlen(p->cmdline), nm, rq->eng.opt, ca_on_object, &c);
		}
	}
	n = kof_ca_count(m, KOF_CA_E_PROCESS);
	for (i = 0; i < n; i++)
		scan_file(rq, &c, ((const struct kof_ca_process *)kof_ca_row(m, KOF_CA_E_PROCESS, i))->exe_file, res);
	n = kof_ca_count(m, KOF_CA_E_KMOD);
	for (i = 0; i < n; i++)
		scan_file(rq, &c, ((const struct kof_ca_kmod *)kof_ca_row(m, KOF_CA_E_KMOD, i))->file, res);
	/* The inventory's executables that nothing installed. */
	n = kof_ca_count(m, KOF_CA_E_FILE);
	for (i = 0; i < n; i++) {
		const struct kof_ca_file *f = kof_ca_row(m, KOF_CA_E_FILE, i);

		if ((f->flags & KOF_CA_FF_MAGIC) && kof_ca_magic_exec(f->magic) && f->package == KOF_CA_NONE)
			scan_file(rq, &c, i, res);
	}
	kscan_on_debug(rq->eng.sc, NULL, NULL);
	ctx_note_cut(&c);
	res->objects = c.objects;
	kof_ca_stage(m, "scan", 1);
	return 0;
}

/* ---- P5: assess ------------------------------------------------------------------------------------ */

/* The rows a finding is about, and those it is linked to: a process and its executable; a startup entry
 * and its program; a socket and its owner. */
static void link_of(const struct kof_ca_model *m, uint8_t ent, uint32_t id, uint8_t *e2, uint32_t *i2)
{
	*e2 = KOF_CA_E_FILE;
	*i2 = KOF_CA_NONE;
	if (ent == KOF_CA_E_PROCESS)
		*i2 = ((const struct kof_ca_process *)kof_ca_row(m, KOF_CA_E_PROCESS, id))->exe_file;
	else if (ent == KOF_CA_E_PERSIST)
		*i2 = ((const struct kof_ca_persist *)kof_ca_row(m, KOF_CA_E_PERSIST, id))->target_file;
	else if (ent == KOF_CA_E_REGION) {
		*e2 = KOF_CA_E_PROCESS;
		*i2 = ((const struct kof_ca_region *)kof_ca_row(m, KOF_CA_E_REGION, id))->proc;
	} else if (ent == KOF_CA_E_ERESULT) {
		const struct kof_ca_eres *e = kof_ca_row(m, KOF_CA_E_ERESULT, id);

		*e2 = e->entity;
		*i2 = e->id;
	}
}

static int family(const char *rule)
{
	switch (rule[0]) {
	case 'P': return 0;
	case 'M': return 1;
	case 'T': return rule[1] == 'S' ? 4 : 2;
	case 'F': case 'A': case 'X': return 3;
	case 'S': return 5;
	case 'N': case 'K': return 6;
	default: return 7;
	}
}

struct kr {
	uint64_t    key;
	const char *rule;
};

static int kr_cmp(const void *a, const void *b)
{
	const struct kr *x = a, *y = b;

	if (x->key != y->key)
		return x->key < y->key ? -1 : 1;
	return strcmp(x->rule, y->rule);
}

static uint64_t key_of(uint8_t ent, uint32_t id)
{
	return ((uint64_t)ent << 32) | id;
}

/* The [lo, hi) range of `key` in the sorted pairs. */
static void kr_range(const struct kr *v, uint32_t n, uint64_t key, uint32_t *lo, uint32_t *hi)
{
	uint32_t a = 0, b = n;

	while (a < b) {
		uint32_t mid = a + (b - a) / 2;

		if (v[mid].key < key)
			a = mid + 1;
		else
			b = mid;
	}
	*lo = a;
	b = n;
	while (a < b) {
		uint32_t mid = a + (b - a) / 2;

		if (v[mid].key <= key)
			a = mid + 1;
		else
			b = mid;
	}
	*hi = a;
}

int kof_ca_assess(const struct kof_ca_assess_req *rq, struct kof_ca_assess_res *res)
{
	struct kof_ca_model *m = rq->m;
	struct kof_ca_anom_req ar;
	uint32_t i, n, before, np = 0;
	struct kr *v;

	memset(res, 0, sizeof *res);
	if (!m)
		return -1;
	/* No stop is asked here: the rules read the model in memory and end in moments, and a short report with
	 * its findings is worth more than one without. */
	kof_ca_stage(m, "assess", 0);
	ar.m = m;
	before = kof_ca_count(m, KOF_CA_E_FINDING);
	kof_ca_anom_process(&ar);
	kof_ca_anom_thread(&ar);
	kof_ca_anom_startup(&ar);
	kof_ca_anom_file(&ar);
	kof_ca_anom_time(&ar);
	kof_ca_anom_net(&ar);
	kof_ca_anom_kmod(&ar);
	kof_ca_anom_engine(&ar);
	n = kof_ca_count(m, KOF_CA_E_FINDING);
	res->findings = n - before;
	for (i = before; i < n; i++)
		res->by_family[family(((const struct kof_ca_finding *)kof_ca_row(m, KOF_CA_E_FINDING, i))->rule)]++;
	/*
	 * THE PRIORITY (design.md sec. 9): how many INDEPENDENT class 1-3 rules (one count per rule) hold on the
	 * same row or on the row it is linked to. No weight is learned; the count is printed with the finding.
	 * TODO(owner): the scoring; this is the stated default.
	 */
	v = malloc((size_t)(n ? n : 1) * sizeof *v);
	if (!v) {
		kof_ca_stage(m, "assess", 1);
		return 0;
	}
	for (i = 0; i < n; i++) {
		const struct kof_ca_finding *f = kof_ca_row(m, KOF_CA_E_FINDING, i);

		if (f->cls <= 3) {
			v[np].key = key_of(f->entity, f->id);
			v[np].rule = f->rule;
			np++;
		}
	}
	qsort(v, np, sizeof *v, kr_cmp);
	for (i = 0; i < n; i++) {
		const struct kof_ca_finding *f = kof_ca_row(m, KOF_CA_E_FINDING, i);
		uint8_t le;
		uint32_t li, a1, b1, a2 = 0, b2 = 0, joint = 0;
		const char *last = NULL;

		link_of(m, f->entity, f->id, &le, &li);
		kr_range(v, np, key_of(f->entity, f->id), &a1, &b1);
		if (li != KOF_CA_NONE)
			kr_range(v, np, key_of(le, li), &a2, &b2);
		/* Both ranges are sorted by rule: merge them, counting each rule once. */
		while (a1 < b1 || a2 < b2) {
			const char *r;

			if (a2 >= b2 || (a1 < b1 && strcmp(v[a1].rule, v[a2].rule) <= 0))
				r = v[a1++].rule;
			else
				r = v[a2++].rule;
			if (!last || strcmp(last, r))
				joint++;
			last = r;
		}
		/* Written again only when the count moved (the finding was written when it was made). */
		if (f->joint != joint)
			((struct kof_ca_finding *)kof_ca_row_mut(m, KOF_CA_E_FINDING, i))->joint = joint;
	}
	free(v);
	kof_ca_stage(m, "assess", 1);
	return 0;
}
