/*
 * reason_cross_stage - one object, TWO stages that each write its reason (kof_result.broken, the counters of kof_stats): which reason the result
 * carries and that the other is still reported (kofeng/CLAUDE.md rule 4: a cap never deletes evidence, a hit cap is reported). Archives built
 * byte by byte here (tests/lib/ctr_writers.h); no file is read or written.
 *
 * WHY THIS FILE: each stage has its tests - the parse's damage bits (zip_member_facts.c DF-5), a member's own cut (DF-2 row "crc cut"), the
 * names a format cannot hold (ctr_names.c), the depth allowance (engine3_limits.c) - and none put two of them on ONE object, so the order in
 * which st_verdict, scan_walk's tree_scan_object and tree_mark_refused write `broken` was never asked (why missed: (d) the combination was never
 * specified; every line ran, each with one reason only).
 *
 *   ZD-1   a zip member that is itself a zip larger than max_object_bytes: its own cut (oc_entry_cut, read by tree_scan_object) and the parse of
 *          the prefix (no end record: KOF_ZIP_ANOM_NO_EOCD, written by st_verdict) both fire. The cut caused the damage, so the answer is LIMIT;
 *          today DAMAGED (pinned). Never clean; the cut is still counted (limit_hits) and the damage still said (the anomaly word).
 *   (not built) a member whose name is past its format's standard (names_invalid, tree_scan_object) AND that its own cap cut: no shipped module
 *          makes both - tar is the one format whose names reach the limit check (oc_name_limit; zip's and rar's 16 bit fields cannot exceed it, 7z
 *          names no member, its names are the file-list child) and a tar member is a window into the archive, which the object cap does not cut.
 *   DD     the depth allowance (tree_mark_refused) on an object that already reads DAMAGED: the child is not walked, and the refusal must still be
 *          counted. RSN-1 (pinned): it is not - the three refusal checks of tree_mark_refused run only when `broken` is zero.
 *          DD-control: the same tree without the damage reads LIMIT and counts it.
 *   CD     a zip whose parse is damaged (a member past the end) AND whose other member is cut by its own cap: the cut is the member's, the damage
 *          the parent's; neither hides the other.
 *
 * Every case runs in a forked child with an alarm.
 *
 * usage: reason_cross_stage
 */
#define _GNU_SOURCE
#include "hostile_engine.h"
#include "known_miss.h"
#include "../lib/ctr_writers.h"
#include <kofmod/kofsig.h>
#include <kofmod/zip.h>

#define MAXO 256u

struct obj {
	char     name[160];
	uint32_t depth;
	uint64_t len;
	uint32_t broken;
	uint64_t anomalies;
	uint8_t  anomaly_fmt;
};

struct run {
	struct obj o[MAXO];
	unsigned   n;
	int        rc;
	uint64_t   limit_hits, names_invalid;
};

static kof_engine *eng;

static int on_obj(const char *name, const void *b, uint64_t len, const struct kof_result *res, void *user)
{
	struct run *r = (struct run *)user;

	(void)b;
	if (r->n < MAXO) {
		struct obj *o = &r->o[r->n];
		size_t nl = strlen(name);

		/* the tail of the name: a deep tree's names are long, the tail tells the object */
		snprintf(o->name, sizeof o->name, "%s", nl >= sizeof o->name ? name + nl - (sizeof o->name - 1u) : name);
		o->depth = kobj_depth(name);
		o->len = len;
		o->broken = res ? res->broken : 0u;
		o->anomalies = res ? res->anomalies : 0u;
		o->anomaly_fmt = res ? res->anomaly_fmt : 0u;
	}
	r->n++;
	return 0;
}

static int scan(const struct cw *w, const struct kof_scan_option *opt, struct run *r)
{
	kof_scanner *sc;
	struct he_guard g;

	memset(r, 0, sizeof *r);
	if (!eng)
		eng = keng_open(HE_DB);
	sc = eng ? kscan_new(eng) : NULL;
	if (!sc || !he_guard_make(&g, w->p, w->n)) {
		kscan_free(sc);
		return -1;
	}
	r->rc = kscan_bytes(sc, g.p, g.n, "r.bin", opt, on_obj, r);
	r->limit_hits = kscan_stats(sc)->limit_hits;
	r->names_invalid = kscan_stats(sc)->names_invalid;
	he_guard_free(&g);
	kscan_free(sc);
	return 0;
}

static const struct obj *find(const struct run *r, const char *tail)
{
	unsigned i, k = r->n < MAXO ? r->n : MAXO;
	size_t tl = strlen(tail);

	for (i = 0; i < k; i++) {
		size_t nl = strlen(r->o[i].name);

		if (nl >= tl && !strcmp(r->o[i].name + nl - tl, tail))
			return &r->o[i];
	}
	return NULL;
}

static struct kof_scan_option opt0(void)
{
	struct kof_scan_option o = he_opt();

	o.max_resident_bytes = 128ull << 20;
	return o;
}

/* `n` bytes that tell a member apart and do not look like any format */
static uint8_t *fill(size_t n, unsigned k)
{
	uint8_t *p = (uint8_t *)malloc(n ? n : 1u);
	size_t i;

	if (p)
		for (i = 0; i < n; i++)
			p[i] = (uint8_t)('a' + (i * 7u + k) % 23u);
	return p;
}

/* A zip holding one deflate member (stored blocks of `d`): the object cap applies to what a member decodes to. */
static void zip_deflated(struct cw *w, const char *name, const void *d, size_t n)
{
	struct cw pk = { 0 };
	struct cw_ent e;

	cw_deflate_stored(&pk, d, n);
	memset(&e, 0, sizeof e);
	e.name = name;
	e.data = pk.p;
	e.len = pk.n;
	e.method = 8;
	e.crc = cw_crc32(d, n);
	e.claimed = 1;
	e.claim_packed = pk.n;
	e.claim_unpacked = n;
	cw_zip(w, &e, 1, NULL, NULL);
	cw_free(&pk);
}

/* ---- ZD-1: a member's own cut and the parse of its prefix ------------------------------------------------------------------------------------------- */

static int zd1(unsigned x)
{
	struct cw inner = { 0 }, outer = { 0 };
	struct run r;
	struct kof_scan_option o = opt0();
	uint8_t *payload = fill(200000u, 1);
	struct cw_ent e;
	const struct obj *m;

	if (!payload)
		return 9;
	memset(&e, 0, sizeof e);
	e.name = "p.bin";
	e.data = payload;
	e.len = 200000u;
	cw_zip(&inner, &e, 1, NULL, NULL);           /* a whole zip of 200 KB: its end record is at its end */
	zip_deflated(&outer, "inner.zip", inner.p, inner.n);
	o.max_object_bytes = x ? inner.n + 1u : 100000u;       /* x = 1: the control, the member is whole */
	CK(scan(&outer, &o, &r) == 0, "zd1: the scan ran");
	m = find(&r, ":inner.zip");
	CK(m != NULL, "zd1: the member was opened");
	if (m && !x) {
		char what[200];

		CK(m->len < inner.n, "zd1: the member is a prefix (%llu of %zu bytes)", (unsigned long long)m->len, inner.n);
		CK(m->broken != KOF_BROKEN_NONE, "zd1: a cut member is never clean");
		CK(r.limit_hits >= 1u, "zd1: the cut is counted (limit_hits %llu)", (unsigned long long)r.limit_hits);
		CK(m->anomaly_fmt == KOF_FMT_ZIP && (m->anomalies & KOF_ZIP_ANOM_NO_EOCD), "zd1: the prefix's parse still says it has no end record (fmt %u, anomalies %#llx)",
		   m->anomaly_fmt, (unsigned long long)m->anomalies);
		snprintf(what, sizeof what, "ZD-1: a zip member cut by its own cap reads broken %u (want LIMIT %u)", m->broken, KOF_BROKEN_LIMIT);
		/* KNOWN DEFECT ZD-1 (2026-11-22, M): pinned here; flips to a CK when st_verdict lets the object's own cut win over the parse's damage. */
		KM_CHECK(m->broken == KOF_BROKEN_LIMIT, what, "ZD-1");
	}
	if (m && x) {
		CK(m->len == inner.n && m->broken == KOF_BROKEN_NONE, "zd1 control: the whole member is clean (%llu bytes, broken %u)", (unsigned long long)m->len, m->broken);
		CK(find(&r, ":p.bin") != NULL, "zd1 control: the inner zip's member was opened");
	}
	cw_free(&inner);
	cw_free(&outer);
	free(payload);
	return he_fails != 0 || km_failed();
}

/* ---- DD: the depth allowance on an object that reads DAMAGED ----------------------------------------------------------------------------------------- */

#define DD_DEPTH 64u            /* scan_walk.c CHAIN_MAX: the allowance of a small child; the object at this depth may not open its child */

/* The tree: the zip at depth DD_DEPTH holds `leaf.bin` (and, x = 0, a second member whose data lies past the end: DATA_PAST_EOF), wrapped DD_DEPTH times. */
static int dd(unsigned x)
{
	struct cw cur = { 0 }, nxt;
	struct run r;
	struct kof_scan_option o = opt0();
	static const uint8_t leaf[] = "leaf member of the deepest zip";
	struct cw_ent e[2];
	unsigned d, i;
	const struct obj *deep = NULL;

	memset(e, 0, sizeof e);
	e[0].name = "leaf.bin";                             /* depth DD_DEPTH + 1: the child that is refused */
	e[0].data = leaf;
	e[0].len = sizeof leaf;
	e[1].name = "gone.bin";                             /* its headers claim 1 GiB: the data lies past the end of the file (DATA_PAST_EOF) */
	e[1].data = leaf;
	e[1].len = sizeof leaf;
	e[1].claimed = 1;
	e[1].claim_packed = 1u << 30;
	e[1].claim_unpacked = 1u << 30;
	cw_zip(&cur, e, x == 0u ? 2u : 1u, NULL, NULL);
	for (d = 0; d < DD_DEPTH; d++) {
		memset(&nxt, 0, sizeof nxt);
		memset(e, 0, sizeof e);
		e[0].name = "n.zip";
		e[0].data = cur.p;
		e[0].len = cur.n;
		cw_zip(&nxt, e, 1, NULL, NULL);
		cw_free(&cur);
		cur = nxt;
	}
	CK(!cur.oom, "dd: the tree was written (%zu bytes)", cur.n);
	CK(scan(&cur, &o, &r) == 0, "dd: the scan ran");
	for (i = 0; i < r.n && i < MAXO; i++)
		if (r.o[i].depth == DD_DEPTH)
			deep = &r.o[i];
	CK(deep != NULL, "dd: the object at depth %u was reported", DD_DEPTH);
	CK(find(&r, ":leaf.bin") == NULL, "dd: the child past the allowance was not walked");
	if (deep && x == 1u) {
		CK(deep->broken == KOF_BROKEN_LIMIT, "dd control: the refusal is the object's LIMIT (broken %u)", deep->broken);
		CK(r.limit_hits >= 1u, "dd control: and counted (limit_hits %llu)", (unsigned long long)r.limit_hits);
	}
	if (deep && x == 0u) {
		char what[200];

		CK(deep->broken == KOF_BROKEN_DAMAGED, "dd: the earlier reason, the parse's damage, stands (broken %u)", deep->broken);
		CK((deep->anomalies & KOF_ZIP_ANOM_DATA_PAST_EOF) != 0, "dd: the damage is the member past the end (anomalies %#llx)",
		   (unsigned long long)deep->anomalies);
		snprintf(what, sizeof what, "RSN-1: a child refused by the depth allowance under a DAMAGED object is not counted (limit_hits %llu)",
			 (unsigned long long)r.limit_hits);
		/* KNOWN DEFECT RSN-1 (2026-11-22, M): pinned here; flips to a CK when tree_mark_refused counts a refusal whatever `broken` already holds. */
		KM_CHECK(r.limit_hits >= 1u, what, "RSN-1");
	}
	cw_free(&cur);
	return he_fails != 0 || km_failed();
}

/* ---- CD: the parent's damage and a member's own cut, two objects of one archive ---------------------------------------------------------------------- */

static int cd(unsigned x)
{
	struct cw w = { 0 }, pk = { 0 };
	struct run r;
	struct kof_scan_option o = opt0();
	uint8_t *payload = fill(200000u, 3);
	static const uint8_t small[] = "a small member";
	struct cw_ent e[2];
	const struct obj *root, *big;

	(void)x;
	if (!payload)
		return 9;
	cw_deflate_stored(&pk, payload, 200000u);
	memset(e, 0, sizeof e);
	e[0].name = "big.bin";
	e[0].data = pk.p;
	e[0].len = pk.n;
	e[0].method = 8;
	e[0].crc = cw_crc32(payload, 200000u);
	e[0].claimed = 1;
	e[0].claim_packed = pk.n;
	e[0].claim_unpacked = 200000u;
	e[1].name = "gone.bin";
	e[1].data = small;
	e[1].len = sizeof small;
	e[1].claimed = 1;
	e[1].claim_packed = 1u << 30;
	e[1].claim_unpacked = 1u << 30;
	cw_zip(&w, e, 2, NULL, NULL);
	o.max_object_bytes = 100000u;
	CK(scan(&w, &o, &r) == 0, "cd: the scan ran");
	root = find(&r, "r.bin");
	big = find(&r, ":big.bin");
	CK(root && root->broken == KOF_BROKEN_DAMAGED && (root->anomalies & KOF_ZIP_ANOM_DATA_PAST_EOF),
	   "cd: the archive reads DAMAGED for the member past the end (broken %u, anomalies %#llx)", root ? root->broken : 99u,
	   root ? (unsigned long long)root->anomalies : 0ull);
	CK(big && big->len < 200000u && big->broken == KOF_BROKEN_LIMIT, "cd: the cut member reads its own LIMIT (len %llu, broken %u)",
	   big ? (unsigned long long)big->len : 0ull, big ? big->broken : 99u);
	CK(r.limit_hits >= 1u, "cd: the cut is counted (limit_hits %llu)", (unsigned long long)r.limit_hits);
	cw_free(&w);
	cw_free(&pk);
	free(payload);
	return he_fails != 0;
}

/* ---- the driver ----------------------------------------------------------------------------------------------------------------------------------- */

struct job {
	int (*fn)(unsigned);
	unsigned arg;
};

static int run_job(void *p)
{
	struct job *j = (struct job *)p;

	return j->fn(j->arg) ? 1 : 0;
}

int main(void)
{
	static const struct { int (*fn)(unsigned); unsigned n; const char *what; } groups[] = {
		{ zd1, 2, "ZD-1 cut + parse damage" },
		{ dd,  2, "RSN-1 depth + damage" },
		{ cd,  1, "parent damage + member cut" },
	};
	unsigned g, x, bad = 0;

	for (g = 0; g < sizeof groups / sizeof groups[0]; g++)
		for (x = 0; x < groups[g].n; x++) {
			struct job j = { groups[g].fn, x };
			struct he_status st = he_child(run_job, &j, 120);

			printf("%-28s %u %s\n", groups[g].what, x, he_how(st));
			bad |= !he_ok(st);
		}
	printf("reason_cross_stage: %s\n", bad ? "FAIL" : "ok");
	return bad ? 1 : 0;
}
