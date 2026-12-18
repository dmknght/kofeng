/*
 * db_load_store - what loading the diagnose packs keeps and what it costs (dbloader_packs.c load_diag_pack, diag_store_new,
 * diag_ids; kofdiag_load.c kof_diag_needs_bound).
 *
 *   slices          graph records of 1, 2 and 3 nodes with symbols, in one pack: each diagnose's nodes start where the last
 *                   one's ended and its strings where the last one's ended (DB-LOAD-FORM-NODES, MEM-6: the nodes were a slot
 *                   of KOF_DB_MAX_DIAG_NODE for every diagnose and the strings a slice of the record's length).
 *   store_follows   4096 one-block DATA forms: what keng_memory_db holds a form, against what one form costs to hold (its
 *                   decoded form, its hashes, its name, its table row). A form has no node and no string: the old store held
 *                   64 nodes and the whole record again for each (DB-LOAD-FORM-NODES 6 MiB, MEM-6 the pack a second time).
 *   bound_oracle    kof_diag_needs_bound against kof_diag_load itself: every record of a set of graph records (symbols, the old
 *                   sign names, declared symbols, unknown sections, a WHEN) and 40000 byte mutants of them load the same with
 *                   a store of EXACTLY the bound (a canary after it) as with the old store; a form's bound is 1 and no node.
 *   ids_across      a name taken in an earlier pack, taken again, and two names whose 32-bit ids collide: the first holder is
 *                   kept and named, every later one is refused and counted (the id test became a table lookup).
 *   id_cost         (DB-LOAD-ID-QUADRATIC) CPU of kof_db_load_diagnoses on 4096 distinct graph records against 1024: the old
 *                   scan of every kept id made the ratio about 16 (n^2), a lookup about 4.
 *
 * Why the earlier tests missed these: the memory tests (mem_diag_forms) asserted only that forms load and match and counted
 * growth across loads, never what one load holds per record (class c); no test loaded more than 700 diagnoses, and none
 * measured the cost of the id test at the bound of 4096 (class b).
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "form_pack.h"
#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/databases/dbloader.h"
#include "../../libkofeng/databases/dbloader_int.h"
#include "../../libkofeng/databases/pack/dbcore.h"
#include "../../libkofeng/detectors/linkage/kofdiag.h"
#include "../../libkofeng/kofcore/kofmod/kofdiagtree.h"
#include <kofmod/elf.h>

static int fails;
static char root[] = "build/test/db_load_store_XXXXXX";

#define CK(cond) do { \
	if (!(cond)) { \
		printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
		fails++; \
	} \
} while (0)

/* ---- records -------------------------------------------------------------------------- */

/* A graph record: n_node nodes in a chain from a root, node i naming a symbol of sym_len[i] bytes (0: none) and a value; then
 * the trailing part when `tail`: `n_old` old sign names, `n_ref` declared symbols of ref_len bytes, an unknown section, a WHEN. */
struct grec {
	const char *name;
	unsigned n_node, sym_len[8];
	int tail;
	unsigned n_old, n_ref, ref_len;
};

static size_t rec_graph(uint8_t *b, const struct grec *g)
{
	size_t nl = strlen(g->name), at = 0;
	unsigned i, k;

	b[at++] = (uint8_t)g->n_node;
	b[at++] = 0;
	b[at++] = KOF_DIAG_ANALYSIS_SYSCALL;
	b[at++] = (uint8_t)nl;
	memcpy(b + at, g->name, nl);
	at += nl;
	for (i = 0; i < g->n_node; i++) {
		uint16_t cap = (uint16_t)(i ? KGENOME_NUCLEO_MEM_READ : KGENOME_NUCLEO_NET_OPEN);
		unsigned sl = g->sym_len[i], alen = (sl ? 2u + sl : 0u) + 10u;

		b[at++] = (uint8_t)cap;
		b[at++] = (uint8_t)(cap >> 8);
		b[at++] = 0;
		b[at++] = 0;
		b[at++] = i ? (uint8_t)(i - 1u) : KOF_DIAG_NO_PARENT;
		b[at++] = 0;
		b[at++] = 0;
		b[at++] = (uint8_t)alen;
		if (sl) {
			b[at++] = KDIG_ATTR_SYM;
			b[at++] = (uint8_t)sl;
			for (k = 0; k < sl; k++)
				b[at++] = (uint8_t)('a' + (i + k) % 26u);
		}
		b[at++] = KDIG_ATTR_VALUE;
		b[at++] = 8;
		for (k = 0; k < 8u; k++)
			b[at++] = (uint8_t)(i * 8u + k);
	}
	if (!g->tail)
		return at;
	b[at++] = (uint8_t)g->n_old;
	for (i = 0; i < g->n_old; i++) {
		b[at++] = 3;
		b[at++] = 'o';
		b[at++] = 'l';
		b[at++] = (uint8_t)('a' + i);
	}
	if (g->n_ref) {
		b[at++] = KDIG_SEC_REFS;
		b[at++] = (uint8_t)(1u + g->n_ref * (1u + g->ref_len));
		b[at++] = (uint8_t)g->n_ref;
		for (i = 0; i < g->n_ref; i++) {
			b[at++] = (uint8_t)g->ref_len;
			for (k = 0; k < g->ref_len; k++)
				b[at++] = (uint8_t)('A' + (i + k) % 26u);
		}
	}
	b[at++] = 200;                  /* a tag this build does not know: skipped by its length */
	b[at++] = 3;
	b[at++] = 1;
	b[at++] = 2;
	b[at++] = 3;
	b[at++] = KDIG_SEC_WHEN;
	b[at++] = 10;
	b[at++] = (uint8_t)KOF_FACT_FORMAT;
	b[at++] = (uint8_t)(KOF_FACT_FORMAT >> 8);
	b[at++] = KOF_FMT_ELF;
	memset(b + at, 0, 7);
	at += 7;
	return at;
}

static int new_db(const char *tag, char *dir, size_t cap)
{
	snprintf(dir, cap, "%s/%s", root, tag);
	rm_all(dir);
	return kof_mkdir(dir, 0700) == 0 && copy_pack("build/test/databases-sigs", "sigs-amsi.ksig", dir);
}

/* ---- slices: the store follows the records ----------------------------------------------- */

static void slices(void)
{
	static const struct grec g[] = {
		{ "s_one", 1, { 5 }, 1, 0, 2, 4 },
		{ "s_two", 2, { 7, 0 }, 0, 0, 0, 0 },
		{ "s_three", 3, { 1, 2, 3 }, 1, 2, 1, 9 },
		{ "s_one_b", 1, { 0 }, 0, 0, 0, 0 },
	};
	uint8_t buf[4][1024], *rec[4];
	size_t rl[4];
	char db[400];
	struct kof_engine *e;
	unsigned i;

	for (i = 0; i < 4; i++) {
		rec[i] = buf[i];
		rl[i] = rec_graph(buf[i], &g[i]);
	}
	if (!new_db("slices", db, sizeof db))
		return;
	write_kdig(db, "diag-slices.kdig", rec, rl, 4);
	e = kof_db_load(db);
	CK(e && e->n_diag == 4u && kdb_diag_refused(e) == 0u);
	for (i = 0; e && i + 1u < e->n_diag; i++) {
		const struct kof_diag *a = &e->diag[i], *b = &e->diag[i + 1u];

		/* the nodes of the next diagnose start where this one's end */
		CK(b->node == a->node + a->n_node);
		CK(a->n_node == g[i].n_node);
	}
	/* the strings of the next record start after this one's: s_one's symbol (5 + 1) and two refs (4 + 1 each), plus the byte a
	 * store of its own always has; s_two's first node names the next string */
	if (e && e->n_diag == 4u) {
		CK(e->diag[0].node[0].sym && !strcmp(e->diag[0].node[0].sym, "abcde"));
		CK(e->diag[0].n_ref == 2u && !strcmp(e->diag[0].ref[1], "BCDE"));
		CK(e->diag[1].node[0].sym == e->diag[0].node[0].sym + 6 + 5 + 5 + 1);
		CK(e->diag[2].n_ref == 1u && e->diag[2].node[2].sym && !strcmp(e->diag[2].node[2].sym, "cde"));
	}
	printf("  slices: %u graph diagnoses, nodes and strings laid end to end\n", e ? (unsigned)e->n_diag : 0u);
	kof_db_free(e);
	rm_all(db);
}

/* ---- store_follows: what one form is held for ---------------------------------------------- */

static uint64_t forms_db_bytes(const char *tag, unsigned n)
{
	char db[400], name[32];
	uint8_t **rec = calloc(n, sizeof *rec);
	size_t *rl = calloc(n, sizeof *rl);
	uint64_t held = 0;
	kof_engine *eng;
	unsigned i;

	if (!rec || !rl || !new_db(tag, db, sizeof db)) {
		free(rec);
		free(rl);
		return 0;
	}
	for (i = 0; i < n; i++) {
		rec[i] = malloc(KOF_FORM_MAX_WIRE + 1024u);
		snprintf(name, sizeof name, "f%u", i);
		rl[i] = form_record_in(rec[i], name, i, 1, KOF_SCAN_ELF_DATA);
	}
	write_kdig(db, "diag-forms.kdig", rec, rl, n);
	eng = keng_open(db);
	CK(eng && kdb_diagnoses(eng) == n);
	if (eng)
		held = keng_memory_db(eng);
	keng_close(eng);
	for (i = 0; i < n; i++)
		free(rec[i]);
	free(rec);
	free(rl);
	rm_all(db);
	return held;
}

static void store_follows(void)
{
	const unsigned n = 4096u;
	uint64_t one = forms_db_bytes("forms1", 1), many = forms_db_bytes("forms4096", n);
	uint64_t per = many > one ? (many - one) / (n - 1u) : 0;
	/* what holding one form needs: its table row, its name slot, its hashes twice over (the form's blocks are copied into the
	 * set's pool and the in-memory index), its decoded form; the 64 nodes (1536 bytes) and the record again (about 560) of
	 * the old store are not in it */
	const uint64_t need = sizeof(struct kof_diag) + KOF_DB_DIAG_NAME + 4u * 2u * KOF_MUTATION_MAX_HASH + 1024u;

	printf("  store_follows: keng_memory_db 1 form %llu B, %u forms %llu B: %llu B a form (bound %llu)\n",
	       (unsigned long long)one, n, (unsigned long long)many, (unsigned long long)per, (unsigned long long)need);
	CK(one && many);
	CK(per <= need);
}

/* ---- bound_oracle: the bound is what the load takes ----------------------------------------- */

static uint32_t rng_state = 0x1234567u;

static uint32_t rnd(void)
{
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 17;
	rng_state ^= rng_state << 5;
	return rng_state;
}

/* Load with the old store (64 nodes, record length + 1) and with exactly the bound; both answers must be the same record. */
static int same_load(const uint8_t *r, size_t n, unsigned *loaded)
{
	static struct kof_diag_node na[KOF_DB_MAX_DIAG_NODE], nb[KOF_DB_MAX_DIAG_NODE + 1u];
	static char name_a[KOF_DB_DIAG_NAME], name_b[KOF_DB_DIAG_NAME];
	struct kof_diag da, db;
	uint32_t bn = 0, bound = kof_diag_needs_bound(kof_buf_make(r, n), &bn);
	char *sa = malloc(n + 1u), *sb = malloc((size_t)bound + 16u);
	int oka, okb, same = 1;
	unsigned i;

	if (!sa || !sb) {
		free(sa);
		free(sb);
		return 0;
	}
	memset(sb + bound, 0xA5, 16);
	memset(nb, 0x5A, sizeof nb);
	{
		const struct kof_diag_store st = { na, name_a, sa, KOF_DB_DIAG_NAME, (uint32_t)n + 1u, KOF_DB_MAX_DIAG_NODE };
		const struct kof_diag_store sq = { nb, name_b, sb, KOF_DB_DIAG_NAME, bound,
						   (uint8_t)(bn <= KOF_DB_MAX_DIAG_NODE ? bn : 0u) };

		oka = kof_diag_load(kof_buf_make(r, n), &da, &st);
		okb = kof_diag_load(kof_buf_make(r, n), &db, &sq);
	}
	if (oka != okb)
		same = 0;
	for (i = 0; i < 16u; i++)
		if ((uint8_t)sb[bound + i] != 0xA5u)
			same = 0;               /* written past the bound */
	if (bn <= KOF_DB_MAX_DIAG_NODE && nb[bn].cap != 0x5A5Au)
		same = 0;                       /* a node written past the count */
	if (oka && okb) {
		*loaded += 1u;
		same &= da.n_node == db.n_node && da.n_ref == db.n_ref && da.n_when == db.n_when && da.n_needcap == db.n_needcap &&
			!strcmp(da.name, db.name) && (da.form == NULL) == (db.form == NULL);
		for (i = 0; same && i < da.n_node; i++)
			same &= na[i].cap == nb[i].cap && na[i].parent == nb[i].parent && na[i].val == nb[i].val &&
				(na[i].sym == NULL) == (nb[i].sym == NULL) && (!na[i].sym || !strcmp(na[i].sym, nb[i].sym));
		for (i = 0; same && i < da.n_ref; i++)
			same &= !strcmp(da.ref[i], db.ref[i]);
	}
	if (oka)
		kof_diag_form_free(&da);
	if (okb)
		kof_diag_form_free(&db);
	free(sa);
	free(sb);
	return same;
}

static void bound_oracle(void)
{
	static const struct grec g[] = {
		{ "o_plain", 1, { 0 }, 0, 0, 0, 0 },
		{ "o_syms", 4, { 1, 40, 0, 254 - 12 }, 1, 3, 0, 0 },
		{ "o_refs", 2, { 0, 0 }, 1, 0, 5, KOF_DIAG_NEED_LEN - 1u },
		{ "o_all", 8, { 3, 3, 3, 3, 3, 3, 3, 3 }, 1, 8, 8, 12 },
	};
	uint8_t base[8][2048], m[2100], form[KOF_FORM_MAX_WIRE + 1024];
	size_t bl[8], fl;
	unsigned i, k, bad = 0, loaded = 0, total = 0;
	uint32_t bn = 7;

	for (i = 0; i < 4; i++)
		bl[i] = rec_graph(base[i], &g[i]);
	fl = form_record_in(form, "o_form", 3, 2, KOF_SCAN_ELF_DATA);
	/* tight answers: a form takes one byte and no node; a graph its symbols and refs with their terminators, plus one */
	CK(kof_diag_needs_bound(kof_buf_make(form, fl), &bn) == 1u && bn == 0u);
	CK(kof_diag_needs_bound(kof_buf_make(base[1], bl[1]), &bn) == 1u + 2u + 41u + 243u && bn == 4u);
	CK(kof_diag_needs_bound(kof_buf_make(base[2], bl[2]), &bn) == 1u + 5u * KOF_DIAG_NEED_LEN && bn == 2u);
	CK(kof_diag_needs_bound(kof_buf_make(base[0], 3), &bn) == 4u && bn == 0u);
	for (i = 0; i < 4; i++) {
		CK(same_load(base[i], bl[i], &loaded));
		total++;
	}
	CK(loaded == 4u);
	CK(same_load(form, fl, &loaded));
	/* mutants: flip, set, cut or grow, one to three times */
	for (k = 0; k < 40000u; k++) {
		unsigned src = rnd() % 4u, edits = 1u + rnd() % 3u, e;
		size_t n = bl[src];

		memcpy(m, base[src], n);
		for (e = 0; e < edits; e++) {
			size_t at = n ? rnd() % n : 0;

			switch (rnd() % 4u) {
			case 0: m[at] ^= (uint8_t)(1u << (rnd() % 8u)); break;
			case 1: m[at] = (uint8_t)rnd(); break;
			case 2: n = at; break;
			default:
				if (n < sizeof m - 4u) {
					m[n] = (uint8_t)rnd();
					n++;
				}
			}
		}
		total++;
		if (!same_load(m, n, &loaded))
			bad++;
	}
	printf("  bound_oracle: %u records (%u loaded), %u where the bound and the load disagree\n", total, loaded, bad);
	CK(bad == 0);
}

/* ---- ids_across: the first holder of an id is kept ----------------------------------------- */

/* Two different names with one 32-bit id: random names of ten letters until two meet (about 80000 by the birthday bound; the
 * table holds a million and the search stops at half of it). */
static void colliding_names(char *a, char *b, size_t cap)
{
	enum { SLOTS = 1u << 20, LEN = 10 };
	uint32_t *id = calloc(SLOTS, sizeof *id), n, s;
	char (*nm)[LEN + 1] = calloc(SLOTS / 2u + 1u, sizeof *nm);
	uint32_t *who = calloc(SLOTS, sizeof *who);

	a[0] = b[0] = 0;
	for (n = 1; id && who && nm && n < SLOTS / 2u; n++) {
		uint32_t h, k;

		for (k = 0; k < LEN; k++)
			nm[n][k] = (char)('a' + rnd() % 26u);
		nm[n][LEN] = 0;
		h = kof_diag_id32_(nm[n]);
		for (s = h & (SLOTS - 1u); who[s]; s = (s + 1u) & (SLOTS - 1u))
			if (id[s] == h && strcmp(nm[who[s]], nm[n])) {
				snprintf(a, cap, "%s", nm[who[s]]);
				snprintf(b, cap, "%s", nm[n]);
				n = SLOTS;
				break;
			}
		if (n == SLOTS)
			break;
		id[s] = h;
		who[s] = n;
	}
	free(id);
	free(who);
	free(nm);
}

static void ids_across(void)
{
	char ca[32], cb[32], db[400];
	struct grec ga[3] = { { "x", 1, { 0 }, 0, 0, 0, 0 }, { "y", 1, { 0 }, 0, 0, 0, 0 }, { NULL, 1, { 0 }, 0, 0, 0, 0 } };
	struct grec gb[4] = { { "x", 2, { 0 }, 0, 0, 0, 0 }, { "z", 1, { 0 }, 0, 0, 0, 0 }, { "x", 3, { 0 }, 0, 0, 0, 0 },
			      { NULL, 2, { 0 }, 0, 0, 0, 0 } };
	uint8_t ba[3][256], bb[4][256], *ra[3], *rb[4];
	size_t la[3], lb[4];
	struct kof_engine *e;
	unsigned i, nx = 0;

	colliding_names(ca, cb, sizeof ca);
	CK(ca[0] && cb[0] && strcmp(ca, cb) && kof_diag_id32_(ca) == kof_diag_id32_(cb));
	ga[2].name = ca;
	gb[3].name = cb;
	for (i = 0; i < 3; i++) {
		ra[i] = ba[i];
		la[i] = rec_graph(ba[i], &ga[i]);
	}
	for (i = 0; i < 4; i++) {
		rb[i] = bb[i];
		lb[i] = rec_graph(bb[i], &gb[i]);
	}
	if (!new_db("ids", db, sizeof db))
		return;
	write_kdig(db, "diag-a.kdig", ra, la, 3);
	write_kdig(db, "diag-b.kdig", rb, lb, 4);
	e = kof_db_load(db);
	CK(e && e->n_diag == 4u && kdb_diag_collisions(e) == 3u && kdb_diag_refused(e) == 0u);
	for (i = 0; e && i < e->n_diag; i++) {
		if (!strcmp(e->diag[i].name, "x")) {
			nx++;
			CK(e->diag[i].n_node == 1u);    /* pack a's, the first holder */
		}
		CK(strcmp(e->diag[i].name, cb) != 0);
	}
	CK(nx == 1u);
	CK(e && kdb_diagnose_name(e, kof_diag_id32_(ca)) && !strcmp(kdb_diagnose_name(e, kof_diag_id32_(ca)), ca));
	printf("  ids_across: %s and %s share id %08x; kept the first of every id\n", ca, cb, (unsigned)kof_diag_id32_(ca));
	kof_db_free(e);
	rm_all(db);
}

/* ---- id_cost: the id test is a lookup ------------------------------------------------------- */

static double load_cpu(const char *dir)
{
	struct timespec a, b;
	struct kof_engine *e = calloc(1, sizeof *e);

	if (!e)
		return 0;
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &a);
	kof_db_load_diagnoses(e, dir);
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &b);
	CK(e->n_diag >= 1u);
	kof_db_free_tables(e);
	return (double)(b.tv_sec - a.tv_sec) + (double)(b.tv_nsec - a.tv_nsec) * 1e-9;
}

static double median_load(const char *dir)
{
	double t[7], x;
	unsigned i, j;

	for (i = 0; i < 7u; i++)
		t[i] = load_cpu(dir);
	for (i = 1; i < 7u; i++)
		for (j = i; j && t[j - 1u] > t[j]; j--) {
			x = t[j];
			t[j] = t[j - 1u];
			t[j - 1u] = x;
		}
	return t[3];
}

static void graph_pack(const char *dir, unsigned n)
{
	uint8_t **rec = calloc(n, sizeof *rec);
	size_t *rl = calloc(n, sizeof *rl);
	char name[32];
	unsigned i;

	for (i = 0; rec && rl && i < n; i++) {
		struct grec g = { name, 1, { 0 }, 0, 0, 0, 0 };

		snprintf(name, sizeof name, "g%u", i);
		rec[i] = malloc(128);
		rl[i] = rec_graph(rec[i], &g);
	}
	write_kdig(dir, "diag-g.kdig", rec, rl, n);
	for (i = 0; rec && i < n; i++)
		free(rec[i]);
	free(rec);
	free(rl);
}

static void id_cost(void)
{
	char d1[400], d4[400];
	double t1, t4;

	snprintf(d1, sizeof d1, "%s/cost1024", root);
	snprintf(d4, sizeof d4, "%s/cost4096", root);
	if (kof_mkdir(d1, 0700) || kof_mkdir(d4, 0700))
		return;
	graph_pack(d1, 1024u);
	graph_pack(d4, 4096u);
	t1 = median_load(d1);
	t4 = median_load(d4);
	printf("  id_cost: 1024 diagnoses %.3f ms, 4096 %.3f ms (CPU, median of 7): ratio %.1f (n log n about 4, n^2 about 16)\n",
	       t1 * 1e3, t4 * 1e3, t1 > 0 ? t4 / t1 : 0.0);
	CK(t1 > 0 && t4 / t1 < 8.0);
	rm_all(d1);
	rm_all(d4);
}

int main(void)
{
	if (!mkdtemp(root))
		return 2;
	slices();
	store_follows();
	bound_oracle();
	ids_across();
	id_cost();
	rm_all(root);
	return fails != 0;
}
