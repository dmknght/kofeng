/*
 * lineageview_prop - kof_lineageview_build (analyzers/lineageview.c) against an INDEPENDENT oracle over random record sets (lgcause, 2026-11-26).
 *
 * The question (owner): can a correct engine graph be drawn wrong - a wrong L number, an edge on the wrong node, a dropped edge, two nodes
 * merged? The oracle here is written from the contract in lineageview.h and the DESIGN comment above kof_lineageview_build, not from the code:
 *   NODES   exactly the records whose `at` is in [off, off+len); a node's off is its record's at. L<k> is the k-th in PROGRAM order (lgfix1,
 *           LGC-9): repeatedly the first by (at, record index) of the unplaced records whose producers inside - by a link that is neither
 *           UNDRAWN nor RETREAT - are all placed; when none is, the first unplaced (a cycle broken at the lowest address).
 *   EDGES   exactly one per input of a node inside whose producer is a record inside and which is not KGENOME_DIAG_IN_UNDRAWN, from L(producer)
 *           to L(consumer) - as a multiset (two inputs from one producer are two edges); retreating exactly when the input says
 *           KGENOME_DIAG_IN_RETREAT or L(to) <= L(from).
 *   ROWS    one per input of every node inside (n_note), each row's node the consumer's L, and the row an edge names points back at it.
 * 2000 random sets: 1..14 records, sites drawn from a small range so ties and duplicates happen, 0..6 inputs each (the view and lin_in both),
 * producers inside, outside, the stack, past n_lin; UNDRAWN on a third. A failure prints the seed.
 *
 * Result on the tree of 2026-11-26: see the report (lgcause). It is evidence for the viewer half of the question, not a fix.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/analyzers/lineageview.h"
#include <phenotype/diag_scan.h>
#include <phenotype/diag_vocab.h>
#include <celllysis/nucleo.h>

static int fails;
static unsigned long long rs = 88172645463325252ull;

static unsigned rnd(unsigned n)
{
	rs ^= rs << 13;
	rs ^= rs >> 7;
	rs ^= rs << 17;
	return (unsigned)(rs % n);
}

#define NREC 14u
#define NIN  6u

static void one(unsigned seed)
{
	struct kof_diag_lineage_rec lin[NREC];
	struct kof_diag_lineage_in all[NREC * NIN];
	struct kof_lineageview_req rq;
	struct kgenome_gv gv;
	uint32_t n = 1u + rnd(NREC), i, k, nall = 0, inside = 0, Lof[NREC], want_rows = 0, want_edges = 0;
	uint64_t off = rnd(8), len = 4u + rnd(12);
	uint32_t ecount[NREC][NREC], rcount[NREC][NREC];
	int bad = 0;

	memset(lin, 0, sizeof lin);
	memset(ecount, 0, sizeof ecount);
	memset(rcount, 0, sizeof rcount);
	for (i = 0; i < n; i++) {
		struct kof_diag_lineage_rec *r = &lin[i];
		uint32_t m = rnd(NIN + 1u);

		r->at = rnd(24);
		r->cap = KGENOME_NUCLEO_HEAP;
		r->in_first = nall;
		r->n_all = m;
		for (k = 0; k < m; k++) {
			struct kof_diag_lineage_in *x = &all[nall++];
			unsigned w = rnd(10);

			x->from = w < 7u ? (uint16_t)rnd(n) : w == 7u ? KGENOME_DIAG_FROM_STACK : w == 8u ? (uint16_t)(n + rnd(5)) : 0xffffu;
			x->role = (uint8_t)(1u + rnd(5));
			x->how = rnd(2) ? KGENOME_DIAG_LINK_PROVEN : KGENOME_DIAG_LINK_MAY;
			x->kind = rnd(2) ? KGENOME_DIAG_KIND_SHARED : KGENOME_DIAG_KIND_PRODUCED;
			x->flags = (uint8_t)((rnd(3) == 0 ? KGENOME_DIAG_IN_UNDRAWN : 0) | (rnd(4) == 0 ? KGENOME_DIAG_IN_RETREAT : 0));
			x->param = (uint8_t)rnd(3);
			if (k < 4u)
				r->in[r->n_in++] = *x;
		}
	}
	/* the oracle: L numbers in program order (the contract above), by a plain repeated scan */
	for (i = 0; i < n; i++) {
		Lof[i] = 0xffffffffu;
		inside += lin[i].at >= off && lin[i].at - off < len;
	}
	for (k = 0; k < inside; k++) {
		uint32_t best = n, bestany = n;

		for (i = 0; i < n; i++) {
			uint32_t q2, ready = 1;

			if (!(lin[i].at >= off && lin[i].at - off < len) || Lof[i] != 0xffffffffu)
				continue;
			for (q2 = 0; q2 < lin[i].n_all; q2++) {
				const struct kof_diag_lineage_in *y = &all[lin[i].in_first + q2];

				if (y->from < n && y->from != i && lin[y->from].at >= off && lin[y->from].at - off < len && Lof[y->from] == 0xffffffffu &&
				    !(y->flags & (KGENOME_DIAG_IN_UNDRAWN | KGENOME_DIAG_IN_RETREAT)))
					ready = 0;
			}
			if (bestany == n || lin[i].at < lin[bestany].at)
				bestany = i;
			if (ready && (best == n || lin[i].at < lin[best].at))
				best = i;
		}
		Lof[best != n ? best : bestany] = k;
	}
	for (i = 0; i < n; i++) {
		if (Lof[i] == 0xffffffffu)
			continue;
		for (k = 0; k < lin[i].n_all; k++) {
			const struct kof_diag_lineage_in *x = &all[lin[i].in_first + k];

			want_rows++;
			if (x->from < n && Lof[x->from] != 0xffffffffu && !(x->flags & KGENOME_DIAG_IN_UNDRAWN)) {
				ecount[Lof[x->from]][Lof[i]]++;
				rcount[Lof[x->from]][Lof[i]] += (x->flags & KGENOME_DIAG_IN_RETREAT) || Lof[i] <= Lof[x->from];
				want_edges++;
			}
		}
	}
	memset(&rq, 0, sizeof rq);
	rq.lin = lin;
	rq.n_lin = n;
	rq.off = off;
	rq.len = len;
	rq.lin_in = all;
	rq.n_lin_in = nall;
	if (kof_lineageview_build(&rq, &gv) != KGENOME_OK) {
		printf("  FAIL seed %u: build status %d\n", seed, (int)gv.status);
		fails++;
		return;
	}
	if (gv.n_node != inside) {
		printf("  FAIL seed %u: nodes %u want %u\n", seed, gv.n_node, inside);
		bad = 1;
	}
	for (i = 0; i < n && !bad; i++)
		if (Lof[i] != 0xffffffffu) {
			char id[16];

			snprintf(id, sizeof id, "L%u", Lof[i]);
			if (gv.node[Lof[i]].off != lin[i].at || strcmp(gv.node[Lof[i]].id, id)) {
				printf("  FAIL seed %u: record %u is %s at 0x%llx, the drawing has %s at 0x%llx\n", seed, i, id,
				       (unsigned long long)lin[i].at, gv.node[Lof[i]].id, (unsigned long long)gv.node[Lof[i]].off);
				bad = 1;
			}
		}
	if (!bad && gv.n_edge != want_edges) {
		printf("  FAIL seed %u: edges %u want %u\n", seed, gv.n_edge, want_edges);
		bad = 1;
	}
	for (k = 0; k < gv.n_edge && !bad; k++) {
		const struct kgenome_gv_edge *e = &gv.edge[k];

		if (e->from >= inside || e->to >= inside || !ecount[e->from][e->to]) {
			printf("  FAIL seed %u: edge L%u->L%u is no input\n", seed, e->from, e->to);
			bad = 1;
			break;
		}
		ecount[e->from][e->to]--;
		if (e->loop == KGENOME_GV_LOOP_RETREAT ? !rcount[e->from][e->to]-- : ecount[e->from][e->to] < rcount[e->from][e->to]) {
			printf("  FAIL seed %u: edge L%u->L%u retreat flag %d\n", seed, e->from, e->to, (int)e->loop);
			bad = 1;
		}
	}
	if (!bad && gv.n_note != want_rows) {
		printf("  FAIL seed %u: rows %u want %u\n", seed, gv.n_note, want_rows);
		bad = 1;
	}
	for (k = 0; k < gv.n_note && !bad; k++)
		if (gv.note[k].link && (gv.note[k].link > gv.n_edge || gv.edge[gv.note[k].link - 1u].to != gv.note[k].node)) {
			printf("  FAIL seed %u: row %u names edge %u of another node\n", seed, k, gv.note[k].link);
			bad = 1;
		}
	fails += bad;
	kgenome_gv_free(&gv, NULL);
}

int main(void)
{
	unsigned s;

	for (s = 0; s < 2000u; s++)
		one(s);
	printf("lineageview_prop: %d failure(s) in 2000 random record sets\n", fails);
	return fails != 0;
}
