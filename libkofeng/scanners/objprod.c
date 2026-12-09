/*
 * objprod.c - see objprod.h.
 */
#define _GNU_SOURCE


#include "../kofcore/kofdebug.h"
#include "scan_int.h"
#include "objctx_int.h"
#include <phenotype/diag_scan.h>
#include <genotype/image/elf_image.h>
#include "objprod.h"
#include <stdlib.h>
#include <string.h>

struct kof_prod {
	uint32_t refs;
	/* The parent's bytes, held because the graph and the apihash read them
	 * for as long as they live. */
	struct kof_objsrc        *src;
	struct kgenome_diag_scan *graph;
	/* The graph let go of the walk's ledger when it is freed, so the walk
	 * lives exactly as long as the graph does. Not adopted by a view: its
	 * trace is in the parent's coordinates. */
	struct kgenome_diag_walk *walk;
	struct kgenome_diag_apihash_set   *apihash;
	/* The parent's import set (oc_impsearch), adopted by the view: an import set is the parent's, the view's bytes moved */
	struct kgenome_impsearch *impsearch;
	/* The parent's symbol records (oc_tables, fix_pipe package 8), adopted by the view: the records are the parent's file's, the view is not
	 * parsed again (its header is the parent's over bytes that moved). A view reads values from them, no name (R: the view's symbol block is the
	 * parent's, declared; its library spans are declared; embed does not open a view). */
	struct kgenome_elf_tables *tables;
	/* The routes the graph was made by (sc->obj.diag.run): it goes with the graph, or a view's nucleo gate would read a
	 * graph without knowing what made it (objctx_diag_gate.c). */
	unsigned run;

	uint32_t n_diag, bm;
	uint8_t *bits;          /* hit, gate, unk - bm bytes each      */
	uint8_t *n_bind;
	uint16_t (*bind)[KOF_DB_MAX_DIAG_NODE];
	/* What the record cost the scan's ledger (the memory cap is one number, kofeng/CLAUDE.md), and whose,
	 * so it goes back when the last view that holds it is destroyed (E-PROD). */
	struct kof_scanner *sc;
	uint64_t held;
};

void kof_prod_unref(struct kof_prod *p)
{
	if (!p || --p->refs)
		return;
	/* Graph first: freeing it touches the walk it was bound to. */
	kgenome_diag_scan_free(p->graph);
	kgenome_diag_walk_free(p->walk);
	kgenome_diag_apihash_free(p->apihash);
	if (p->impsearch) {
		kgenome_impsearch_free(p->impsearch, NULL);
		free(p->impsearch);
	}
	if (p->tables) {
		kgenome_elf_tables_free(p->tables, NULL);
		free(p->tables);
	}
	free(p->bits);
	free(p->n_bind);
	free(p->bind);
	kof_src_unref(p->src);
	if (p->held) {
		KOF_MEM_TRACE("parent product released: %llu bytes", (unsigned long long)p->held);
		oc_scan_release(p->sc, p->held);
	}
	free(p);
}

static struct kof_prod *prod_take(struct kof_scanner *sc)
{
	struct kof_prod *p = calloc(1, sizeof *p);
	uint32_t n = sc->diag.cap ? sc->diag.cap : 1u, bm = sc->diag.bm ? sc->diag.bm : 1u;

	if (!p)
		return NULL;
	p->refs = 1;
	p->n_diag = sc->diag.cap;
	p->bm = bm;
	/* The record is charged like every other allocation of a scan, and refused when it does not fit: the
	 * caller says so (kof_prod_publish) and the view goes without the parent's analysis. */
	{
		const uint64_t cost = (uint64_t)sizeof *p + 3u * (uint64_t)bm + n + (uint64_t)n * sizeof *p->bind;

		if (cost > oc_scan_room(sc)) {
			free(p);
			return NULL;
		}
		scan_charge(sc, cost);
		p->sc = sc;
		p->held = cost;
		KOF_MEM_TRACE("parent product taken for the view: %llu bytes charged (graph moved, not copied)", (unsigned long long)cost);
	}
	p->bits = malloc(3u * (size_t)bm);
	p->n_bind = malloc(n);
	p->bind = malloc((size_t)n * sizeof *p->bind);
	if (!p->bits || !p->n_bind || !p->bind) {
		kof_prod_unref(p);
		return NULL;
	}
	memcpy(p->bits, sc->diag.hit, bm);
	memcpy(p->bits + bm, sc->diag.gate, bm);
	memcpy(p->bits + 2u * bm, sc->diag.unk, bm);
	memcpy(p->n_bind, sc->diag.n_bind, n);
	memcpy(p->bind, sc->diag.bind, (size_t)n * sizeof *p->bind);
	/*
	 * MOVED, NOT COPIED. These are the parent's products and the parent has
	 * no further use for them: its pipeline is over, its result is built,
	 * and the next thing the scanner does is begin another object. The
	 * scanner's fields are cleared so that beginning it does not free them.
	 */
	if (sc->obj.diag.graph && sc->cur.src && !sc->cur.prod_borrowed) {
		p->graph = sc->obj.diag.graph;
		/* the graph leaves the object's account: a product is charged to no object (its record is, `held` above) */
		oc_scan_release(sc, kgenome_diag_scan_account(p->graph, NULL, NULL));
		p->walk = sc->obj.diag.walk;
		/* the walk's ledger is the object's (sc->obj, wiped when the next object begins): the walk lets go of it, and the bytes go back to the scanner
		 * as it is released (walk_account, objctx_diag.c) - a product is charged to no object, as the graph moved with it is not */
		kgenome_diag_walk_hold_ledger(p->walk, NULL);
		p->run = sc->obj.diag.run;
		p->src = kof_src_ref(sc->cur.src);
		sc->obj.diag.graph = NULL;
		sc->obj.diag.walk = NULL;
		sc->obj.diag.gr_n = 0;
	}
	if (sc->obj.impsearch && !sc->cur.prod_borrowed) {
		p->impsearch = sc->obj.impsearch;       /* moved: the scanner's charge goes back now, the product holds the bytes */
		oc_scan_release(sc, kgenome_impsearch_bytes(p->impsearch));
		sc->obj.impsearch = NULL;
	}
	if (sc->obj.tables && !sc->cur.prod_borrowed) {
		p->tables = sc->obj.tables;             /* moved, as the import set: the scanner's charge goes back now, the product holds the records */
		oc_scan_release(sc, kgenome_elf_tables_bytes(p->tables));
		sc->obj.tables = NULL;
	}
	if (sc->obj.diag.apihash && !sc->cur.prod_borrowed) {
		p->apihash = sc->obj.diag.apihash;
		if (!p->src && sc->cur.src)
			p->src = kof_src_ref(sc->cur.src);
		sc->obj.diag.apihash = NULL;
	}
	return p;
}

void kof_prod_publish(struct kof_scanner *sc)
{
	struct kof_prod *p = NULL;
	uint32_t i;

	for (i = 0; i < sc->child.n; i++) {
		struct kof_objsrc *k = sc->child.list[i];

		if (kof_src_level_of(k) != KOF_LEVEL_NORMALIZE || !kof_src_desc_of(k))
			continue;
		if (!p) {
			p = prod_take(sc);
			if (!p) {
				/* The view arrives with none of the parent's analysis, and it is not re-derived
				 * from the view's bytes (objprod.h): that is evidence withheld, and it is said.
				 * The parent's result is already built, so this reaches kof_stats.limit_hits
				 * (norm_defect_engine N7). */
				oc_scan_limit(sc);
				return;
			}
		} else {
			p->refs++;
		}
		kof_src_declare_prod(k, p);
	}
}

void kof_prod_adopt(struct kof_scanner *sc, const struct kof_prod *p)
{
	uint32_t n = sc->diag.cap ? sc->diag.cap : 1u, bm = sc->diag.bm ? sc->diag.bm : 1u;

	sc->cur.prod = p;
	/* A database of a different size is a different scanner's: nothing to
	 * adopt, and nothing is derived either. */
	if (p->n_diag == sc->diag.cap && p->bm == bm) {
		memcpy(sc->diag.hit, p->bits, bm);
		memcpy(sc->diag.gate, p->bits + bm, bm);
		memcpy(sc->diag.unk, p->bits + 2u * bm, bm);
		memcpy(sc->diag.n_bind, p->n_bind, n);
		memcpy(sc->diag.bind, p->bind, (size_t)n * sizeof *p->bind);
	}
	/*
	 * ALL THREE LATCHED, whether or not the parent took them: a latch says
	 * "this is settled for the object", and for a view it is settled by what
	 * the parent found. Left open, the first reader would run the analysis on
	 * the view's bytes - the very thing this exists to prevent.
	 */
	sc->obj.latch[KOF_OL_DIAG] = 1;
	sc->obj.latch[KOF_OL_DIAG_GATE] = 1;
	sc->obj.latch[KOF_OL_APIHASH] = 1;
	sc->obj.diag.graph = p->graph;
	sc->obj.diag.run = p->graph ? p->run : 0u;
	sc->obj.diag.apihash = p->apihash;
	sc->obj.impsearch = p->impsearch;
	sc->obj.latch[KOF_OL_IMPSEARCH] = 1;    /* the parent's: not made again from the view's bytes */
	sc->obj.tables = p->tables;
	sc->obj.latch[KOF_OL_TABLES] = 1;       /* the parent's records: not parsed again from the view's bytes (oc_tables) */
	sc->cur.prod_borrowed = 1;
}

void kof_prod_unadopt(struct kof_scanner *sc)
{
	if (!sc->cur.prod_borrowed)
		return;
	sc->obj.diag.graph = NULL;
	sc->obj.diag.apihash = NULL;
	sc->obj.impsearch = NULL;
	sc->obj.tables = NULL;
	sc->cur.prod = NULL;
	sc->cur.prod_borrowed = 0;
}
