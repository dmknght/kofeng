/*
 * OLD-DISEASE (owner, 2026-10-28): the parts of this file about diseases are the OLD logic - a disease as (maltype, free-text behaviour path), its id
 * and its records in the pack. The NEW disease is the pair (ACT, OBJ) of kofmod/diseaselist.h and has no text. Nothing is removed yet: this is marked
 * for review and removal in the disease rework (changing the pack layout or version is the owner's decision). `grep -rn OLD-DISEASE` lists every marked place.
 *
 * objctx_diag.c - the diagnose analysis and the symbol block, as a module sees them.
 *
 * WHAT THIS SERVES: the calls a rule makes to ask what a diagnose found (kof_diag, kof_diag_share, kgenome_diag_str, the graph), the object's symbols
 * (completed from what a serving diagnose resolved), and the routing that decides whether the analysis runs on an object at all (the facts, the gates,
 * the demand); and the object's walk holder (oc_walk_holder, oc_walk).
 *
 * OPEN: "reading is asking" (oc_diag_demand) infers the demand for the analysis from which accessor a rule called. A rule that touches the diagnose
 * surface should declare it and the loader refuse one that does not; removing the inference first makes every such rule read an empty analysis
 * (twelve detections, measured). The relocation bias in ref_note is x86's and is applied only to x86 machines.
 */

/* ------------------------------------------------------------ */
#define _GNU_SOURCE

#include "../kofcore/kofdebug.h"   /* kof_write_all - the spill file below */
#include "../analyzers/parsers/binaries/pe/pe_sym.h"
#include "../analyzers/parsers/scripts/script_route.h"
#include <celllysis/nucleo.h>
#include <phenotype/diag_scan_state.h>   /* kgenome_diag_walk_set_regions */
#include <kofmod/elf.h>
#include <kofmod/pe.h>
#include <kofmod/script.h>

/* The script folding pass and the lexical table it is driven from - see
 * kof_scan_script_forms below. */
/*
 * The one format header the scan path includes, and it is not a shortcut.
 *
 * BCJ2 is not a coding that happens to appear in 7z - it IS a 7z folder shape.
 * Which packed stream carries the code, which carries the call targets, which the
 * jump targets, and which the range coder is stated by the folder's bind pairs and
 * nowhere else. A general "multi stream coding" hook in the module ABI would be an
 * abstraction with exactly one user, invented to avoid naming the thing it is for.
 */

#include "../detectors/linkage/kofdiag.h"

#include "objctx_int.h"
#include "../databases/pack/diagform.h"
#include "../analyzers/genome_obj.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct kgenome_diag_apihash_set *sc_apihash(struct kof_scanner *sc,
					    const struct kof_obj_ctx *ctx);

/*
 * READING THE DIAGNOSE SURFACE IS ASKING FOR IT. A rule that names a diagnose,
 * asks which two meet, reads a name a diagnose carries, or reaches for the graph
 * is the demand for the analysis, and the engine says so in ONE place. Four
 * accessors each wrote the two stores out themselves, one bug at a time - "twelve
 * detections disappearing the moment the rule stopped naming a diagnose and
 * started reading nodes", "a rule whose only diagnose call was this one read an
 * analysis that never ran" - and each fix added one more copy.
 */
void oc_diag_demand(struct kof_scanner *sc)
{
	sc->obj.diag.ask = 1;
}

/*
 * The object's symbol records, built at most once.
 *
 * ELF and PE, each through its own builder - see the note inside. Any other
 * format gets NULL, which a rule reads as "no symbols" and stops on, the same
 * answer a stripped ELF gives. The buffer is the scanner's and outlives the
 * module call; it is NOT rebuilt per ask, so ten rules asking cost one walk.
 */
/*
 * THE DIAGNOSE GRAPH A RULE READS - see kofmod/kofdiagtree.h.
 *
 * Serialised once per object from the analysis that already ran, and NULL
 * when none did. Reading it cannot make it run: that is what
 * the demand (oc_diag_demand) is for, and an object nobody asked about has no graph
 * to hand over.
 */
const uint8_t *oc_graph(const struct kof_obj_ctx *ctx, uint32_t *nbytes)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (nbytes)
		*nbytes = 0;
	if (!sc)
		return NULL;
	/*
	 * READING THE GRAPH IS ASKING FOR IT - the same rule oc_diag follows.
	 * A verdict is an algorithm over the graph, so a rule that reaches
	 * for it is the demand; without this it read the answer of an
	 * analysis that had not happened and got nothing. Measured as twelve
	 * detections disappearing the moment the rule stopped naming a
	 * diagnose and started reading nodes.
	 */
	oc_diag_demand(sc);
	oc_diag_ready(sc, ctx);
	if (!sc->obj.diag.graph)
		return NULL;
	if (!sc->obj.latch[KOF_OL_GRAPH_BLOCK]) {
		sc->obj.latch[KOF_OL_GRAPH_BLOCK] = 1;
		/*
		 * SIZED BY THE GRAPH, not by a constant: the block is a header and one
		 * record per node, and the node count is the scan's (it scales with
		 * the object's code - kgenome_budget.max_nodes), so a fixed block of
		 * 4096 records would have refused every graph past it whole. It is
		 * allocated once per object, here, after the scan that produced it.
		 */
		{
			uint32_t nn = kgenome_diag_scan_count(sc->obj.diag.graph);
			uint64_t need = (uint64_t)KOF_GR_HDRLEN + (uint64_t)nn * KOF_GR_RECLEN;

			/* GROWN FOR THE OBJECT THAT NEEDS MORE: it was sized once, by the first
			 * object with nodes, and a larger later one made the builder refuse whole
			 * and the graph read as absent (silent_loss_audit.txt, SECTION 5). */
			if (nn && (!sc->diag.gr || sc->diag.gr_cap < need)) {
				uint8_t *g = need <= UINT32_MAX ? realloc(sc->diag.gr, (size_t)need) : NULL;

				if (g) {
					oc_kept_grew(sc, sc->diag.gr_cap, need);
					sc->diag.gr = g;
					sc->diag.gr_cap = (uint32_t)need;
				} else {
					OC_LIMIT(sc, "graph block not allocated");
				}
			}
		}
		sc->obj.diag.gr_n = sc->diag.gr ? kof_diag_graph_build(sc->obj.diag.graph,
							 sc->diag.gr,
							 sc->diag.gr_cap)
				  : 0;
	}
	if (!sc->obj.diag.gr_n)
		return NULL;
	if (nbytes)
		*nbytes = sc->obj.diag.gr_n;
	return sc->diag.gr;
}

/*
 * ---- WHAT A MODULE REPORTED IS MERGED WHEN THE BLOCK IS BUILT ------------
 *
 * The symbol block is read out of the object's own tables, and for some objects those tables cannot say what the
 * program uses: a PE that finds its APIs by walking the loader data lists nothing it calls. Recovering them is the same
 * kind of work as recovering any other thing a program hides from a static reader, so it is a decrypt module's job - it
 * asks the engine for the APIs the program resolves (oc_api_resolved) and reports them (oc_sym_import). A diagnose
 * reads what the object does; it does not complete the description of the object.
 *
 * ONE MERGE PATH. The block is completed here and nowhere else: a report arriving after the block was built is appended
 * to it in place by the same function (oc_sym_import). kof_apihash_syms, which spelled the same merge for a test, is
 * gone.
 *
 * THE REPORT REPLACES THE TABLE'S EMPTINESS in the object description, for everything that reads it. NORMALISE IS NOT
 * ASKED TO DO THIS ITSELF and cannot skip it: its symbols are this block, so it gets the completed one or, when nothing
 * was reported - the usual case - the table's own.
 */
static void sym_declared(struct kof_scanner *sc, uint32_t from)
{
	const char **dll, **name;
	const uint32_t n_decl = oc_store_n(sc, KOF_STORE_IMPORT);
	uint32_t i, n = n_decl - from, before = sc->obj.sym.n;

	if (n_decl <= from)
		return;
	/* KNOWN DEFECT SYM-IMPORT-ALLOC (2026-12-15, R) [sev L]: sym_declared allocates two temporary arrays even for one import.
	 * Trigger: after the symbol block is latched, oc_sym_import submits each new row separately. N rows cost 2N temporary allocations.
	 * Fix: Pass addresses of local pointers for a single row and reserve the arrays for bulk merges. */
	dll = malloc((size_t)n * sizeof *dll);
	name = malloc((size_t)n * sizeof *name);
	if (!dll || !name) {
		free(dll);
		free(name);
		/* the imports a module reported are not in the block: said */
		OC_LIMIT(sc, "reported imports not merged into the symbol block");
		return;
	}
	/* an IMPORT row's value is "dll\0fn\0" (oc_sym_import) */
	for (i = 0; i < n; i++) {
		dll[i] = (const char *)oc_store_value(sc, oc_store_row(sc, KOF_STORE_IMPORT, from + i));
		name[i] = dll[i] + strlen(dll[i]) + 1u;
	}
	if (sc->obj.sym.n < KOF_SYM_HDRLEN)         /* no directory records at all */
		sc->obj.sym.n = kof_pe_syms((kof_buf){ NULL, 0 }, NULL, sc->syms.buf,
					sc->syms.cap);
	/* Room for what is added first, so the records already there are never at
	 * risk: a block that cannot hold the addition is left as it was, with its
	 * truncated byte set (kof_pe_syms_add_imports). The bound is the block's. */
	{
		uint64_t need = (uint64_t)sc->obj.sym.n + kof_pe_syms_add_room(dll, name, n);

		if (need > KOF_SYM_ABS_MAX_BYTES)
			need = KOF_SYM_ABS_MAX_BYTES;
		if (sc->syms.buf && sc->syms.cap < need) {
			uint8_t *g = realloc(sc->syms.buf, (size_t)need);

			if (g) {
				oc_kept_grew(sc, sc->syms.cap, need);
				sc->syms.buf = g;
				sc->syms.cap = (uint32_t)need;
			}
		}
	}
	sc->obj.sym.n = kof_pe_syms_add_imports(sc->syms.buf, sc->obj.sym.n,
					    sc->syms.cap, dll, name,
					    n);
	/* The list the module reported may be short, and the block's own byte
	 * says so: the run it came from was stopped while still going. */
	if (sc->obj.diag.apihash && sc->obj.diag.apihash->status != KGENOME_OK && sc->obj.sym.n >= KOF_SYM_HDRLEN)
		sc->syms.buf[KOF_SYM_H_TRUNC] |= KOF_SYM_TRUNC_ROOM;
	if (sc->obj.sym.n != before)
		sc->obj.sym.served = 1;
	free(dll);
	free(name);
}

/* The i-th distinct API this PE resolves for itself - see api_resolved in struct kof_content. */
uint32_t oc_api_resolved(const struct kof_obj_ctx *ctx, uint32_t i,
			 char *dll, uint32_t dll_cap, char *fn,
			 uint32_t fn_cap)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	const struct kgenome_diag_apihash_set *a;
	const char **d, **nm;
	uint32_t n;

	if (!sc || !dll || !fn || !dll_cap || !fn_cap)
		return 0;
	/*
	 * NOTHING TO READ THE ANSWER, NO RUN. A module that asks (apihash_pe_00, disabled 2026-12-01) asks of every PE,
	 * and the answer goes into the symbol block, which a detector or a diagnose reads. A pack with
	 * neither (the bare pack of a measurement, a host that loaded only unpackers) paid the emulator
	 * for it all the same: 13.9% of the Ir of 50 corp300 files, the slowest of them (BE-6). A
	 * diagnose that serves from the analysis runs it through sc_apihash itself, unaffected.
	 */
	if (!sc->eng || (!sc->eng->n_mods && !sc->eng->n_diag))
		return 0;
	a = sc_apihash(sc, ctx);
	if (!a || !a->n_call)
		return 0;
	/* KNOWN DEFECT RESOLVED-ENUM (2026-12-15, R) [sev L]: oc_api_resolved rebuilds the whole distinct API list for every index.
	 * Trigger: the kof_syms_api_resolved loop. N distinct calls cause 2(N+1) allocations and cubic string comparisons.
	 * Fix: Build the list once per resolved set and charge it until the object is released. */
	d = malloc((size_t)a->n_call * sizeof *d);
	nm = malloc((size_t)a->n_call * sizeof *nm);
	if (!d || !nm) {
		free(d);
		free(nm);
		OC_LIMIT(sc, "resolved-API list not allocated");
		return 0;
	}
	n = kgenome_diag_apihash_distinct(a, d, nm);
	if (i < n) {
		snprintf(dll, dll_cap, "%s", d[i]);
		snprintf(fn, fn_cap, "%s", nm[i]);
	}
	free(d);
	free(nm);
	return i < n;
}

/* Report one import of this object - see sym_import in struct kof_content.
 * The block is rebuilt on its next read so the report is in it. */
uint32_t oc_sym_import(const struct kof_obj_ctx *ctx, const char *dll,
		       const char *fn)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	uint32_t before;

	if (!sc || !dll || !fn || !dll[0] || !fn[0] || !sx_routine_of(ctx->format) ||
	    !sx_routine_of(ctx->format)->completes_syms)
		return 0;
	/* ONE ROW OF THE OBJECT'S STORE, its value "dll\0fn\0": the same pair again is kept once (the store's IMPORT rule), and what
	 * it holds is charged - a ceiling with no room refuses it and says so (objctx_store.c). */
	before = oc_store_n(sc, KOF_STORE_IMPORT);
	if (!oc_store_submit(ctx, &(const struct kof_store_rec){ .kind = KOF_STORE_IMPORT, .value = dll, .n = strlen(dll) + 1u,
								 .tail = fn, .n_tail = strlen(fn) + 1u }))
		return 0;
	if (oc_store_n(sc, KOF_STORE_IMPORT) == before)
		return 1;               /* kept once */
	/*
	 * A block not built yet takes the report when it is. One that was is
	 * completed IN PLACE by the same merge: rebuilding it from the file for
	 * every reported import made a module that declares N of them pay N
	 * builds, and the append lands on the same bytes - imports go after the
	 * last import in report order, a repeat is skipped - as the build
	 * followed by one merge of all of them does.
	 */
	if (sc->obj.latch[KOF_OL_SYM] && sc->syms.buf && ctx->file_header)
		sym_declared(sc, oc_store_n(sc, KOF_STORE_IMPORT) - 1u);
	else
		sc->obj.latch[KOF_OL_SYM] = 0;
	/* What was derived from the block as it stood is stale either way. */
	sc->obj.sym.bound = 0;
	sc->obj.sym.ext_done[0] = sc->obj.sym.ext_done[1] = 0;
	return 1;
}

/*
 * THE SYMBOLS THE ENGINE COMPLETED, for the result. A tool shows what the
 * engine returned and does not rebuild it from the file - and for an object
 * whose table cannot say what it uses, what the engine returned is the
 * completed block. NULL when nothing was added: the object's own table is then
 * the answer and the tool's reading of it is the same one.
 */
const uint8_t *kof_scan_served_syms(const struct kof_obj_ctx *ctx, uint32_t *n)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	uint32_t nb = 0;

	if (n)
		*n = 0;
	if (!sc || !sx_routine_of(ctx->format) || !sx_routine_of(ctx->format)->completes_syms)
		return NULL;
	/* KNOWN DEFECT SERVE-BUILD (2026-12-06, M) [sev L]: kof_scan_served_syms, asked by st_serve for every PE, builds the symbol block (oc_syms) only to learn
	 * `served`, which only a reported import (a KOF_STORE_IMPORT row) can make true. Trigger: any PE. Effect: a block built that nothing may read; pe corpus
	 * (fix_kind/corpus/pe): 817 PE builds over 849 roots, how many only this forced not measured. Reproducer: fix_pipe work/psym run_cnt (SYMCNT build).
	 * Fix: owner decision (the build also counts kof_prod_ran and may say a limit): test the IMPORT rows (oc_store_n) before building. */
	(void)oc_syms(ctx, &nb);
	if (!sc->obj.sym.served || !nb)
		return NULL;
	if (n)
		*n = nb;
	return sc->syms.buf;
}

/*
 * THE SYMBOLS THE RESULT CARRIES, READ WHERE THEY ARE (fix_pipe P4-SYMBOL, 2026-12-06; owner: "KHông copy lại gì nữa").
 *
 * What a producer declared on the object (a rendering: kof_src_declare_syms) or, for an object whose block the engine completed
 * (`served`, a reported import), the scanner's own block. That block was copied into the object's source at SERVE, charged to no
 * ledger (UNCHARGED-TABLES), and every reader after SERVE read the copy, so an import merged later was in one carrier and not the
 * other (SYMS-DIVERGE). It is read in place now: the result is handed to the host by tree_report straight after the object's
 * pipeline and before the next object begins (sx_obj_begin), and nothing grows the block in between, so the pointer is valid for
 * the callback (BORROWED FOR THE CALL, kof_result.syms). Guard clauses, no state.
 */
const uint8_t *kof_scan_result_syms(const struct kof_scanner *sc, const struct kof_objsrc *src, uint32_t *n)
{
	uint32_t dn = 0;
	const uint8_t *d = kof_src_syms_of(src, &dn);

	if (n)
		*n = 0;
	if (d && dn) {
		if (n)
			*n = dn;
		return d;
	}
	if (!sc || !sc->obj.sym.served || !kof_sym_count(sc->syms.buf, sc->obj.sym.n))
		return NULL;
	KOF_TRACE("[syms] result reads the completed block in place, %u byte(s)\n", (unsigned)sc->obj.sym.n);
	if (n)
		*n = sc->obj.sym.n;
	return sc->syms.buf;
}

/*
 * THE OBJECT'S SYMBOL BLOCK, SIZED BY THE TABLE IT HAS.
 *
 * It was one allocation of KOF_SYM_MAX_BYTES (4096 records) and a symbol past the
 * 4096th was not in it - a rule on it did not fire, and 24 of 272 measured ELF
 * files have more (tests/unit/caps_syms.c). Sizing, and growing the buffer until
 * the block was not cut, is kof_syms_build_grow's: the records kept are
 * max(4096, min(declared, KOF_SYM_ABS_MAX_RECS)), the pool is as long as the
 * names, and the bound on both is KOF_SYM_ABS_MAX_BYTES. The buffer is kept for
 * the next object and only grows.
 *
 * Past the bound the header's `truncated` byte is set, and kof_scan_incomplete
 * reads it.
 */
static void sym_build(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	const struct kof_scan_routine *r = sx_routine_of(ctx->format);
	const struct kgenome_pe_imptab *imp =
		r && r->import_table ? oc_pe_imports(sc, ctx) : NULL;

	uint32_t passes = 0;

	sc->obj.sym.n = oc_syms_build(sc, ctx, imp, &passes);
	/* Each pass is a build of the product: a rebuild is counted, not hidden. */
	do
		kof_prod_ran(sc, KOF_PROD_SYMS);
	while (passes-- > 1u);
	/* A bound of the walk that feeds the block cut it (the export name bound, an
	 * import table that stopped short): the object's evidence is partial. */
	if (sc->obj.sym.n > KOF_SYM_H_TRUNC &&
	    (sc->syms.buf[KOF_SYM_H_TRUNC] & KOF_SYM_TRUNC_SOURCE))
		oc_scan_limit(sc);
}

const uint8_t *oc_syms(const struct kof_obj_ctx *ctx, uint32_t *nbytes)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	/*
	 * WHAT THE PRODUCER DECLARED BEATS WHAT THE BYTES WOULD YIELD.
	 *
	 * Only a rendering carries one - see kof_src_declare_syms - and only
	 * because its own headers cannot produce it: they describe the file
	 * before the transform, so building from them reads whatever now lies
	 * at a stale offset and finds nothing. Tested first and not as a
	 * fallback, because "nothing" is exactly what the builder returns for
	 * such an object, and a fallback would never be reached.
	 */
	{
		uint32_t dn = 0;
		const uint8_t *d = kof_src_syms_of(sc->cur.src, &dn);

		if (d && dn) {
			/* A header with no records answers NULL, and the count
			 * goes with it: "nothing here, and here is how much of
			 * it" is a pair no caller should have to reconcile,
			 * and every other exit from this function pairs them. */
			int any = kof_sym_count(d, dn) != 0;

			if (nbytes)
				*nbytes = any ? dn : 0u;
			return any ? d : NULL;
		}
	}

	if (!sc->obj.latch[KOF_OL_SYM]) {
		sc->obj.latch[KOF_OL_SYM] = 1;
		sc->obj.sym.n = 0;
		/* A rendering is never asked for symbols its bytes would give: what
		 * the parent's block held was declared above, and an empty one is
		 * the answer - see objprod.h. */
		if (!sc->cur.prod && ctx->file_header &&
		    (sx_routine_of(ctx->format) || oc_text_served(ctx))) {
			sym_build(sc, ctx);
			if (sc->syms.buf)
				sym_declared(sc, 0);
		}
	}
	/* A header with no records is not worth handing back: every reader
	 * would have to test the count anyway, and NULL says it once. */
	if (!kof_sym_count(sc->syms.buf, sc->obj.sym.n)) {
		if (nbytes)
			*nbytes = 0;
		return NULL;
	}
	if (nbytes)
		*nbytes = sc->obj.sym.n;
	return sc->syms.buf;
}


/* WHAT THE WALK HOLDS IS THE SCANNER'S (T1-D1B, fixed 2026-12-01: the walk funcs_of builds was bound to no ledger). The walk is held on the object's walk
 * ledger for its whole life (kgenome_diag_walk_hold_ledger: a diagnose scan reads it and charges none of it), and every change of that ledger is told to
 * the scanner's ceiling as it happens (kgenome_ledger.account, oc_ledger_account): ONE carrier of what the walk holds, the walk's ledger (D1B-N2, fixed
 * 2026-12-01: a copy of it, walk_charged, was kept equal by hand at each sync, and a lib-side change between two syncs - a trace given back - left the
 * scanner charged a stale amount). */
void oc_ledger_account(void *user, uint64_t n, int give)
{
	struct kof_scanner *sc = user;

	if (give)
		oc_scan_release(sc, n);
	else
		scan_charge(sc, n);
}

/* The object's ledger for the lib's tables, told to the scanner as it changes (oc_ledger_account); its limit is what the scanner has left. */
struct kgenome_ledger *oc_obj_led(struct kof_scanner *sc)
{
	struct kgenome_ledger *l = &sc->obj.led;

	if (!l->account) {
		kgenome_ledger_init(l, 1u);
		l->account = oc_ledger_account;
		l->account_user = sc;
	}
	l->limit = oc_lib_allow(l->used + oc_scan_room(sc));
	return l;
}

/* What the walk may take from here: what it holds plus `room` (a ledger's limit of 0 is "none", so an empty allowance is one byte). */
static void walk_allow(struct kof_scanner *sc, uint64_t room)
{
	sc->obj.diag.walk_led.limit = oc_lib_allow(sc->obj.diag.walk_led.used + room);
}

static const struct kgenome_elf_relocs *sc_relocs(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);

/* THE OBJECT'S WALK HOLDER, empty until filled (the gate keeps the entry phase on it, objctx_emu.c emu_gate, 2026-12-17; oc_walk adds the readers). */
struct kgenome_diag_walk *oc_walk_holder(struct kof_scanner *sc)
{
	if (!sc->obj.diag.walk) {
		sc->obj.diag.walk = kgenome_diag_walk_new();
		kgenome_ledger_init(&sc->obj.diag.walk_led, 1u);
		sc->obj.diag.walk_led.account = oc_ledger_account;
		sc->obj.diag.walk_led.account_user = sc;
		kgenome_diag_walk_hold_ledger(sc->obj.diag.walk, &sc->obj.diag.walk_led);
		/* A quarter of the caller's allowance, never above the lib's 32 MiB: the trace is a cache and must not eat a small allowance (the default 128 MiB
		 * gives the lib's own figure). Of the allowance and not of what is left: what is left is the ledger's to answer, softly, on every growth. */
		kgenome_diag_walk_set_cap(sc->obj.diag.walk, sc->ledger.resident_max / 4u);
		/* THE LIBRARY DECLARED AT STEP 2 IS NOT ENTERED (oc_walk runs oc_contents before the walk is made): the walk is handed the object's map and refuses a target inside a STATICLIB
		 * run, reading only the entry routine's own flow when that is one (cfg.h `regions`). Measured 2026-12-13 on an aarch64 static ELF (a_static): 15664 blocks / 73247 instructions
		 * without the map; with a map that skipped the library whole `main` was lost (23 blocks); with the entry probe, see the checklist row REGIONS-API-3 for the numbers. */
		kgenome_diag_walk_set_regions(sc->obj.diag.walk, &sc->obj.regions);
	}
	if (!sc->obj.diag.walk_in_scan)
		walk_allow(sc, oc_scan_room(sc));
	return sc->obj.diag.walk;
}

/* The object's walk with its readers registered; each ask gives it the room the scanner has left (not while a diagnose scan runs: that gave it its share). */
static struct kgenome_diag_walk *oc_walk(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	/* STEP 3 READS STEP 2: the walk's seeds are the object's .dynsym records (kgenome_obj.tables). A diagnose asked in DETECT runs the walk before step 2 (the CONTENTS row,
	 * scan_pipeline.c), so the walk asks the whole step first (oc_contents, latched): the same one build, made at this ask, and the import set before the disasm (owner 2026-12-01;
	 * fix_pipe 8b: this asked the tables only, tests/unit/step_order.c). TODO(owner): the case where the step order (header -> unpack -> contents -> walk) is not kept: a rule in
	 * DETECT that needs the walk. */
	oc_contents(sc, ctx);
	if (oc_walk_holder(sc) && !sc->obj.diag.walk_reg) {
		sc->obj.diag.walk_reg = 1;
		/* E2 (owner: "báo với engine và dùng lại kết quả"): who reads the walk's one decode, registered before anything makes it - the lib's tables (the codemap's references, every call and jmp)
		 * and the format's observers. E2b: a table is made only when a reader of it can run on this object - the routes a diagnose scan of it could run
		 * (oc_diag_run_bound: the gates rest on steps 1 and 2, which oc_contents has made); "the database holds diagnoses" made them for every walk of the
		 * release corpora, where none is read (M, E2 A/B: +2.8..7.7 % scan time, +6..23 MB a stage). */
		(void)kgenome_diag_walk_want(sc->obj.diag.walk, kgenome_diag_walk_tables_for(oc_diag_run_bound(sc, ctx)));
		oc_walk_routes(sc, ctx, sc_relocs(sc, ctx));     /* E22 (S4): the routes that run while the walk is made (objctx_diag_route.c) */
		if (sx_routine_of(ctx->format) && sx_routine_of(ctx->format)->walk_observe)
			sx_routine_of(ctx->format)->walk_observe(sc, ctx);
		oc_libcode_choose(sc, ctx);           /* the library-code case, before the observer is registered: it decides whether the observer keeps the sites (objctx_libcode.c) */
		oc_strings_register(sc, ctx);
		oc_walk_host(sc, ctx);                /* the host's collector of the decode (objctx_diag_route.c) */
	}
	return sc->obj.diag.walk;
}

/* Without file_header or inherited functions a dump yields an empty table here, even when its bytes contain code. */
/* KNOWN DEFECT PIPE-11 (2026-12-06, R) [sev L]: stage timings charge the shared walk to its first reader.
 * Trigger: an early function request on PE or ELF. Effect: the apparent cost of STRING or CFG varies with reader order.
 * Reproducer: none (code review). Fix: measure the shared walk separately while keeping it on demand. */
static const struct kgenome_func_set *funcs_of(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	/* Once per object, like the symbol block it is read from the table of:
	 * "built, and there were none" is an answer and is not asked again. */
	if (!sc->obj.latch[KOF_OL_FUNCS]) {
		sc->obj.latch[KOF_OL_FUNCS] = 1;
		kgenome_funcs_free(&sc->obj.sym.funcs);
		/*
		 * A RENDERING'S FUNCTIONS ARE ITS PARENT'S, FOUND AGAIN BY BYTES, and
		 * never built from the rendering: it carries an image description now
		 * (so `file_header` is set), but the description is the parent's moved
		 * through a transform and the bytes are not a loadable image - a walk
		 * of them would find the entries of a layout that is gone. "Built, and
		 * there were none" is an answer here as everywhere else.
		 */
		if (!sc->cur.prod && ctx->format == KOF_FMT_SCRIPT) {
			/* A script's table is its own declaration shape, and its islands are made from the same one lex
			 * (script_route.h, kof_script_parts_build): one product, built once for every reader - the
			 * similarity cut, the obfuscation measure - none of which lexes again. */
			kof_prod_ran(sc, KOF_PROD_FUNCS);
			oc_script_parts(sc, ctx);
		} else if (!sc->cur.prod && ctx->file_header) {
			const struct kgenome_obj *gobj;

			gobj = &(ctx)->obj;
			kof_prod_ran(sc, KOF_PROD_FUNCS);
			/* The walk supplies blocks to the function table and references to
			 * the string observer. CFG signing reuses the resulting graph.
			 * Historical cost of deriving the table from the walk (2026-11-30)
			 * (agent-reported, not a warm A/B by the coordinator): whole kofscanner scan of 109 dynamic x86-64 ELF, 8 interleaved warm rounds,
			 * 4.30 s before -> 6.00 s after, +15.6 ms a file (fix_mainwalk/work/ab_time.txt): the table before read the symbol table of an ELF
			 * that had one and decoded nothing. PE, the table build alone (harness exp/t1pe.c, 701 files, one run, 4 in parallel): mean 16.89
			 * -> 22.35 ms, median 5.16 -> 7.62 ms, with half the decodes (114.5 M -> 52.7 M calls). One file's profile: decode 23%, the
			 * descent's own logic ~20%, packing and storing the trace ~10%, the return proof ~8%, the derivation 5%. The work is to make the
			 * walk cheaper with the same output (function table, blocks, decode count): exp_t1perf. */
			kgenome_diag_funcs_with_walk(gobj, sc->match.m.data.p, sc->match.m.data.n,
						 oc_walk(sc, ctx),
						 &sc->obj.sym.funcs);
			kof_prod_sync_walk(sc);
			/* THE LIBRARY'S CODE, where no symbol names it: the walk is made and its blocks are owned (this table made the ownership), so what the entry routine calls in the library, and what that calls,
			 * are declared into the object's map (objctx_libcode.c; nothing is decoded or read again, no string is compared). Everything after this - the function pass of the
			 * similarity feed, the strings it declares - asks the map and finds them. */
			oc_libcode_declare(sc, ctx);
			/* a table the walk's allowance (the scanner's ceiling) or the table's own bound cut is a cut object: said, as any other limit */
			if (sc->obj.sym.funcs.state == KGENOME_FNTAB_OVER_BUDGET)
				OC_LIMIT(sc, "function table cut: the walk's allowance or the table's bound");
		} else {
			/* A normalised view: its producer mapped them over - see
			 * kgenome_funcs_remap. */
			uint32_t n = 0;
			/* KNOWN DEFECT SCRIPT-FUNCS (2026-12-02, R) [sev M]: the function table has THREE producers and no common owner: the script lex (oc_script_parts, objctx_script_parts.c, table AND islands, own per object), the binary walk (kgenome_diag_funcs_with_walk), and a view's table carried from its parent (kgenome_funcs_remap, only `if (ctx->file_header)` in scan_norm.c norm_send_child).
				 * Root cause: scripts were bolted on beside the binary path (the first branch needs !sc->cur.prod), so a SCRIPT VIEW (prod set) falls to this branch, where only a binary parent ever declared a table: by this reading a script view has NO functions and no islands, and nothing lexes it again. Not run: read only.
				 * Trigger: any normalised view of a script (functions = 0 for the block feed / similarity units that read it). Effect: unknown, unmeasured. Reproducer: none yet; a script with N functions, scanned with a block rule loaded, then read oc_funcs() on the view.
				 * Fix: when the script logic is improved, decide ONE owner for "the table and islands of an object" (the source, declared by whoever lexed or walked) and make this branch a read of it; then check the view of a script against this note. */
				const struct kgenome_func *d = kof_src_funcs_of(sc->cur.src, &n);

			/* THE SOURCE OWNS THE TABLE and the object reads it where it is: `view` is a set over the source's block, never
			 * freed here (the free sites see only `funcs`). It was copied from the source into this set (malloc + memcpy). */
			if (d && n) {
				sc->obj.sym.view.v = (struct kgenome_func *)(void *)(uintptr_t)d;
				sc->obj.sym.view.n = n;
			}
		}
		/* The set feeds the plague units and the view's remap, and a set a limit
		 * cut (the function bound, memory) is a partial list of the object's
		 * functions: the object says so. */
		oc_status_said(sc, sc->obj.sym.funcs.status);
	}
	return sc->obj.sym.view.v ? &sc->obj.sym.view : &sc->obj.sym.funcs;
}

const struct kgenome_func_set *oc_funcs(const struct kof_obj_ctx *ctx)
{
	return funcs_of(ctx);
}

static const struct kgenome_func_set *funcs_cb(void *ctx)
{
	return funcs_of(ctx);
}

/*
 * DOES THIS OBJECT CARRY THE SIGNS THIS DIAGNOSE ASKED FOR - see
 * struct kof_diag.need.
 *
 * AN ANCHOR, NOT A VERDICT. It decides where to spend the analysis, so a
 * false one costs time and nothing else; demanding that it be clean is
 * asking the cheap test to do the expensive test's job. A diagnose naming
 * no sign is tried wherever its route can run.
 *
 * UNDEFINED SYMBOLS ONLY. A defined one is a name the author chose and can
 * change or strip; an undefined one is resolved by the loader against the
 * kernel's export table by exact name, so it is there or the object does
 * not work. The test is oc_diag_gate_open (below; objctx_int.h).
 */
/*
 * DOES ANYTHING READ THIS DIAGNOSE - the one relation that decides whether it
 * runs, and it has two ways to be true:
 *
 *   a rule (a signature module that names it with kof_diag, kof_diag_share or a
 *   string reader) - the count the database build wrote for the modules it read
 *   (KDIG_SEC_USERS);
 *
 *   the catalog facts it carries (family, variant, type, tag: KDIG_SEC_META) - they ARE its
 *   declaration of what a match finds, and the verdict is made of them like of a disease;
 *
 *   a disease it declares (KOF_DECLARE_DISEASE) - the verdict is made of the
 *   diseases an object has, so a diagnose that can find one is read by the
 *   verdict whether or not any rule asks. Several diagnoses whose diseases are
 *   named together need no count of their own: each of them declares its disease
 *   and each is read.
 *
 * A diagnose whose count was never written down is unknown, and unknown counts
 * as read. What is NOT read is skipped: a diagnose with neither a user nor a
 * disease has nobody to collect its answer.
 */
static int diag_has_reader(const struct kof_diag *d)
{
	return !d->users_known || d->n_users != 0u || d->disease != 0u || d->tag_id != 0u;
}

/* Is it RUN: when something reads it - or when the caller asked for the report
 * on every diagnose, see kof_scan_diag_report. */
int oc_diag_used(const struct kof_scanner *sc, const struct kof_diag *d)
{
	return sc->obj.diag.all || diag_has_reader(d);
}

enum kgenome_status kof_scan_diag_status(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (!sc)
		return KGENOME_OK;
	/* Live: the graph's own status moves after the scan (a join that the
	 * memory allowance refused is noted on it), so it is read, not cached. */
	return sc->obj.diag.graph ? kgenome_diag_scan_status(sc->obj.diag.graph)
			      : sc->obj.diag.status;
}

void kof_scan_diag_drop(struct kof_scanner *sc)
{
	if (sc->obj.diag.graph) {
		/* what the graph holds leaves the scanner's account as it is freed (its ledger's account): the one carrier (diag.charged, 2026-12-01) */
		kgenome_diag_scan_free(sc->obj.diag.graph);
		sc->obj.diag.graph = NULL;
	}
	sc->obj.diag.status = KGENOME_OK;
	sc->obj.diag.refused = 0;
}

/*
 * THE WALK'S TRACE, GIVEN BACK after the function pass (st_embed: the CFG signed, the strings declared; owner 2026-12-10) and again at the end of the object. The trace is a
 * decode cache (up to 32 MiB). The lineage may still read instructions after it: through a cursor of its own, a second decode, allowed for it only and to be designed again. What the lib no longer holds is given back to this scanner's ceiling too.
 */
void oc_diag_trim(struct kof_scanner *sc)
{
	if (!sc->obj.diag.walk)
		return;
	/* what the walk's and the graph's ledgers give back is told to the scanner as it happens (their `account`) */
	kgenome_diag_walk_trim(sc->obj.diag.walk);
}

int kof_scan_incomplete(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	enum kgenome_status st;
	uint32_t i;

	if (!sc)
		return 0;
	for (i = 0; sc->diag.unk && i < sc->diag.bm; i++)
		if (sc->diag.unk[i])
			return 1;
	/* THE CALLER'S BUDGET, WHICH NO DIAGNOSE'S OWN ANSWER CARRIES: a product the
	 * ledger refused (the graph of links a join reads) leaves the diagnose that
	 * needed it answering 'no', and the scan's status is where that is said.
	 * Only the budget (the instruction ceiling and the memory allowance) and an
	 * allocation that failed count here - the per-diagnose limits are already
	 * 'cannot say' through diag_unk. */
	st = kof_scan_diag_status(ctx);
	/* THE RULE, once (REV-D2): a product the engine itself reads says a cut at once (oc_status_said);
	 * a product only a diagnose reads is said here, and only when the analysis was demanded. */
	/* ... and, like TRUNCATED below, only when the analysis was DEMANDED (obj.diag.ask): the
	 * API-resolution run of every PE (sc_apihash) can spend its budget in a pack that holds
	 * no diagnose, and an object nobody asked a question about is not cut by it (BE-5). */
	if ((st == KGENOME_OVER_BUDGET || st == KGENOME_NOMEM) && sc->obj.diag.ask)
		return 1;
	/*
	 * A CUT ANALYSIS THAT SOMETHING ASKED FOR. KGENOME_TRUNCATED is the status of
	 * every per-scan limit (the run's site bound, the node, name and link stores):
	 * stops past the cut exist that the graph does not hold. diag_unk above says so
	 * for each read diagnose that answered "no"; what it cannot say is that the
	 * graph as a whole stops short, which matters to a diagnose that answered "yes"
	 * (its sibling's evidence is past the cut) and to everything that reads the
	 * graph after the gates (the verdict's disease set). So: truncated AND the
	 * analysis was demanded (obj.diag.ask: a rule read the diagnose surface, or a
	 * tool asked for every diagnose). A cut analysis nobody demanded - the graph
	 * kept for a report that was not requested - says nothing about the object.
	 */
	if (st == KGENOME_TRUNCATED && sc->obj.diag.ask)
		return 1;
	/* The block counts only when it was built for this object: forcing it here
	 * would make every clean object pay for a table nothing asked for. */
	/* ... and the block's truncated byte is the verdict's concern the same way: it carries, among
	 * other causes, the API-resolution run's own budget (sym_declared), and that run is made for
	 * every PE by a module whether or not any diagnose reads the block (BE-5: corp300/181_149.bin and
	 * 136_045.bin read Limit in a pack of no diagnose). A rule that reads the symbols says it by
	 * demanding the analysis (obj.diag.ask). */
	if (sc->obj.diag.ask && sc->obj.latch[KOF_OL_SYM] && kof_sym_truncated(sc->syms.buf, sc->obj.sym.n))
		return 1;
	return 0;
}

int kof_scan_diag_sign_asks(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	uint32_t i;

	if (!sc || !sc->eng)
		return 0;
	for (i = 0; i < sc->eng->n_diag; i++) {
		const struct kof_diag *d = &sc->eng->diag[i];

		/*
		 * A SIGN IS WHAT MAKES AN OBJECT WORTH ANALYSING: a condition on what
		 * the file is, or an import the diagnose needs. That the file offers
		 * the diagnose's analysis at all is not one - a static ELF is not a
		 * reason to look, it is the only place the system call sweep has
		 * anything to find - and counting it made every static ELF ask, so a
		 * toolchain's ordinary R|X binary started the analysis.
		 */
		if (!d->n_needcap && !d->n_when)
			continue;
		/*
		 * A DIAGNOSE NO RULE READS DOES NOT ASK. Asking means "this
		 * object is worth the analysis AND worth interpreting" - see the
		 * caller. MEASURED when a diagnose whose only condition was the
		 * format asked: it put the whole PE corpus through the emulating
		 * unpackers - 10.9 s to 26.6 s, and two .NET assemblies reported
		 * damaged by an unpacker that had no business running on them.
		 */
		if (!diag_has_reader(d))
			continue;
		if (oc_diag_gate_open(sc, ctx, i))
			return 1;
	}
	return 0;
}

/*
 * DOES THE VERDICT NEED THE ANALYSIS OF THIS OBJECT: a diagnose that declares a
 * disease (so the verdict reads it) and whose gate is open here - the file is the
 * shape it states, imports what it needs, and offers the analysis it is written
 * for. Asked once, at the stage that infers the verdict, so an object no such
 * diagnose can be answered on does not pay for the analysis; the answer rests on
 * the loaded database and on facts of the file's structure, never on a name in it.
 */
int kof_scan_diag_feeds_verdict(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	uint32_t i;

	if (!sc || !sc->eng)
		return 0;
	for (i = 0; i < sc->eng->n_diag; i++)
		if ((sc->eng->diag[i].disease || sc->eng->diag[i].family_id) && oc_diag_gate_open(sc, ctx, i))
			return 1;
	return 0;
}

/*
 * ---- DOES THE CODE REFER INTO THIS SYMBOL - see KOF_DIAG_DECLARE_SYMBOL ---------------
 *
 * ONE QUESTION, answered for every diagnose that declared one in a single
 * walk of the object's code relocations. The engine does not know which
 * symbols matter: the diagnoses name them, and this only says whether an
 * instruction's operand is a relocation against that name at an offset other
 * than zero.
 *
 * THE OFFSET IS THE ADDEND, CORRECTED FOR HOW IT IS ENCODED. An absolute
 * relocation carries the offset as it is. A PC-relative one carries it minus
 * four, because the CPU adds the displacement to the address of the NEXT
 * instruction - so `lea rdi, [rip + sym]` is `sym - 4`, an addend of -4 for
 * what is plainly offset zero. Reading the raw addend would call every such
 * handle a field. Four is added back for the two PC-relative types. A trailing
 * immediate shifts it further and a relocation does not say by how much; that
 * only ever LOWERS the estimate, so it can miss a field at a tiny offset and
 * never invents one.
 *
 * MEASURED on 900 clean kernel modules for __this_module: 853 references to
 * the handle, all of them absolute at addend zero, and one module reaching a
 * field - its own name. Both Diamorphine builds and both hcrootkit builds
 * reach several.
 */
#define KOF_RELOC_PC32  2u
#define KOF_RELOC_PLT32 4u

struct refscan {
	const struct kof_scanner *sc;
	const uint8_t *file;
	uint64_t       size;
	uint32_t       n;                   /* diagnoses considered */
	uint8_t       *rleft;               /* refs still unmet, per diagnose */
	uint8_t      (*rhit)[KOF_DIAG_MAX_NEED];
	uint32_t       pending;             /* diagnoses with refs unmet */
	int            x86;                 /* the relocation types below are this machine's */
};

/* The name at a file offset equals `want`, without reading past the object. */
static int name_is(const struct refscan *rs, uint64_t off, const char *want)
{
	size_t L = strlen(want);

	if (off >= rs->size || rs->size - off < L + 1u)
		return 0;
	return memcmp(rs->file + off, want, L + 1u) == 0;
}

/*
 * What the PE resolves for itself, built the first time anything asks and kept
 * until the object is done with - see kof_scanner.apihash. NULL for anything
 * that is not a PE, and for a PE the analysis could not run on.
 */
static const struct kgenome_diag_apihash_set *sc_apihash(struct kof_scanner *sc,
					    const struct kof_obj_ctx *ctx)
{
	if (!sc->obj.latch[KOF_OL_APIHASH]) {
		kof_buf b = oc_mc(ctx)->data;

		const struct kof_scan_routine *r = sx_routine_of(ctx->format);

		sc->obj.latch[KOF_OL_APIHASH] = 1;
		if (r && r->apihash && b.p && b.n)
			r->apihash(sc, ctx, b);
	}
	return sc->obj.diag.apihash;
}

/*
 * The PE's import directory, walked the first time anything asks and kept
 * until the object is done with - see kof_scanner.obj.diag.pe_imp. Empty for anything
 * that is not a PE.
 */
const struct kgenome_pe_imptab *oc_pe_imports(struct kof_scanner *sc,
					  const struct kof_obj_ctx *ctx)
{
	if (!sc->obj.latch[KOF_OL_PE_IMPORTS]) {
		kof_buf b = oc_mc(ctx)->data;

		const struct kof_scan_routine *r = sx_routine_of(ctx->format);

		sc->obj.latch[KOF_OL_PE_IMPORTS] = 1;
		if (r && r->import_table && ctx->file_header && b.p)
			r->import_table(sc, ctx);
	}
	return &sc->obj.diag.pe_imp;
}

/*
 * THE IMPORT SET OF THE OBJECT (genotype/image/impsearch.h), made once, at the contents step after OPEN (oc_contents, the CONTENTS row of scan_pipeline.c, fix_pipe package 8; it was FACTS: right after the header is parsed,
 * before any decode - owner 2026-12-01), from the import table the engine keeps: a PE's is walked here for it (oc_pe_imports, the one walk, which moved
 * to this point from its first reader), an ELF's is its .dynsym. A view adopts its parent's (objprod.c), so it is made for the root object only. Its
 * bytes are charged to the scanner's ceiling (refused: state OVER_BUDGET, said as a limit). NULL for an object with no image header.
 */
/* KNOWN DEFECT PIPE-3 (2026-12-06, M) [sev L]: oc_impsearch makes and charges the import set at the contents step for every PE/ELF and nothing reads it (grep: only make, drop, product
 * move). Trigger: any PE/ELF. Reproducer: grep -rn impsearch libkofeng libgenome. Fix: make it the one import carrier with its first reader (owner 2026-12-01 keeps it), or remove it. */
const struct kgenome_impsearch *oc_impsearch(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	if (!sc->obj.latch[KOF_OL_IMPSEARCH]) {
		kof_buf b = oc_mc(ctx)->data;
		struct kgenome_impsearch_req rq;
		struct kgenome_ledger lg;
		struct kgenome_impsearch *s;

		const struct kof_scan_routine *r = sx_routine_of(ctx->format);

		sc->obj.latch[KOF_OL_IMPSEARCH] = 1;
		if (!ctx->file_header || !b.p || !r)
			return NULL;
		if (!(s = calloc(1, sizeof *s))) {
			OC_LIMIT(sc, "import set: no memory");
			return NULL;
		}
		memset(&rq, 0, sizeof rq);
		rq.file = b;
		r->impsearch_req(sc, ctx, &rq);
		kgenome_ledger_init(&lg, oc_scan_room(sc) ? oc_scan_room(sc) : 1u);
		rq.lg = &lg;
		kof_prod_ran(sc, KOF_PROD_IMPSEARCH);
		if (kgenome_impsearch_make(&rq, s) != KGENOME_OK)
			OC_LIMIT(sc, "import set: cut at its cap, or refused by the ceiling or memory");
		scan_charge(sc, kgenome_impsearch_bytes(s));
		sc->obj.impsearch = s;
	}
	return sc->obj.impsearch;
}

void oc_impsearch_drop(struct kof_scanner *sc)
{
	if (!sc->obj.impsearch || sc->cur.prod_borrowed)
		return;
	oc_scan_release(sc, kgenome_impsearch_bytes(sc->obj.impsearch));
	kgenome_impsearch_free(sc->obj.impsearch, NULL);
	free(sc->obj.impsearch);
	sc->obj.impsearch = NULL;
}

/*
 * The object's relocation table, built the first time anything asks and kept
 * until the object is done with - see kof_scanner.relocs. NULL for an object
 * that is not a relocatable ELF, which the callers read as "no relocations".
 */
static const struct kgenome_elf_relocs *sc_relocs(struct kof_scanner *sc,
					      const struct kof_obj_ctx *ctx)
{
	if (!sc->obj.latch[KOF_OL_RELOCS]) {
		const struct kof_scan_routine *r = sx_routine_of(ctx->format);
		kof_buf b = oc_mc(ctx)->data;

		sc->obj.latch[KOF_OL_RELOCS] = 1;
		if (r && r->relocs)
			r->relocs(sc, ctx, b);
	}
	return sc->obj.diag.relocs;
}

static void ref_note(struct refscan *rs, const struct kgenome_elf_reloc *r)
{
	int64_t eff;
	uint32_t i;

	/*
	 * THE TYPE NUMBERS AND THE +4 ARE x86's AND x86-64'S: R_X86_64_PC32 and
	 * R_386_PC32 are 2, PLT32 is 4, and the CPU adds the displacement to the
	 * address of the NEXT instruction, so the addend of a handle is -4. On any
	 * other machine those numbers mean other relocations and the correction
	 * would turn an ordinary reference into a "field" - so for them there is no
	 * claim to make, and a diagnose demanding one is not answered yes.
	 */
	if (!rs->x86)
		return;
	eff = r->addend + ((r->type == KOF_RELOC_PC32 ||
			    r->type == KOF_RELOC_PLT32) ? 4 : 0);
	/* an instruction's operand, with a name, reaching into the symbol */
	if (!r->code || !r->nameoff || eff <= 0)
		return;
	for (i = 0; i < rs->n; i++) {
		const struct kof_diag *d = &rs->sc->eng->diag[i];
		uint8_t k;

		if (!rs->rleft[i])
			continue;
		for (k = 0; k < d->n_ref; k++)
			if (!rs->rhit[i][k] &&
			    name_is(rs, r->nameoff, d->ref[k])) {
				rs->rhit[i][k] = 1;
				if (!--rs->rleft[i])
					rs->pending--;
				break;
			}
	}
}

/*
 * WHICH DIAGNOSES THIS OBJECT PASSES THE GATE OF - all of them, in one walk.
 *
 * A gate is two kinds of sign. What the file IS (KOF_DIAG_HAS_ATTRB) is a few
 * header fields the parser has already read. What it IMPORTS (the sequence a diagnose declares, or its head and tails)
 * is in the symbol table, and that is the part that cost something: it used
 * to be answered diagnose by diagnose, each one a pass over the whole table,
 * and asked twice - once to decide whether to start the analysis and once to
 * decide which routes it needed. The question has one answer per object, so
 * it is worked out once, the table is walked once, and every diagnose's
 * unmet signs are ticked off in that single pass.
 *
 * A DIAGNOSE WITH NO SIGN PASSES. It makes no claim about which files suit
 * it, so nothing excludes it - see kof_scan_diag_sign_asks for why that does
 * not also make it a reason to START the analysis.
 */
static void diag_gates(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	/* Per diagnose, so sized by how many the database HAS (sc->diag.cap) and
	 * taken from the heap: a fixed 256 here was one of the places that stopped
	 * the loader reading more than 256 diagnoses. */
	uint8_t *unmet, *ok, *rleft;
	uint8_t (*hit)[KOF_DIAG_MAX_NEED], (*rhit)[KOF_DIAG_MAX_NEED];
	uint32_t n, i, pending = 0, rpending = 0, sn = 0, total, r;
	const uint8_t *sb;

	if (sc->obj.latch[KOF_OL_DIAG_GATE])
		return;
	sc->obj.latch[KOF_OL_DIAG_GATE] = 1;
	memset(sc->diag.gate, 0, sc->diag.bm);
	n = sc->eng ? sc->eng->n_diag : 0u;
	if (n > sc->diag.cap)
		n = sc->diag.cap;
	if (!n)
		return;
	/*
	 * KNOWN DEFECT SCAN-DB-GATE-SCRATCH (2026-12-17, M) [sev M]
	 * Both arrays scale with the entire DB before the first target check.
	 * With 4096 PHP-only forms on /usr/bin/ls these calls requested 12288
	 * and 131072 bytes per object even though no form applied. Direct calloc
	 * bypasses scanner accounting, so peak_resident misses this scratch.
	 * Compact candidates first and charge reusable scratch to the scanner.
	 * Preserve the closed gate and limit report on allocation failure.
	 */
	unmet = calloc(n, 3u);
	hit = calloc(n, 2u * sizeof *hit);
	if (!unmet || !hit) {
		/* No gate is a closed gate, and a closed gate is said: a diagnose that
		 * never ran is not one that found nothing. */
		free(unmet);
		free(hit);
		OC_LIMIT(sc, "diagnose gate working set not allocated");
		return;
	}
	ok = unmet + n;
	rleft = ok + n;
	rhit = hit + n;

	/* ---- STAGE ONE: what the file is, and what it imports ----------- */
	for (i = 0; i < n; i++) {
		const struct kof_diag *d = &sc->eng->diag[i];

		/*
		 * A DIAGNOSE NO RULE READS IS NOT RUN - see KDIG_SEC_USERS.
		 *
		 * Decided before anything about the object is asked, because it
		 * is the cheapest test there is and the one that matters most:
		 * an unread diagnose that passes its gate starts the analysis
		 * for an answer nobody collects. Only a count the build wrote
		 * as ZERO closes it; a diagnose whose users were never written
		 * down is unknown and keeps running.
		 */
		if (!oc_diag_used(sc, d))
			continue;
		if (!oc_diag_when_met(ctx, d))
			continue;               /* the file is not the shape */
		/* The analysis this diagnose is written for is not one the file
		 * offers, so there is nothing for it to find. */
		if (!oc_diag_routes(d, ctx))
			continue;
		if (!d->n_needcap) {
			ok[i] = 1;
			continue;
		}
		unmet[i] = d->n_needcap;
		memset(hit[i], 0, sizeof hit[i]);
		pending++;
	}
	if (pending) {
		sb = oc_syms(ctx, &sn);
		total = kof_sym_count(sb, sn);
		for (r = 0; r < total && pending; r++) {
			const uint8_t *rec = kof_sym_rec(sb, sn, r);
			uint16_t cap;

			if (!rec || !(rec[KOF_SYM_R_FLAGS] & KOF_SYM_F_UNDEFINED))
				continue;
			/* WHICH CAPABILITY THIS IMPORT IS, by the object's own table of names. */
			cap = oc_name_cap(ctx, kof_sym_name(sb, sn, rec, NULL));
			if (cap == KGENOME_NUCLEO_NONE)
				continue;
			for (i = 0; i < n; i++) {
				const struct kof_diag *d = &sc->eng->diag[i];
				uint8_t k;

				if (!unmet[i])
					continue;
				for (k = 0; k < d->n_needcap; k++)
					if (!hit[i][k] &&
					    (d->needcap[k] == cap ||
					     d->needcap[k] == kgenome_nucleo_cap_generic(cap))) {
						/* each sign counts once,
						 * however many records spell
						 * it */
						hit[i][k] = 1;
						if (!--unmet[i]) {
							ok[i] = 1;
							pending--;
						}
						break;
					}
			}
		}
	}

	/*
	 * ---- STAGE TWO: what its code refers into -----------------------
	 *
	 * ONLY FOR A DIAGNOSE THAT GOT THIS FAR. The relocation table is read
	 * after the cheaper signs have already ruled most objects out, and
	 * not at all when nothing declared a reference - which is why this is
	 * a second stage and not folded into the first.
	 */
	for (i = 0; i < n; i++) {
		const struct kof_diag *d = &sc->eng->diag[i];

		if (!ok[i] || !d->n_ref)
			continue;
		rleft[i] = d->n_ref;
		memset(rhit[i], 0, sizeof rhit[i]);
		rpending++;
	}
	if (rpending) {
		const struct kgenome_elf_relocs *t = sc_relocs(sc, ctx);
		kof_buf b = oc_mc(ctx)->data;
		struct refscan rs;
		uint32_t q;

		rs.sc = sc;
		rs.file = b.p;
		rs.size = b.n;
		rs.n = n;
		rs.rleft = rleft;
		rs.rhit = rhit;
		rs.pending = rpending;
		rs.x86 = ctx->arch == KGENOME_ARCH_X86 || ctx->arch == KGENOME_ARCH_X86_64;
		/* A format with no relocation table cannot satisfy a diagnose that
		 * demands one: no answer is not a yes. Stops once nothing is left to
		 * find, which is a saving on the READ and not a bound on the table. */
		for (q = 0; t && q < t->n && rs.pending; q++)
			ref_note(&rs, &t->v[q]);
	}

	for (i = 0; i < n; i++)
		if (ok[i] && !rleft[i])
			sc->diag.gate[i >> 3] |= (uint8_t)(1u << (i & 7u));
	free(unmet);
	free(hit);
}

/* Does diagnose `i` pass this object's gate. */
int oc_diag_gate_open(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, uint32_t i)
{
	diag_gates(sc, ctx);
	return i < sc->diag.cap &&
	       ((sc->diag.gate[i >> 3] >> (i & 7u)) & 1u);
}

void oc_diag_ready(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	struct kgenome_diag_scan *ds;
	kof_buf b;
	uint32_t i;

	if (sc->obj.latch[KOF_OL_DIAG])
		return;
	/*
	 * NOBODY ASKED, SO NOBODY PAYS - see oc_diag_demand. The sweep
	 * is proportional to the object and this is the one place that can
	 * decline it; a rule that recognised something turns it on for the
	 * object it fired on, and a tool reporting rather than scanning turns
	 * it on through kof_scan_diag_force.
	 *
	 * THE LATCH IS NOT TAKEN ON A REFUSAL. It marks work that was DONE,
	 * and taking it here would mean the first question asked before
	 * anything asked for the analysis settles the object for good - a
	 * tool that then turns the analysis on through want_diag is refused
	 * by a latch recording that nobody had asked yet. Measured: the
	 * database test lost rwx_exec exactly that way.
	 *
	 * Re-deciding costs one test of a flag, which is less than the memset
	 * the refusal would otherwise do.
	 */
	if (!sc->obj.diag.ask)
		return;
	sc->obj.latch[KOF_OL_DIAG] = 1;
	memset(sc->diag.hit, 0, sc->diag.bm);
	memset(sc->diag.unk, 0, sc->diag.bm);
	if (!sc->eng || !sc->eng->n_diag)
		return;
	b = oc_mc(ctx)->data;
	if (!b.p || !b.n)
		return;
	/* ---- ONLY THE ROUTES AN OPEN DIAGNOSE DECLARED, WHERE THE FILE OFFERS THEM: running every route whatever
	 * the database wanted left work with nowhere to put its answer (a PE has no syscall, a dynamic ELF no import
	 * scan); the UNION, because the database decides together - one diagnose asking is reason enough to run it. */
	{
		unsigned run = 0;
		struct kgenome_diag_seq *seqv;
		uint32_t n_seq = 0;

		/* Kept in the scanner, not the stack: the scan keeps this pointer for as long as its graph lives (see kof_scanner.diag.seq). */
		seqv = sc->diag.seq;

		for (i = 0; i < sc->eng->n_diag; i++) {
			if (!oc_diag_gate_open(sc, ctx, i))      /* a diagnose whose signs are absent asks for no route - see diag_gates */
				continue;
			/* A head built from two calls is built for the diagnose that declared it, and for it alone. */
			if (sc->eng->diag[i].seq_first && n_seq < sc->diag.cap) {
				seqv[n_seq].made = sc->eng->diag[i].node[0].cap;
				seqv[n_seq].first = sc->eng->diag[i].seq_first;
				seqv[n_seq].then = sc->eng->diag[i].seq_then;
				n_seq++;
			}
		}
		/* What the open diagnoses declared, where the file can serve it (oc_diag_run_of). An explain caller is authoring a diagnose, not matching one: it
		 * needs every route the FORMAT serves, gate or no gate (oc_diag_servable, the other half of oc_diag_routes - still nothing for a format with
		 * nothing, closed_gate.c); EMULATE is added for a binary, not a script. Only widens `run`. A signature's nucleo gate asks about a capability
		 * picked from that author's list, so it asks for the same routes (sc->obj.diag.author, objctx_diag_gate.c). THE LINEAGE STAGES follow the
		 * routes that make nodes: which of them run is the class table's. */
		run = oc_diag_run_of(sc, ctx, sc->obj.diag.author);
		if (!run)
			return;
		/*
		 * NOTHING NARROWS WHICH CAPABILITIES ARE RECORDED: a verdict reads nodes no diagnose names, so no set can be
		 * derived (see kgenome_diag_scan_with).
		 */
		struct kgenome_budget kb;
		enum kgenome_status refused = KGENOME_OK;

		if (oc_text_served(ctx)) {
			ds = oc_diag_scan_text(sc, ctx, b, &kb, &refused);
		} else {
			struct kgenome_diag_inputs in;
			uint64_t walk_share = 0;
			const struct kgenome_obj *gobj;
			struct oc_emu_diag emu_acct;
			uint16_t *keep;
			/* ZEROED: the struct has fields this function does not set (lineage_stages, frames, funcs_fn, funcs_user) and an unset one is the stack's garbage - `lineage_stages`
			 * was read uninitialised here until 2026-11-03, and the stages the lineage ran then followed the layout of the stack (measured: one 0.18 MB ELF changed from OK to
			 * Limit reached when the frame of this function moved by 16 bytes). */
			memset(&in, 0, sizeof in);
			in.relocs = sc_relocs(sc, ctx);
			/* Read from the same table the symbol block is, once - and only
			 * for a route that walks functions. */
			in.funcs = (run & (KGENOME_DIAG_RUN_SYMBOL | KGENOME_DIAG_RUN_EMULATE))
				   ? funcs_of(ctx) : NULL;
			/* The lineage reads the table only when it gets as far as a function (it returns first for another architecture or an object with no node on a call): it is made
			 * then, from the same product, and not for every object that asks for the stage. */
			if (!in.funcs && (run & KGENOME_DIAG_RUN_LINEAGE)) {
				in.funcs_fn = funcs_cb;
				in.funcs_user = (void *)(uintptr_t)ctx;
			}
			/* The same walk finds the entries and, for the syscall route, the
			 * kernel-entry sites: one decode of the code. */
			in.walk = oc_walk(sc, ctx);
			/* ONE ROOM: the walk gets half of what is left and the scan the rest, so the two never pass the ceiling between them (the walk's ledger
			 * charges the scanner as it grows: oc_ledger_account). A walk not yet made may be made by this scan (the lineage's table, funcs_cb); a made
			 * one still grows while the scan reads it (the function index, a trace asked late), and oc_walk had just allowed it the whole room
			 * (E28: with the routes' product adopted, walk and scan were each allowed the room). */
			walk_share = oc_scan_room(sc) / 2u;
			walk_allow(sc, walk_share);
			in.seq = seqv;
			in.n_seq = n_seq;
			/* The analysis result, from the latch: the normaliser may have
			 * asked already, and whichever asks first pays once. Only
			 * computed here when the database wants the route. */
			in.apihash = (run & KGENOME_DIAG_RUN_APIHASH)
				     ? sc_apihash(sc, ctx) : NULL;
			/* The import directory is walked once, by the engine, for every route: the
			 * symbol block, the PE route, the lineage and the API-hash run read the same
			 * table (PIPE-2: a route without SYMBOL had the scan build a second one). */
			in.imports = (sx_routine_of(ctx->format) && sx_routine_of(ctx->format)->import_table && ctx->file_header)
				     ? oc_pe_imports(sc, ctx) : NULL;
			KOF_TRACE("[routine] diag scan: import table %s (fmt %s, run %#x)\n", in.imports ? "handed" : "not handed",
				  kof_format_name(ctx->format), run);
			gobj = &(ctx)->obj;
			/*
			 * WHAT THE SCAN MAY COST, from this scanner's own ceiling: the
			 * lib scales every limit with the object (kgenome_budget_default) and
			 * is told the one number it cannot know - how much of the scan's
			 * resident allowance is left - which is the bound on a hostile object.
			 */
			kgenome_budget_default(&kb, b.n, kgenome_diag_code_bytes(gobj, b.n));
			kb.max_bytes = oc_lib_allow(oc_scan_room(sc) - walk_share);
			kb.led_account = oc_ledger_account;          /* what the scan holds is the scanner's, as it is taken (one carrier: the scan's ledger) */
			kb.led_account_user = sc;
			/* (the frames the lineage makes are the scan's, charged to its ledger for one solve: there is no cache of the object's beside it any more, BLOCK step 2) */
			oc_emu_diag_begin(sc, &emu_acct, &kb, &run);
			if (!run)
				return;
			in.budget = &kb;
			in.refused = &refused;
			in.keep_caps = keep = oc_diag_keep_caps(sc, &in.n_keep_caps);     /* kept unlinked by the node table's keep rule */
			kof_prod_ran(sc, KOF_PROD_DIAG);
			sc->obj.diag.walk_in_scan = 1;
			OC_MEM(sc, "diagnose scan begin run %#x size %llu allowance %llu", run, (unsigned long long)b.n, (unsigned long long)kb.max_bytes);
			ds = kgenome_diag_scan_with_inputs(gobj, b.p, b.n, run, &in);
			OC_MEM(sc, "diagnose scan end held %llu", (unsigned long long)(ds ? kgenome_diag_scan_bytes(ds, NULL) : 0u));
			sc->obj.diag.walk_in_scan = 0;
			free(keep);
			oc_emu_diag_end(sc, &emu_acct, ds);
		}
		/* The routes this graph was made by, after the emulator's account had its say (oc_emu_diag_begin may take EMULATE
		 * out): what a nucleo gate needs to tell "not there" from "not looked for" (objctx_diag_gate.c). */
		sc->obj.diag.run = ds ? run : 0u;
		/* NULL for want of memory is not "nothing to read": said. */
		if (!ds && refused != KGENOME_OK)
			OC_LIMIT(sc, "diagnose scan not allocated");
		/* What the scan built for itself, because it was not handed it: the
		 * object's own product, made a second time. */
		{
			const unsigned own = kgenome_diag_scan_own(ds);

			if (own & KGENOME_DIAG_OWN_FUNCS)
				kof_prod_ran(sc, KOF_PROD_FUNCS);
			if (own & KGENOME_DIAG_OWN_APIHASH)
				kof_prod_ran(sc, KOF_PROD_APIHASH);
			if (own & KGENOME_DIAG_OWN_WALK)
				kof_prod_ran(sc, KOF_PROD_WALK);
		}
		kof_prod_sync_walk(sc);
		/*
		 * READ BACK WHAT THE LIB SAYS ABOUT ITS OWN WORK. The budget went in
		 * with this call (max_bytes is what the scanner has left); the ledger
		 * and the status come out. The bytes the scan holds are charged to the
		 * scanner's ceiling until the graph is dropped, so a limit reached is a
		 * status the verdict path can read (kof_scan_incomplete) and not a
		 * silently shorter graph.
		 */
		if (ds) {
			/* (the bytes the scan holds were charged to the scanner as its ledger took them: kb.led_account) */
			sc->obj.diag.status = kgenome_diag_scan_status(ds);
			sc->obj.diag.refused = kgenome_diag_scan_refused(ds);
		}
		/* The walk's trace stays until the object ends: the xref sweep reads
		 * it too (kgenome_diag_code_run). It is freed with the walk. */
	}
	if (!ds)
		return;
	KOF_TIME_BEGIN(KOF_T_DIAG_MATCH);
	memset(sc->diag.n_bind, 0, sc->diag.cap);
	for (i = 0; i < sc->eng->n_diag && i < sc->diag.cap; i++) {
		uint8_t nb = 0;

		/* An unread diagnose is not matched: nobody collects the answer,
		 * and the shared graph is still there for the ones that are. */
		if (!oc_diag_used(sc, &sc->eng->diag[i]))
			continue;
		/* A form is not matched against nodes: it has none (objctx_diag_form.c answers it). */
		if (sc->eng->diag[i].form)
			continue;
		/*
		 * THREE ANSWERS, not two: a limit reached on this scan makes a 0
		 * "could not say" - see kof_diag_match_known. Only a diagnose whose
		 * gate is open was ever going to be answered by this scan, so only
		 * that one is incomplete; a diagnose the object's shape or imports
		 * ruled out has an answer, and it is no.
		 *
		 * Every node it bound comes back - see kof_scanner.diag.bind.
		 */
		switch (kof_diag_match_known(ds, &sc->eng->diag[i],
					     sc->diag.bind[i], &nb)) {
		case 1:
			sc->diag.hit[i >> 3] |= (uint8_t)(1u << (i & 7u));
			sc->diag.n_bind[i] = nb > KOF_DB_MAX_DIAG_NODE
					   ? (uint8_t)KOF_DB_MAX_DIAG_NODE : nb;
			break;
		case -1:
			if (oc_diag_gate_open(sc, ctx, i))
				sc->diag.unk[i >> 3] |= (uint8_t)(1u << (i & 7u));
			break;
		default:
			break;
		}
	}
	KOF_TIME_END(KOF_T_DIAG_MATCH);
	/*
	 * AND THE GRAPH STAYS - see kof_scanner.obj.diag.graph. It is what the
	 * verdict layer reads; freeing it here would make every reader pay
	 * for the analysis again.
	 */
	sc->obj.diag.graph = ds;
}

/*
 * ASK FOR ALL OF THEM, for a caller that is reporting rather than scanning
 * - see kof_scan_option.want_diag. Same work the first rule to ask would
 * have paid for, done once and at a moment the caller chose.
 */
void kof_scan_diag_force(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (!sc)
		return;
	/* The caller IS the asker here - see oc_diag_demand. Setting it
	 * rather than bypassing the test keeps one gate on this work. */
	sc->obj.diag.ask = 1;
	oc_diag_ready(sc, ctx);
}

/* A report holds KOF_DIAG_REPORT_NODES nodes (its layout is the result's ABI), and a
 * diagnose may have more: it reports the first of them, `n_node` saying how many
 * the report holds. The match itself binds every node. */

uint32_t kof_scan_diag_count(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (!sc || !sc->eng)
		return 0;
	return sc->eng->n_diag < sc->diag.cap ? sc->eng->n_diag : sc->diag.cap;
}

int kof_scan_diag_report(const struct kof_obj_ctx *ctx, uint32_t i,
			 struct kof_diag_report *out)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	const struct kof_diag *d;

	if (!sc || !sc->eng || !out || i >= kof_scan_diag_count(ctx))
		return 0;
	/*
	 * ONLY WHAT THE SCAN ALREADY COMPUTED. diag_all was set when the object
	 * began - see st_facts - so the one analysis covered every diagnose and
	 * this reads its answer; a caller that did not ask has nothing here, and
	 * running the analysis now would be a second pass over the object.
	 */
	if (!sc->obj.diag.all)
		return 0;
	/* The analysis itself, if no rule had asked for it yet: the one run. */
	kof_scan_diag_force(ctx);

	d = &sc->eng->diag[i];
	memset(out, 0, sizeof *out);
	out->name = d->name;
	out->id = d->id;
	/* What each condition came to - a gate condition may be UNKNOWN, never read as a NO (objctx_diag_gate.c). */
	oc_diag_gate_report(sc, ctx, i, out);
	/* A detection form has no node and no route: its state is whether its shape is here and what it came to. */
	if (d->form) {
		out->state = !oc_diag_when_met(ctx, d) ? KOF_DIAG_ST_SHAPE
			   : oc_diag_form_hit(sc, i) ? KOF_DIAG_ST_MATCH : KOF_DIAG_ST_SEEN;
		out->form = 1;
		out->n_match_total = (uint8_t)d->form->n_match;
		if (sc->diag.xm && ((unsigned)(sc->diag.fdone[i >> 3] >> (i & 7u)) & 1u))
			memcpy(out->match, sc->diag.xm[i], sizeof out->match);
		else {
			uint32_t k;

			for (k = 0; k < KOF_DIAG_REPORT_MATCH; k++)
				out->match[k].result = KDET_M_NOT_ASKED;
		}
		oc_explain_parts(ctx, i, out);
		return 1;
	}
	out->n_node = d->n_node > KOF_DIAG_REPORT_NODES
		      ? (uint8_t)KOF_DIAG_REPORT_NODES : d->n_node;
	/* The order the gate applies them in - see diag_gates. */
	if (!oc_diag_when_met(ctx, d)) {
		out->state = KOF_DIAG_ST_SHAPE;
	} else if (!oc_diag_routes(d, ctx)) {
		out->state = KOF_DIAG_ST_NO_ROUTE;
	} else if (!oc_diag_gate_open(sc, ctx, i)) {
		out->state = KOF_DIAG_ST_SIGNS;
	} else if (!((sc->diag.hit[i >> 3] >> (i & 7u)) & 1u) ||
		   !sc->obj.diag.graph) {
		out->state = KOF_DIAG_ST_SEEN;
	} else {
		uint8_t k, nb = sc->diag.n_bind[i];

		out->state = KOF_DIAG_ST_MATCH;
		for (k = 0; k < nb && k < out->n_node; k++) {
			uint16_t b = sc->diag.bind[i][k];
			const struct kgenome_diag_hit *h =
				b < kgenome_diag_scan_count(sc->obj.diag.graph)
				? kgenome_diag_scan_at(sc->obj.diag.graph, b) : NULL;

			out->cap[k] = d->node[k].cap;
			out->at[k] = h ? h->at : 0;
			out->n_bound++;
		}
	}
	return 1;
}
