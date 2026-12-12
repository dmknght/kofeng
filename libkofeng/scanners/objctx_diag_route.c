/*
 * objctx_diag_route.c - which routines of the diagnose scan a diagnose may run on an object: what it declared, where the
 * object offers it. Moved whole out of objctx_diag.c (which was at its size ceiling) and not changed: the one
 * statement the gate, the symbol block's selection and the run all ask.
 */

#define _GNU_SOURCE

#include <kofmod/elf.h>
#include <phenotype/diag_scan.h>
#include <phenotype/diag_walk_sig.h>
#include <genotype/image/funcs.h>

#include "objctx_int.h"

/*
 * WHICH ANALYSES THIS FILE CAN SERVE, read off the file.
 *
 * The analyses differ by an order of cost and by what each can see. A diagnose
 * says which it is written for (KOF_DIAG_ANALYSIS) and the route that runs is the
 * INTERSECTION of what it declared and what the object can serve - what the
 * object's format and content make possible, never an exclusive class chosen by
 * what evidence the file happens to carry:
 *
 *   an object file (a kernel module)  its names - SYMBOL. No program entry, no
 *                                     system call to find.
 *   an ELF with PT_INTERP             SYMBOL. The loader's own test for "this
 *                                     needs a dynamic linker": its calls are
 *                                     imports, and it contains no system call.
 *   any other ELF (static)            SYMBOL and SYSCALL. A static program says
 *                                     what it calls by name when it has symbols,
 *                                     and enters the kernel by an instruction in
 *                                     its own code whether it has them or not -
 *                                     a section table and a .symtab are
 *                                     evidence of how it was LINKED, not a
 *                                     reason the sweep has nothing to find. The
 *                                     old selection switched SYSCALL off for any
 *                                     static ELF with a section table or a
 *                                     symbol, so a diagnose that declared SYSCALL
 *                                     only (rwx_exec, the botnet net diagnoses)
 *                                     was NO_ROUTE on a stripped static bot that
 *                                     still had section headers
 *                                     (tests/unit/view_equiv.c route matrix).
 *   a PE                              its names, and what it resolves for itself
 *                                     - APIHASH
 *
 * THE COST IS NOT DECIDED HERE. The sweep was MEASURED to be 90% of the scan on
 * 254 ELF files when every static one was offered it, and what keeps it from being
 * that again is the gate (diag_gates): a diagnose whose file-shape conditions or
 * imports are unmet asks for no route, and a diagnose no rule reads is not run.
 * The route runs when a diagnose that passed its gate declared it.
 *
 * Anything else serves none, so no diagnose is asked.
 *
 * Exported (not static) because oc_diag_ready's explain path (kof_scan_set_explain)
 * calls it directly: a caller authoring a diagnose wants every route the FORMAT
 * can serve, not only the ones a loaded diagnose's gate happens to open.
 */
unsigned oc_diag_servable(const struct kof_obj_ctx *ctx)
{
	if (oc_text_served(ctx))                /* a script whose language has a table of names */
		return KGENOME_DIAG_RUN_TEXT;
	{
		const struct kof_scan_routine *r = sx_routine_of(ctx->format);

		return r && r->servable ? r->servable(ctx) : 0;
	}
}

/*
 * THE ROUTES AN AUTHOR'S LIST IS MADE BY: every route the format serves, and EMULATE for a binary (not for a script).
 * One rule for its two askers - the explain run a researcher picks nucleo from (kof_scan_set_explain) and a signature's
 * nucleo gate that asks about what was picked (objctx_diag_gate.c) - so the gate's graph is made the way the list was.
 * It was written inside oc_diag_ready for the first asker alone.
 */
unsigned oc_diag_author_routes(const struct kof_obj_ctx *ctx)
{
	unsigned servable = oc_diag_servable(ctx);

	if (servable & ~(unsigned)KGENOME_DIAG_RUN_TEXT)
		servable |= KGENOME_DIAG_RUN_EMULATE;
	return servable;
}

/* The analyses a diagnose DECLARED, as the routines the scan runs. */
static unsigned analysis_runs(unsigned analysis)
{
	unsigned r = 0;

	if (analysis & KOF_DIAG_ANALYSIS_SYSCALL)
		r |= KGENOME_DIAG_RUN_SYSCALL;
	if (analysis & KOF_DIAG_ANALYSIS_SYMBOL)
		r |= KGENOME_DIAG_RUN_SYMBOL;
	if (analysis & KOF_DIAG_ANALYSIS_APIHASH)
		r |= KGENOME_DIAG_RUN_APIHASH;
	if (analysis & KOF_DIAG_ANALYSIS_TEXT)
		r |= KGENOME_DIAG_RUN_TEXT;
	return r;
}

/* The routines to run for diagnose `d` on this file: what it declared, where the
 * file offers it. Zero means the file has nothing for this diagnose. */
unsigned oc_diag_routes(const struct kof_diag *d, const struct kof_obj_ctx *ctx)
{
	return analysis_runs(d->analysis) & oc_diag_servable(ctx);
}

/* THE ROUTES THE OPEN DIAGNOSES DECLARED, where the file offers them (and EMULATE for one written for it); with `author`, every route the format serves
 * (an explain caller, or a form whose gate waits for the analysis: oc_diag_gate_defer). The UNION, because the database decides together - one diagnose
 * asking is reason enough to run it - and the lineage follows the routes that make nodes. */
unsigned oc_diag_run_of(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, int author)
{
	unsigned run = 0;
	uint32_t i;

	for (i = 0; i < sc->eng->n_diag; i++) {
		if (!oc_diag_gate_open(sc, ctx, i))      /* a diagnose whose signs are absent asks for no route - see diag_gates, objctx_diag.c */
			continue;
		run |= oc_diag_routes(&sc->eng->diag[i], ctx);
		if (sc->eng->diag[i].analysis & KOF_DIAG_USES_EMU)
			run |= KGENOME_DIAG_RUN_EMULATE;
	}
	if (sc->diag.explain || author)
		run |= oc_diag_author_routes(ctx);
	/*
	 * THE LINEAGE ROUTE IS NOT ASKED (owner, 2026-12-10: "the pipeline that uses lineage will be redesigned later"; switched off to measure the rest of
	 * the pipeline). This is the ONE place the bit is added: oc_diag_run_bound, oc_walk_routes, the walk's table choice (kgenome_diag_walk_tables_for:
	 * KGENOME_DIAG_WALK_T_CODEMAP follows the bit) and the scan's `funcs_cb` all read `run`, so nothing else has to change and no second switch exists.
	 * What stays: the nodes (syscall and symbol routes), the walk, the diagnose gates. What goes with it: the links lineage proves between nodes
	 * (kof_result.lineage keeps its nodes and has no inputs), so a diagnose whose tree needs a link between two nodes cannot bind. The library (the
	 * stages, `kgenome_diag_run_lineage`, its tests under tests/lib/genome and tests/lineage_truth) is untouched. To restore, uncomment:
	 *
	 *	if (run & (KGENOME_DIAG_RUN_SYSCALL | KGENOME_DIAG_RUN_SYMBOL | KGENOME_DIAG_RUN_APIHASH))
	 *		run |= KGENOME_DIAG_RUN_LINEAGE;
	 */
	return run;
}

/* WHAT A DIAGNOSE SCAN OF THIS OBJECT COULD RUN, known before the walk is made (E2b): who asks, and when, is not (a rule in any stage, the verdict, a
 * form's gate), but what it would run is - the open gates and whether a form could defer. A superset of the routes oc_diag_ready runs, so a table the
 * scan reads is never missing; nothing open, nothing made. */
unsigned oc_diag_run_bound(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	if (!sc->eng || !sc->eng->n_diag)
		return 0;
	return oc_diag_run_of(sc, ctx, sc->obj.diag.author || oc_diag_form_may_defer(sc, ctx));
}

/*
 * THE ROUTES THE WALK RUNS WHILE IT IS MADE (E22, S4; owner: "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần. Lưu vào engine rồi tái sử dụng"): the static
 * syscall and symbol routes a diagnose scan of the object could run (oc_diag_run_bound) run INSIDE the walk's making, while its instructions are in hand, on
 * the object's inputs (its code relocations `relocs`, a PE's import table, the capabilities the node table keeps) and under the scanner's room, charged as it
 * is taken (oc_ledger_account); the diagnose scan adopts what they made (kgenome_diag_scan_with_inputs). Registered once, before the walk is made (oc_walk).
 */
void oc_walk_routes(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, const struct kgenome_elf_relocs *relocs)
{
	const unsigned bound = oc_diag_run_bound(sc, ctx) & (KGENOME_DIAG_RUN_SYSCALL | KGENOME_DIAG_RUN_SYMBOL);
	struct kgenome_diag_walk_routes r;
	const kof_buf b = oc_mc(ctx)->data;
	uint16_t *keep;

	memset(&r, 0, sizeof r);
	r.relocs = relocs;              /* (registered with no route too: the walk's seeds of a relocatable object read the object's one CODE table, E23) */
	if (!bound) {
		(void)kgenome_diag_walk_routes(sc->obj.diag.walk, &r);
		return;
	}
	r.run = bound;
	r.imports = (sx_routine_of(ctx->format) && sx_routine_of(ctx->format)->import_table && ctx->file_header)
		    ? oc_pe_imports(sc, ctx) : NULL;
	r.keep_caps = keep = oc_diag_keep_caps(sc, &r.n_keep_caps);
	kgenome_budget_default(&r.budget, b.n, kgenome_diag_code_bytes(&ctx->obj, b.n));
	r.budget.max_bytes = oc_lib_allow(oc_scan_room(sc));
	r.budget.led_account = oc_ledger_account;
	r.budget.led_account_user = sc;
	(void)kgenome_diag_walk_routes(sc->obj.diag.walk, &r);
	free(keep);         /* (the walk keeps its own copy) */
}

/* THE HOST'S COLLECTOR (kof_scan_option.on_insn): the walk's one decode, forwarded as it is made. Nothing is kept here: the engine has no table of its own for it
 * (the data-address map this replaced was read by a module slot no module calls, PIPE-17), and the host makes the one it wants. */
static void host_insn_fwd(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct kof_scanner *sc = user;

	if (sc->obj.diag.host_insn)
		sc->obj.diag.host_insn(in, path_start, sc->obj.diag.host_arch, sc->obj.diag.host_user);
}

/* The walk is made again: what the host collected for this object is of the walk that went. */
static void host_insn_reset(void *user)
{
	struct kof_scanner *sc = user;

	if (sc->obj.diag.host_reset)
		sc->obj.diag.host_reset(sc->obj.diag.host_user);
}

void oc_walk_host(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	if (!sc->obj.diag.host_insn)
		return;
	sc->obj.diag.host_arch = (uint8_t)ctx->arch;
	(void)kgenome_diag_walk_observe(sc->obj.diag.walk, &(const struct kgenome_diag_walk_obs){ host_insn_fwd, host_insn_reset, sc });
}

/* The condition is the one the engine's own map was read under (use_cut): the walk was not made over these bytes, or its function table did not come out whole.
 * It does not make a walk: with none, the host is told "cut" and has been given nothing. */
void oc_walk_host_done(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	int cut = 1;

	if (!sc->obj.diag.host_done)
		return;
	if (sc->obj.diag.walk && kgenome_diag_walk_is_of(sc->obj.diag.walk, sc->match.m.data.p, sc->match.m.data.n)) {
		const struct kgenome_func_set *fs = oc_funcs(ctx);

		cut = !fs || fs->status == KGENOME_NOMEM || (fs->partial & KGENOME_FNTAB_P_DERIVE_CAP);
	}
	sc->obj.diag.host_done(cut, sc->obj.diag.host_user);
}

/*
 * THE WALK'S CODEMAP AND TRANSFER TABLES, GIVEN BACK when the object's pipeline ends (owner 2026-12-10). Their readers are the diagnose scan's routes (the symbol and import
 * routes read the transfers, the lineage the codemap) and the report, all inside this pipeline; the trace is trimmed after the function pass, these are not, because the
 * analysis that follows it still reads them. A view adopts the parent's ANSWERS (objprod.c), not its tables. What the lib no longer holds is given back to the
 * scanner's ceiling by the walk's ledger (its `account`).
 */
void oc_diag_tables_drop(struct kof_scanner *sc)
{
	if (sc->obj.diag.walk)
		kgenome_diag_walk_tables_free(sc->obj.diag.walk);
}
