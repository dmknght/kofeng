/*
 * objctx_diag_text.c - the diagnose stage for a script: whether the TEXT route can read it, and its scan.
 *
 * A script is read by its lexer, so it has no relocation table, no walk and no emulator to hand the scan: the
 * route needs the text and the language, and what it may cost is the object's size. Its FUNCTIONS (2026-11-05)
 * are not a symbol table either - they come from the same lexer's classification of the text, read by
 * kof_script_funcs_build (script_route.h) when a mutation block asks for a function-cut unit of the BODY
 * region (objctx_diag.c's funcs_of); nothing here asks for them, so this stage is unchanged. The rest of the
 * stage (the gate, the match, the charge) is the one objctx_diag.c does for every object.
 */

#define _GNU_SOURCE

#include "../analyzers/parsers/scripts/script_route.h"
#include "../analyzers/parsers/scripts/script_apply.h"
#include <textual/textual.h>
#include <celllysis/nucleo.h>
#include <phenotype/diag_scan.h>

#include "objctx_int.h"

/*
 * A SCRIPT THE TEXT ROUTE CAN READ: a language that has a profile row in the lib (kgenome_diag_text_serves). The one question the symbol block, the
 * gate and the route's selection all ask, so it is answered here once and by the one list: a language is added to the route in the lib's table,
 * and nothing in the engine names it.
 */
int oc_text_served(const struct kof_obj_ctx *ctx)
{
	uint32_t lang;
	const struct kof_scanner *sc;

	if (ctx->format != KOF_FMT_SCRIPT)
		return 0;
	lang = kof_script_textual_lang(ctx->subtype);
	if (!kgenome_diag_text_serves(lang))
		return 0;
	/* A normalised view is the program with its typing taken out, for the markers, and not a second program: the route reads it only where the
	 * language's row says it has something the script has not (php's computed constants). */
	sc = kof_scan_of(ctx);
	return !sc || !sc->cur.src || kof_src_level_of(sc->cur.src) != KOF_LEVEL_NORMALIZE || kgenome_diag_text_reads_view(lang);
}

/* Which capability an import of an object is, by the object's own table of names: a script's is its language's - and the tables of the objects it makes (COM), from the same row. */
uint16_t oc_name_cap(const struct kof_obj_ctx *ctx, const char *name)
{
	if (ctx->format == KOF_FMT_SCRIPT)
		return kgenome_diag_text_cap_of_name(kof_script_textual_lang(ctx->subtype), name);
	{
		const struct kof_scan_routine *r = sx_routine_of(ctx->format);

		/* Any other format was read by the ELF table before the routine existed, and still is (no caller reaches here with one:
		 * the names come from oc_syms, which builds a block for a PE, an ELF or a served script only). */
		return kgenome_nucleo_cap_of_name(r ? r->nucleo_table : KGENOME_NUCLEO_T_ELF, name);
	}
}

struct kgenome_diag_scan *oc_diag_scan_text(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b,
					    struct kgenome_budget *kb, enum kgenome_status *refused)
{
	struct kgenome_diag_text_req tq = {
		.base = b.p, .size = b.n, .lang = kof_script_textual_lang(ctx->subtype),
		.budget = kb, .refused = refused, .apply = kof_script_apply
	};
	struct kgenome_diag_scan *held;

	kgenome_budget_default(kb, b.n, 0);
	kb->max_bytes = oc_lib_allow(oc_scan_room(sc));
	kb->led_account = oc_ledger_account;     /* what the scan holds is the scanner's, as it is taken (one carrier: the scan's ledger) */
	kb->led_account_user = sc;
	kof_prod_ran(sc, KOF_PROD_DIAG);
	/* the constants stage walked this text already and kept its scan: the graph is the same whichever callbacks were set */
	held = oc_text_take(sc, tq.lang, b);
	if (held)
		return held;
	return kgenome_diag_scan_text(&tq);
}
