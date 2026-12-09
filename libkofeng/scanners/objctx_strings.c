/*
 * objctx_strings.c - the strings observer of the object's walk, and the end of it (split from objctx_diag.c by purpose: oc_walk registers it).
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include <genotype/image/image_addr.h>
#include <genotype/image/obj.h>
#include <phenotype/diag_scan.h>
#include <string.h>

/*
 * THE STRINGS THE CODE NAMES, read from the walk's one decode as it is made (owner 2026-12-09: "pipeline đang là walk rồi lấy được data/string
 * call -> phần này đưa vào các phân tích như shellcode, sniff, norm ... gọi api engine khai báo string"). The observer (celllysis/strings.h)
 * says two things: a PLACE (the file offset of a datum the code names) and a string the code BUILT on the stack (its bytes in hand). A built
 * string is identified and decoded by the observer itself (its bytes are the value the stores made), so it is declared at once
 * (sx_string_declare) and not kept.
 */
/* MISSING(E40-M1): how far the string at a place goes (to a NUL, a printable run, the next place, the end of its mapping): the owner has not
 * said (DESIGN_P5_STRINGS.md Q-P5-10 is open), so a place is identified as no string and nothing of it is declared, sniffed or normalised. */
static int strs_place(void *user, uint64_t off)
{
	(void)user;
	(void)off;
	return 1;
}

/* MISSING(E40-M2): shellcode, sniff and norm of a built string: no engine analysis takes a string (R: the shellcode finder is the examiner's
 * kofscfind.c; the sniff is EMBED's, over file offsets; the norm is NORMZ's, over the whole object), and which of them applies to a stack
 * string, in which order, is not said. The string is declared as the observer built it. */
static int strs_built(void *user, const struct kgenome_strings_built *b)
{
	struct kof_obj_ctx *ctx = user;

	sx_string_declare(kof_scan_of(ctx), ctx, b->bytes, b->n);
	return 1;
}

static uint64_t strs_off_of_va(void *priv, uint64_t va)
{
	return kgenome_image_addr_to_off(priv, va);
}

static void strs_begin(struct kof_scanner *sc)
{
	const struct kgenome_strings_req rq = sc->obj.diag.strs.rq;   /* begin wipes the state it is kept in */

	(void)kgenome_strings_begin(&sc->obj.diag.strs, &rq);
}

static void strs_observe(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct kof_scanner *sc = user;

	kgenome_strings_feed(&sc->obj.diag.strs, in, path_start);
}

/* The walk is made again: what the observer held is of the walk that went. */
static void strs_reset(void *user)
{
	strs_begin(user);
}

/* Registered before the walk is made, for an architecture the observer reads; a walk made already without it is not read again (rule 10). */
void oc_strings_register(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	struct kgenome_strings_req rq;

	if (!kgenome_strings_supported(ctx->arch))
		return;
	sc->obj.diag.strs_cb = (struct kgenome_strings_cb){ strs_place, strs_built, (void *)(uintptr_t)ctx };
	memset(&rq, 0, sizeof rq);
	rq.arch = ctx->arch;
	rq.ptr = kgenome_obj_ptr_size(&ctx->obj);
	rq.be = kgenome_obj_big_endian(&ctx->obj);
	rq.base = sc->match.m.data.p;
	rq.size = sc->match.m.data.n;
	rq.off_of_va = strs_off_of_va;
	rq.priv = (void *)(uintptr_t)&ctx->obj;
	rq.cb = &sc->obj.diag.strs_cb;
	if (kgenome_strings_begin(&sc->obj.diag.strs, &rq) != KGENOME_OK)
		return;
	(void)kgenome_diag_walk_observe(sc->obj.diag.walk, &(const struct kgenome_diag_walk_obs){ strs_observe, strs_reset, sc });
}

/* The walk is over: a stack run still open is the last string, declared now. */
void oc_strings_end(struct kof_scanner *sc)
{
	(void)kgenome_strings_end(&sc->obj.diag.strs);
}
