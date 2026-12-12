/*
 * cfgsign.c - kof_cfgsign_function. See cfgsign.h for what it decides.
 *
 * THE SIGNATURE IS THE WALK'S (E16, 2026-12-08; owner: "decode cả block -> CFG -> hash on the go", "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần. Lưu vào
 * engine rồi tái sử dụng"): every function of the object's walk has its CFG signature made once from the walk's blocks (kgenome_diag_walk_fnsig,
 * phenotype/diag_walk_sig.c) and this reads it: no frame, no instruction, no graph is made here for a function the walk holds. The floor is the counts the
 * record keeps (kgenome_cfg_anchor_counts, the one rule). A viewer that keeps the graph (rq->keep) asks the lib for the graph it draws with its instructions
 * (kgenome_diag_fn_view_make) and signs that graph for the labels it shows: the same blocks, so the same keys.
 * Before E16 a FRAME of the function (phenotype/frame.c) read its instructions again through the walk's trace and laid the walk's blocks out over them, per ask,
 * after an early decision on the walk's counts (owner 2026-11-30, "early decision"): the stored record makes both moot - the lookup is the decision.
 */
#include <stdlib.h>
#include <string.h>

#include <genotype/image/image_addr.h>
#include <phenotype/diag_scan.h>
#include <phenotype/diag_walk_sig.h>
#include <kofdebug.h>

#include "cfgsign.h"
#include "genome_obj.h"

#define DEFAULT_MAX_BYTES (64ull << 20)

const char *kof_cfgsign_state_name(enum kof_cfgsign_state s)
{
	switch (s) {
	case KOF_CFGSIGN_SIGNED: return "signed";
	case KOF_CFGSIGN_BELOW_FLOOR: return "below the floor";
	case KOF_CFGSIGN_UNDECODABLE: return "no instruction decodes";
	case KOF_CFGSIGN_UNSUPPORTED: return "no control-flow rules for this architecture";
	case KOF_CFGSIGN_OVER_BUDGET: return "over the allowance of one call";
	case KOF_CFGSIGN_NOMEM: return "no memory";
	}
	return "?";
}

void kof_cfgsign_release(struct kof_cfgsign *r, const struct kgenome_cfg_mem *mem)
{
	if (!r)
		return;
	kgenome_cfg_release(mem, r->in, r->in_bytes_);
	kgenome_cfg_release(mem, r->label, r->label_bytes_);
	kgenome_cfg_free(&r->g, mem);
	r->in = NULL;
	r->label = NULL;
	r->in_bytes_ = r->label_bytes_ = 0;
	memset(&r->g, 0, sizeof r->g);
}

static enum kof_cfgsign_state finish(struct kof_cfgsign *out, enum kof_cfgsign_state s)
{
	out->state = s;
	return s;
}

/*
 * WHY IT MATTERS NOW (owner, 2026-11-01): the first version used pattern matching only (bytes and strings), so an unpacker that restored the image a little wrong did not change a verdict much; today
 * ALL the data the detection uses is derived from the ARCHITECTURE of the file (the decoded instructions, the function table, the blocks, the call identities, the regions), so every defect of the
 * restored image (a filtered call target, a wrong region, a carve that took the file's own bytes) reaches the signature and the diagnose conditions. The reliability of the unpackers is therefore part of
 * the accuracy of the detection, not a side issue.
 * IMPROVE substrate-1 (owner, 2026-11-01; frames 2026-11-03, phase A3a; E16 2026-12-08): one product per step, each computed ONCE and reused:
 *   1. DECODE -> the walk decodes every instruction it reaches once; its blocks are the cut (BLOCK step 1).
 *   2. THE GRAPH AND THE HASH -> every function of the walk (an entry block and the blocks it owns at or above it) is laid out from the blocks alone and signed
 *      once, on the first ask, and the record is kept on the walk (kgenome_diag_walk_fnsig, phenotype/diag_walk_sig.c); this function reads the record.
 *   3. A VIEWER that draws the graph asks the lib for the same blocks laid out over the instructions it shows (kgenome_diag_fn_view_make), and signs that
 *      graph for its labels: the same keys (tests/unit/cfgsign_wk.c, the property).
 * Open: the signature of a function in a normalised view (the view's walk is the parent's: phase A3b).
 * IMPROVE cfg-input-1 (owner, 2026-11-01; NOTE ONLY, nothing built): the signature is only as good as the IMAGE it is computed on, and the unpackers that produce that image are not reliable enough
 * today; this lowers the accuracy of the CFG mutation detection. Measured so far (one run each): the UPX module leaves the ARM and PowerPC branch-with-link targets FILTERED (only the x86 filter ids are
 * undone: bases/unp/upx_elf_00.c, IMPROVE upx-code-1): the restored image differs from the reference unpacker's in 3722 bytes (Mirai.gen ARM) and 8646 bytes (Mirai.r PowerPC), all call displacements, so
 * call targets, function starts and the call identities (ckey) of the callee sketch are wrong on such an image (the effect on the shape signature itself was NOT measured: Inference); the sample Mirai.mr is
 * refused by the reference unpacker (altered header), so its restored image has no reference at all; the appended-ELF carve takes the file's own section area for a payload on a lying section table (Ark,
 * bases/decomp/appended_00.c). To do (not started): compare each unpacker module with its reference tool byte for byte on real samples and keep that comparison as the test of the module; and let the
 * engine SAY on the object that a block was left filtered or an image is unverified, so that the signing and the viewer can show it instead of presenting a signature as sound. */

static enum kof_cfgsign_state state_of(enum kgenome_diag_fnsig_state s)
{
	switch (s) {
	case KGENOME_DIAG_FNSIG_UNSUPPORTED: return KOF_CFGSIGN_UNSUPPORTED;
	case KGENOME_DIAG_FNSIG_OVER_BUDGET: return KOF_CFGSIGN_OVER_BUDGET;
	case KGENOME_DIAG_FNSIG_NOMEM: return KOF_CFGSIGN_NOMEM;
	case KGENOME_DIAG_FNSIG_OK:             /* (asked only of a state that is not OK) */
	case KGENOME_DIAG_FNSIG_NONE: break;
	}
	return KOF_CFGSIGN_UNDECODABLE;
}

/* The viewer's: the graph it draws, its instructions and the labels (the signature of the same graph: the same keys the walk keeps). */
static enum kof_cfgsign_state sign_keep(const struct kof_cfgsign_req *rq, struct kof_cfgsign *out, struct kgenome_diag_walk *wk, struct kgenome_cfg_anchor_req *aq)
{
	const struct kof_cfgsign_host *h = rq->host;
	const struct kgenome_cfg_mem *mem = h ? &h->mem : NULL;
	struct kgenome_diag_fn_view v;
	struct kgenome_budget bud;
	uint64_t *label;
	size_t label_bytes;
	enum kgenome_status st;

	st = kgenome_diag_fn_view_make(&(const struct kgenome_diag_fn_view_req){ .obj = &rq->ctx->obj, .base = rq->data.p, .size = rq->data.n, .off = rq->off,
										 .len = rq->len, .wk = wk, .mem = h ? h->mem : (struct kgenome_cfg_mem){ 0 },
										 .max_bytes = h && h->max_bytes ? h->max_bytes : DEFAULT_MAX_BYTES }, &v);
	out->mapped = v.mapped;
	out->func_va = v.va;
	out->n_insn = v.n_in;
	out->n_skip = v.n_skip;
	out->status = st;
	if (st != KGENOME_OK && st != KGENOME_TRUNCATED)
		return finish(out, st == KGENOME_UNSUPPORTED ? KOF_CFGSIGN_UNSUPPORTED : st == KGENOME_NOMEM ? KOF_CFGSIGN_NOMEM :
				   st == KGENOME_OVER_BUDGET ? KOF_CFGSIGN_OVER_BUDGET : KOF_CFGSIGN_UNDECODABLE);
	label_bytes = (size_t)v.cfg.n_all * sizeof *label;
	label = kgenome_cfg_alloc(mem, label_bytes);
	if (!label) {
		kgenome_diag_fn_view_free(&v, mem);
		out->status = KGENOME_NOMEM;
		return finish(out, KOF_CFGSIGN_NOMEM);
	}
	memset(&bud, 0, sizeof bud);
	bud.max_bytes = h && h->max_bytes ? h->max_bytes : DEFAULT_MAX_BYTES;
	st = kgenome_cfg_sign(&(const struct kgenome_cfg_sign_req){ .g = &v.cfg, .label = label, .budget = &bud, .mem = h ? h->mem : (struct kgenome_cfg_mem){ 0 } },
			      &out->sign);
	out->status = kgenome_status_merge(st, v.cfg.status);
	if (st == KGENOME_NOMEM || st == KGENOME_OVER_BUDGET) {
		kgenome_cfg_release(mem, label, label_bytes);
		kgenome_diag_fn_view_free(&v, mem);
		memset(&out->sign, 0, sizeof out->sign);
		return finish(out, st == KGENOME_NOMEM ? KOF_CFGSIGN_NOMEM : KOF_CFGSIGN_OVER_BUDGET);
	}
	out->in = v.in;
	out->in_bytes_ = v.in_bytes_;
	out->g = v.cfg;
	out->label = label;
	out->label_bytes_ = label_bytes;
	return finish(out, kgenome_cfg_anchor(&out->g, aq) ? KOF_CFGSIGN_SIGNED : KOF_CFGSIGN_BELOW_FLOOR);
}

static enum kof_cfgsign_state sign_one(const struct kof_cfgsign_req *rq, struct kof_cfgsign *out, struct kgenome_diag_walk **own_wk_out)
{
	const struct kgenome_obj *gobj;
	struct kgenome_diag_walk *wk;
	struct kgenome_cfg_anchor_req aq;
	struct kgenome_diag_fnsig fs;
	enum kgenome_diag_fnsig_state st;

	memset(out, 0, sizeof *out);
	if (!rq || !rq->ctx || !rq->data.p || !rq->len || rq->off >= rq->data.n || rq->len > rq->data.n - rq->off)
		return finish(out, KOF_CFGSIGN_UNDECODABLE);
	gobj = &(rq->ctx)->obj;
	out->be = kgenome_obj_big_endian(gobj) && !kgenome_obj_code_little_endian(gobj);
	wk = rq->wk;
	/* KNOWN DEFECT AUD-SIGN-OWNWALK (2026-12-10, M) [sev M]: on the scan path the object's walk is NOT always there: an object the walk does not read by its format (an ARM64 PE: kgenome_diag_walkable false, so oc_funcs makes no walk) reaches
	 * here with an empty walk, and EVERY function unit makes its own, from its own entry, with no ledger (lg NULL), reads the object again and frees it. Trigger: a PE not x86/x64 with a similarity set loaded (measured, debug engram2: System32_combase.dll
	 * 4 walks, ledger used 0 each, one of 443803 insn, rss 65 MB; kernel32 4, user32 3; an x86 PE or an ELF: 1 walk, charged). Effect: memory outside the cap and the object decoded again per unit. Reproducer: bt2.sh (scratchpad), break sign_one.
	 * Fix: the scan makes ONE payload walk for such an object (oc_walk, held by the ledger) and passes it, or sign_one takes the ledger from the caller; the comment below ("nothing on the scan path comes here") is false for this case. */
	if (!wk || !kgenome_diag_walk_is_of(wk, rq->data.p, rq->data.n)) {
		/* A TOOL ON REQUEST with no walk of the object (the CFG dialog, kofexaminer): the walk is THE cut of the object's code, so it is made here, once for this
		 * call (nothing on the scan path comes here: the scan passes the object's walk) */
		*own_wk_out = wk = kgenome_diag_walk_new();
		KOF_TRACE("[walk] sign_one: own walk %p for off=%llu (no scan walk: rq->wk=%p, no ledger), object %llu bytes\n", (void *)wk, (unsigned long long)rq->off, (const void *)rq->wk, (unsigned long long)rq->data.n);
		if (!wk) {
			out->status = KGENOME_NOMEM;
			return finish(out, KOF_CFGSIGN_NOMEM);
		}
		if (kgenome_diag_walkable(gobj)) {
			(void)kgenome_diag_walk_ensure(wk, gobj, rq->data.p, rq->data.n, rq->keep);    /* (the trace only for a call that reads instructions) */
		} else {
			/*
			 * AN OBJECT THE WALK DOES NOT READ BY ITS FORMAT (no image it accepts: a damaged header, a PE that is not x86 / x64; E17, owner: "walk luôn chạy") IS
			 * WALKED AS A PAYLOAD from the function asked: its bytes with no format, the object's architecture, the entry at `off` (the walk of a payload, E14/E15).
			 * It replaced a cut of the function's own extent (the frame's cut of an extent, deleted) - one more cutter beside the walk. LIMIT, named: a payload has no address
			 * map (an offset stands for its address) and no seed but the entry, and is read little-endian; what the flow from the entry reaches is the function.
			 * An architecture with no control-flow rules is still UNSUPPORTED (the walk's descent says so).
			 */
			const struct kgenome_obj raw = { .format = KGENOME_FMT_NONE, .arch = gobj->arch, .obj_size = rq->data.n, .entry_off = rq->off };

			(void)kgenome_diag_walk_ensure(wk, &raw, rq->data.p, rq->data.n, rq->keep);
		}
	}
	memset(&aq, 0, sizeof aq);
	aq.min_blk = rq->floor ? rq->floor : KGENOME_CFG_ANCHOR_MIN;
	if (rq->keep)
		return sign_keep(rq, out, wk, &aq);
	/* THE WALK'S RECORD of the function (made once for every function of the walk, on the first ask) */
	st = kgenome_diag_walk_fnsig(wk, rq->off, &fs);
	out->status = fs.status;
	if (st != KGENOME_DIAG_FNSIG_OK)
		return finish(out, state_of(st));
	out->sign = fs.sign;
	{
		const uint64_t va = kgenome_image_off_to_addr(gobj, rq->off);

		out->mapped = va != KGENOME_BROKEN;
		out->func_va = out->mapped ? va : rq->off;
	}
	if (!kgenome_cfg_anchor_counts(fs.sign.n_blk, fs.n_call, &aq)) {
		memset(&out->sign, 0, sizeof out->sign);        /* (below the floor: no signature is handed out, cfgsign.h) */
		out->early = 1;
		return finish(out, KOF_CFGSIGN_BELOW_FLOOR);
	}
	return finish(out, KOF_CFGSIGN_SIGNED);
}

enum kof_cfgsign_state kof_cfgsign_function(const struct kof_cfgsign_req *rq, struct kof_cfgsign *out)
{
	struct kgenome_diag_walk *own_wk = NULL;
	enum kof_cfgsign_state st;

	st = sign_one(rq, out, &own_wk);
	kgenome_diag_walk_free(own_wk);
	return st;
}
