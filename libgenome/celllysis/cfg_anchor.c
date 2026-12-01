/*
 * cfg_anchor.c - is a function worth hashing. The default is ANCHOR-CALLMEAN-1 (cfg.h): the mean of the reachable blocks and the calls
 * (a system call excepted: it is no node of the shape) is at least KGENOME_CFG_ANCHOR_MIN (4), so blocks + calls >= 8, and a function
 * with no reachable block never passes. A function below it is hashed into a sketch that the engine computes but refuses to sign
 * (KOF_CFGSIGN_BELOW_FLOOR), because a sketch of a few nodes matches by SHAPE alone and not by behaviour. A caller may still ask for a
 * higher `min_blk` (the same mean) or the optional extensions below. The anchor must itself survive a rebuild, which a COUNT does and a name
 * does not.
 *
 * WHY THE MEAN (owner, 2026-11-30: "trung bình cộng của cả đếm block và đếm hàm là 4 thì được không nhỉ? quan trọng là đảm bảo ngưỡng sàn vừa đủ
 * mạnh để tránh fp thôi"). The calls became nodes of the shape (cfg_sign.c, THE SHAPE GRAPH), so the floor counts what the sketch is made of.
 * Measured against the 5-block floor it replaces (exp_t1perf/cfgx, 1,183,188 functions of 985 files, agent-measured): the worst shape held by
 * unrelated code fell from 58.1% to 22.9% of the files with about the same number signed (258,676 against 262,309) - at least as strong, which
 * is the owner's condition. Recorded limit: straight call chains of 1-2 reachable blocks with 6 or more calls pass (11,376 functions, worst
 * shape in 25.1% of the files); next, measured and not adopted: also require 3 reachable blocks (TODO(owner) at KGENOME_CFG_ANCHOR_MIN).
 *
 * THE EARLY DECISION asks kgenome_cfg_anchor_counts BEFORE the frame is made (kof_cfgsign_function, with kgenome_frame_count: the tier-1
 * walk's blocks inside the function's ranges and their calls, which no graph is needed for). Those counts are at least the graph's on the
 * corpus that chose them (0 of 1,183,188 functions refused early that the full build admitted; 699,457 refused early, 25.4% of the frame and
 * signing time), so the rule is written once, here, and both ask it.
 *
 * The optional extensions (a syscall, a diagnose site, a list of callee identities the function must all call: the caller's own, 0 never
 * matches) are other facts a caller may OR in; the first two measured the same as the block count and all are off by default. They need the
 * graph, so the count-only form does not read them.
 *
 * HISTORY. ANCHOR-FLOOR-1 (owner, 2026-11-07): 5 reachable blocks of the block-only shape; cfg.h keeps its measurement and why the callee-identity
 * extension (KGENOME_CFG_ANCHOR_CALLEES, `ckey`) was measured and NOT adopted as a rescue (every call sampled in the worst collision group was
 * local and unresolved). The mechanism below is unchanged and still available to a caller that DOES have identities to require.
 *
 * IMPROVE mutation-floor-edit-stability-1 (owner, 2026-11-06; NOTE ONLY, nothing built): today a function is either signed (one state, full
 * confidence) or refused (nosig), with nothing in between. A function right at the floor is as fragile to one changed branch or call as a
 * window block right at KGENOME_MUTATION_MIN_HASH is to one changed byte (mutation_window.h, same note id): both floors answer "is there enough
 * data to exist at all", neither answers "is there enough to survive the smallest real edit". See mutation_window.h for the windows-side half.
 */
#include "cfg_private.h"

int kgenome_cfg_anchor_counts(uint32_t n_blk, uint32_t n_call, const struct kgenome_cfg_anchor_req *r)
{
	const uint32_t min = r && r->min_blk ? r->min_blk : KGENOME_CFG_ANCHOR_MIN;

	return n_blk && (uint64_t)n_blk + n_call >= 2ull * min;
}

int kgenome_cfg_anchor(const struct kgenome_cfg *g, const struct kgenome_cfg_anchor_req *r)
{
	const uint32_t fl = r ? r->or_flags : 0u;
	uint32_t i, n_call = 0;

	if (!g)
		return 0;
	for (i = 0; i < g->n_call && g->call; i++)
		n_call += (uint32_t)kgenome_cfg_shape_call(&g->call[i]);
	if (kgenome_cfg_anchor_counts(g->n_blk, n_call, r))
		return 1;
	if ((fl & KGENOME_CFG_ANCHOR_SYS) && g->n_sys)
		return 1;
	if ((fl & KGENOME_CFG_ANCHOR_SITE) && g->n_site)
		return 1;
	if ((fl & KGENOME_CFG_ANCHOR_CALLEES) && r->n_need && r->need) {
		uint32_t j;

		for (i = 0; i < r->n_need; i++) {
			for (j = 0; j < g->n_call && !(r->need[i] && g->call[j].id == r->need[i]); j++)
				;
			if (j == g->n_call)
				return 0;
		}
		return 1;
	}
	return 0;
}
