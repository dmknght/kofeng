/*
 * diag_walk_sig.h - WHAT THE WALK KEEPS OF EACH OF ITS FUNCTIONS: the CFG signature, made once from the walk's blocks (E16, 2026-12-08), and the graph a viewer
 * draws of one function. Implemented in diag_walk_sig.c; the walk itself is diag_scan.h's.
 */
#ifndef KGENOME_DIAG_WALK_SIG_H
#define KGENOME_DIAG_WALK_SIG_H

#include <stddef.h>
#include <stdint.h>

#include "../kgenome_status.h"
#include "../genotype/image/obj.h"
#include "../celllysis/cell.h"
#include "../celllysis/cfg.h"
#include "../kgenome_budget.h"   /* struct kgenome_budget: the routes' budget (kgenome_diag_walk_routes) */

struct kgenome_diag_walk;

/* MAKE THE WALK of the object (once: a walk already made of these bytes answers 1 at once; `want_trace` asks the decode trace kept too). 1 when the walk holds
 * the answer, 0 when the object is not one the walk reads (kgenome_diag_walkable) or the descent failed. (Public since E16: a tool on request that signs a
 * function of an object it holds no walk of makes the object's walk, and no function table, diag_wrapper_walk.c.) */
int kgenome_diag_walk_ensure(struct kgenome_diag_walk *wk, const struct kgenome_obj *obj, const uint8_t *base, uint64_t size, int want_trace);
/*
 * THE WALK'S BLOCKS AND ITS FUNCTIONS, for a reader outside the lib (E26, owner: "function chính là object block rồi ... trên engine không quan tâm nữa"): the
 * engine's on-request products (the CFG dialog, the code notes) ask the walk which offsets are functions, not the function table. A function is an entry block
 * (kgenome_cfg_obj_block.fn == its own index) and the blocks it owns.
 * kgenome_diag_walk_blocks: the blocks of a made walk, NULL for a walk that has none (not made, an architecture with no control-flow rules).
 * kgenome_diag_walk_fn_of: THE FUNCTION THAT HOLDS FILE OFFSET `off` (the one rule, diag_walk_sig.c): the entry block of the walk block that holds it, when that
 * block is at or above its owner's entry; KGENOME_CFG_NONE when no block holds it, it has no owner, or it lies below the entry (not the function's graph).
 */
const struct kgenome_cfg_obj *kgenome_diag_walk_blocks(const struct kgenome_diag_walk *wk);
uint32_t kgenome_diag_walk_fn_of(const struct kgenome_diag_walk *wk, uint64_t off);
/*
 * THE CFG SIGNATURE OF A FUNCTION OF THE WALK (E16, 2026-12-08; owner: "function chính là object block", "khi block đã có cfg ... ngang bằng việc nó đã decode
 * xong", "decode cả block -> CFG -> hash on the go"). A function is an entry block of the walk and the blocks it owns (kgenome_cfg_obj_block.fn) at or above
 * the entry; its graph is those blocks as the walk cut them (kgenome_cfg_of_obj with no instruction: the calls are the walk's own) and its signature
 * kgenome_cfg_sign of that graph. Every function's is made ONCE, on the first ask, from the blocks alone (nothing is decoded, no instruction is read) and kept
 * with the walk; every later ask is a lookup (O(log n)). `entry_off` is the file offset of the entry block. Answers the state; `out` holds the signature
 * (canon, n_blk, n_key, key[]: ccanon/ckey are not made: no caller asks the callee policy) and, in n_call, the calls the floor counts
 * (kgenome_cfg_anchor_counts(out->sign.n_blk, out->n_call, ...) is the floor of the graph). NONE: no function of the walk starts there (or no walk);
 * UNSUPPORTED: no control-flow rules; OVER_BUDGET / NOMEM: the function's graph, or the table, was refused (said on the walk's ledger).
 */
enum kgenome_diag_fnsig_state {
	KGENOME_DIAG_FNSIG_OK = 0,
	KGENOME_DIAG_FNSIG_NONE,
	KGENOME_DIAG_FNSIG_UNSUPPORTED,
	KGENOME_DIAG_FNSIG_OVER_BUDGET,
	KGENOME_DIAG_FNSIG_NOMEM
};
struct kgenome_diag_fnsig {
	struct kgenome_cfg_sign sign;
	uint32_t n_call;
	enum kgenome_status status;
};
enum kgenome_diag_fnsig_state kgenome_diag_walk_fnsig(struct kgenome_diag_walk *wk, uint64_t entry_off, struct kgenome_diag_fnsig *out);
/*
 * THE GRAPH A VIEWER DRAWS OF A FUNCTION (E16; it was the frame's KEEP_INSN): the blocks of its signature (the same rule: kgenome_diag_walk_fnsig) laid out over
 * the instructions it shows, read once over the function's hull through kgenome_diag_code_run (the walk's trace where it holds them). On request only (the CFG
 * dialog, kofexaminer); the scan never asks. Free with kgenome_diag_fn_view_free.
 */
struct kgenome_diag_fn_view_req {
	const struct kgenome_obj *obj;
	const uint8_t *base;
	uint64_t size;
	uint64_t off;                           /* the entry */
	uint64_t len;                           /* the extent shown (0: the function's blocks): instructions are read to the farther of its end and the last block's */
	struct kgenome_diag_walk *wk;
	struct kgenome_cfg_mem mem;
	uint64_t max_bytes;                     /* 0: 64 MiB */
};
struct kgenome_diag_fn_view {
	struct kgenome_cfg cfg;
	struct kgenome_cell_insn *in;           /* n_in, the instructions the graph indexes */
	uint32_t n_in;
	uint64_t n_skip;                        /* bytes of the hull that decoded as nothing (no path reached them) */
	uint64_t va;
	int mapped;
	enum kgenome_status status;
	size_t in_bytes_;
};
enum kgenome_status kgenome_diag_fn_view_make(const struct kgenome_diag_fn_view_req *rq, struct kgenome_diag_fn_view *out);
void kgenome_diag_fn_view_free(struct kgenome_diag_fn_view *v, const struct kgenome_cfg_mem *mem);

struct kgenome_elf_relocs;
struct kgenome_pe_imptab;
/*
 * THE ROUTES THE WALK RUNS WHILE IT IS MADE (E22, S4; owner: "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần. Lưu vào engine rồi tái sử dụng"): the static
 * syscall route and the symbol route read the walk's instructions while they are in hand, so they run INSIDE kgenome_diag_walk_ensure, for the routes
 * registered here before the walk is made (the engine: what a diagnose scan of the object could run, oc_diag_run_bound), on the inputs registered with them
 * and under `budget` (its led_account: the walk's ledger's owner). What they make - nodes, links, wrapper records, notes and status - is kept on the walk
 * (the product) and a diagnose scan ADOPTS it (kgenome_diag_scan_with_inputs) instead of running those routes. `relocs`, `imports` and `keep_caps` are the
 * caller's and must outlive the walk's making; keep_caps is copied. 0 when the walk is made already (a route registered late is missing: its reader says so).
 */
struct kgenome_diag_walk_routes {
	unsigned run;                                   /* KGENOME_DIAG_RUN_SYSCALL | KGENOME_DIAG_RUN_SYMBOL (the other bits are ignored) */
	const struct kgenome_elf_relocs *relocs;
	const struct kgenome_pe_imptab *imports;
	const uint16_t *keep_caps;
	uint32_t n_keep_caps;
	struct kgenome_budget budget;
};
int kgenome_diag_walk_routes(struct kgenome_diag_walk *wk, const struct kgenome_diag_walk_routes *r);

#endif /* KGENOME_DIAG_WALK_SIG_H */
