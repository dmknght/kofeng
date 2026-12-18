/*
 * cfg.h - THE CONTROL-FLOW GRAPH OF ONE FUNCTION, and a signature of its shape. Public part header of kgenome
 * (celllysis/): cfg_build.c (blocks, edges), cfg_isa.c (the one table of what a branch does, per
 * architecture), cfg_sign.c (labels, Weisfeiler-Lehman, canonical hash, sketch, pct), cfg_anchor.c (is the
 * function worth hashing) and cfg_view.c (what a viewer draws).
 *
 * WHY. The similarity blocks built from raw 8-byte windows over function content were measured ineffective
 * (x86-64 5/60, other architectures 0): a recompile moves every byte. The SHAPE of a function survives it more
 * often, and the shape does not need a callee's identity, a jump value, a name or a PLT order - all of which a
 * stripped or re-linked build changes. The label of a node is therefore (in-degree, out-degree, terminator class)
 * and nothing else. A CALL IS PART OF THE SHAPE (owner, 2026-11-30: "cfg bao gồm cả callee. Không cần ngữ nghĩa.
 * cfg là signature hình dạng. Độ bền ở mức similarity nên thay đổi 1, 2 call không ảnh hưởng nhiều"): every call of
 * a reachable block that is not a system call is a node of its own on the block's chain, with no identity of the
 * callee (cfg_sign.c, THE SHAPE GRAPH). The graph itself (blocks, edges, `reach`) is unchanged: a call is still no
 * block end and no edge here; the chain is the signature's reading of the block. The choice of this label, of one Weisfeiler-Lehman round and of a bottom-32 sketch was made by
 * measurement over two families and 56354 clean functions (/mnt/games/normtest/briefs/cfg_decision.md); its limits
 * are there too and are not repeated as claims here: same-name ground truth only, two families, no clean
 * ARM/i386/MIPS file, a changed -O defeats it. The anchor (a floor of 12 reachable blocks, chosen there) was
 * REMOVED (owner, 2026-11-01), RAISED to 5, measured (owner, 2026-11-07, anchor-floor-1), and is now the mean of the
 * reachable blocks and the calls, at least 4 (owner, 2026-11-30, measured): see KGENOME_CFG_ANCHOR_MIN below for the
 * numbers and cfg_anchor.c for the decision.
 *
 * ONE CUTTER (E19, 2026-12-08; owner: "block chỉ cắt 1 lần qua walk, dispatch theo cut"). The blocks are cut once, by the object's walk
 * (kgenome_cfg_obj_build, cfg_obj.c, below); the graph of a function is the blocks it owns laid out (kgenome_cfg_of_obj, cfg_build.c).
 * kgenome_cfg_build, which cut a function again from a caller-made instruction array (with its own jump-table reader through a caller's
 * `switch_src`, a callee callback and `site` marks), is deleted with its request. What the walk never reaches is no block (owner D3), so
 * the layout's n_all is n_blk; `reach`, degrees and the calls are the layout's (graph_finish). Successors are block INDICES (rule 5).
 *
 * MEMORY IS THE CALLER'S: every allocation goes through `struct kgenome_cfg_mem` (the engine charges its scan
 * ledger there; NULL callbacks mean malloc/free). A refusal is a status, never a crash and never a leak: the
 * product built so far is released and the status says NOMEM. `budget->max_bytes` (0 or no budget: none)
 * bounds what one call may hold; over it the call allocates nothing and says OVER_BUDGET - "cannot say", not
 * "no blocks" (rule 4). There is no cap on blocks.
 *
 * THREADS. No writable global state; a call touches only what it is handed.
 *
 * REACH_INDIRECT: an indirect `jmp` the walk resolved against its jump table (Q_SWITCH, cfg_switch.c) is KGENOME_CFG_T_SWITCH with its
 * targets in the auxiliary array `switch_tgt[]` (kgenome_cfg_block.switch_first/n_switch), read like `call[]` and NEVER folded into
 * `succ[2]`/`reach`/`n_blk`/`n_edge`: code reached only through a jump table is not the function's shape (cfg_sign.c's measured WL signature).
 */
#ifndef KGENOME_CFG_H
#define KGENOME_CFG_H

#include <stddef.h>
#include <stdint.h>

#include "../kgenome_status.h"
#include "../kgenome_budget.h"
#include "cell.h"

#define KGENOME_CFG_NONE   0xffffffffu  /* no successor / no block */
#define KGENOME_CFG_KEYS   32u          /* elements of a sketch: the bottom 32 */
/* the build's first work area, per input instruction: two u32 (jump target, block of an instruction) and one class byte; refused as OVER_BUDGET before anything is allocated */
#define KGENOME_CFG_BUILD_BYTES_PER_INSN (2u * sizeof(uint32_t) + 1u)
#define KGENOME_CFG_ANCHOR_MIN 4u       /* (reachable blocks + calls) / 2 a function needs to be hashed, see the comment below (anchor-callmean-1, 2026-11-30) */
#define KGENOME_CFG_ROUNDS_MAX 8u
/*
 * SUPERSEDED 2026-11-30 by ANCHOR-CALLMEAN-1 below (the shape gained its calls and the floor became a mean); kept as the measurement of the block-only shape.
 * THE FLOOR, ANCHOR-FLOOR-1 (owner, 2026-11-01 removed the old floor of 12: "dung wl1 de them hash cho cac ham nho"; owner, 2026-11-07
 * raised it to 5, measured). Floor 12 was chosen from a measured false-positive cliff between 10 and 12 blocks and then removed
 * entirely, on the view that a small function gets its hash anyway and the user's own match threshold handles the rest. It did not:
 * a sketch of 1-4 keys carries no content of the behaviour (the label is (in-degree, out-degree, terminator), nothing else - rule of
 * cfg_sign.c), and MalwareLab (4673 real ELF, this machine, 2026-11-07) showed the cost of signing one anyway at FULL CONFIDENCE, the
 * same as a 20-block function: at floor 1 the worst single 1-block shape matched 2808 of 4370 signed-unit files (64.3% of the corpus;
 * frame_dummy/register_tm_clones/deregister_tm_clones - 4 blocks, universal glibc CRT boilerplate present in every dynamically linked
 * ELF - were the next three groups at 56/50/41%), and 1043 of the 2500+ distinct block_ids repeated across more than 1% of files were
 * 1-4 block shapes. Raising the floor to 5 removes every one of these: the worst remaining shape-only collision (excluding a single
 * 105-block group that is the SAME statically-linked library routine repeated across variants - a real shared-code match, not a shape
 * collision, and untouched by any floor) drops to 22.6% at exactly 5 blocks and keeps falling as the floor rises further (9% at floor
 * 8). The cost, reported in the same measurement and not hidden: floor 5 leaves 49.6% of the units floor 1 used to sign unsigned
 * (KOF_CFGSIGN_BELOW_FLOOR, kofexaminer's own "cannot be ticked" path, unchanged) - mostly the same 1-4 block population cfg-small-1
 * (cfg_sign.c) had already measured as "not separable by shape alone" before this number existed, so little of it was usable evidence
 * to begin with. A function with NO reachable block still has no element to sign (floor never goes below 1). Every reachable block is
 * one distinct element (the label paired with its k-th occurrence), so a signed function holds at least this many (up to 32). It is
 * the minimum a CFG block may carry in a pack, in place of KGENOME_MUTATION_MIN_HASH (16, a number chosen for window hashes); the
 * block record (n_hash u16, a slice of the pool) has no minimum of its own, only the checks that ask kgenome_mutation_block_min - a
 * pack record already holding fewer than 5 hashes stays valid (every CODE block shipped today has at least 6, checked by hand against
 * this change) but a NEW one of 1-4 can no longer be generated, and ticking a 1-4 block function in kofeditor already refuses it
 * (BELOW_FLOOR, the UI path was correct before this change and needed none).
 * NOT DONE, measured and rejected for now: a callee-identity rescue (KGENOME_CFG_ANCHOR_CALLEES, `ckey`) that would re-admit a
 * below-floor function whose calls are distinctive. On this same corpus every call inside the worst 1-block collision group resolved
 * as DIRECT/LOCAL (0 of the sampled calls were an import/PLT stub - a statically-linked or self-contained binary, the common case for
 * this engine's targets, calls its OWN other functions, not a named library entry point), and the only identity source the engine has
 * today (kof_callnames_build, libkofeng/analyzers/callnames.h) resolves an IMPORT's spelling only - it has nothing to say about a local
 * call. A fifth to a quarter of the sampled 1-block functions (setup_ip_header, rand_next, add_sock, _fini) made no call at all, so even
 * a hypothetical local-call identity would rescue nothing for them. Building a local-call identity (e.g. the callee's own recursive
 * signature) is a new algorithm, not plumbing, and is not measured - next, if this is revisited.
 */
/*
 * ANCHOR-CALLMEAN-1 (owner, 2026-11-30: "trung bình cộng của cả đếm block và đếm hàm là 4 thì được không nhỉ? quan trọng là đảm bảo ngưỡng sàn vừa đủ mạnh để
 * tránh fp thôi"). With the calls in the shape (WHY above) the floor counts what the shape is made of: a function is hashed when (reachable blocks + calls) / 2
 * >= KGENOME_CFG_ANCHOR_MIN, i.e. blocks + calls >= 8 (a system call is not counted: it is no node), and never with no reachable block. MEASURED
 * (exp_t1perf/cfgx, 985 files of the decode-cost corpus, 1,183,188 functions of the tier-1 table, agent-measured 2026-11-30): this floor signs 258,676
 * functions (the 5-block floor of the old shape: 262,309) in 51,485 distinct shapes (34,565); the worst shape held by UNRELATED code (a different
 * instruction skeleton) is in 22.9% of the files (the old shape at 5 blocks: 58.1%), so the floor is at least as strong against a false match as the one it
 * replaces. Static against dynamic builds of the same named functions (gcc -O2; 83 of 663 admitted by the floor in both): 97.6% exact, 98.8% at pct >= 50. One or two calls added or removed
 * (the owner's "thay đổi 1, 2 call"): median pct 73 / 55 removed, 72 / 54 added (87% / 57% of the functions keep pct >= 50).
 * RECORDED LIMIT, not hidden: the floor admits straight call chains of 1-2 reachable blocks with 6 or more calls (11,376 functions, 194 shapes; the worst
 * such shape is in 25.1% of the files, 22.1% with unrelated code). Next, measured in the same run and NOT adopted (the owner named the mean alone): the
 * same floor AND at least 3 reachable blocks removes every one of them (247,300 signed, worst unrelated 20.8%). TODO(owner): whether to add it.
 */
/*
 * The fewest keys a CFG block may carry in a pack (kgenome_mutation_block_min). It was KGENOME_CFG_ANCHOR_MIN while that counted blocks; it stays 5 when the
 * floor became a mean (anchor-callmean-1): it is a validation of pack records, and a record of 5..7 keys that was valid stays valid. A function signed at the
 * new floor holds at least 8 distinct elements (every node is one), so for a fresh signature it never binds. TODO(owner): raise it to 8 (packs made before
 * the call shape could then hold CODE blocks the check refuses: count them first).
 */
#define KGENOME_CFG_MIN_KEYS   5u
/*
 * DOMAIN SEPARATION. A CFG block is stored in a pack as a list of u32, the same record a window block is. The keys are therefore made
 * with a hash that is not the window hash (mutation_window.h: a rolling polynomial and 2654435761) and starts from this constant, which
 * no window constant equals (tests/lib/genome/cfg_sign.c), so a window of bytes and a graph label meet only by the chance of two
 * independent 32-bit values.
 */
#define KGENOME_CFG_KEY_SEED   0x43464753454b4559ull

/*
 * REACH_INDIRECT (owner work package, 2026-11-04): the cost cap on how many jump-table entries ONE switch site reads when no
 * `cmp`/`sub` against an immediate bounds the index (the walk's reader, cfg_switch.c). This is a cap on COST, never a claimed
 * true table size (rule 4): a site that reads exactly this many valid entries is counted in kgenome_cfg_obj.n_sw_capped, which
 * says "more cases may exist, unread" rather than silently treating the cap as the table's end. A found `cmp`/`sub` bound (the common case: the compiler's own bounds check) is used exactly and is not
 * clamped by this number when it is smaller; a bound LARGER than this cap is itself clamped here (named limit: a hostile
 * or obfuscated bounds check cannot make one call read without end).
 */
#define KGENOME_CFG_SWITCH_MAX_CASES 4096u

/* How a block ends. EXIT: ret, iret, a trap, an indirect or far jump, a jump out of the extent. A conditional exit
 * (an ARM conditional return, a conditional jump out of the extent) keeps its fall-through and is FALL.
 * SWITCH (REACH_INDIRECT): an indirect jmp the walk resolved against its jump table (kgenome_cfg_obj_build with Q_SWITCH, cfg_switch.c)
 * into one or more targets of the function - the auxiliary array `kgenome_cfg.switch_tgt[block.switch_first .. +block.n_switch)`,
 * instruction INDICES exactly like `kgenome_cfg_call.insn` (a fact beside the block, not inside `succ[2]`). A walk that did not ask
 * for tables (no Q_SWITCH), or a table it could not read, leaves the jump EXIT. `succ[0]`/`succ[1]` of a SWITCH
 * block stay KGENOME_CFG_NONE and `out_deg` 0: switch edges are NOT folded into `reach`/`n_blk`/`n_edge`/`in_deg` or the WL signature's
 * message passing (cfg_sign.c is unchanged and untouched by this work package) - the measured decision that code reached only through
 * a jump table is not part of a function's structural shape (ARM Gafgyt .35 -> .71, above) stays exactly as it was; `switch_tgt[]` is
 * a plain ADDITIONAL FACT for a consumer that wants it (fntab_reach.c's REACH_INDIRECT gap, see fntab_reach.c's own header comment),
 * read like `call[]`, never walked by the graph's own reachability pass. */
enum kgenome_cfg_term {
	KGENOME_CFG_T_FALL = 0,         /* falls into the next block (or off the end of the array: no successor) */
	KGENOME_CFG_T_COND,             /* a local conditional branch: succ[0] the target, succ[1] the fall-through */
	KGENOME_CFG_T_JUMP,             /* a local unconditional jump: succ[0] the target */
	KGENOME_CFG_T_EXIT,             /* no successor */
	KGENOME_CFG_T_SWITCH            /* an indirect jmp resolved to N targets in kgenome_cfg.switch_tgt[]; see above */
};

/*
 * WHAT A CALL (OR A SYSTEM CALL) IS, as a fact the graph carries and never interprets. The lib knows an instruction's class and flags
 * (a call, an indirect call, a syscall instruction); WHAT is called - an import's name, a local function, a syscall number - is the
 * caller's knowledge (the call-name table, the codemap, the function table): a caller writes it on `kgenome_cfg.call` as an opaque
 * 64-bit identity (and may set the kind); 0 is "unresolved", what the layout leaves. The second signature (policy CALLEES) scores it;
 * the structural label never reads it. (E19: the per-call callback went with kgenome_cfg_build; no engine caller writes an identity.)
 */
enum kgenome_cfg_call_kind {
	KGENOME_CFG_CK_NONE = 0,
	KGENOME_CFG_CK_DIRECT,          /* a direct call whose target the caller did not classify */
	KGENOME_CFG_CK_LOCAL,           /* a function of the object (the caller says so) */
	KGENOME_CFG_CK_IMPORT,          /* an import, through a stub or a slot (the caller says so) */
	KGENOME_CFG_CK_INDIRECT,        /* a call through a register or memory */
	KGENOME_CFG_CK_SYSCALL          /* a system call instruction (syscall, sysenter, svc, int 0x80) */
};

struct kgenome_cfg_call {
	uint64_t id;                    /* the caller's identity of the callee; 0 = unresolved */
	uint32_t insn;                  /* index of the instruction in the caller's array */
	uint8_t  kind;                  /* enum kgenome_cfg_call_kind */
	uint8_t  pad_[3];
};

struct kgenome_cfg_block {
	uint32_t first;                 /* index of its first instruction in the caller's array */
	uint32_t n_insn;                /* instructions, a delay slot included */
	uint32_t succ[2];               /* block indices (layout order) or KGENOME_CFG_NONE; see enum kgenome_cfg_term */
	uint32_t in_deg;                /* edges into it FROM REACHABLE BLOCKS (edges, not distinct predecessors) */
	uint32_t call_first;            /* its calls and system calls are kgenome_cfg.call[call_first .. call_first + n_call) (reachable blocks only) */
	uint32_t n_call;                /* how many: no cap */
	/*
	 * REACH_INDIRECT: valid only when `term == KGENOME_CFG_T_SWITCH` (always 0/0 otherwise). Its resolved targets are
	 * kgenome_cfg.switch_tgt[switch_first .. switch_first + n_switch), INSTRUCTION indices (as kgenome_cfg_call.insn is). `switch_capped` is never
	 * set since E19 (the deleted cutter's): the walk counts a capped table in kgenome_cfg_obj.n_sw_capped.
	 */
	uint32_t switch_first;
	uint32_t n_switch;
	/* WHERE THE BLOCK IS, in bytes: the address of its first instruction less the request's `va_lo` (the function's start). Blocks are in layout order and contiguous
	 * over the decoded instructions, so a block's byte length is the next block's `at` less its own (the last one: the extent's length less its `at`) - nothing is stored
	 * twice. A consumer that wants the bytes of a block (to decode it again, to show it) needs no instruction array. Saturates at UINT32_MAX (a function of 4 GiB). */
	uint32_t at;
	uint8_t  out_deg;               /* 0..2; 0 for a SWITCH block (its edges are the auxiliary array, not succ[]; see enum kgenome_cfg_term) */
	uint8_t  term;                  /* enum kgenome_cfg_term */
	uint8_t  reach;                 /* 1: reachable from block 0 */
	uint8_t  call_kinds;            /* bit (1 << kind) for every kind among its calls */
	uint8_t  switch_capped;         /* never set since E19 (see above); kept: the record's layout */
};

/* The caller's allocator. NULL `alloc` = malloc and NULL `release` = free. `release` is told the size it was asked for. `resize` (APPENDED, MEM-1,
 * 2026-12-02; NULL: none) grows a block in place where the allocator can (a large block is remapped, not copied): a table that doubles then holds
 * its old and new size at once and copies its contents only when the caller has no `resize` - the descent's tables did both, up to 92 MB a table. */
struct kgenome_cfg_mem {
	void *(*alloc)(void *user, size_t n);
	void  (*release)(void *user, void *p, size_t n);
	void  *user;
	void *(*resize)(void *user, void *p, size_t old, size_t n);
};

/* ONE allocation through the caller's allocator (NULL callbacks: malloc / free); NULL when refused. `release` is told the size asked for. The one implementation:
 * the graph, its view and the signing (analyzers/cfgsign.c) all allocate through it. */
void *kgenome_cfg_alloc(const struct kgenome_cfg_mem *mem, size_t n);
void kgenome_cfg_release(const struct kgenome_cfg_mem *mem, void *p, size_t n);

struct kgenome_cfg {
	struct kgenome_cfg_block *b;            /* n_all blocks in layout order */
	uint32_t n_all;                         /* every block */
	uint32_t n_blk;                         /* reachable blocks */
	uint32_t n_edge;                        /* edges between reachable blocks */
	uint32_t n_site;                        /* never set since E19 (the deleted cutter's `site` marks); kept: the record's layout */
	uint32_t n_sys;                         /* syscall instructions of reachable blocks */
	struct kgenome_cfg_call *call;          /* the calls and syscalls of reachable blocks, in instruction order (NULL when there are none) */
	uint32_t n_call;                        /* entries in `call` */
	uint32_t call_cap_;                     /* private: entries allocated */
	/* REACH_INDIRECT: resolved switch targets, instruction indices, in the order found (table order), sliced per block by
	 * kgenome_cfg_block.switch_first/n_switch exactly as `call` is by call_first/n_call. NULL when no switch of the function resolved. */
	uint32_t *switch_tgt;
	uint32_t n_switch_tgt;                  /* entries in `switch_tgt` */
	uint32_t switch_cap_;                   /* private: entries allocated */
	enum kgenome_status status;
};

/* (E19) A graph is made by kgenome_cfg_of_obj (below) from the walk's blocks. */
void kgenome_cfg_free(struct kgenome_cfg *g, const struct kgenome_cfg_mem *mem);

/* ---- the signature ---- */

/* What a signature is made of. 0 = STRUCT, the measured result (cfg_decision.md); CALLEES scores the callees' identities alone (a diagnose that
 * declares a lineage-like relation wants these), BOTH makes the two, scored apart (kgenome_cfg_pct, kgenome_cfg_pct_callee). */
#define KGENOME_CFG_P_STRUCT  1u
#define KGENOME_CFG_P_CALLEES 2u
#define KGENOME_CFG_P_BOTH    3u

struct kgenome_cfg_sign_req {
	const struct kgenome_cfg *g;
	unsigned policy;                        /* KGENOME_CFG_P_*; 0 = STRUCT */
	uint8_t  rounds;                        /* Weisfeiler-Lehman rounds; 0 = 1 (the measured choice), at most KGENOME_CFG_ROUNDS_MAX */
	uint64_t *label;                        /* optional, g->n_all entries: the final label of each reachable block, its head node's (cfg_sign.c), 0 for the others */
	struct kgenome_budget *budget;
	struct kgenome_cfg_mem mem;
};

struct kgenome_cfg_sign {
	uint64_t canon;                         /* 64-bit hash of (nodes, edges, multiset of labels) of the shape (cfg_sign.c: a block and its calls): isomorphic-looking shapes equal */
	uint32_t n_blk;                         /* reachable blocks of the graph (not nodes of the shape) */
	uint32_t n_key;                         /* distinct elements held, at most KGENOME_CFG_KEYS, ascending */
	uint32_t key[KGENOME_CFG_KEYS];         /* the bottom-32 sketch of the multiset {(label, k-th occurrence)} */
	/*
	 * THE SECOND SIGNATURE (policy CALLEES or BOTH), over the callees' identities and nothing structural: the multiset of
	 * (kind, identity, k-th occurrence) of the RESOLVED calls (identity != 0) of reachable blocks, the same bottom-32 machinery.
	 * An unresolved call adds nothing and a function with none resolved has n_ckey 0: zeros never match each other.
	 */
	uint64_t ccanon;
	uint32_t n_cid;                         /* resolved calls counted */
	uint32_t n_ckey;
	uint32_t ckey[KGENOME_CFG_KEYS];
	enum kgenome_status status;             /* the worse of the graph's status and this call's */
};

enum kgenome_status kgenome_cfg_sign(const struct kgenome_cfg_sign_req *req, struct kgenome_cfg_sign *out);

/*
 * Estimated Jaccard of the two multisets, 0..100 (floored, never overstated): the matches among the 32 smallest
 * elements of the union. Symmetric; 100 for equal sketches; 0 when either has no element (a function that was
 * not hashed is not "similar" to anything). 100 does not prove equal graphs: `canon` does that.
 */
uint32_t kgenome_cfg_pct(const struct kgenome_cfg_sign *a, const struct kgenome_cfg_sign *b);
/*
 * A sketch from keys that came from somewhere else (a block of a pack: up to 128 hashes in the order the source wrote them, maybe repeating): the distinct
 * values ascending, the 32 smallest. `out` is zeroed first; only `key` and `n_key` are set. The one place that turns a pack's list into something kgenome_cfg_pct
 * and kgenome_cfg_overlap can read, which need ascending, distinct keys.
 */
void kgenome_cfg_keys_sign(struct kgenome_cfg_sign *out, const uint32_t *key, uint32_t n);

/* The two numbers kgenome_cfg_pct is the ratio of (pct = floor(100 * hit / taken)): the matches among the `taken` smallest elements of the union. 0 and 0 when either has no element. */
void kgenome_cfg_overlap(const struct kgenome_cfg_sign *a, const struct kgenome_cfg_sign *b, uint32_t *hit, uint32_t *taken);
/* The same over the callee sketch (`ckey`): 0..100, symmetric, 0 when either function has no resolved callee. */
uint32_t kgenome_cfg_pct_callee(const struct kgenome_cfg_sign *a, const struct kgenome_cfg_sign *b);

/* ---- the anchor: is the function worth hashing ---- */

#define KGENOME_CFG_ANCHOR_SYS  1u      /* also pass a function that contains a syscall instruction */
#define KGENOME_CFG_ANCHOR_SITE 2u      /* also pass a function that contains a diagnose site */
#define KGENOME_CFG_ANCHOR_CALLEES 4u   /* also pass a function that calls EVERY identity of `need` (needs n_need > 0; 0 never matches) */

struct kgenome_cfg_anchor_req {
	uint32_t min_blk;                       /* the floor on (reachable blocks + calls) / 2 (anchor-callmean-1: the name predates it, an ABI word); 0 = KGENOME_CFG_ANCHOR_MIN */
	uint32_t or_flags;                      /* KGENOME_CFG_ANCHOR_* */
	const uint64_t *need;                   /* identities a function must call, for KGENOME_CFG_ANCHOR_CALLEES */
	uint32_t n_need;
};

/* 1 when the function passes. A graph whose status is not OK is judged on what it holds: the caller reads the status. */
int kgenome_cfg_anchor(const struct kgenome_cfg *g, const struct kgenome_cfg_anchor_req *req);
/*
 * THE FLOOR ON COUNTS ALONE, the one place the rule is written (kgenome_cfg_anchor asks it with the graph's counts): 1 when n_blk >= 1 and (n_blk + n_call) / 2 >=
 * the request's floor. `n_call` counts calls that are no system call. The or-flags are not read (they need the graph). THE EARLY DECISION asks it before any
 * graph is built, with counts that are the graph's (the walk's stored record, kgenome_diag_walk_fnsig): a refusal there is a refusal of the graph's counts too.
 */
int kgenome_cfg_anchor_counts(uint32_t n_blk, uint32_t n_call, const struct kgenome_cfg_anchor_req *req);

/* ---- what a viewer draws (the viewer computes nothing) ---- */

struct kgenome_cfg_view_block {
	uint64_t off;                           /* offset of the block's first instruction (cell_insn.at) */
	uint32_t n_insn;
	uint8_t  term;                          /* enum kgenome_cfg_term */
	uint32_t succ[2];                       /* indices into THIS table (reachable blocks, layout order) or KGENOME_CFG_NONE */
	uint32_t label;                         /* low 32 bits of the block's final label */
	uint32_t in_deg;                        /* edges into it from reachable blocks */
	uint32_t n_call;                        /* calls and system calls in it */
	uint8_t  out_deg;
	uint8_t  call_kinds;                    /* bit (1 << enum kgenome_cfg_call_kind) */
};

/* A block that is in the array and not reachable from the entry (padding, a literal pool, code only a jump table reaches): listed apart, never drawn. */
struct kgenome_cfg_view_unreach {
	uint64_t off;
	uint32_t n_insn;
};

struct kgenome_cfg_view {
	uint32_t n_blk;
	const struct kgenome_cfg_view_block *blk;
	uint32_t n_unr;                         /* blocks of the array that are not reachable */
	const struct kgenome_cfg_view_unreach *unr;
	uint32_t n_edge;                        /* edges between reachable blocks */
	uint64_t canon;
	uint32_t n_key;
	uint32_t key[KGENOME_CFG_KEYS];
	enum kgenome_status status;             /* the dialog says so when it is TRUNCATED or OVER_BUDGET */
	size_t   bytes_;                        /* private: what kgenome_cfg_view_free gives back */
};

struct kgenome_cfg_view_req {
	const struct kgenome_cfg *g;
	const struct kgenome_cfg_sign *sign;
	const uint64_t *label;                  /* the `label` array the sign call filled (g->n_all entries) */
	const struct kgenome_cell_insn *in;     /* the array the graph was built from */
	struct kgenome_budget *budget;
	struct kgenome_cfg_mem mem;
};

enum kgenome_status kgenome_cfg_view_make(const struct kgenome_cfg_view_req *req, struct kgenome_cfg_view *out);
void kgenome_cfg_view_free(struct kgenome_cfg_view *v, const struct kgenome_cfg_mem *mem);

/*
 * THE VIEW AS A GRAPH TO LOOK AT. The type is the generic one (gview.h): this function FILLS it from a view - the reachable blocks as nodes
 * (`B<n> 0x<off> n_insn=<k> <term>` and `in= out= call= #<label>`, and the block's call count as the node's `xtotal`), the edges with the kinds T taken /
 * F fall-through / J jump and their letters, the unreachable blocks as the aside, a head that carries the signature (the function's own lines first,
 * then the counts, the canonical hash, the keys, the anchor with its numbers) - and the notes and the extra box lines the caller will fill (`n_note`,
 * `n_xline` zeroed entries). It composes the words and decides nothing about places (the viewer's kv_graph.c does): a lineage filler is the same shape
 * with other nodes and other kinds.
 */
struct kgenome_gv;

struct kgenome_cfg_gv_req {
	const struct kgenome_cfg_view *v;
	const char *title[2];                   /* optional lines that open the head (the function's name and extent: the caller's words) */
	uint32_t max_keys;                      /* keys listed in the head; 0 = 16 (at most KGENOME_CFG_KEYS) */
	uint32_t anchor_min;                    /* the anchor's block count for the anchor line; 0 = KGENOME_CFG_ANCHOR_MIN */
	uint32_t n_note;                        /* zeroed note entries to allocate for the caller to fill */
	uint32_t n_xline;                       /* zeroed extra box lines to allocate for the caller to fill (sorted by node) */
	struct kgenome_budget *budget;
	struct kgenome_cfg_mem mem;
};

/* Fill `out` (release with kgenome_gv_free and the same allocator). Returns out->status: the view's, worse of OVER_BUDGET / NOMEM / BAD_INPUT when nothing was made. */
enum kgenome_status kgenome_cfg_gv_make(const struct kgenome_cfg_gv_req *req, struct kgenome_gv *out);

/* ---- THE BLOCK LAYER: the control-flow graph of a whole OBJECT (cfg_obj.c) ---------------------------------------------------- */
/*
 * THE BLOCKS OF AN OBJECT, by RECURSIVE DESCENT from the entries the caller trusts (partition redesign STEP B 1b, owner 2026-11-15: goals trusted,
 * stable, behaviour, cheap). The caller hands the object's code as a cell space (held to the walk's trace, kgenome_diag_walk_hold: an offset the walk
 * decoded is read back, not decoded again; `n_fresh` says how many were not), the extents where code may be, and the seeds: the entry point and what
 * the headers declare (exports, .pdata, TLS callbacks, the CF guard list, symbols, unwind starts). From each seed the flow is followed: a direct
 * branch's target and a direct call's target are walked too, so a function is found because something REACHES it, never because a linear sweep met a
 * byte that decoded. Every offset is read once (a byte map); a block ends at a flow instruction (the one table, cfg_isa.c: delay slots, predicated
 * exits) or where another path's leader begins; successors are BLOCK INDICES resolved once (rule 5).
 *
 * WHAT IS NOT KNOWN IS SAID, never hidden: an indirect jump ends its block as T_INDIRECT (T_SWITCH when the caller wants jump tables read and the one
 * reader found its table); an indirect call is
 * counted; a target outside every extent, inside an instruction another path decoded (overlapping code), or at bytes that decode as nothing is a
 * LOOSE entry with its reason; a seed that is not code keeps its entry with no block and the reason (the caller's anomaly: metadata pointing at
 * non-code).
 *
 * WHETHER A CALL RETURNS IS A LABEL, NOT A GATE (owner 2026-11-30, Q1 of the tier-1 walk; it was "the fall-through waits for its callee", 2026-11-16). The
 * bytes after a call are read in the same path, at once, whatever the callee does: a function is decoded whole, so a callee that never returns cannot hide
 * the rest of its caller and a loop of waiting cannot form. Whether the callee returns is still PROVEN: a call returns when its callee reaches a return (a
 * return, a conditional exit, an indirect jump, a stop for want of code: each may return) AND its continuation does. A callee none of whose paths can is
 * proven NOT to return when every call it depends on is itself proven so (a fixed point over what was read; no name list): its callers' calls carry
 * C_NORET, their blocks end T_NORET after the call's delay slots and a trap right behind it, and the continuation, read already, starts a block nothing
 * flows into (no successor: what reaches it otherwise is its own). A callee whose answer depends on a recursion cycle is RESOLVED AS RETURNING (B_ASSUMED,
 * n_assumed). A call the descent cannot read the callee of (indirect, outside the extents, inside another instruction, into the other instruction set, at
 * or above the anchor) is assumed to return. Each instruction is decoded once.
 *
 * NAMED LIMITS, with the next algorithm: a switch the one reader (cfg_switch.c) does not resolve (T_INDIRECT; next: the emulator slice, a deeper analysis),
 * a code pointer stored in data (the caller seeds the pointer-sized words of the data and the relocations it reads; a pointer built at run time is not
 * seen: a deeper analysis), overlapping instruction
 * streams (one byte map: the second stream is LOOSE/OVERLAP; next: a map that keeps both), Thumb inside ARM (one ISA per space: an ARM `blx label`
 * is LOOSE/ISA), a callee that does not return only because what it calls through a register or outside the extents does not (assumed to return).
 *
 * MEMORY AND WORK: five bytes per extent byte (the map, and the instruction index of each place), 32 bytes per instruction read, 40 per block, 12 per
 * place another instruction names; all through `mem`, bounded by `budget->max_bytes`. The work bound `max_insn` comes from the caller (the root's
 * allowance); reaching it stops the descent with OVER_BUDGET and what was found kept. The proof that a callee does not return is one linear pass over
 * what was read when the descent has read everything with calls still unanswered; it runs at most KGENOME_CFG_OBJ_PROOF_ROUNDS times (a DoS bound of
 * work), and past it every unanswered callee is resolved as returning (B_ASSUMED, the bound said by `n_round`). Neither changes what is decoded.
 */
struct kgenome_regions;      /* regions.h */

struct kgenome_cfg_obj_ext {
	uint64_t off, len;                      /* file bytes [off, off + len) where an instruction may be */
};

struct kgenome_cfg_obj_seed {
	uint64_t off;                           /* a file offset the caller says is code that runs */
	uint32_t src;                           /* the caller's evidence bits (the function table's KGENOME_FN_S_*): kept, not read */
};

/* How a block ends. */
enum kgenome_cfg_obj_term {
	KGENOME_CFG_OBJ_T_FALL = 0,             /* runs into the next block's leader: succ[1] */
	KGENOME_CFG_OBJ_T_COND,                 /* a direct conditional branch: succ[0] the target, succ[1] the fall-through */
	KGENOME_CFG_OBJ_T_JUMP,                 /* a direct jump: succ[0] */
	KGENOME_CFG_OBJ_T_RET,                  /* a return */
	KGENOME_CFG_OBJ_T_COND_EXIT,            /* leaves only when a condition holds (an ARM conditional return): succ[1] the fall-through */
	KGENOME_CFG_OBJ_T_INDIRECT,             /* a jump through a register or memory: not resolved here (counted in n_indirect_jmp) */
	KGENOME_CFG_OBJ_T_EXIT,                 /* a trap, an undefined instruction, an interrupt return, a far jump */
	KGENOME_CFG_OBJ_T_STOP,                 /* the flow stops for want of code: `stop` says why */
	KGENOME_CFG_OBJ_T_NORET,                /* a direct call (and its delay slots; a trap right behind it) whose callee is proven not to return: a LABEL, no successor; the bytes after it
						 * were read in the same path (owner 2026-11-30, Q1: the proof labels, it does not gate the decode) and start a block of their own */
	KGENOME_CFG_OBJ_T_SWITCH                /* an indirect jump whose jump table was read (want KGENOME_CFG_OBJ_Q_SWITCH): its targets are kgenome_cfg_obj.sw[sw_first .. + n_sw) */
};

/* The proof rounds a build may make (see WHETHER A CALL RETURNS IS A LABEL above): a DoS bound of work, not a size. An honest object needs one round, and one
 * more per recursion cycle whose resolution lets another answer follow. Past it every callee still unanswered is resolved as returning (B_ASSUMED). */
#define KGENOME_CFG_OBJ_PROOF_ROUNDS 64u

/* Why a path stops, or why a target or a seed has no block. */
enum kgenome_cfg_obj_why {
	KGENOME_CFG_OBJ_W_NONE = 0,
	KGENOME_CFG_OBJ_W_UNDECODABLE,          /* the bytes decode as nothing */
	KGENOME_CFG_OBJ_W_OUTSIDE,              /* not inside a code extent (or the extent ends inside the instruction) */
	KGENOME_CFG_OBJ_W_OVERLAP,              /* inside an instruction another path decoded */
	KGENOME_CFG_OBJ_W_BUDGET,               /* the work bound fired before it was read */
	KGENOME_CFG_OBJ_W_ISA,                  /* a call into the other instruction set (ARM `blx label`: Thumb code), or a place whose interworking bit names it (an odd
						 * ARM place, kgenome_cfg_isa_place): not read with this space */
	KGENOME_CFG_OBJ_W_ALIGN,                /* (appended 2026-12-07, F3) not on an instruction boundary of a fixed-width ISA (a seed, a target or a code pointer at
						 * +1..3 of a word): not entered, counted in n_misaligned */
	KGENOME_CFG_OBJ_W_STOPPED               /* (appended 2026-12-17) the caller's `stop` was set: the descent ends before this place (kgenome_cfg_obj_req.stop) */
};

#define KGENOME_CFG_OBJ_B_SEED     0x01u        /* a seed starts it */
#define KGENOME_CFG_OBJ_B_CALLED   0x02u        /* a direct call's target */
#define KGENOME_CFG_OBJ_B_BRANCHED 0x04u        /* a direct branch's target */
#define KGENOME_CFG_OBJ_B_FRESH    0x08u        /* an instruction of it was decoded here: the trace did not hold its offset */
#define KGENOME_CFG_OBJ_B_NORET    0x10u        /* no path from it reaches a return (for an entry: the function does not return; proven, see above) */
#define KGENOME_CFG_OBJ_B_ASSUMED  0x20u        /* it starts a callee that was resolved as RETURNING by assumption (its answer depended on a recursion cycle) */
#define KGENOME_CFG_OBJ_B_POINTED  0x40u        /* a code pointer names it (want KGENOME_CFG_OBJ_Q_CODEPTR: an immediate or a `lea` address of a non-flow instruction) */
#define KGENOME_CFG_OBJ_B_SWITCHED 0x80u        /* a jump table's entry names it (want KGENOME_CFG_OBJ_Q_SWITCH) */
/* kgenome_cfg_obj_block.bits: facts of the block that are not where it was entered from (B_*: `flags` has no free bit). */
/* What its instructions do to the stack pointer (kgenome_cfg_isa_sp; x86 rows only, every other row leaves it 0). */
#define KGENOME_CFG_OBJ_K_FREES    0x01u        /* the first of its instructions that moves the stack pointer raises it (leave, pop, add sp): it frees a frame it did not build */
/* (2026-12-07, BLOCK step 1; owner: "block cũng sẽ có 1 flag tuyên bố đã decode chưa", "khi block đã có cfg ... ngang bằng việc nó đã decode xong") the descent read the
 * block to its end and fixed its terminator and successors: its CFG is attached. Set on every block of `b[]` (a place the descent named and did not read is a
 * loose row or an entry with its why, never a block). It does not say that instructions are held: no instruction is stored with a block. */
#define KGENOME_CFG_OBJ_K_DECODED  0x02u

struct kgenome_cfg_obj_block {
	uint64_t off;                           /* file offset of its first instruction */
	uint32_t len;                           /* bytes, a delay slot included */
	uint32_t n_insn;
	uint32_t succ[2];                       /* block indices or KGENOME_CFG_NONE: [0] the direct target, [1] the fall-through */
	uint32_t call_first, n_call;            /* its calls: kgenome_cfg_obj.call[call_first .. + n_call) (a call does not end a block) */
	uint8_t  term;                          /* enum kgenome_cfg_obj_term */
	uint8_t  stop;                          /* enum kgenome_cfg_obj_why: why the flow stops after it - T_STOP, or a T_COND / T_COND_EXIT whose fall-through stops (succ[1] NONE) */
	uint8_t  flags;                         /* KGENOME_CFG_OBJ_B_* */
	uint8_t  bits;                          /* KGENOME_CFG_OBJ_K_* (was `stack`, padding before: the layout did not move) */
	uint32_t sw_first, n_sw;                /* T_SWITCH: its targets, block indices in kgenome_cfg_obj.sw */
	/* (2026-12-07, BLOCK step 1; owner: "function chính là object block rồi") THE FUNCTION IT IS PART OF: the index of the entry block that owns it (an entry
	 * block names itself), KGENOME_CFG_NONE when no entry reaches it or the ownership was not made (kgenome_cfg_obj.fn_made). Written once, by the walk's
	 * derivation of entries and bodies (phenotype/fntab_derive.c kgenome_fntab_blocks_own); every reader of "which function holds this block" reads it.
	 * In the tail padding: the block stays 48 bytes. */
	uint32_t fn;
};

#define KGENOME_CFG_OBJ_C_INDIRECT 0x01u        /* through a register or memory: no target */
#define KGENOME_CFG_OBJ_C_LINKED   0x02u        /* ARM: a jump the instruction before made a call (`mov lr, pc; mov pc, rN`) */
#define KGENOME_CFG_OBJ_C_NORET    0x04u        /* its callee is proven not to return: its block ends T_NORET */

struct kgenome_cfg_obj_call {
	uint64_t at;                            /* the call instruction */
	uint64_t target;                        /* file offset, or KGENOME_BROKEN (indirect, or outside the object) */
	uint32_t blk;                           /* the block that holds it */
	uint32_t tgt_blk;                       /* the block at the target, or KGENOME_CFG_NONE */
	uint8_t  flags;                         /* KGENOME_CFG_OBJ_C_* */
	uint8_t  pad_[7];
};

/* A seed, as the layer answered it: its block, or none and why (the caller's anomaly when its metadata names non-code). */
struct kgenome_cfg_obj_entry {
	uint64_t off;
	uint32_t src;                           /* every seed's bits at this offset, OR'd */
	uint32_t blk;                           /* KGENOME_CFG_NONE: not code, see `why` */
	uint8_t  why;                           /* enum kgenome_cfg_obj_why */
	uint8_t  pad_[7];
};

/* A direct target the flow names that holds no block: said, with the reason. */
struct kgenome_cfg_obj_loose {
	uint64_t from;                          /* the branch or call */
	uint64_t target;                        /* file offset, or KGENOME_BROKEN when the address is not in the object */
	uint8_t  why;                           /* enum kgenome_cfg_obj_why */
	uint8_t  pad_[7];
};

/* What the descent reads beyond the direct flow (kgenome_cfg_obj_req.want). */
#define KGENOME_CFG_OBJ_Q_CODEPTR 0x01u         /* an immediate or a `lea` address (rip-relative or absolute) of an instruction that is no branch and no call, at or above 0x1000, that
						 * maps into an extent: a code pointer, entered (B_POINTED). A value that maps outside the extents or into another instruction is not code: ignored */
#define KGENOME_CFG_OBJ_Q_SWITCH  0x02u         /* an indirect jump that is no import slot: its jump table (cfg_switch.c, the one reader) over the path's own instructions; read to the
						 * bound the code states, else until an entry leaves the extents, at most KGENOME_CFG_SWITCH_MAX_CASES (n_sw_capped: a cost bound, said) */
#define KGENOME_CFG_OBJ_Q_HOLES   0x04u         /* (E17 part C) a relocatable object: a direct call of the very next instruction is a relocation's hole (the linker writes its target),
						 * not a callee - its block goes on and nothing is entered there (the callee, when it is the object's own, is a relocation
						 * target the caller seeds). Without it every call of a .o / .ko cut its function at the next instruction (M: diag_graph_bin X2) */

/*
 * THE LIBRARY ANCHOR (A3, owner 2026-11-30: "cái phần libc mà cần phân tích sẽ cho vào deep analysis"). On a statically linked object the C library sits ABOVE the program;
 * its code is a deeper analysis's, not this descent's. With `root` set (the start routine: the target of the entry's call that hands main over), the descent first
 * reads the root's call closure to depth KGENOME_CFG_OBJ_ANCHOR_DEPTH (a callee past it is deferred, not dropped; a code pointer met there is deferred too), and the
 * ANCHOR is the lowest call target of that closure above `floor` whose own path read more than two instructions or a call (a stub of two instructions is not the
 * library). It is VALID only above `main`: then every target at or above it is not entered (n_beyond counts them) and the deferred ones below it are entered.
 * A heuristic of the start routine's layout (measured on glibc, musl, uClibc builds by the experiment mw.c): an invalid anchor enters everything.
 */
#define KGENOME_CFG_OBJ_ANCHOR_DEPTH 3u
#define KGENOME_CFG_OBJ_PROBE_INSN 4096u        /* the entry routine's flow, read in a library's bytes (see `regions`): a start routine is tens of instructions; a DoS bound, said when it fires */
struct kgenome_cfg_obj_anchor {
	uint64_t root;                          /* the start routine, a file offset; KGENOME_BROKEN: no anchor (a dynamic object) */
	uint64_t floor;                         /* the entry point: an anchor is above it */
	uint64_t main;                          /* main, a file offset; KGENOME_BROKEN when not found (the anchor is then invalid) */
};

/* Every instruction the descent decodes, once, in the order it reads them (a path at a time; `path_start` 1 for the first instruction of a path). Answers the file offset
 * of a CALL TARGET the caller resolved from what it saw (a MIPS `jalr $t9` through the GOT), entered like a direct call's target, or KGENOME_BROKEN. */
typedef uint64_t (*kgenome_cfg_obj_insn_fn)(void *user, const struct kgenome_cell_insn *in, int path_start);

struct kgenome_cfg_obj_req {
	const struct kgenome_cell_space *sp;    /* the object's code; `held` (the walk's trace) is read when set */
	const struct kgenome_cfg_obj_ext *ext;  /* where code may be; any order, no overlap */
	uint32_t n_ext;
	const struct kgenome_cfg_obj_seed *seed;
	uint32_t n_seed;
	uint64_t max_insn;                      /* the work bound (instructions read); 0 = the extents' bytes, which an honest object never reaches */
	struct kgenome_budget *budget;          /* optional; max_bytes bounds what the call holds */
	struct kgenome_cfg_mem mem;
	/* (appended 2026-11-30, tier 1) */
	uint32_t want;                          /* KGENOME_CFG_OBJ_Q_* */
	struct kgenome_cfg_obj_anchor anchor;   /* root KGENOME_BROKEN (or zeroed with root 0 never a start routine: set it): no anchor */
	kgenome_cfg_obj_insn_fn on_insn;        /* optional */
	void *on_insn_user;
	/* (appended 2026-12-13) THE OBJECT'S MAP OF DECIDED BYTES (regions.h), optional. IN: when it holds a KGENOME_REG_STATICLIB run, a target inside one is NOT ENTERED (the
	 * refusal of a target above the anchor: n_beyond, and the map's share in `n_staticlib`; a call's target is still a leader), so the library is skipped from the first
	 * place that names it and the anchor search does not run (one notion of a library, not two). The one exception is the entry routine: when it lies in such a run
	 * and `entry` is set, its own flow is read with the gate open (KGENOME_CFG_OBJ_PROBE_INSN at most), because `main` is reached
	 * only by a pointer it passes to the library's start function; the probe is said (lib_probe_insn, lib_probe_cut). OUT: when the build ends, every byte the descent
	 * decoded is declared DECODED and every byte it tried and could not, FAILED. */
	struct kgenome_regions *regions;
	uint64_t entry;                         /* the object's entry point, a file offset; KGENOME_BROKEN: unknown. Read only with `regions` (the probe): a caller that hands a map sets it (a payload's entry is offset 0) */
	/* (appended 2026-12-17) optional: read before each instruction is decoded and before each path is taken from the worklist; nonzero ends the descent there
	 * (the path stops KGENOME_CFG_OBJ_W_STOPPED), what was read kept and built (the caller's reader of on_insn found what it needed: the walk's entry phase,
	 * diag_walk_ep.c). The status says nothing of it: the caller set it. */
	const uint8_t *stop;
	/* (appended 2026-12-18, EPWALK-GRAPH-REBUILD) read only by kgenome_cfg_obj_finish: the instructions an earlier kgenome_cfg_obj_open read, in the order it read
	 * them (`*path_start` 1 for the first of a path), each handed once to `on_insn` (and, when this request wants code pointers and the open did not, read for
	 * them) instead of being read again. `n_replay` must be the graph's n_insn (kgenome_cfg_obj_resumable). */
	const struct kgenome_cell_insn *(*replay)(void *user, uint32_t i, int *path_start);
	void *replay_user;
	uint32_t n_replay;
};

struct kgenome_cfg_obj {
	struct kgenome_cfg_obj_block *b;        /* in address order */
	uint32_t n_b;
	struct kgenome_cfg_obj_call *call;      /* in address order */
	uint32_t n_call;
	struct kgenome_cfg_obj_entry *e;        /* in address order, one per seeded offset */
	uint32_t n_e;
	struct kgenome_cfg_obj_loose *loose;    /* in the order met */
	uint32_t n_loose;
	uint64_t n_insn;                        /* instructions read */
	uint64_t n_fresh;                       /* of them, decoded here: the space's `held` did not answer the offset */
	uint32_t n_indirect_jmp, n_indirect_call;
	uint32_t cap_b_, cap_call_, cap_e_, cap_loose_;   /* private: entries allocated */
	enum kgenome_status status;             /* OK; OVER_BUDGET (max_insn or max_bytes: what is here is true and partial); NOMEM; BAD_INPUT; UNSUPPORTED (no ISA row) */
	/* (appended 2026-11-16) what the waiting calls came to: calls whose callee is proven not to return (C_NORET), callees resolved as returning by assumption
	 * (B_ASSUMED), and the proof rounds made (more than KGENOME_CFG_OBJ_PROOF_ROUNDS: the bound fired and every callee still waiting then was assumed) */
	uint32_t n_noret_call, n_assumed, n_round;
	/* (appended 2026-11-30, tier 1) the switch targets of the T_SWITCH blocks (block indices), what the wants found, and the anchor */
	uint32_t *sw;
	uint32_t n_sw, cap_sw_;
	uint32_t n_pointed;                     /* code pointers entered (Q_CODEPTR) */
	uint32_t n_switch, n_sw_capped, n_sw_nobound;   /* jump tables read; read to the cost bound; read with no bound the code states */
	uint64_t anchor;                        /* the library anchor (file offset), KGENOME_BROKEN: none or invalid */
	uint32_t anchor_invalid;                /* an anchor was found at or below main (or main unknown): nothing skipped */
	uint32_t n_beyond;                      /* targets at or above a valid anchor, not entered */
	uint32_t n_deferred;                    /* anchor search: callees and pointers deferred past its depth (entered when below the anchor) */
	/* (appended 2026-12-07, F3 ADV-ALIGN) refusals of a place off the ISA's instruction alignment (W_ALIGN), one per time a seed, a target or a code pointer
	 * names it; each is also said, as its seed's entry or as a loose row */
	uint32_t n_misaligned;
	/* (appended 2026-12-07, BLOCK step 1) the ownership of the blocks (kgenome_cfg_obj_block.fn): `fn_made` 1 once it was made; `fn_status` OK, or OVER_BUDGET /
	 * NOMEM when its working arrays were refused (then every `fn` is KGENOME_CFG_NONE, said); `fn_over` 1 when its bound of tail-jump promotion passes fired
	 * (what was promoted stays: fntab_derive.c PROMOTE_PASSES) */
	uint32_t fn_made, fn_over;
	enum kgenome_status fn_status;
	/* (appended 2026-12-13) targets refused because the request's map holds them as STATICLIB (a share of n_beyond); the entry routine's probe: instructions read in
	 * the library's bytes, and 1 when its bound fired (the rest of that routine was not read) */
	uint64_t n_staticlib;
	uint64_t lib_probe_insn;
	uint32_t lib_probe_cut;
	/* (appended 2026-12-18, EPWALK-GRAPH-REBUILD) private: the descent still open (kgenome_cfg_obj_open), NULL once built; kgenome_cfg_obj_free gives it back */
	void *live_;
	/* instructions an open read before kgenome_cfg_obj_finish continued it: in n_insn, read once (not read again by the finish) */
	uint64_t n_adopted;
};

/* Build the blocks. The result is zeroed first, so it is always safe to free. Returns out->status. */
enum kgenome_status kgenome_cfg_obj_build(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *out);
void kgenome_cfg_obj_free(struct kgenome_cfg_obj *g, const struct kgenome_cfg_mem *mem);
/* The block that holds file offset `off` (O(log n)), or KGENOME_CFG_NONE. */
uint32_t kgenome_cfg_obj_block_at(const struct kgenome_cfg_obj *g, uint64_t off);

/*
 * ONE DESCENT IN TWO STEPS (2026-12-18, EPWALK-GRAPH-REBUILD; owner: "sửa chỉ dựng đồ thị đúng 1 lần duy nhất", "chỉ lưu các vị trí node có thể tạo cạnh ... khi có
 * đủ thông tin mới chạy analysis để dựng đồ thị"). kgenome_cfg_obj_open reads from its seeds as kgenome_cfg_obj_build does and KEEPS the descent - the byte map with
 * every leader, the records, the edges waiting on places, the worklist - and lays out NO block (b, call, e, loose... stay empty; n_insn and the counters are set).
 * A path the caller's `stop` or the work bound ended is not ended: its place is kept on the worklist with the record before it (it is resumed, not a stop), and the
 * calls still waiting stay waiting. kgenome_cfg_obj_more pushes more seeds into it and reads on (same request). kgenome_cfg_obj_finish continues it with another
 * request (the walk's: its seeds, its wants, its on_insn, its bound, its allowance), hands the instructions already read to on_insn once (`replay`), reads what is
 * left and lays out the blocks ONCE from the whole leader set. kgenome_cfg_obj_build is open and finish in one call, with no step between. Between the steps the
 * request is not read (its memory may be gone); kgenome_cfg_obj_free gives an open descent back. What is order-dependent stays so: a target inside an instruction
 * another path read first is refused when it is met (ADV-OVERLAP), so a descent continued from another one's first paths may keep the other rhythm.
 */
enum kgenome_status kgenome_cfg_obj_open(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *out);
/* `flag`: KGENOME_CFG_OBJ_B_CALLED (the place is a transfer's target) or 0 (a seed, marked B_SEED). */
enum kgenome_status kgenome_cfg_obj_more(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *g, const struct kgenome_cfg_obj_seed *seed, uint32_t n, uint32_t flag);
enum kgenome_status kgenome_cfg_obj_finish(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *g);
/* Can `req` continue the open descent `g` (kgenome_cfg_obj_finish)? KGENOME_CFG_OBJ_R_OK, else the one reason it cannot; the caller builds anew then. */
#define KGENOME_CFG_OBJ_R_OK       0u
#define KGENOME_CFG_OBJ_R_NONE     1u   /* no open descent */
#define KGENOME_CFG_OBJ_R_CUT      2u   /* the open descent ran out of its allowance (bytes) or memory: what it holds is not whole */
#define KGENOME_CFG_OBJ_R_WANT     3u   /* the request wants what the open did not read and a replay cannot give (Q_HOLES) */
#define KGENOME_CFG_OBJ_R_LIBRARY  4u   /* the request has a library anchor or a STATICLIB map: the open read without it, so it may hold a library's code */
#define KGENOME_CFG_OBJ_R_EXTENTS  5u   /* other extents */
#define KGENOME_CFG_OBJ_R_REPLAY   6u   /* the replay does not hold every instruction read (n_replay != n_insn) */
#define KGENOME_CFG_OBJ_R_N        7u
uint32_t kgenome_cfg_obj_resumable(const struct kgenome_cfg_obj *g, const struct kgenome_cfg_obj_req *req);
/* The bytes the open descent holds against its allowance (a request that continues it gives its allowance this much more: it was charged already). */
uint64_t kgenome_cfg_obj_held(const struct kgenome_cfg_obj *g);

/*
 * THE TERMINALS OF AN OPEN DESCENT, in address order: the read of the records a caller of kgenome_cfg_obj_open makes instead of a layout (the walk's entry phase:
 * its loop reader and its hybrid sites, diag_walk_ep.c). A terminal is the last instruction of a record (struct rec in cfg_obj.c): every flow instruction and every
 * call is one. `lead` is the map's leader bit at it (a place a path was pushed to, or the instruction after a block end); the cuts the layout adds after a call that
 * does not return and at a call target beyond the anchor are NOT in it. `fn` returns nonzero to stop. Returns the terminals visited; 0 on a graph not open.
 */
struct kgenome_cfg_obj_term_at {
	uint64_t at;                            /* its file offset */
	uint64_t target;                        /* a direct branch's or call's target, KGENOME_BROKEN otherwise */
	uint32_t len;
	uint8_t  term;                          /* enum kgenome_cfg_obj_term when it changes the flow (T_SWITCH: a table was read), else T_FALL */
	uint8_t  call;                          /* 1: a call */
	uint8_t  cflags;                        /* KGENOME_CFG_OBJ_C_* of a call */
	uint8_t  lead;                          /* see above */
	uint8_t  tgt_read;                      /* an instruction the descent read starts at `target` */
	uint8_t  pad_[7];
};
uint32_t kgenome_cfg_obj_terminals(const struct kgenome_cfg_obj *g, int (*fn)(void *user, const struct kgenome_cfg_obj_term_at *t), void *user);

/*
 * THE GRAPH OF ONE FUNCTION IS THE OBJECT'S BLOCKS IT OWNS (2026-12-07, BLOCK step 2; owner: "block chỉ cắt 1 lần qua walk, dispatch theo cut. Cái này là
 * absolute logic"). Nothing is cut here: the blocks, their byte starts, their instruction counts and their edges are the descent's (kgenome_cfg_obj_build);
 * this lays them out as a `struct kgenome_cfg` (layout order = address order, successors as indices among `blk`) and fills what the graph adds on top of the
 * cut - `reach` from the entry, degrees, the calls and system calls of the reachable blocks (cfg_build.c graph_finish).
 * A terminator is mapped by ONE table (cfg_build.c obj_term_class): FALL and COND_EXIT run on (FALL); COND stays COND when its target is one of `blk`, else
 * it is a conditional exit (FALL, the fall-through its one edge); JUMP stays JUMP when its target is one of `blk`, else EXIT (a jump out of the function);
 * STOP runs on into bytes the descent did not read (FALL with no successor: the descent's proof counts it as a way back); RET, INDIRECT, EXIT and NORET are EXIT; SWITCH is SWITCH with the targets that are among `blk` (instruction indices in `switch_tgt`, and as cfg.h says
 * of SWITCH never in succ[] or reach), EXIT when none is. A successor that is not among `blk` (another function's block) is no edge.
 * `in` holds the instructions of every block of `blk` in address order (more may sit between them: not the function's, no block indexes them); a block whose
 * first instruction or whose count is not found there is a request with another function's instructions: BAD_INPUT, nothing kept.
 */
struct kgenome_cfg_obj_fn_req {
	const struct kgenome_cfg_obj *g;        /* the object's blocks */
	const uint32_t *blk;                    /* the function's blocks: indices into g->b, increasing (address order), the entry first */
	uint32_t n_blk;
	const struct kgenome_cell_insn *in;
	uint32_t n_in;
	unsigned arch;                          /* enum kgenome_arch; no row: UNSUPPORTED */
	uint64_t va_lo;                         /* the address of the entry: kgenome_cfg_block.at counts from it */
	int cut;                                /* the caller's read of the instructions stopped short: status TRUNCATED */
	struct kgenome_budget *budget;          /* optional; max_bytes bounds this call */
	struct kgenome_cfg_mem mem;
};
/* The result is zeroed first, so it is always safe to free (kgenome_cfg_free). Returns out->status. */
enum kgenome_status kgenome_cfg_of_obj(const struct kgenome_cfg_obj_fn_req *req, struct kgenome_cfg *out);

#endif /* KGENOME_CFG_H */
