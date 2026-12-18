/*
 * diag_wrapper_private.h - what the files of the syscall-wrapper analysis share. NOT PART OF THE SURFACE.
 */
#ifndef KGENOME_DIAG_WRAPPER_PRIVATE_H
#define KGENOME_DIAG_WRAPPER_PRIVATE_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "diag_scan.h"
#include "diag_private.h"
#include <kofcore.h>
#include <kofcmp.h>
#include <celllysis/capability.h>
#include <celllysis/cell.h>
#include <genotype/image/elf_image.h>
#include <celllysis/celllysis.h>
#include <celllysis/nucleo.h>
#include <celllysis/space.h>
#include <celllysis/cfg_private.h>     /* kgenome_cfg_pdir: the pages of `starts` */
#include <celllysis/cell_state.h>      /* the entry phase's evidence reader keeps one */

/*
 * HOW FAR A WRAPPER MAY SPAN: the length of its FUNCTION - from its entry to the
 * next call target - and never less than KGENOME_DIAG_WRAPPER_SPAN_MIN. It was a fixed 256 bytes,
 * MEASURED as enough on 27 sites in 25 static i386 bots (33 bytes there), and it
 * dropped the connect() nodes of a wrapper that began 260 bytes before its
 * `int 0x80`: the site stayed one opaque node. Scaled with the function it is a
 * bound that follows the input; what keeps the larger span from costing the
 * walk is the total step budget of kgenome_diag_wrapper_summarise (KGENOME_DIAG_WRAPPER_STEPS_MIN), because lifting the
 * span, the pending queue and the body together was MEASURED to hang - the number
 * of paths explodes, which per-path numbers cannot prevent.
 */
#define KGENOME_DIAG_WRAPPER_SPAN_MIN 256u

/*
 * THE STEP BUDGET OF ONE kgenome_diag_wrapper_summarise(): every instruction read on any path of it,
 * at most max(KGENOME_DIAG_WRAPPER_STEPS_MIN, 8 x the span in bytes). The per-path numbers below
 * stay per path - the body, pending and variant bounds below, which scale with
 * the span - because they bound what ONE path may do and the explosion is in how
 * many paths there are; this bounds that. Reached, it ends the summary where it is, keeps the variants found and
 * sets KGENOME_TRUNCATED.
 */
#define KGENOME_DIAG_WRAPPER_STEPS_MIN 4096u

/*
 * THE WRAPPER LEVELS ARE ITERATED TO A FIXPOINT: a level adds the functions
 * whose straight line ends in a call to a wrapper found by the one before, and
 * the search stops when a level adds nothing. There is no depth ceiling of its
 * own - it was a fixed 64, which is not a measurement of how deep wrappers nest
 * (socket() around __socketcall around the syscall is three) and stopped a chain
 * of seventy with the evidence unread. What bounds a pathological chain is what
 * bounds everything else the walk does: the caller's whole-object step budget
 * (kgenome_budget.max_steps). A level costs one pass over the call targets, so
 * each pass is charged its target count against that budget; when the budget
 * cannot pay for another pass the search stops where it is, keeps what it found
 * and sets KGENOME_OVER_BUDGET. A chain can be at most as deep as there are call
 * targets, and the budget is 64 steps per byte of code.
 */
/*
 * THE THREE PER-PATH BOUNDS SCALE WITH THE FUNCTION, as the span does. They were
 * fixed (48 instructions, 6 queued arms, 4 variants), measured on the 33-byte
 * glibc wrapper, and a wrapper a researcher padded or branched past them was
 * "too long" however small the object: the cap hid the evidence it stood in
 * front of (CLAUDE.md rule 4). Now each is a function of the span, with the old
 * number as its floor, and what keeps the larger bound from being the hang the
 * fixed lift measured is the same thing that was keeping it - the TOTAL step
 * budget of one summary (KGENOME_DIAG_WRAPPER_STEPS_MIN, 8 x span) and the caller's whole-object
 * one (kgenome_budget.max_steps). A path cannot read more instructions than the
 * span has bytes; a function cannot queue more arms than it has branches; the
 * variants are the paths that end in a kernel entry. Reaching a bound still sets
 * KGENOME_TRUNCATED.
 *
 *   body      instructions of ONE path   max(KGENOME_DIAG_WRAPPER_BODY_MIN, span) for a function
 *                                        that HOLDS a kernel entry (the level-0
 *                                        summary, where the walk has something to
 *                                        reach); KGENOME_DIAG_WRAPPER_BODY_MIN for the levels above,
 *                                        which look for a call to a wrapper in
 *                                        functions that mostly have none - lifted
 *                                        for all of them it was MEASURED at +45%
 *                                        and +58% of the scan of two small bots
 *   pending   arms queued at once        max(KGENOME_DIAG_WRAPPER_PENDING_MIN, span / 8), grown on
 *                                        demand and charged to the ledger
 *   variants  summaries kept             max(KGENOME_DIAG_WRAPPER_VARIANTS_MIN, span / 8) up to
 *                                        KGENOME_DIAG_WRAPPER_VARIANTS_CEIL (a table the walk holds
 *                                        once, so the ceiling is its size)
 */
#define KGENOME_DIAG_WRAPPER_BODY_MIN        48u

#define KGENOME_DIAG_WRAPPER_PENDING_MIN      6u

#define KGENOME_DIAG_WRAPPER_VARIANTS_MIN     4u

#define KGENOME_DIAG_WRAPPER_VARIANTS_CEIL   64u

/* Stack slots remembered for one function: the table grows with the frame (from KGENOME_DIAG_WRAPPER_SLOTS_MIN, doubling, each growth
 * charged to the scan's ledger) up to KGENOME_DIAG_WRAPPER_SLOTS_MAX, a COST bound (a frame of 65536 live distinct slots is not code a
 * compiler writes). Past it, or when the ledger refuses the growth, the oldest is overwritten and the scan says TRUNCATED (SLOTS-1, fixed
 * 2026-12-01: it was a fixed 192, met by static libc functions, a cap on a result that lost links). */
#define KGENOME_DIAG_WRAPPER_SLOTS_MIN  64u
#define KGENOME_DIAG_WRAPPER_SLOTS_MAX  65536u

/* KGENOME_DIAG_WRAPPER_V_GLOB (E24): what the global at address `v` holds, read in pass B before any function stored a node there - a placeholder, carried
 * like any value; a call node that takes it as an argument is linked to the node a function stores there later, in any group (kgenome_diag_wrapper_gpend) */
enum { KGENOME_DIAG_WRAPPER_V_UNK = 0, KGENOME_DIAG_WRAPPER_V_CONST, KGENOME_DIAG_WRAPPER_V_NODE, KGENOME_DIAG_WRAPPER_V_SADDR, KGENOME_DIAG_WRAPPER_V_PARAM, KGENOME_DIAG_WRAPPER_V_SET,
       KGENOME_DIAG_WRAPPER_V_GLOB };

struct kgenome_diag_wrapper_val {
	uint8_t  t;
	uint16_t node;          /* KGENOME_DIAG_WRAPPER_V_NODE */
	int64_t  v;             /* KGENOME_DIAG_WRAPPER_V_CONST value, KGENOME_DIAG_WRAPPER_V_SADDR canonical offset, KGENOME_DIAG_WRAPPER_V_PARAM index,
				 * KGENOME_DIAG_WRAPPER_V_SET the bits known to be set (the rest unknown) */
};

static const struct kgenome_diag_wrapper_val kgenome_diag_wrapper_unk = { KGENOME_DIAG_WRAPPER_V_UNK, 0, 0 };

struct kgenome_diag_wrapper_slot {
	int32_t   off;
	struct kgenome_diag_wrapper_val v;
};

/* The most bytes a frame's stack counter may hold, either way (a frame no real function has; the sample's immediates overflowed a 32-bit counter
 * under UBSan): a segment's stack delta is held to it (diag_wrapper_blkrec.c). */
#define KGENOME_DIAG_WRAPPER_SP_LIM (1 << 30)

/* The symbolic state of ONE function. */
struct kgenome_diag_wrapper_frame {
	struct kgenome_diag_wrapper_val reg[16];
	int32_t   sp;           /* bytes pushed since entry */
	int       bp_known;
	int32_t   bp_off;       /* canonical offset the frame pointer holds */
	/*
	 * n_slot and next come BEFORE the slots, and that is the point: a slot past
	 * n_slot is never read (slot_find walks n_slot, kgenome_diag_wrapper_slot_put writes at n_slot or
	 * at `next` once the table is full), so resetting or copying a state is a
	 * copy of everything above `slot` and of n_slot slots - not of the 4.6 KB
	 * table. MEASURED: a state is reset at every function and copied at every
	 * queued branch of every summary, and the full copies were the larger part of
	 * what the wrapper walk cost on a static binary.
	 */
	uint32_t  n_slot, next;
	/* THE TABLE, owned by the frame and kept across resets: everything from here on is not copied by a reset or a copy of the state
	 * (kgenome_diag_wrapper_frame_reset / _copy copy what is above `slot`). A frame starts with kgenome_diag_wrapper_frame_init and gives
	 * its table back with kgenome_diag_wrapper_frame_free. */
	struct kgenome_diag_wrapper_slot *slot;
	uint32_t  cap_slot;
};

/* 4096 bits: a function-pointer table's worth of distinct globals read before
 * they are written is the realistic ceiling, and a full table only means the
 * second round runs, as it always did. */
#define KGENOME_DIAG_WRAPPER_GMISS_WORDS 64u
/* the bit of `gmiss` a global's address sets (diag_wrapper_state.c load; the block record sets it when it reads the load: diag_wrapper_blkrec.c) */
#define KGENOME_DIAG_WRAPPER_GMISS_BIT(a) ((kof_hash64_slot((uint64_t)(a)) >> 20) & 4095u)

/* One global that holds the result of a node, and the piece of pass B that stored it (`who`: its unit + 1). */
struct kgenome_diag_wrapper_glob {
	uint64_t addr;
	struct kgenome_diag_wrapper_val v;
	uint32_t who;
};

/* A call node that took a global's placeholder (KGENOME_DIAG_WRAPPER_V_GLOB) as an input of role `role`: linked when a node is stored at `addr` (E24). */
struct kgenome_diag_wrapper_gpend {
	uint64_t addr;
	uint32_t hit;
	uint8_t  role;
};

/* One piece of pass B's first round in the group in hand (kgenome_diag_wrapper_ctx.pb): its unit, its run of the unit's blocks (fn_blocks[i0, i0 + n)), and
 * its reads and writes in `pbio`. Kept for the group only (S3). */
struct kgenome_diag_wrapper_pbrec {
	uint32_t key, i0, n;
	uint32_t io0, n_io;
};
#define KGENOME_DIAG_WRAPPER_PB_RGLOB  1u       /* a global's value taken, before the piece wrote it */
#define KGENOME_DIAG_WRAPPER_PB_RFRET  2u       /* what a helper hands back, taken at a call of it */
#define KGENOME_DIAG_WRAPPER_PB_WGLOB  3u       /* a global written (kgenome_diag_wrapper_glob_put, as made) */
#define KGENOME_DIAG_WRAPPER_PB_WFRET  4u       /* what the piece's function hands back, set */
struct kgenome_diag_wrapper_pbio {
	uint64_t key;                   /* the global's address, or the helper's index in the walk's targets */
	struct kgenome_diag_wrapper_val v;      /* the value (RFRET/WFRET: V_NODE, or V_UNK for none) */
	uint8_t  kind;
};

/* A path of a summary waiting to be walked: the state at the branch, where it
 * goes, and how many instructions the path to it has cost. */
#define KGENOME_DIAG_WRAPPER_PRE 4u     /* calls before the end a path records to ask later (a COST bound of the pending record, not measured): a call past it is asked at once (diag_wrapper_summary.c), so the bound moves WHEN a callee is asked, never the answer */
struct kgenome_diag_wrapper_pending {
	struct kgenome_diag_wrapper_frame f;
	uint32_t blk;           /* the walk block it starts at (E11: a path is composed from block records) */
	unsigned n;
	/* the direct calls of functions that are not wrappers the path made on its way (diag_wrapper_summary.c, ONE JOB); `pre_more`: one through a
	 * register, or one past the record that was asked at once and is not quiet - the path is then not shown to be one job */
	uint64_t pre[KGENOME_DIAG_WRAPPER_PRE];
	uint8_t  n_pre, pre_more;
};

/*
 * WHAT A FAILED SUMMARY SAW: the direct call and jump targets its walk met that
 * were not wrappers (yet). A summary is a deterministic function of the code and
 * of the wrapper table, and only the table changes between two attempts - so the
 * attempt can come out differently ONLY if one of these has since become a
 * wrapper. The fixpoint over the levels retries a function exactly then, instead
 * of walking every function again at every level (which is what a level was):
 * the same answers, a fraction of the walks. `more` is set when the walk met
 * more than KGENOME_DIAG_WRAPPER_SEEN: the worklist then asks the function at every level that follows an
 * addition (its dependency edges are the first SEEN only, diag_wrapper.c wl_record), and the targets past
 * them are kept in `over`, so the ask reads the function again only when one of THEM became a wrapper (E3,
 * 2026-12-07; owner: "chỉ đi 1 lần ... phân tích 1 lần"): such a function was read again at every level
 * though nothing it met had changed - one offset read 1,764 times, M one/e2/s2_hist_e2final.txt. `lost`:
 * `over` could not grow (the allowance, memory): the function is retried, the old rule.
 */
#define KGENOME_DIAG_WRAPPER_SEEN 6u

struct kgenome_diag_wrapper_tseen {
	uint64_t cal[KGENOME_DIAG_WRAPPER_SEEN];
	uint64_t *over;         /* the targets met past `cal`, sorted and each once after an attempt */
	uint32_t n_over, cap_over;
	uint8_t  n;
	uint8_t  more;
	uint8_t  done;          /* attempted at least once */
	uint8_t  lost;
};

/* What a wrapper is. */
struct kgenome_diag_wrapper_summary {
	uint64_t entry, site;   /* file offsets; `site` is the syscall, or the call to an inner wrapper */
	struct kgenome_diag_wrapper_val nr;           /* KGENOME_DIAG_WRAPPER_V_CONST or KGENOME_DIAG_WRAPPER_V_PARAM */
	struct kgenome_diag_wrapper_val arg[6];       /* the kernel's arguments, in kernel order */
	/* i386 socketcall: the arguments of the OPERATION, which live in an array
	 * the wrapper (or the function around it) builds on its stack. */
	int      has_arr;
	struct kgenome_diag_wrapper_val arr[6];
	int      node_made;     /* a call-site node was made for it */
	/*
	 * THE SAME RECORD, AS A FUNCTION'S FLOW SUMMARY (diag_lineage_summ.c). A wrapper says what a call
	 * to `entry` means as a system call: which, and which of the caller's values are its arguments.
	 * A flow summary says what a call to `entry` means for the VALUES that pass through it - one
	 * record for each parameter that reaches an argument of a node (`site` the node's call, `role` the
	 * argument, `param` the parameter) and one for each thing
	 * the function may return (`ret`, a node, a parameter or - V_UNK - something no token names). The pool and its lookups are
	 * the wrapper's own; the flow stage keeps its table in a pool of its own, so a wrapper's walk
	 * never meets one of these. APPENDED: a wrapper record carries flow == KGENOME_DIAG_WRAPPER_FLOW_NONE.
	 */
	uint8_t  flow;
	uint8_t  role;
	uint8_t  param;
	struct kgenome_diag_wrapper_val ret;
};

enum { KGENOME_DIAG_WRAPPER_FLOW_NONE = 0, KGENOME_DIAG_WRAPPER_FLOW_SINK, KGENOME_DIAG_WRAPPER_FLOW_RET,
       KGENOME_DIAG_WRAPPER_FLOW_DEAD };

/* What a call to a wrapper means at one call site, in the caller's values. */
struct kgenome_diag_wrapper_effect {
	struct kgenome_diag_wrapper_val nr;
	struct kgenome_diag_wrapper_val arg[6];
	int       has_arr;
	struct kgenome_diag_wrapper_val arr[6];
};

/* What this file reads of an instruction. */
struct kgenome_diag_wrapper_op {
	uint8_t kind, reg, index, scale, size, flags, seg;
	int64_t v;              /* the immediate (IMM, REL) or the displacement (MEM) */
};

struct kgenome_diag_wrapper_insn {
	uint64_t at, at_va, target;
	uint16_t wmask;
	uint8_t  op, len, n_op, flags;
	/* The condition code (JCC/CMOV/SETCC) or the special register (MOV_SPECIAL): kept so that
	 * a record serves a cursor with the very instruction the decoder returned. It rides in the
	 * high nibble of the record's flags byte (flags use three bits), so a record is not longer for it. */
	uint8_t  cond;
	struct kgenome_diag_wrapper_op o[3];
};

/* WHAT AN INSTRUCTION IS TO A PATH (diag_wrapper_summary.c, pass B): it runs on (END), it is a control transfer the path decides at (FLOW), or a
 * kernel entry (KERNEL). Asked of each instruction of the group in hand (kgenome_diag_wrapper_ev_of). */
enum { KGENOME_DIAG_WRAPPER_EV_END = 0, KGENOME_DIAG_WRAPPER_EV_FLOW = 2, KGENOME_DIAG_WRAPPER_EV_KERNEL = 3 };
struct kgenome_diag_wrapper_ctx;

/* THE GROUPS OF THE WALK, CALLEE FIRST (diag_wrapper_unit.c): the units (an entry block, or a block no entry owns) group by group, key[g0[k], g0[k + 1]),
 * and each unit's group (gid, UINT32_MAX for a block that is no unit); for the analysis's life, charged to the scan's ledger. */
struct kgenome_diag_wrapper_units {
	uint32_t *key, *g0, *gid;
	uint32_t n_key, n_g;
	uint64_t bytes;
};

/*
 * THE FACTS OF AN INSTRUCTION (the frame's rules, E17): what needs no other input than the instruction. E22: made for the function in hand by its reader
 * (kgenome_diag_fn_bits, from the lineage's instructions) and kept nowhere; whether a function comes back is the walk's blocks' (kgenome_diag_walk_fn_returns).
 */
#define KGENOME_DIAG_BF_MEMCELL  0x0001u        /* a memory operand that is not the stack pointer's own nor [rbp+x] (that one is BPCELL) */
#define KGENOME_DIAG_BF_MEMSTORE 0x0002u        /* ... that the instruction writes (not a call, jump, compare, test or push through it) */
#define KGENOME_DIAG_BF_PUSH     0x0004u        /* a push */
#define KGENOME_DIAG_BF_CALL     0x0008u        /* a call (direct or not) */
#define KGENOME_DIAG_BF_JMP      0x0010u        /* a jump of the unconditional kind */
#define KGENOME_DIAG_BF_BPCELL   0x0200u        /* a memory operand [rbp+x] (no index): a slot of the frame when the function has a frame pointer, else a cell */
#define KGENOME_DIAG_BF_BPSTORE  0x0400u        /* ... that the instruction writes */
#define KGENOME_DIAG_BF_BPW_ANY  0x0800u        /* an instruction of the block writes rbp (an operand-less one and a pop aside), the `mov rbp, rsp` included */
/* THE FRAME POINTER, by position (the frame's rule reads the FUNCTION's first four instructions in address order, which may cross a block: a shrink-wrapped prologue
 * `test rdi,rdi; je out; push rbp; mov rbp,rsp` is framed - measured, libGLdispatch 0x42280): bit k of each nibble is the block's k-th instruction (k < 4). */
#define KGENOME_DIAG_BF_PUSHBP(k) (0x0001u << (k))      /* `push rbp` */
#define KGENOME_DIAG_BF_MOVBP(k)  (0x0010u << (k))      /* `mov rbp, rsp` */
#define KGENOME_DIAG_BF_BPWR(k)   (0x0100u << (k))      /* a write of rbp (an operand-less one and a pop aside), the `mov rbp, rsp` included */
#define KGENOME_DIAG_BF_BPW_TAIL  0x1000u       /* ... at the block's fifth instruction or after */
/* THE SEEDS OF THE WALK (diag_wrapper_seed.c, the one dispatch; read by the descent, diag_wrapper_reach.c). */
struct kgenome_diag_wrapper_seeds {
	struct kgenome_cfg_obj_seed *v;
	uint32_t n, cap;
	struct kgenome_ledger *lg;      /* the walk's ledger: the list is charged to it as it grows (M6, 2026-12-01: it was charged to nothing) */
	uint64_t charged;
	int over;                       /* the ledger refused the list's growth, or a source of seeds stopped at its cap (the .dynsym cap): the seeds after it are not read, and the walk says it was cut (OVER_BUDGET) */
	int nomem;
};

/* The code's address span (a word of the file that names code: the span first, two compares, then the map). */
struct kgenome_diag_wrapper_cspan {
	uint64_t lo, hi;                /* the code's address span */
};

struct kgenome_diag_wrapper_seed_req {
	const struct kgenome_diag_wrapper_ctx *c;
	const struct kgenome_elf_info *e;
	const struct kgenome_diag_wrapper_cspan *cs;
	const struct kgenome_fntab_extent *seg;         /* the code, merged extents (file offsets) */
	uint32_t n_seg;
	const struct kgenome_pe_info *pe;
	void (*main_find)(void *user, uint64_t *main_off, uint64_t *start);    /* the descent's finder of main (diag_wrapper_reach.c) */
	void *main_user;
	struct kgenome_diag_wrapper_seeds *sd;
	uint64_t main_off, start;                       /* main_find's answer, KGENOME_BROKEN when none */
	unsigned want;                                  /* answers: what the descent asks (KGENOME_CFG_OBJ_Q_*), and the library anchor (an executable with no interpreter) */
	int anchor;
};
void kgenome_diag_wrapper_seed(struct kgenome_diag_wrapper_seed_req *x);


/*
 * ---- THE WALK, A PRODUCT OF THE OBJECT --------------------------------------
 *
 * Every instruction of every executable segment is decoded ONCE, and what that
 * walk finds is kept here for everyone who needs it: the direct-call targets
 * (the entries - kgenome_diag_funcs_of reads them to find the functions of an
 * object that kept no symbols), the kernel-entry instructions (the wrapper
 * resolution starts at them) and, when somebody will read the code again, the
 * decode trace (see "THE DECODE, ONCE"). Before this the entries and the
 * wrappers each made the walk, so a stripped x86 ELF decoded its code twice.
 *
 * The scanner latches one per object and hands it to the diagnose scan through
 * struct kgenome_diag_inputs; a caller with none gets one owned by the scan.
 */
struct kgenome_diag_wrapper_index { uint32_t at, pos; };

/* One walk covers the extents of an ELF (program headers) or a PE (sections): the trace keeps a segment record for each, indexed by the extent's own number. */
#define KGENOME_DIAG_WALK_SEGS (KGENOME_ELF_MAX_SEGMENTS > KGENOME_PE_MAX_SECTIONS ? KGENOME_ELF_MAX_SEGMENTS : KGENOME_PE_MAX_SECTIONS)

struct kgenome_diag_wrapper_seg {
	uint64_t lo, hi;        /* the range the walk covered */
	uint32_t pos, end;      /* its records: [pos, end) of the stream */
	uint32_t ix, n_ix;      /* and its index entries */
	uint32_t n;             /* records */
	uint8_t  complete;      /* the trace holds every instruction of it */
	uint8_t  given_up;      /* the stream is a prefix of the walk */
};

struct kgenome_regions;

/*
 * THE INSTRUCTIONS THE ENTRY PHASE DECODED, kept for the walk that is made after it (diag_walk_ep.c, 2026-12-17): sorted by offset, in the form the cursor
 * hands a reader (`at` the offset), answered to the walk's descent through the space's `held` (diag_wrapper_reach.c pre_held) so that what the entry phase
 * read is not decoded again. Of the bytes `base`/`size` only. Charged SOFT to the walk's ledger (`charged`): a cache, a refusal only means the walk decodes
 * those instructions itself (`refused`). Given back when the walk is made (kgenome_diag_walk_ensure) and with the walk. `served`: what the walk took from it.
 */
struct kgenome_diag_walk_epc {
	struct kgenome_cell_insn *v;
	uint32_t n, cap;
	uint64_t charged;
	const uint8_t *base;
	uint64_t size;
	uint64_t served;
	uint32_t refused;
	/* (2026-12-18, EPWALK-GRAPH-REBUILD) THE ORDER THE PHASE READ THEM IN: the offset of each, in read order, bit 63 set on the first of a path (KGENOME_DIAG_EP_RO_PATH); the
	 * walk that continues the phase's descent hands them to its readers once, in this order (kgenome_cfg_obj_req.replay). Charged with `charged`. */
	uint64_t *ro;
	uint32_t n_ro, cap_ro;
	/* THE PHASE'S DESCENT, STILL OPEN (kgenome_cfg_obj_open: the map, the leaders, the records, the paused paths; no block laid out): the walk continues it
	 * (diag_wrapper_reach.c, kgenome_cfg_obj_finish) and lays the graph out once. Given back on a packer decision (kgenome_diag_walk_ep_drop_graph, the gate), with
	 * the cache otherwise. Its bytes go through the walk's allocator with `ep_mem` set and are counted here, not in the walk's g_bytes, until the walk takes it. */
	struct kgenome_cfg_obj *g;
	uint64_t g_bytes, g_charged;
};
#define KGENOME_DIAG_EP_RO_PATH (1ull << 63)

struct kgenome_diag_walk {
	const uint8_t *base;            /* what it was made from */
	struct kgenome_regions *regions;        /* the object's map of decided bytes, or NULL (kgenome_diag_walk_set_regions) */
	uint64_t size;
	unsigned arch;                  /* KOF_ARCH_* it was decoded as: a record is that mode's */
	uint32_t runs;                  /* decode passes made, over the walk's life */
	int      built;                 /* tgt and site are the answer */
	int      has_trace;             /* the trace was asked for when it was built */
	uint32_t late_trace;            /* asks for the trace after the making, not answered by a second making (E25: a reader that did not register) */
	int      sites;                 /* x86: kernel entries were recorded */
	/* MIPS PIC's $gp, fixed once from the object's own .got section (CN-5: pass_a reads it to
	 * resolve `jalr $t9` through its preceding `lw $t9, off($gp)`). 0/unset when the object has
	 * no kept section table (a sstripped file) or is not MIPS32: pass_a then leaves every
	 * `jalr $t9` unresolved, exactly as before. */
	uint8_t  mips_gp_known;
	uint64_t mips_gp;
	uint64_t *tgt;                  /* sorted unique direct-call targets */
	uint32_t n_tgt, cap_tgt;
	uint64_t *site;                 /* kernel-entry instruction offsets */
	uint32_t n_site, cap_site;
	uint8_t *tr;                    /* the record stream */
	uint32_t n_tr, cap_tr;
	struct kgenome_diag_wrapper_index *ix;                /* every W_TRACE_EVERY-th record */
	uint32_t n_ix, cap_ix;
	struct kgenome_diag_wrapper_seg tseg[KGENOME_DIAG_WALK_SEGS];
	/* THE SEGMENTS THE TRACE KEEPS: tseg[0, n_tseg), set with their ranges (diag_wrapper_reach.c trace_build), 0 with no trace. Every lookup of a record
	 * looks at these alone (WH-1, fixed 2026-12-07: walk_held and the wrapper reader's seek looked at all KGENOME_DIAG_WALK_SEGS slots, ~2,100 Ir an
	 * ask the trace did not answer; corp300 sigs: 396 k such asks, and 20.3 M = 43.1 G Ir when the trace was off, M callgrind). */
	uint32_t n_tseg;
	struct kgenome_diag_stub *thk;  /* PE: every `jmp [slot]` through a fixed slot the walk reached (diag_wrapper_reach.c pe_stub), sorted by offset: the PE route and the lineage read the slot */
	uint32_t n_thk, cap_thk;
	uint64_t pk_end, pk_delta;      /* the packer's: where the last record ended */
	int      tr_on;                 /* offsets fit the record */
	/*
	 * THE LEDGER THE TRACE IS CHARGED TO: the scan's, while a scan holds this
	 * walk (kgenome_diag_walk_bind), NULL otherwise. Charged SOFT - see
	 * kgenome_ledger_try: the trace is a cache and a refusal only means the code
	 * is decoded again, so it must not read as a limit on the answer.
	 */
	struct kgenome_ledger *lg;
	uint64_t lg_charged;            /* what of the trace `lg` holds charged */
	/*
	 * WHAT THE WALK HOLDS through its allocator (kgenome_diag_wrapper_walk_alloc: the descent's scratch while it runs, its blocks `g` after, the `starts`
	 * bitmap, main's finder's cache while the walk is made), and what of it
	 * `lg` holds charged (T1-D1, fixed 2026-11-30: the descent was plain malloc under a constant allowance, charged to nothing). Moved with the trace's
	 * charge when the walk changes hands (kgenome_diag_walk_bind).
	 */
	uint64_t g_bytes, g_charged;
	int      held;                  /* `lg` is the holder's for the walk's life (kgenome_diag_walk_hold_ledger): a scan does not rebind it */
	/* WHILE THE WALK IS MADE: what gives the trace's working records back when the descent needs their room (diag_wrapper_reach.c tmp_yield). The answer
	 * has the room first, the cache what is left: the walk's allocator calls it before it refuses. NULL otherwise. */
	void   (*yield)(void *user);
	void    *yield_user;
	uint32_t busy;                  /* a code run is reading the trace: the ledger's eviction leaves it (kgenome_diag_code_run) */
	/*
	 * THE MOST THE RECORD STREAM MAY GROW TO, set by the caller from its own
	 * allowance (0 = W_TRACE_BYTES), and whether the stream was ever refused
	 * more room - by this cap or by the ledger. The trace is a cache, so a
	 * refusal changes the time and never the answer; `capped` is what lets the
	 * caller say it happened. Not part of what the walk holds: walk_reset keeps both.
	 */
	uint64_t cap_bytes;
	uint32_t capped;
	/*
	 * THE TRACE AS A DECODE SOURCE FOR A CURSOR (kgenome_diag_walk_hold): the place the last
	 * answer came from, so the next fetch of the next instruction is one record read, and
	 * what was asked and answered, which is what says the product is shared. A position
	 * is a hint and never an answer: a record is only taken when it is AT the offset asked.
	 */
	const uint8_t *h_p, *h_end;     /* the next record, and the end of its segment's records */
	uint64_t h_at, h_delta;         /* where that record is, and its address - offset */
	uint64_t h_asked, h_served;
	/*
	 * (2026-11-30, tier 1) AN ELF'S WALK IS THE DESCENT FROM WHAT RUNS (diag_wrapper_reach.c). `reach`: the trace holds every instruction that was reached
	 * and nothing else, so an offset it does not hold is not code (kgenome_diag_walk_hold answers it so, kgenome_diag_code_run steps over it); 0 when a
	 * segment was cut at the cap (then such an offset may be code). `g`: the descent's blocks, which the function table reads (owned, freed with the walk).
	 * `main_off`, `start_off`: main and the start routine, file offsets or KGENOME_BROKEN.
	 */
	int reach;
	struct kgenome_cfg_obj *g;
	uint64_t main_off, start_off;
	/* reach: a bit per byte of the code span [starts_lo, starts_lo + 8 starts_n), set where a reached instruction starts (the trace is a cache and may be
	 * cut; this is not). Of the code span, not the object (M6, 2026-12-01: it was size / 8 bytes). In pages of KGENOME_DIAG_STARTS_PAGE bytes made when a
	 * start on the page is first set (ADV-F3, 2026-12-01: the bitmap of a 32 MiB extent was 4 MiB however little was read); a page never made holds no
	 * start. `starts_ok`: the bitmap is whole (its directory made and no page refused), so it may be read for the trace and for "not code". */
	struct kgenome_cfg_pdir starts;
	uint64_t starts_lo, starts_n;
	int starts_ok;
	/* WHAT THE ONE DECODE REPORTS (E2, diag_walk_obs.c): the readers registered before the walk is made - the lib's tables `want`
	 * (KGENOME_DIAG_WALK_T_*) and a caller's observers obs[0, n_obs) - kept for the walk's life like `lg` (a remake reports again); the tables,
	 * through the walk's allocator, in address order once the descent is done (cm: the codemap's references; xf: every call and jmp); `t_status`
	 * OK or NOMEM (an entry refused: the table stops there), `t_dup` second entries at one offset dropped. */
	unsigned want;
	uint32_t n_obs;
	struct kgenome_diag_walk_obs obs[KGENOME_DIAG_WALK_OBS_MAX];
	struct kgenome_codemap_ref *cm;
	uint32_t n_cm, cap_cm;
	struct kgenome_cell_xfer *xf;
	uint32_t n_xf, cap_xf;
	enum kgenome_status t_status;
	uint32_t t_dup;
	/* what the tables hold, charged to `lg` once the walk is made (diag_walk_obs.c: they grow outside the descent's allowance) */
	uint64_t t_charged;
	/* the blocks each entry block owns, by owner: fnb[fnb0[fn], fnb0[fn + 1]) (kgenome_diag_walk_fn_blocks: made ONCE, on the first ask, through the walk's
	 * allocator, and given back with the walk only: F13, a second build of one index) */
	uint32_t *fnb, *fnb0;
	/* what each block of `g` writes (KGENOME_DIAG_WALK_T_CWR, struct kgenome_diag_walk_bw in diag_private.h): the builder, while the walk is made only; then
	 * `fnw`, what each called function writes (n_fnw == n_tgt, wk->tgt order), while the walk is made (given back after its routes ran, E23); through the walk's allocator; NULL: not made or given back */
	struct kgenome_diag_walk_bw *bw;
	struct kgenome_diag_walk_fnw *fnw;
	uint32_t n_fnw;
	/* THE CFG SIGNATURE OF EVERY FUNCTION OF THE WALK (E16, diag_walk_sig.c): one record per entry block, in address order, made once from the blocks (no
	 * instruction) on the first ask and kept for the walk's life; `fsig_made` 1 once made, `fsig_status` OK or why there are none (NOMEM, OVER_BUDGET) */
	/* THE ROUTES RUN WHILE THE WALK IS MADE (E22, S4: kgenome_diag_walk_routes): what was registered (`rt`, its keep_caps copied into rt_keep), and what they
	 * made - a scan object holding their nodes, links, wrapper notes and status - until a diagnose scan adopts it (`prod`, kgenome_diag_walk_prod_take);
	 * `prod_making` while it is made (a route's own walk_ensure answers the walk as made) */
	struct kgenome_diag_walk_routes rt;
	uint16_t *rt_keep;
	struct kgenome_diag_scan *prod;
	struct kgenome_diag_scan *prod_into;    /* a scan that asks the walk made while it waits: the product is made in it (its ledger holds the walk) */
	int prod_making;
	struct kgenome_diag_walk_fsig *fsig;
	uint32_t n_fsig;
	int fsig_made;
	enum kgenome_status fsig_status;
	/* (2026-12-17) what the entry phase decoded before the walk was made (diag_walk_ep.c): kept across walk_reset, given back once the walk is made */
	struct kgenome_diag_walk_epc ep;
	/* what the last making's descent read through `ep` (the work-once count: decodes = instructions - this, for the instructions the entry phase decoded) */
	uint64_t ep_served;
	/* (2026-12-18) the walk's allocator counts into ep.g_bytes / ep.g_charged while set (the entry phase's descent, diag_walk_ep.c) */
	uint8_t ep_mem;
	/* the last making: whether it continued the phase's descent (KGENOME_CFG_OBJ_R_OK) or why not (KGENOME_CFG_OBJ_R_*; R_NONE: no phase graph), and the
	 * instructions it took from it unread (kgenome_diag_walk_ep_adopted) */
	uint32_t ep_adopt_why;
	uint64_t ep_adopted;
};

/* One function's signature as the walk keeps it (diag_walk_sig.c): the entry block, the counts the floor reads, the shape's canonical hash and sketch. */
struct kgenome_diag_walk_fsig {
	uint32_t blk;                   /* the entry block (kgenome_cfg_obj_block.fn names it) */
	uint32_t n_blk;                 /* reachable blocks */
	uint32_t n_call;                /* calls of reachable blocks that are nodes of the shape (kgenome_cfg_shape_call) */
	uint32_t n_key;
	uint64_t canon;
	uint32_t key[KGENOME_CFG_KEYS];
	uint8_t  state;                 /* enum kgenome_diag_fnsig_state */
	uint8_t  status;                /* enum kgenome_status of the graph and the signing */
	uint8_t  pad_[6];
};
/* Given back with the walk (walk_reset). */
void kgenome_diag_walk_fsig_free(struct kgenome_diag_walk *wk);

/* THE WALK'S ALLOCATOR (diag_wrapper_walk.c), the kgenome_cfg_mem of its descent and of the blocks it keeps: every byte is charged to the ledger that holds the walk
 * (`lg`; none: nothing to charge) and counted in g_bytes / g_charged. A refused charge is a refused allocation (NULL); the descent's own allowance is sized from the
 * ledger's room before it starts (diag_wrapper_reach.c), so it is cut OVER_BUDGET before its allocator would refuse. `user` is the walk. */
void *kgenome_diag_wrapper_walk_alloc(void *user, size_t n);
void kgenome_diag_wrapper_walk_release(void *user, void *p, size_t n);
/* The codemap's syscall numbers, made while the walk is made (codemap.c; called by kgenome_diag_walk_ensure for a walk that keeps KGENOME_DIAG_WALK_T_CODEMAP). */
void kgenome_codemap_walk_numbers(struct kgenome_diag_walk *wk, const struct kgenome_obj *obj);
void *kgenome_diag_wrapper_walk_resize(void *user, void *p, size_t old, size_t n);
/* The `starts` bitmap's pages and directory given back (diag_wrapper_walk.c). */
void kgenome_diag_walk_starts_free(struct kgenome_diag_walk *wk);

#define KGENOME_DIAG_STARTS_PAGE 4096u  /* bytes of `starts` a page: 32768 offsets */

/* Byte `b` of `starts` (0 on a page never made: no start there). */
static inline uint8_t kgenome_diag_walk_starts_byte(const struct kgenome_diag_walk *wk, uint64_t b)
{
	const uint8_t *g = kgenome_cfg_pdir_get(&wk->starts, b / KGENOME_DIAG_STARTS_PAGE);

	return g ? g[b % KGENOME_DIAG_STARTS_PAGE] : 0u;
}

/* A reached instruction starts at `off` (`starts`, whether or not the descent read all it reaches). */
static inline int kgenome_diag_walk_is_start(const struct kgenome_diag_walk *wk, uint64_t off)
{
	if (!wk->starts_ok || off < wk->starts_lo || (off - wk->starts_lo) >> 3 >= wk->starts_n)
		return 0;
	off -= wk->starts_lo;
	return (kgenome_diag_walk_starts_byte(wk, off >> 3) & (1u << (off & 7u))) != 0;
}

/* The tier-1 walk knows `off` is no instruction: no path reached it (reach; owner decision D3). */
static inline int kgenome_diag_walk_not_code(const struct kgenome_diag_walk *wk, uint64_t off)
{
	if (!wk->reach || !wk->starts_ok || off >= wk->size)
		return 0;
	return !kgenome_diag_walk_is_start(wk, off);
}

struct kgenome_diag_wrapper_ctx;
struct kgenome_diag_wrapper_reader {
	const uint8_t *p;
	uint64_t at, delta;
};


struct kgenome_diag_wrapper_ctx {
	struct kgenome_diag_scan *s;
	const struct kgenome_obj *obj;
	const uint8_t *base;
	uint64_t size;
	struct kgenome_cell_space sp;           /* the object's code, as celllysis reads it */
	int wide;                       /* x86-64 */
	int w;                          /* the machine word, 4 or 8 */
	struct kgenome_diag_walk *wk;       /* the object's walk, see above */
	/* the block of the instruction being placed, for what each block writes (kgenome_diag_walk_bw_insn): on 2 wanted and not begun, 1 made */
	struct { uint32_t next, blk; uint64_t bend; uint8_t on; } cw;
	uint32_t *fret;                 /* per call target: the node + 1 its AX holds at ret */
	uint32_t *fmiss;                /* per call target: a call asked before it was set, by the group (its number + 1, ugrp) */
	uint64_t *open;                 /* sites whose NUMBER the sweep could not read */
	uint32_t n_open, cap_open;
	/* The wrappers. `ws` is a pool in the order they were made, never moved;
	 * `wi` holds the pool indexes sorted by entry, and every lookup goes
	 * through it. The table used to be kept sorted in place, so each
	 * insertion into the middle moved a 240-byte record per entry above it:
	 * 13.7 GB of memmove on a 5 MB static binary. An index is 4 bytes. */
	struct kgenome_diag_wrapper_summary *ws;
	uint32_t *wi;
	uint32_t n_ws, cap_ws;
	/* The sites some caller made a node for, sorted: made once, when the end of
	 * the walk first asks (kgenome_diag_wrapper_site_made). `made_state` is 0
	 * not built, 1 built, 2 the ledger or memory refused - the questions are
	 * then answered by reading the table, slower and the same. */
	uint64_t *made;
	uint32_t n_made;
	uint8_t  made_state;
	struct kgenome_diag_wrapper_glob *glob;
	uint32_t n_glob, cap_glob;
	/*
	 * THE GLOBALS ARE PASS B's, AND ORDER-FREE ACROSS FUNCTIONS (E24; the groups run callee first, not in address order): `gwho` is the unit of the piece
	 * in hand + 1 (0 outside pass B: a summary neither reads nor writes the table - it describes a function, not a moment of the walk); a store of a value
	 * that is not a node by one function does not unsay the node another function stored (MAY: no order between them is known); a load before any store
	 * is a placeholder (V_GLOB) and a call node that takes it waits in `gpend` for the node stored there later. Dropped with the analysis.
	 */
	uint32_t gwho;
	struct kgenome_diag_wrapper_gpend *gpend;
	uint32_t n_gpend, cap_gpend;
	/*
	 * WHETHER A SECOND WALK CAN SEE ANYTHING THE FIRST DID NOT - see the note
	 * at the two rounds in kgenome_diag_run_wrappers. A global read before the
	 * walk had put anything there sets its bit in `gmiss` (hashed, so a
	 * collision costs a needless second round and never a missed one); a
	 * global entry CREATED while its bit is set is the one case in which the
	 * second round differs.
	 */
	uint64_t gmiss[KGENOME_DIAG_WRAPPER_GMISS_WORDS];
	int      need_round2;
	/*
	 * WHAT EACH PIECE OF THE FIRST ROUND READ FROM, AND WROTE TO, WHAT PIECES SHARE (E3, 2026-12-07; owner: "kể cả wrapper cũng đọc 1 lần là
	 * biết"). A piece of pass B (one function of the table, or code between bodies: piece_of) starts with its registers and slots reset, so what
	 * it does is a function of its instructions, the wrapper table and the two things pieces share: the globals (`glob`) and what a helper hands
	 * back (`fret`). The first round keeps, per piece, the values it took from those (the first read of each key it had not written itself) and
	 * every write it made to them, in order (`pb`, `pbio`). The second round asks each piece: did any of those values change (a node is the
	 * same node when it has the same site and capability: the fold makes it one)? No - the piece would do exactly what it did, so its writes are
	 * put back and its instructions are not read again; yes - it is read again (kgenome_diag_wrapper_pass_b_again). `pb_lost`: the record could
	 * not grow (the allowance, memory), and the second round reads every piece, the old rule.
	 */
	struct kgenome_diag_wrapper_pbrec *pb;
	uint32_t n_pb, cap_pb;
	struct kgenome_diag_wrapper_pbio *pbio;
	uint32_t n_pbio, cap_pbio;
	uint8_t  pb_on;                 /* the first round: record */
	uint8_t  pb_lost;
	/* The wrapper walk's whole-object step total, against kgenome_budget.max_steps. */
	uint64_t steps;
	int      over_steps;
	/* A cap cut the summary just made: a path ended at its body bound, a branch arm
	 * was not queued (pending), a variant was not kept (variants) or the step
	 * budget ended it. Read by the caller, which decides whether the cut cost an
	 * explanation - see the level-0 loop. */
	int      cut;
	/* Bytes this walk charged to the scan's ledger (the per-target arrays, the
	 * wrapper table, the globals), given back when it ends. */
	uint64_t charged;
	struct kgenome_diag_wrapper_pending *pend;             /* the paths of one summary, kept between summaries */
	uint32_t cap_pend;              /* ...and how many it holds room for */
	struct kgenome_diag_wrapper_summary  *var;              /* the summaries of one call: KGENOME_DIAG_WRAPPER_VARIANTS_CEIL, once */
	struct kgenome_diag_wrapper_tseen *tseen;            /* per call target - see struct kgenome_diag_wrapper_tseen */
	/* what ONE JOB answered per entry block (quiet, made on the first question; the blocks a function owns are the walk's: kgenome_diag_walk_fn_blocks) */
	uint8_t  *quiet;
	/* THE GROUP IN HAND (diag_wrapper_unit.c): walk block b is in hand when ub0[b] != UINT32_MAX (the trace holds it whole), the blocks it holds
	 * (`ublk`); their instructions are read from the walk's trace where a path reaches them (E28: no copy), through ONE reader kept on the record after
	 * the last read (`ur`, of block ur_blk, its next instruction ur_i; ur_blk UINT32_MAX: none). The room is kept from group to group (the memory is
	 * the largest group's), charged to `charged`. unit_cut: groups the ledger could not hold (not analysed, said TRUNCATED); unit_miss: paths that
	 * reached a block not in hand (said TRUNCATED once: unit_said); unit_reads: records unpacked; ugrp: the group in hand, its number + 1 (0 none) */
	uint32_t *ub0;
	struct kgenome_diag_wrapper_reader ur;
	uint32_t ur_blk, ur_i;
	uint32_t *ublk;
	uint32_t n_ublk, cap_ublk;
	uint32_t unit_cut, unit_miss, ugrp;
	uint64_t unit_reads;
	uint8_t  unit_said;
	/* PASS B's SECOND ROUND IS THE GROUP's (S3): gmiss_old holds the misses of the groups before this one, whose instructions are gone; a global they read
	 * before it was written, written now, is a second round that cannot be made: counted (round2_lost) and said TRUNCATED */
	uint64_t gmiss_old[KGENOME_DIAG_WRAPPER_GMISS_WORDS];
	uint32_t round2_lost;
};

static inline void kgenome_diag_wrapper_winsn_of(struct kgenome_diag_wrapper_insn *w, const struct kgenome_cell_insn *in)
{
	unsigned i, n = in->n_op < 3u ? in->n_op : 3u;

	w->at = in->at;
	w->at_va = in->at_va;
	w->target = in->target;
	w->wmask = (uint16_t)in->wmask;
	w->op = in->op;
	w->len = in->len;
	w->n_op = (uint8_t)n;
	w->flags = in->flags;
	w->cond = in->cond;
	for (i = 0; i < 3u; i++) {
		struct kgenome_diag_wrapper_op *d = &w->o[i];

		if (i >= n) {           /* absent: say so, as the decoder does */
			d->kind = KGENOME_CELL_O_NONE;
			d->reg = d->index = d->seg = KGENOME_CELL_REG_NONE;
			d->scale = d->size = d->flags = 0;
			d->v = 0;
			continue;
		}
		d->kind = in->o[i].kind;
		d->reg = in->o[i].reg;
		d->index = in->o[i].index;
		d->scale = in->o[i].scale;
		d->size = in->o[i].size;
		d->flags = in->o[i].flags;
		d->seg = in->o[i].seg;
		d->v = d->kind == KGENOME_CELL_O_MEM ? in->o[i].disp
		     : d->kind == KGENOME_CELL_O_IMM || d->kind == KGENOME_CELL_O_REL
		       ? (int64_t)in->o[i].imm : 0;
	}
}

/* An instruction at `at` put to the one kernel-entry test: `vec80` says its first operand is 0x80. */
static inline int kgenome_diag_wrapper_entry_test(const struct kgenome_diag_wrapper_ctx *c, unsigned op,
						  int vec80, uint64_t at)
{
	return kgenome_diag_kernel_entry(c->obj, op, vec80, c->base + at);
}

/*
 * ---- the record --------------------------------------------------------------
 *
 *   rlen ctl op len fc wmask(2)  [at(4)] [delta(8)] [target(4)] [wmask>>16] [target_va - at_va]  operand*
 *
 * THE WHOLE INSTRUCTION of any architecture (struct kgenome_cell_insn, every field but the padding), so a reader of the record is a reader of the decoder: the
 * trace is read by kgenome_diag_wrapper_trace_get_cell, and the narrower form the wrapper analysis reads (x86) is made from it. `at` is the end of the record before
 * unless ctl says otherwise (a walk that stepped over bytes that did not decode, and every WT_EVERY-th record, which must be readable alone because the index points
 * at it). `delta` is at_va - at, repeated from the record before unless ctl says otherwise. `wmask>>16` (the registers above the sixteenth: AArch64, PowerPC) and the
 * target's address, relative to the instruction's (a branch of any kind), are zigzag varints present when ctl says. An operand is its seven bytes and one varint (the
 * displacement of a memory operand, the immediate of an immediate or a relative offset, else 0); when a field the kind does not name is not zero (OP_BOTH on the kind
 * byte) two varints follow, the displacement and the immediate. `fc` is the flags in the low nibble and the condition (or special register) in the high one.
 */
/* A stored record says its offset and delta at least every this many records of a segment (the index stride, diag_wrapper_walk.c W_TRACE_EVERY). */
#define KGENOME_DIAG_WRAPPER_TRACE_EVERY 16u
#define KGENOME_DIAG_WRAPPER_TRACE_HAS_AT    0x01u

#define KGENOME_DIAG_WRAPPER_TRACE_HAS_DELTA 0x02u

#define KGENOME_DIAG_WRAPPER_TRACE_HAS_TGT   0x04u

#define KGENOME_DIAG_WRAPPER_TRACE_HAS_WHI   0x08u

#define KGENOME_DIAG_WRAPPER_TRACE_NOP_SHIFT 4u

#define KGENOME_DIAG_WRAPPER_TRACE_HAS_TVA   0x40u

#define KGENOME_DIAG_WRAPPER_TRACE_OP_BOTH   0x80u

/* A record read back. `at` and `delta` are the reader's, because a record that
 * does not carry them takes them from the one before. */

/* Parameter numbers from here up are registers, not stack slots. */
#define KGENOME_DIAG_WRAPPER_REG_PARAM 16u

/* x86-64: the parameters a summary reads from the stack, numbered 6 on (see kgenome_diag_wrapper_summarise). */
#define KGENOME_DIAG_WRAPPER_STACK_PARAMS 2u

/* ---- what one part offers another ---- */

int kgenome_diag_wrapper_charge(struct kgenome_diag_wrapper_ctx *c, uint64_t n);
/* THE ONE CHARGED GROWTH of a table of the wrapper analysis (diag_wrapper_unit.c): `*v` grown to hold `need` entries of `each` bytes, the growth charged first;
 * 0 when the charge (said OVER_BUDGET) or the allocation (said NOMEM, the charge given back) is refused, the table unchanged. */
int kgenome_diag_wrapper_grow(struct kgenome_diag_wrapper_ctx *c, void **v, uint32_t *cap, uint64_t need, size_t each);
void kgenome_diag_wrapper_frame_init(struct kgenome_diag_wrapper_frame *f);
void kgenome_diag_wrapper_frame_free(struct kgenome_diag_wrapper_frame *f);
void kgenome_diag_wrapper_frame_reset(struct kgenome_diag_wrapper_frame *f);
void kgenome_diag_wrapper_frame_copy(struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_frame *dst,
		const struct kgenome_diag_wrapper_frame *src);
void kgenome_diag_wrapper_slot_put(struct kgenome_diag_wrapper_ctx *c,
		struct kgenome_diag_wrapper_frame *f, int32_t off, struct kgenome_diag_wrapper_val v);
struct kgenome_diag_wrapper_val kgenome_diag_wrapper_slot_get(struct kgenome_diag_wrapper_frame *f,
		int32_t off);
void kgenome_diag_wrapper_frame_call_unknown(struct kgenome_diag_wrapper_ctx *c,
		struct kgenome_diag_wrapper_frame *f);
int kgenome_diag_wrapper_push_u64(uint64_t **v, uint32_t *n, uint32_t *cap, uint64_t x);
int kgenome_diag_wrapper_is_kernel_entry(const struct kgenome_diag_wrapper_ctx *c,
		const struct kgenome_diag_wrapper_insn *in);
void kgenome_diag_wrapper_trace_get(struct kgenome_diag_wrapper_reader *r,
		struct kgenome_diag_wrapper_insn *w);
void kgenome_diag_wrapper_trace_get_cell(struct kgenome_diag_wrapper_reader *r, struct kgenome_cell_insn *ci);
/* One instruction the walk places, in address order: what its block writes (diag_origin.c). */
void kgenome_diag_walk_bw_insn(struct kgenome_diag_wrapper_ctx *c, const uint8_t *rec, uint64_t at, uint64_t delta);
int kgenome_diag_wrapper_trace_lower(const struct kgenome_diag_walk *wk,
		const struct kgenome_diag_wrapper_seg *g, uint64_t off, struct kgenome_diag_wrapper_reader *r);
int kgenome_diag_wrapper_site_open(const struct kgenome_diag_wrapper_ctx *c, uint64_t at);
/* The walk block that starts at `off` (KGENOME_CFG_NONE: none), and the blocks entry block `fn` owns (diag_wrapper_walk.c: the walk's index, made once). */
uint32_t kgenome_diag_wrapper_blk_start(const struct kgenome_diag_wrapper_ctx *c, uint64_t off);
const uint32_t *kgenome_diag_walk_fn_blocks(struct kgenome_diag_walk *wk, uint32_t fn, uint32_t *n);
void kgenome_diag_walk_bw_free(struct kgenome_diag_walk *wk);   /* (what each called function writes, and the blocks' builders: given back with the walk, diag_origin.c) */
/* The routes' product (diag_scan.c): made at the end of kgenome_diag_walk_ensure when routes were registered; given back with the walk. */
void kgenome_diag_walk_prod_make(struct kgenome_diag_walk *wk, const struct kgenome_obj *obj, const uint8_t *base, uint64_t size);
void kgenome_diag_walk_prod_free(struct kgenome_diag_walk *wk);
/* (kgenome_diag_walk_fn_of: public since E26, diag_walk_sig.h) */
/* THE BLOCKS OF THE FUNCTION AT ENTRY BLOCK `e` (the one rule, diag_walk_sig.c): every block `e` owns at or above it, in address order; NULL (*n 0) when none or refused. */
const uint32_t *kgenome_diag_walk_fn_graph(struct kgenome_diag_walk *wk, uint32_t e, uint32_t *n);
/*
 * THE FACTS OF ONE FUNCTION'S BLOCKS as the lineage reads them (the frame's `bits`, E17; E22: made from the function's instructions IN HAND, nothing kept on
 * the walk): for each of fb[0, n) (kgenome_diag_walk_fn_graph's list, entry first, address order), KGENOME_DIAG_BF_MEMCELL / MEMSTORE / PUSH / CALL / JMP into
 * out[k], the frame pointer applied (`[rbp+x]` is a slot of the frame only when the function's first four instructions, in address order over its blocks, hold
 * `push rbp` then `mov rbp, rsp` and no instruction after that mov writes rbp: the frame's rule). `in` the function's instructions, sorted by offset. 0 refused.
 */
struct kgenome_diag_fn_bits_req {
	const struct kgenome_cfg_obj *g;
	const uint32_t *fb;
	uint32_t n;
	const struct kgenome_cell_insn *in;
	uint32_t n_in;
};
int kgenome_diag_fn_bits(const struct kgenome_diag_fn_bits_req *rq, uint16_t *out);
/*
 * DOES THE FUNCTION OF BLOCKS fb[0, n) (entry first, address order) COME BACK (the rule the frame had, E17): 1 when a block its entry reaches through its own blocks ends in a
 * `ret`, a jump or conditional jump out of its blocks or through a register or memory, or runs on with no branch into code that is not its own and its last
 * instruction is not a call or a system call; 0 when none does; -1 when the walk cannot say (not x86, no starts) or the list was refused. From the walk's blocks,
 * call list, kernel entries and starts: no instruction read, no fact kept (E22).
 */
int kgenome_diag_walk_fn_returns(const struct kgenome_diag_walk *wk, const uint32_t *fb, uint32_t n);
/* One instruction that is not a call, applied to the symbolic state (diag_wrapper_state.c): THE one rule of what an instruction does to it. */
void kgenome_diag_wrapper_frame_step(struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_frame *f,
		const struct kgenome_diag_wrapper_insn *in);
/* What an instruction is to a path: KGENOME_DIAG_WRAPPER_EV_* (diag_wrapper_unit.c). */
unsigned kgenome_diag_wrapper_ev_of(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_diag_wrapper_insn *in);
/* The groups (diag_wrapper_unit.c): made once per analysis, callee first; a group's instructions put in hand and dropped. */
int kgenome_diag_wrapper_units_make(struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_units *u);
void kgenome_diag_wrapper_units_free(struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_units *u);
int kgenome_diag_wrapper_unit_load(struct kgenome_diag_wrapper_ctx *c, const uint32_t *keys, uint32_t n);
void kgenome_diag_wrapper_unit_drop(struct kgenome_diag_wrapper_ctx *c);
void kgenome_diag_wrapper_unit_free(struct kgenome_diag_wrapper_ctx *c);
/* Instruction i of walk block `blk` of the group in hand, read into `buf` (returned); NULL past its last, or when the block is not in hand (then
 * counted: unit_miss). */
const struct kgenome_diag_wrapper_insn *kgenome_diag_wrapper_unit_at(struct kgenome_diag_wrapper_ctx *c, uint32_t blk, uint32_t i,
		struct kgenome_diag_wrapper_insn *buf);
int kgenome_diag_wrapper_site_wrapped(const struct kgenome_diag_scan *s, uint64_t at);
int kgenome_diag_wrapper_tseen_retry(const struct kgenome_diag_wrapper_ctx *c,
		const struct kgenome_diag_wrapper_tseen *t);
unsigned kgenome_diag_wrapper_summarise(struct kgenome_diag_wrapper_ctx *c, uint64_t entry,
		struct kgenome_diag_wrapper_tseen *seen, int holds_site);
int kgenome_diag_wrapper_summary_insert(struct kgenome_diag_wrapper_ctx *c,
		const struct kgenome_diag_wrapper_summary *t);
struct kgenome_diag_wrapper_summary *kgenome_diag_wrapper_summary_of(struct kgenome_diag_wrapper_ctx *c,
		uint64_t entry);
/* The first position, in entry order, whose entry is not below `entry` (n_ws when
 * none), and the summary at a position. The variants of one entry are adjacent. */
uint32_t kgenome_diag_wrapper_summary_pos(const struct kgenome_diag_wrapper_ctx *c, uint64_t entry);
struct kgenome_diag_wrapper_summary *kgenome_diag_wrapper_summary_at(struct kgenome_diag_wrapper_ctx *c,
		uint32_t pos);
int kgenome_diag_wrapper_entry_of(const struct kgenome_diag_wrapper_ctx *c, uint64_t site,
		uint64_t *entry);
void kgenome_diag_wrapper_eval_call(const struct kgenome_diag_wrapper_ctx *c,
		struct kgenome_diag_wrapper_frame *f, const struct kgenome_diag_wrapper_summary *ws,
		struct kgenome_diag_wrapper_effect *e);
void kgenome_diag_wrapper_supersede(struct kgenome_diag_wrapper_ctx *c);
int kgenome_diag_wrapper_site_made(struct kgenome_diag_wrapper_ctx *c, uint64_t site);
int kgenome_diag_wrapper_tgt_index(const struct kgenome_diag_wrapper_ctx *c, uint64_t at);
/* Pass B over the units keys[0, n) of the group in hand, in address order. */
void kgenome_diag_wrapper_pass_b(struct kgenome_diag_wrapper_ctx *c, const uint32_t *keys, uint32_t n);
/* The second round of pass B, from the first round's record: a piece whose shared inputs are unchanged has its writes put back, the others are
 * read again (diag_wrapper_calls.c). */
void kgenome_diag_wrapper_pass_b_again(struct kgenome_diag_wrapper_ctx *c);
/* The record of the first round (diag_wrapper_calls.c): a value a piece took from a global, a global it wrote, freed with the context. */
void kgenome_diag_wrapper_pb_note(struct kgenome_diag_wrapper_ctx *c, unsigned kind, uint64_t key, struct kgenome_diag_wrapper_val v);
void kgenome_diag_wrapper_pb_free(struct kgenome_diag_wrapper_ctx *c);
/* A value of the first round was read by a group whose instructions are gone, before this group made it: the second round that would see it cannot be
 * made (S3): counted (round2_lost), said TRUNCATED (diag_wrapper_calls.c). */
void kgenome_diag_wrapper_round2_lost(struct kgenome_diag_wrapper_ctx *c);
/* A call node `hit` took global `addr`'s placeholder as role `role` (diag_wrapper_state.c, E24). */
void kgenome_diag_wrapper_gpend_add(struct kgenome_diag_wrapper_ctx *c, uint32_t hit, uint8_t role, uint64_t addr);
/* A global written, as the state's store makes it (diag_wrapper_state.c): the second round puts a piece's writes back through it. */
void kgenome_diag_wrapper_glob_put(struct kgenome_diag_wrapper_ctx *c, uint64_t addr, struct kgenome_diag_wrapper_val v);
struct kgenome_diag_wrapper_val kgenome_diag_wrapper_glob_get(struct kgenome_diag_wrapper_ctx *c, uint64_t addr);
struct kgenome_diag_wrapper_val kgenome_diag_wrapper_glob_load(struct kgenome_diag_wrapper_ctx *c, uint64_t addr);
/* The trace's packer (diag_wrapper_walk.c): one record standalone or after another, and one record put into a segment in address order. */
unsigned kgenome_diag_wrapper_trace_pack(uint8_t *rec, const struct kgenome_cell_insn *w, int first, uint64_t pk_end, uint64_t pk_delta);
void kgenome_diag_wrapper_trace_store(struct kgenome_diag_wrapper_ctx *c, unsigned seg, const uint8_t *rec, uint64_t at, unsigned len, uint64_t delta);
/* The walk of an ELF or a PE: the tier-1 descent (diag_wrapper_reach.c). 1 when it holds the answer. */
int kgenome_diag_wrapper_reach(struct kgenome_diag_wrapper_ctx *c);
void kgenome_diag_wrapper_tgt_unique(struct kgenome_diag_wrapper_ctx *c);
void kgenome_diag_wrapper_walk_drop_trace(struct kgenome_diag_walk *wk);
/* THE CODE SPANS A WALK READS (diag_wrapper_reach.c): the object's code extents (kgenome_fntab_code_extents) sorted and merged where they touch or overlap
 * (.init .plt .text .fini are one run of bytes). The one rule for the walk and for its entry phase (diag_walk_ep.c), so both read the same bytes as code. */
uint32_t kgenome_diag_walk_spans(const struct kgenome_obj *obj, uint64_t size, struct kgenome_fntab_extent *seg, uint32_t cap);
/*
 * THE EVIDENCE READER OF THE ENTRY PHASE (diag_walk_pack.c): fed each instruction the entry phase's descent reads, in the order read (`path_start` on the
 * first of a path: the constant map starts over there), it answers E3, E4, E6 and E8 as they come (a fired one is `decisive`: the descent may stop) and E5
 * (recorded, not decisive); E7 is read after the descent, from the terminals of its open records (kgenome_cfg_obj_terminals: no layout) and the instructions it kept (kgenome_diag_walk_ep_rd_loops). The regions are the object's sections (segments when
 * there is no section table), every one the parse holds: the table is the larger of the parsers' own bounds (sections, segments), so none is dropped (a
 * region past it would be "no region": rg_cut, and E3/E4 are then `unknown`, never a silent no - unreachable while the bounds hold).
 */
#define KGENOME_DIAG_WALK_EP_RGN_MAX (KGENOME_ELF_MAX_SECTIONS > KGENOME_PE_MAX_SECTIONS ? \
	(KGENOME_ELF_MAX_SECTIONS > KGENOME_ELF_MAX_SEGMENTS ? KGENOME_ELF_MAX_SECTIONS : KGENOME_ELF_MAX_SEGMENTS) : \
	(KGENOME_PE_MAX_SECTIONS > KGENOME_ELF_MAX_SEGMENTS ? KGENOME_PE_MAX_SECTIONS : KGENOME_ELF_MAX_SEGMENTS))
struct kgenome_diag_walk_ep_rgn {
	uint64_t va, len;
	uint32_t perm;                          /* KGENOME_PERM_R / W / X (the PE bits are the same) */
};
struct kgenome_diag_walk_ep_rd {
	const struct kgenome_obj *obj;
	const uint8_t *base;
	uint64_t size;
	const struct kgenome_pe_imptab *imports;        /* NULL, or not of these bytes: E8 by import is unknown */
	int wide;
	struct kgenome_cell_state st;           /* reads loads (st.mem = &mem): the fd link of E5/E6 is a value's provenance (diag_walk_pack.c) */
	struct kgenome_cell_mem mem;            /* the file's words, at an address of the image */
	uint16_t keeps;                         /* kgenome_cell_call_keeps of the architecture */
	struct kgenome_diag_walk_ep_rgn rg[KGENOME_DIAG_WALK_EP_RGN_MAX];
	uint32_t n_rg, rg_cut;
	struct kgenome_diag_walk_ep_ev *ev;
	uint8_t decisive;                       /* a class that needs no graph fired: the descent's `stop` */
};
void kgenome_diag_walk_ep_rd_init(struct kgenome_diag_walk_ep_rd *rd, const struct kgenome_obj *obj, const uint8_t *base, uint64_t size,
				  const struct kgenome_pe_imptab *imports, struct kgenome_diag_walk_ep_ev *ev);
void kgenome_diag_walk_ep_rd_insn(struct kgenome_diag_walk_ep_rd *rd, const struct kgenome_cell_insn *in, int path_start);
/* E7 over the OPEN descent `g` (its terminals: kgenome_cfg_obj_open, no layout) and the instructions `v[0, n)` sorted by offset; `whole` 0 when the cache does not hold every instruction read (a loop
 * with no fired transform is then `unknown`, not a no). It is also the end of the descent for E5/E6: they leave `unknown` only here, when `g` read its
 * whole closure (status OK, not stopped on decisive evidence). */
void kgenome_diag_walk_ep_rd_loops(struct kgenome_diag_walk_ep_rd *rd, const struct kgenome_cfg_obj *g, const struct kgenome_cell_insn *v, uint32_t n, int whole);
/* A cache of instructions sorted by offset (diag_wrapper_reach.c; the walk's held instructions and the entry phase's): the index of the first at or after
 * `off`, and the instruction at `off` as the decoder writes it for the cursor (`at` and `target` the address's), its length, 0 when not held. */
uint32_t kgenome_diag_wrapper_insn_find(const struct kgenome_cell_insn *v, uint32_t n, uint64_t off);
uint32_t kgenome_diag_wrapper_insn_held(const struct kgenome_cell_insn *v, uint32_t n, uint64_t off, uint64_t va, uint32_t left, struct kgenome_cell_insn *out);
/* The entry phase's cache given back (diag_walk_ep.c): its charge returned to the walk's ledger, nothing kept. */
void kgenome_diag_walk_ep_drop(struct kgenome_diag_walk *wk);

/* The walk changes ledgers (walk_bind): the cache's charge moves with it, or the cache is dropped when the new ledger has no room (diag_walk_ep.c). */
void kgenome_diag_walk_ep_rebind(struct kgenome_diag_walk *wk, struct kgenome_ledger *from, struct kgenome_ledger *to);


#endif /* KGENOME_DIAG_WRAPPER_PRIVATE_H */
