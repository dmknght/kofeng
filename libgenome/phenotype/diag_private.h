/*
 * diag_private.h - what one analysis routine needs from the scan it is filling.
 *
 * NOT PART OF THE SURFACE. kofdiag.h is what a caller reads; this is what the
 * routines behind it share, and it exists because they are in separate files
 * ON PURPOSE - see KOF_DIAG_RUN_* for why each one has to be switchable off
 * on its own. A routine that cannot be compiled apart from the others cannot
 * be disabled apart from them either.
 *
 * The scan is opaque to callers (diag_scan.h) and open to the routines and the
 * matcher (diag_scan_state.h, public); this header is what the routines share
 * beyond that.
 */
#ifndef KGENOME_DIAG_PRIVATE_H
#define KGENOME_DIAG_PRIVATE_H

#include <stdint.h>

#include "diag_scan_state.h"
#include "diag_walk_sig.h"         /* kgenome_diag_walk_ensure */
#include "../celllysis/cfg.h"

/* The limits in force: the scan's budget, and the floors where it was never filled
 * - a scan built by hand (a test) has a zeroed budget, and zero means "the
 * default", as everywhere in kgenome_budget. */
static inline uint32_t kgenome_diag_node_limit(const struct kgenome_diag_scan *s)
{
	return s->bud.max_nodes ? s->bud.max_nodes : KGENOME_NODES_MIN;
}
static inline uint32_t kgenome_diag_name_limit(const struct kgenome_diag_scan *s)
{
	return s->bud.max_names ? s->bud.max_names : KGENOME_NAMES_MIN;
}

/* A SCAN WITH NOTHING RUN IN IT, its budget and ledger made as every scan's (scan_new): for a scanner-free routine that needs a scan only for what it
 * charges - the obfuscation scores, whose tokens are the TEXT route's (kgenome_dtx_open charges the scan's ledger). NULL when it could not be allocated
 * (`*refused` says so when not NULL). Freed by kgenome_diag_scan_free. */
struct kgenome_diag_scan *kgenome_diag_scan_empty(const uint8_t *base, uint64_t size, const struct kgenome_budget *b, enum kgenome_status *refused);

/* Keep a name for `cap`. Returns 1 when it was new. A name refused - too long,
 * the store at its limit, the ledger or memory out - is COUNTED and sets the
 * scan's status, never silently - see kgenome_diag_scan_status. */
int kgenome_diag_str_add(struct kgenome_diag_scan *s, uint16_t cap, uint16_t node,
		     const char *name);

/*
 * Add a node, or NULL when the scan is full. `at` is an offset into the
 * object, because that is what every other accessor in the engine takes.
 */
struct kgenome_diag_hit *kgenome_diag_hit_add(struct kgenome_diag_scan *s, uint64_t at,
				      uint16_t cap, uint16_t flags);

/* A node already in the scan, to add to. NULL for an index it does not
 * hold. The public reader hands back a const pointer, which is right for a
 * caller and wrong for the routine still filling it in. */
struct kgenome_diag_hit *kgenome_diag_hit_of(struct kgenome_diag_scan *s, uint32_t i);

/* Record that one of `h`'s inputs came from node `from`, in `role`. A link
 * already recorded is not recorded twice - a loop that arrives at the same
 * call again has not found a second link. A node holds four; the module ABI's
 * graph block record has room for two (KOF_GR_IN_FIT), and the block builder
 * (kof_diag_graph_build) says so on the scan when a node has more. A fifth
 * DISTINCT link sets the scan's status to KGENOME_TRUNCATED, which is why the
 * scan is an argument. */
/* The second node a socket call makes when its type says SOCK_NONBLOCK: a
 * non-blocking mark on descriptor `open_idx`, at the same instruction. */
void kgenome_diag_hit_nonblock(struct kgenome_diag_scan *s, uint64_t at, uint16_t open_idx);
void kgenome_diag_note_in(struct kgenome_diag_scan *s, struct kgenome_diag_hit *h,
		      uint16_t from, uint8_t role, uint8_t kind);
/* The same, saying HOW FAR the link was established (enum kgenome_diag_link). kgenome_diag_note_in is
 * this with KGENOME_DIAG_LINK_PROVEN. */
int kgenome_diag_name_is_noreturn(const char *name);
int kgenome_diag_site_noreturn(const struct kgenome_diag_scan *s, uint64_t at);
int kgenome_diag_noret_add(struct kgenome_diag_scan *s, uint64_t at);
void kgenome_diag_noret_settle(struct kgenome_diag_scan *s);   /* sort and deduplicate the list, once, before it is read */
/* A link the RUN saw arrive: PROVEN, and it replaces a MAY the code-only routes recorded for the same relation
 * (kgenome_diag_note_in_how keeps the first statement). The fold of two nodes at one site (merge_sites) asks for it:
 * the run's node and the code-only route's meet there. */
/* Put a scan's table of the inputs past a node's view in order by node (diag_hit.c): once the routes are done, and after the fold. */
void kgenome_diag_links_settle(struct kgenome_diag_scan *s);
/* The keep rule over a table that refused a node: drop what is on no link (and named by no diagnose), renumber, count (diag_hit.c). */
void kgenome_diag_nodes_keep(struct kgenome_diag_scan *s);
/* The tag a node carries for one KGENOME_DIAG_RUN_* bit, and the subset of a walk's product a scan of the routes `mask` keeps (diag_hit.c, E24). */
uint8_t kgenome_diag_route_tag(unsigned bit);
void kgenome_diag_nodes_of_routes(struct kgenome_diag_scan *s, unsigned mask);
/* Rebuild the table's hash after its nodes were renumbered (merge_sites). */
int  kgenome_diag_links_rehash(struct kgenome_diag_scan *s);
int kgenome_diag_note_in_seen(struct kgenome_diag_scan *s, struct kgenome_diag_hit *h,
			      uint16_t from, uint8_t role, uint8_t kind);
/* 1 when the link did not fit (the node holds four) and was dropped. */
/* Set `flag` (KGENOME_DIAG_IN_*) on input k of `node`, in the order kgenome_diag_in_at reads them; 0 when there is no such input. */
int kgenome_diag_in_flag(struct kgenome_diag_scan *s, uint32_t node, uint32_t k, uint8_t flag);
/* The k-th input of `node`, PROVEN, becomes MAY (1: it was PROVEN). The lineage stage's verdict over a route's (diag_lineage.c, links_write). */
int kgenome_diag_in_may(struct kgenome_diag_scan *s, uint32_t node, uint32_t k);
/* The constant a store `ci` writes into the field node `fh` (val, KGENOME_DIAG_H_VAL): only an immediate; `mi` the memory operand (0: a store). */
void kgenome_diag_hit_field_value(struct kgenome_diag_hit *fh, const struct kgenome_cell_insn *ci, unsigned mi);
int kgenome_diag_note_in_how(struct kgenome_diag_scan *s, struct kgenome_diag_hit *h,
			  uint16_t from, uint8_t role, uint8_t kind, uint8_t how);

/*
 * ---- THE ORIGIN MAP, WHICH EVERY STATIC ROUTINE NEEDS --------------------
 *
 * Which earlier node, if any, a register is carrying the value of. It is the
 * whole of the static link model, and it is here rather than in one routine
 * because the second routine - imported calls instead of syscalls - needs
 * exactly the same answer about exactly the same registers. Two copies would
 * be two things to keep right against one corpus.
 */
#define KGENOME_DIAG_ORG_NONE  0xffffu
#define KGENOME_DIAG_ORG_STACK 0xfffeu
#define KGENOME_DIAG_ORG_STK   32u
/* The other producers a register may hold besides `node`: a node's four inputs less this one. */
#define KGENOME_DIAG_ORG_ALT   3u

struct kgenome_diag_org {
	uint16_t node;          /* index, KGENOME_DIAG_ORG_NONE, or KGENOME_DIAG_ORG_STACK */
	/*
	 * ---- WHICH OF THE PATHS THAT MEET HERE GAVE IT THIS VALUE ------
	 *
	 * The walk is one line of code in address order, and a branch makes two paths that meet again
	 * (an `if` that allocates in both arms, a skip over the one instruction that sets a register).
	 * Paths that hold different producers leave the register with ALL of them, and none is certain:
	 * `node` is the one on the path the walk is on, `alt_p1[]` the nodes of the others plus one (zero:
	 * none, so a struct that was only zeroed means "no other producer"), and `may` says the link made
	 * from this register is not on every path - it is MAY, however many producers it has. A node holds
	 * four inputs (kgenome_diag_note_in_how), so a register keeps four producers and a fifth is the
	 * one thing that is dropped - and said (KGENOME_TRUNCATED), as a fifth link is.
	 * `may` is also what a call whose callee was not read does to the registers it may have
	 * overwritten: the producer reaches the consumer if the callee left the register alone, and the
	 * walk cannot say so. kgenome_diag_org_link is the one place that turns this into links.
	 */
	uint16_t alt_p1[KGENOME_DIAG_ORG_ALT];
	uint8_t  may;
	/*
	 * ---- OR THE REGISTER NAMES A SYMBOL ----------------------------
	 *
	 * A THIRD KIND OF PROVENANCE, beside "a node made this" and "this
	 * came off the stack": the value is the address of a symbol the
	 * relocation table named, at `symadd` bytes into it.
	 *
	 * IT IS THE ONLY WAY TO READ A RELOCATABLE OBJECT'S OPERANDS. A .ko
	 * is unlinked, so `mov rdi, &__this_module->list` assembles as
	 * `48 c7 c7 00 00 00 00` - the operand is a HOLE, and the symbol and
	 * the offset live in the relocation beside it. Without this the walk
	 * sees a register loaded with zero.
	 *
	 * `symoff` is the file offset of the symbol's NAME, zero for none -
	 * the same carrier a string capture uses, and for the same reason:
	 * the bytes are already in the buffer.
	 */
	uint32_t symoff;
	int32_t  symadd;
};

struct kgenome_diag_orgs {
	struct kgenome_diag_org reg[16];
	/*
	 * THE PUSHED VALUES' ORIGINS, as a ring of the newest KGENOME_DIAG_ORG_STK pushes: slot i of the
	 * stack is stk[i % KGENOME_DIAG_ORG_STK]. A pop takes the TOP, so what a deep stack loses is
	 * the oldest slots, the ones that are popped last - the table used to drop the NEWEST pushes
	 * once it was full, which are the ones popped first. Slots below `n_lost` have been
	 * overwritten; popping one answers "no origin", and overwriting a slot that held one sets
	 * `stk_cut` for the caller to report.
	 */
	uint16_t   stk[KGENOME_DIAG_ORG_STK];
	uint16_t   stk_alt_p1[KGENOME_DIAG_ORG_STK][KGENOME_DIAG_ORG_ALT];  /* the same slot's other producers (see struct kgenome_diag_org) */
	uint8_t    stk_may[KGENOME_DIAG_ORG_STK];
	uint32_t   n_stk, n_lost;
	uint8_t    stk_cut;
	uint64_t   carry_to;
	uint8_t    carry_armed, carry_live, ax_stale;
	/*
	 * WHICH REGISTER IS THE STACK POINTER, when it is not x86's, or 0.
	 *
	 * Zero means "the default", KGENOME_CELL_REG_SP, so a walk that was only ever
	 * zero-initialised by an x86 routine keeps meaning what it meant. Register
	 * 4 is rsp on x86 and r4 - an ordinary callee-saved register - on ARM:
	 * reading it as the stack made every `mov r0, r4` a stack address, and
	 * the descriptors those calls take came back linked to the stack.
	 */
	uint8_t    sp;
	/*
	 * THE FRAME POINTER'S DEPTH, for the ring: the depth (n_stk) the ring had when `mov ebp,esp` made the frame, so
	 * that `leave`, `mov esp,ebp` and `lea esp,[ebp-N]` can put the ring back where the real stack pointer went.
	 * `bp_known` is 0 until a frame is made and again as soon as anything else writes the register. x86 only
	 * (`sp` is 0): ARM's push and pop take lists, which the ring counts as one slot, and says nothing of them.
	 */
	uint32_t   bp_depth;
	uint8_t    bp_known;
	/*
	 * ROOM THE STACK POINTER MADE THAT THE RING HAS NO SLOTS FOR, in slots: `sub esp,0x200` is 128 words and the ring
	 * holds 32, so recording it would push every origin the walk is carrying out of the window (MEASURED: 5 corpus
	 * files OK -> TRUNCATED, to lose what the program still has, below the frame). It is counted here instead and
	 * given back first by the `add esp,N`, `leave` or `lea` that releases it. A pop that reaches into the room is
	 * not told apart from one that takes a push made after it: not followed, the old behaviour.
	 */
	uint32_t   sp_gap;
};

void     kgenome_diag_org_clear(struct kgenome_diag_orgs *w, uint8_t r);
uint16_t kgenome_diag_org_of(const struct kgenome_diag_orgs *w, uint8_t r);
void     kgenome_diag_org_set(struct kgenome_diag_orgs *w, uint8_t r, uint16_t node);
/* The register holds the address of a named symbol - see struct kgenome_diag_org. */
void     kgenome_diag_org_set_sym(struct kgenome_diag_orgs *w, uint8_t r, uint32_t symoff,
			      int32_t symadd);
uint32_t kgenome_diag_org_sym(const struct kgenome_diag_orgs *w, uint8_t r, int32_t *add);
void     kgenome_diag_org_step(struct kgenome_diag_orgs *w, const struct kgenome_cell_insn *in);

/*
 * ---- WHAT THE LINEAR WALK DOES AT A CONTROL TRANSFER ------------------------------------------
 *
 * The sweep reads code in address order and takes no branch, so what it carries from one instruction
 * to the next is right only inside one straight line. These are the steps that keep it honest where
 * the line is not straight; the sweep (diag_sweep.c) is the caller and decides when.
 */
/* Is anything from an earlier node held in a register or on the stack ring (the carry flags are not counted). */
int  kgenome_diag_org_any(const struct kgenome_diag_orgs *w);
/* The register's origin and how it was reached, as links on `h`: the producer PROVEN (or MAY when `may`),
 * the other producers of a join MAY. Nothing for a register that holds no producer. */
void kgenome_diag_org_link(struct kgenome_diag_scan *s, struct kgenome_diag_hit *h,
			   const struct kgenome_diag_orgs *w, uint8_t r, uint8_t role, uint8_t kind);
/* What the registers in `mask` hold is no longer certain: every origin there becomes MAY. */
void kgenome_diag_org_demote(struct kgenome_diag_orgs *w, uint16_t mask);
/* What the registers in `mask` held is gone (overwritten, or the code that follows is another function). */
void kgenome_diag_org_kill(struct kgenome_diag_orgs *w, uint16_t mask);
/* The stack ring forgets everything (a different function's frame). 1 when an origin was lost with it. */
int  kgenome_diag_org_kill_stack(struct kgenome_diag_orgs *w);
/*
 * ---- WHAT A CALL DOES TO THE ORIGIN MAP: ONE ANSWER FOR EVERY ROUTE -----------------------------------
 *
 * The sweep (diag_sweep.c) and the symbol route (diag_sym.c) both walk straight lines of code in which a callee
 * may have overwritten a register, and both used to say so differently - the symbol route not at all. The decoder
 * gives CALL no written register, so a step over it clears nothing; this is the one place the call is answered.
 * A direct callee that is straight line to its `ret` is READ: a register it writes loses its origin, one it does
 * not write keeps it, one it pushes and pops is not written. A callee with a branch or a call in it, one outside
 * the region, an indirect call, a call whose target the caller says is not known (`target_unknown`: a relocation
 * hole): the registers the ABI lets a callee overwrite keep their origin as MAY. `call next` and a callee that
 * begins by popping its own return address are not calls (they fetch the program counter) and push the slot that
 * pop takes back.
 */
#define KGENOME_DIAG_CALLEE_INSN 64u
/*
 * WHAT ONE BLOCK OF THE WALK WRITES (E15 step 2c; owner: "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần. Lưu vào engine rồi tái sử dụng"), made as the walk
 * places each instruction in address order (kgenome_diag_walk_bw_insn, from kgenome_diag_wrapper_trace_store) when KGENOME_DIAG_WALK_T_CWR was wanted, for
 * the walk's MAKING only (E22: kgenome_diag_walk_fnw_make turns it into one record per called function and gives it back): the registers its instructions write (`wr`), push before writing (`push`) and pop (`pop`), the bytes a `ret N` pops (`retn`), and
 * KGENOME_DIAG_BW_*: its first instruction pops (a callee that fetches its return address), it ends in a return, it holds a branch or a call (a callee's
 * other paths are not a straight line). A callee is answered by composing its entry block and the blocks that follow it in address order (callee_read,
 * diag_origin.c); it is never decoded again (callee_scan, which decoded it, is gone).
 */
struct kgenome_diag_walk_bw {
	uint16_t wr, push, pop, retn;
	uint8_t  fl;
};
#define KGENOME_DIAG_BW_MADE      1u    /* the block's first instruction was placed */
#define KGENOME_DIAG_BW_FIRST_POP 2u
#define KGENOME_DIAG_BW_RET       4u
#define KGENOME_DIAG_BW_CTL       8u
/* WHAT A CALLED FUNCTION WRITES (E22): one record per call target of the walk (wk->tgt order), made once when the walk is made from the blocks' builders above
 * (which go then), kept with the walk: the callee's answer to a call (callee_read, diag_origin.c). */
struct kgenome_diag_walk_fnw {
	uint16_t writes, pop;
	uint8_t  kind;          /* KGENOME_DIAG_FNW_* */
	uint8_t  pad_;
};
enum { KGENOME_DIAG_FNW_UNKNOWN = 0, KGENOME_DIAG_FNW_KNOWN, KGENOME_DIAG_FNW_GETPC };
void kgenome_diag_walk_fnw_make(struct kgenome_diag_walk *wk);
/* the block `b` of the walk is a called function that begins by popping its return address (0 when the walk holds no answer for it) */
int kgenome_diag_walk_getpc(const struct kgenome_diag_walk *wk, uint32_t b);
int kgenome_diag_walk_pops_at(void *priv, uint64_t off);
struct kgenome_diag_callees {
	const struct kgenome_diag_walk *wk;     /* the object's walk: its blocks and what each writes (NULL: every callee unknown) */
	uint16_t caller_saved;  /* the registers the ABI lets a callee overwrite */
	uint8_t  unit;          /* the stack word in bytes where a callee may pop its own arguments (i386 stdcall: 4), else 0 */
};
void kgenome_diag_callees_init(struct kgenome_diag_callees *c, const struct kgenome_diag_walk *wk, unsigned arch);
void kgenome_diag_org_call(struct kgenome_diag_orgs *w, struct kgenome_diag_callees *c,
			   const struct kgenome_cell_insn *in, int target_unknown);
/* Another path arrives with `from`: `to` becomes what both paths hold (ONE rule, F2 E23: every path is the program's). A register with different producers
 * keeps all (`to`'s first) and is MAY; one that only one path holds is kept and MAY. `from` NULL is the path that holds nothing at all. 1 when a third
 * distinct producer had to be dropped (the caller reports it). */
int  kgenome_diag_org_merge(struct kgenome_diag_orgs *to, const struct kgenome_diag_orgs *from);

/*
 * Which input of a call each argument is - ONE statement of it, in kofdiag.c,
 * because the question is the same whichever routine is asking. The roles of
 * one capability are distinct, and tests/lib/genome/diag_roles.c fails the build
 * if they stop being: kgenome_diag_note_in's refusal of a repeated (parent, role)
 * is only correct while they are.
 */
uint8_t kgenome_diag_role_of_arg(uint16_t cap, unsigned i);
extern const uint8_t kgenome_diag_sysv_arg[6];

/* The routines. One per KOF_DIAG_RUN_* bit, each in its own file. */
/* The scan object as kgenome_diag_scan_with_inputs makes it, and the routes of `mask` it runs in `pass` (diag_scan.c); the routes the walk runs while it is
 * made (an architecture's mask), and the adoption of what they made (diag_scan_prod.c, E22 S4). */
struct kgenome_diag_scan *kgenome_diag_scan_new(const uint8_t *base, uint64_t size, uint64_t code_bytes,
					const struct kgenome_budget *b, enum kgenome_status *refused);
void kgenome_diag_scan_run_routes(struct kgenome_diag_scan *s, const struct kgenome_obj *obj, const uint8_t *base, uint64_t size, unsigned mask, unsigned pass);
unsigned kgenome_diag_walk_route_mask(const struct kgenome_obj *obj, unsigned run);
struct kgenome_diag_scan *kgenome_diag_walk_prod_take(struct kgenome_diag_walk *wk, const uint8_t *base, uint64_t size, unsigned run,
					      const struct kgenome_budget *b);
void kgenome_diag_run_syscall(struct kgenome_diag_scan *s,
			  const struct kgenome_obj *obj,
			  const uint8_t *base, uint64_t size);
void kgenome_diag_run_symbol(struct kgenome_diag_scan *s,
			 const struct kgenome_obj *obj,
			 const uint8_t *base, uint64_t size);
/* The object's relocation table of one kind (KOF_ELF_RELOC_*): for CODE the
 * borrowed one, else built on first use; DATA is built on first use. */
const struct kgenome_func_set *kgenome_diag_funcs(struct kgenome_diag_scan *s,
					  const struct kgenome_obj *obj);
const struct kgenome_elf_relocs *kgenome_diag_relocs(struct kgenome_diag_scan *s,
					     const struct kgenome_obj *obj,
					     unsigned kind);

/*
 * THE CALL SITES OF A RELOCATABLE OBJECT, derived ONCE per scan from its CODE
 * relocations (kgenome_elf_relcalls) and read by every route that wants them: the
 * symbol route (a node per call of a named capability) and the emulate route's gap
 * walk (what to step over). `at` is the file offset of the FIRST BYTE of the branch
 * instruction the relocation sits in (the one site convention, kgenome_diag_hit.at),
 * `len` its length and `op` its KGENOME_CELL_* class (CALL, JMP: a tail call, JCC),
 * decided here once by decoding the bytes that end where the decoder reads the hole
 * as pointing (`end`, kgenome_elf_reloc_call_at: the resume address of a call). A
 * relocation no branch instruction ends at keeps `at` = `end` and `op` 0 (said by
 * `op`, not guessed). LGC-1 (lgfix1, 2026-11-26): `at` WAS `end`, so every reader of a
 * site met the next instruction - a tail call's node sat on the next function. `target` non-zero for a call into code this object defines, `cap` the
 * capability the callee's NAME stands for (KGENOME_NUCLEO_NONE for an internal
 * call or an unknown name) and `name` its id (kgenome_nucleo_name_id) when `cap`
 * is known. NULL with *n = 0 when there are none or memory was refused (noted on
 * the scan, which is also halted). Owned by the scan.
 */
struct kgenome_diag_rcall {
	uint64_t at, target;
	uint16_t cap;
	uint16_t name;
	uint64_t end;           /* where the decoder reads the unlinked branch as going: the instruction's end on x86 */
	uint8_t  len, op;       /* the branch instruction: its length, its KGENOME_CELL_* class (0: none found) */
};
const struct kgenome_diag_rcall *kgenome_diag_relcalls(struct kgenome_diag_scan *s,
						   const struct kgenome_obj *obj,
						   uint32_t *n);

/* The symbol route's PE half: calls through the import address table. */
/* Syscall wrappers of a static libc: nodes at their callers, linked - see
 * diag_wrapper_walk.c. */
int kgenome_diag_kernel_entry(const struct kgenome_obj *obj, unsigned op,
			  int vec80, const uint8_t *p);
struct kgenome_diag_walk *kgenome_diag_scan_walk(struct kgenome_diag_scan *s);
/* A scan takes the walk (its ledger is charged for the trace), or lets go of it
 * (NULL) - see diag_wrapper_walk.c. */
void kgenome_diag_walk_bind(struct kgenome_diag_walk *wk, struct kgenome_ledger *lg);
const uint64_t *kgenome_diag_walk_entries(const struct kgenome_diag_walk *wk, uint32_t *n);
/* One `jmp [slot]` of a PE through a fixed slot (the decode's own operand, kgenome_cell_slot_of) the walk reached: an import stub when the slot is an import. `iat` says the
 * slot is an entry of the IAT the image declares (or it declares none); the lineage asks the slot of any jump a function of the table opens with, and the import table decides
 * which slot is an import. */
struct kgenome_diag_stub { uint64_t at, len, slot; uint8_t iat; };
/* The import stubs of a PE the one decode met: `*n` stubs, sorted by offset. */
const struct kgenome_diag_stub *kgenome_diag_walk_thunks(const struct kgenome_diag_walk *wk, uint32_t *n);
/* THE TABLES THE WALK'S DECODE MADE (E2, diag_walk_obs.c; registered with kgenome_diag_walk_want): in address order, one entry per offset. `*st`: OK;
 * OVER_BUDGET (the walk was cut: what it read); NOMEM (an entry refused: the table stops there); UNSUPPORTED (no rules to walk the architecture: empty);
 * BAD_INPUT (not registered before the walk was made, or no walk: NULL). */
struct kgenome_codemap_ref;
const struct kgenome_codemap_ref *kgenome_diag_walk_cmrefs(const struct kgenome_diag_walk *wk, uint32_t *n, enum kgenome_status *st);
const struct kgenome_cell_xfer *kgenome_diag_walk_xfers(const struct kgenome_diag_walk *wk, uint32_t *n, enum kgenome_status *st);
/* The walk's decode reports one instruction (diag_wrapper_reach.c on_insn); the tables put in address order when the descent is done, and given back. */
void kgenome_diag_walk_report(struct kgenome_diag_walk *wk, const struct kgenome_obj *obj, const struct kgenome_cell_insn *in, int path_start);
void kgenome_diag_walk_report_done(struct kgenome_diag_walk *wk);
void kgenome_diag_walk_report_free(struct kgenome_diag_walk *wk);
/* The codemap's reference of one instruction, before relocations (codemap.c, the one rule both its sources use): 0 when the instruction is none.
 * `identity`: the object has no load address (a target address is a file offset). */
int kgenome_codemap_ref_of(const struct kgenome_obj *obj, uint64_t size, int identity, const struct kgenome_cell_insn *in, struct kgenome_codemap_ref *r);
/* The slot the stub at offset `at` goes through, or KGENOME_BROKEN when no stub starts there. */
uint64_t kgenome_diag_walk_thunk_slot(const struct kgenome_diag_walk *wk, uint64_t at);
void kgenome_diag_wrap_settle(struct kgenome_diag_scan *s);   /* the socketcall site list: once each, plus a sorted copy */
void kgenome_diag_wrapper_param_settle(struct kgenome_diag_scan *s);   /* after the routes: no capability node at a kernel entry whose number its callers give (s->param_site) */
void kgenome_diag_run_wrappers(struct kgenome_diag_scan *s, const struct kgenome_obj *obj,
			   const uint8_t *base, uint64_t size);
void kgenome_diag_run_apihash(struct kgenome_diag_scan *s,
			  const struct kgenome_obj *obj,
			  const uint8_t *base, uint64_t size);
const struct kgenome_pe_imptab *kgenome_diag_imports(struct kgenome_diag_scan *s,
					     const struct kgenome_obj *obj);
/* The symbol route's ELF half for a LINKED object: calls through the PLT or the GOT, by name - see
 * diag_elfimp.c. (A relocatable object's half is diag_sym.c itself.) */
void kgenome_diag_run_elf_symbol(struct kgenome_diag_scan *s,
			     const struct kgenome_obj *obj,
			     const uint8_t *base, uint64_t size);
void kgenome_diag_run_pe_symbol(struct kgenome_diag_scan *s,
			    const struct kgenome_obj *obj,
			    const uint8_t *base, uint64_t size);
void kgenome_diag_run_text(struct kgenome_diag_scan *s, const struct kgenome_diag_text_req *rq);
/* The lineage stages, over the nodes the other routes made: diag_lineage.c. */
void kgenome_diag_run_lineage(struct kgenome_diag_scan *s,
			  const struct kgenome_obj *obj,
			  const uint8_t *base, uint64_t size);
void kgenome_diag_run_emulate(struct kgenome_diag_scan *s,
			  const struct kgenome_obj *obj,
			  const uint8_t *base, uint64_t size);

/*
 * HOW MANY NODES ONE OBJECT MAY HOLD - kgenome_budget.max_nodes, and not a
 * constant: max(4096, code_bytes / 8), at most 65534 (the 16-bit node index; see
 * KGENOME_MAX_INDEX).
 *
 * THE FIXED 4096 WAS A BOUND ON EVIDENCE. A measured case: the nodes of a stager
 * that come after the 4096th are dropped, so the diagnose is not matched on a big
 * binary that carries one. It is now scaled with the input - the bound rule 4
 * allows - and what remains is a bound on cost: reaching it stops the walk, keeps
 * every node found and sets KGENOME_TRUNCATED (KGENOME_OVER_BUDGET when the
 * ledger refused the memory), so a caller asking "is this capability absent" gets
 * "cannot say" rather than "no". Measured: the largest object in the sample set
 * produced 701 nodes, of which 447 were indirect calls that resolve to nothing;
 * a real shellcode region produces seven.
 */

/*
 * THE ONE ITERATION over an object's code extents, ELF segments and PE sections
 * alike (see diag_code.c): the count of candidates and the Nth one's bytes, 0
 * for a candidate that is not code. Every walk that goes over the code of an
 * object goes through these.
 */
uint32_t kgenome_diag_extent_count(const struct kgenome_obj *obj);
uint64_t kgenome_diag_extent(const struct kgenome_obj *obj, uint32_t i, uint64_t size,
			 uint64_t *at);

/* (kgenome_diag_walk_blocks: public since E26, diag_walk_sig.h) */
/* THE SCAN'S BUDGET from the caller's `b` (NULL: the default over `size` and `code_bytes`): its non-zero limits over the default, the indexes capped at
 * KGENOME_MAX_INDEX. One rule for a scan made (kgenome_diag_scan_new) and a product taken (kgenome_diag_walk_prod_take). */
struct kgenome_budget;
void kgenome_diag_budget_of(const struct kgenome_budget *b, uint64_t size, uint64_t code_bytes, struct kgenome_budget *out);


#endif /* KGENOME_DIAG_PRIVATE_H */
