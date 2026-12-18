#ifndef KGENOME_DIAG_WALK_EP_H
#define KGENOME_DIAG_WALK_EP_H
/*
 * diag_walk_ep.h - the walk's entry phase (diag_walk_ep.c) and its evidence (diag_walk_pack.c). Included by diag_scan.h, whose walk it is a part of; a header
 * of its own because it is one job (diag_scan.h is at its size ceiling, CLAUDE.md 12).
 */
#include <stdint.h>
#include "../kgenome_status.h"   /* enum kgenome_status */

struct kgenome_diag_walk;
struct kgenome_obj;
/*
 * THE ENTRY PHASE OF THE WALK (2026-12-17; owner: "walk from the EP, compute the CFG and detect only what is needed until the needed places are covered";
 * the disassembly is reused afterwards, no second decode). diag_walk_ep.c, its evidence reader diag_walk_pack.c.
 *
 * One descent (kgenome_cfg_obj_open: the walk's own, opened here and finished by the walk) from the entry point only - and, for a PE, its TLS callbacks (kgenome_fntab_pe_tls: the loader runs
 * them first; 68 of 190 Bazaar PEs start there) - over the code spans the walk reads (the same extents), direct flow only: a code pointer an instruction makes
 * is not entered (in a dynamic ELF `lea rdi, main` would make the closure the whole program). It ENDS when the closure has no pending target, when the
 * evidence is decisive (a class that needs no graph fired: the descent stops before its next instruction, cfg.h `stop`), or at its bound. Every instruction it
 * decodes is handed to the evidence reader as it is read (cell_state per path, as the descent follows it) and KEPT on the walk (`wk`), sorted by offset with
 * the order it read them in, and the descent itself is kept OPEN (no block laid out): the walk made later (kgenome_diag_walk_ensure) continues it, hands those
 * instructions to its readers once and decodes none of them again (kgenome_diag_walk_ep_adopted, below).
 *
 * THE BOUND (a DoS bound, it scales with the input): KGENOME_DIAG_WALK_EP_INSN_MIN instructions plus one per KGENOME_DIAG_WALK_EP_INSN_PER bytes of code,
 * at most KGENOME_DIAG_WALK_EP_INSN_MAX (kgenome_diag_walk_ep_bound). A descent the bound (or the walk's ledger) cut is OVER_BUDGET with what it read,
 * and a class it did not reach is then not a "no": the gate says so (emu_unpack_gate.c).
 *
 * THE EVIDENCE CLASSES (the owner's experiment, /mnt/games/normtest/sdis/sd_probe.c func/fd_step/routine, REPORT_ep_static.md sections 10-12), x86 and
 * x86-64 only (every other architecture: status UNSUPPORTED, every class in `unknown`):
 *   E3  a store whose address is known (a constant, rip-relative, or a register the constant map holds) into a region (section; segment when there is
 *       no section table) other than the one the storing instruction is in;
 *   E4  a store whose address is known into an executable region (its own included: self-modifying code);
 *   E5  an fd link get -> write (data read from region A flows into a store to region B), and
 *   E6  the same link where the written region is W or X: NOT EXPRESSIBLE here - kgenome_cell_state does not keep a value read from memory (it makes the
 *       register unknown, by design: cell_state.c), so both are always in `unknown`; the next step is that value kind in cell_state, not a second tracker;
 *   E7  a loop (a branch to an address at or below its own block, as the probe) whose body holds a transform of memory (xor rol ror not neg add sub with a
 *       memory destination), or a register xor/rol/ror together with a mov or string store;
 *   E8  a call or jmp through an import slot naming alloc, protect or resolve (VirtualAlloc, VirtualProtect, HeapCreate, NtAllocate/ProtectVirtualMemory,
 *       GetProcAddress, LoadLibrary*, GetModuleHandle*; PE, from `imports`), or (ELF) a system call whose number the constant map holds is mprotect or
 *       mmap (x86-64 10, 9; i386 125, 90, 192).
 * `at[k]` is the file offset of the first instruction that fired class k (KGENOME_BROKEN: none), `n[k]` how many did.
 */
#define KGENOME_DIAG_WALK_EP_INSN_MIN 4096u
#define KGENOME_DIAG_WALK_EP_INSN_PER 16u
#define KGENOME_DIAG_WALK_EP_INSN_MAX 65536u
uint64_t kgenome_diag_walk_ep_bound(uint64_t code_bytes);

#define KGENOME_DIAG_EV_E3 (1u << 3)
#define KGENOME_DIAG_EV_E4 (1u << 4)
#define KGENOME_DIAG_EV_E5 (1u << 5)
#define KGENOME_DIAG_EV_E6 (1u << 6)
#define KGENOME_DIAG_EV_E7 (1u << 7)
#define KGENOME_DIAG_EV_E8 (1u << 8)
#define KGENOME_DIAG_EV_ALL (KGENOME_DIAG_EV_E3 | KGENOME_DIAG_EV_E4 | KGENOME_DIAG_EV_E5 | KGENOME_DIAG_EV_E6 | KGENOME_DIAG_EV_E7 | KGENOME_DIAG_EV_E8)
#define KGENOME_DIAG_EV_N 9u
struct kgenome_diag_walk_ep_ev {
	uint32_t fired;                         /* KGENOME_DIAG_EV_* that fired */
	uint32_t unknown;                       /* KGENOME_DIAG_EV_* this reader could not answer on this object (never a silent no) */
	uint32_t n[KGENOME_DIAG_EV_N];
	uint64_t at[KGENOME_DIAG_EV_N];
};
/* "E3,E7" for a class set, into dst (at most dstn - 1 bytes); "-" for none. */
const char *kgenome_diag_ev_names(uint32_t classes, char *dst, uint32_t dstn);

/*
 * THE HYBRID RESOLUTION (2026-12-17, step 2b; owner: "áp dụng hybrid để resolve relationship nếu gặp instruction không giải quyết được", "nếu phát hiện là
 * packer thì chấp nhận chạy lại emulator vì lượng chạy hybrid có thể rất nhỏ"). When the descent ended with NO class fired (one that fired opens the gate already, so a slice
 * could change no decision) and its closure holds a transfer it could not follow, the emulator runs the object from its start for a SLICE and reads where the transfer goes; a target in the code is a new
 * seed the descent reads on from (diag_walk_ep.c: one descent, kgenome_cfg_obj_more; nothing is read twice). What counts as a transfer it could not follow (a SITE):
 *   - an indirect jmp or call through a register, or through memory with a base or an index register (a table, a vtable, `jmp [esp+4]`), and
 *   - a `ret` right after a `push` (push X; ret is a jmp X);
 * and NOT a transfer through a FIXED slot (`[rip+d]`, `[abs]`: kgenome_cell_slot_of), which is what a loader fills - an import, a GOT entry - and whose
 * target the run finds outside the file (limit: a packer that stores a computed address into a fixed slot and jumps through it is not resolved; next: read
 * the slot's value at the site from the run, the same stop). A transfer whose target the MAP already holds (`mov eax, imm; jmp eax`, `push imm;
 * ret`, and since ep2a a word read from the file, `mov rax, [slot]; jmp rax`) is entered by the descent itself, no emulator (counted in n_map): the
 * site rule asks the evidence reader's own map (kgenome_cell_state with its opt-in `mem`), so "known to the map" is one answer (limit: a slot the
 * program rewrites before the jump is followed to the word the FILE holds, not the run's; next: a store the reader saw into that slot makes it a site).
 * THE SLICE is the caller's DoS bound (`hybrid->max_insn`; the engine charges what ran to the tree's allowance and refuses it when the allowance cannot
 * pay, objctx_emu.c emu_gate); KGENOME_DIAG_WALK_EP_HY_INSN is the slice the engine asks for (65536 instructions: about 1 ms at the interpreter's 70 M/s).
 * The machine is the unpack run's own build (kgenome_emu_unp_build for an ELF, kgenome_emu_unp_build_pe for a PE), driven with kgenome_emu_break_at at
 * every site and kgenome_emu_step over the one it stopped at; it is freed when the phase ends (the unpack run, when the gate opens, builds its own: the
 * owner accepts running it again). KGENOME_DIAG_WALK_EP_HY_SITES sites at most (the machine's address table), KGENOME_DIAG_WALK_EP_HY_ROUNDS steps
 * after the first at most (each reads on from its new place in the one descent, kgenome_cfg_obj_more: a bound of work); each bound that fired is said in `cut`.
 */
#define KGENOME_DIAG_WALK_EP_HY_INSN   65536u
#define KGENOME_DIAG_WALK_EP_HY_SITES  64u    /* = KGENOME_EMU_BREAK_MAX (asserted in diag_walk_ep.c) */
#define KGENOME_DIAG_WALK_EP_HY_ROUNDS 16u
/* kgenome_diag_walk_ep_hy.status */
#define KGENOME_DIAG_WALK_EP_HY_NONE     0u     /* nothing to resolve (no site), a class fired already, or the caller asked for no hybrid (`hybrid` NULL:
						 * n_site says what was left) */
#define KGENOME_DIAG_WALK_EP_HY_RAN      1u
#define KGENOME_DIAG_WALK_EP_HY_REFUSED  2u     /* sites, and the caller's slice is 0 (the allowance could not pay: the caller says so) */
#define KGENOME_DIAG_WALK_EP_HY_NOMACH   3u     /* sites, and no machine could be built (the PE import table not of these bytes, an image the loader refuses) */
#define KGENOME_DIAG_WALK_EP_HY_NOMAP    4u     /* sites, and the entry has no address (no mapping to read a run address back into the file) */
#define KGENOME_DIAG_WALK_EP_HY_NOCACHE  5u     /* the phase does not hold every instruction it read: the walk was made already (no site is looked for), or the
						 * ledger refused the cache's room (sites found): a second descent would decode again, so none is made */
/* kgenome_diag_walk_ep_hy.cut: the bounds that ended the resolution with sites left */
#define KGENOME_DIAG_WALK_EP_HY_CUT_SLICE  1u   /* the slice ran out with a site not reached */
#define KGENOME_DIAG_WALK_EP_HY_CUT_ROUNDS 2u   /* a target came after the last descent the bound allows: not entered */
#define KGENOME_DIAG_WALK_EP_HY_CUT_SITES  4u   /* a site past KGENOME_DIAG_WALK_EP_HY_SITES: not watched */
struct kgenome_diag_walk_ep_hy {
	uint32_t status;                        /* KGENOME_DIAG_WALK_EP_HY_* */
	uint32_t cut;                           /* KGENOME_DIAG_WALK_EP_HY_CUT_* */
	uint32_t n_site;                        /* sites found (each once) */
	uint32_t n_hit;                         /* of them, reached by the run */
	uint32_t n_resolved;                    /* targets in the code that were new: seeds of a descent made again */
	uint32_t n_known;                       /* targets in the code the descent had read already */
	uint32_t n_outside;                     /* targets outside the file's code (an import, memory the run made) */
	uint32_t n_round;                       /* descents made after the first */
	uint32_t n_map;                         /* transfers the constant map resolved (entered without the emulator) */
	uint32_t stop;                          /* how the last run of the slice ended (enum kgenome_emu_stop; status RAN only) */
	uint64_t insn;                          /* instructions the emulator executed (what the caller charges) */
};

struct kgenome_pe_imptab;
struct kgenome_budget;
struct kgenome_diag_walk_ep_req {
	struct kgenome_diag_walk *wk;           /* the object's walk holder: what the phase decodes is kept on it for the walk made later */
	const struct kgenome_obj *obj;
	const uint8_t *base;
	uint64_t size;
	const struct kgenome_pe_imptab *imports;        /* PE: the import table built from these bytes (E8 reads the slots); NULL: E8 by import is `unknown` */
	uint64_t max_insn;                      /* 0: kgenome_diag_walk_ep_bound of the code spans */
	/* (2026-12-17, step 2b) the hybrid resolution's machine: `max_insn` the slice (0: refused), `max_bytes` its guest memory, `account` / `insn_spent`
	 * the caller's (kgenome_budget.h). NULL: no hybrid. */
	const struct kgenome_budget *hybrid;
};
struct kgenome_diag_walk_ep_res {
	enum kgenome_status status;             /* OK: the closure ended (or stopped on decisive evidence); OVER_BUDGET: cut by the bound or the ledger; UNSUPPORTED:
						 * no evidence reader for the architecture (nothing read); BAD_INPUT: not walkable, or no seed (no entry in the code) */
	uint64_t n_insn;                        /* instructions read by the last descent (each decoded once, by the phase) */
	uint64_t max_insn;                      /* the bound it ran under */
	uint32_t n_seed, n_tls;                 /* seeds given: the entry and the TLS callbacks (n_tls of them) */
	uint32_t stopped;                       /* 1: ended on decisive evidence before the closure was read */
	uint32_t kept;                          /* instructions kept for the walk (fewer than n_insn: the ledger refused the cache's room, said) */
	struct kgenome_diag_walk_ep_ev ev;
	/* (2026-12-17, step 2b) */
	uint64_t n_decoded;                     /* instructions decoded by every descent of the phase together: a place is decoded once, so this is `kept` when the
						 * cache took everything (the hybrid's second descents read the cache) */
	struct kgenome_diag_walk_ep_hy hy;
};
int kgenome_diag_walk_ep(const struct kgenome_diag_walk_ep_req *rq, struct kgenome_diag_walk_ep_res *res);
/* THE WORK-ONCE COUNT of the last making: of the instructions the walk's descent read, how many the entry phase's cache answered (they were not decoded
 * again); 0 when no entry phase ran before it. */
uint64_t kgenome_diag_walk_ep_served(const struct kgenome_diag_walk *wk);
/* THE GRAPH IS BUILT ONCE (2026-12-18, EPWALK-GRAPH-REBUILD): the phase's descent is kept open (no block laid out) and the walk made after it CONTINUES it - its
 * paused paths, its pending places, then the walk's own seeds - and lays the blocks out once (cfg.h, ONE DESCENT IN TWO STEPS). The last making: KGENOME_CFG_OBJ_R_OK
 * when it continued the phase's descent, else why it built its graph from the start (KGENOME_CFG_OBJ_R_*, cfg.h: R_NONE no phase descent was kept - none ran, the
 * gate decided packer and gave it back, the walk was made already, the cache was refused; R_LIBRARY a static object's library rule; R_WANT a relocatable object's
 * holes); `*n_insn` the instructions it took from the phase without reading them again. */
uint32_t kgenome_diag_walk_ep_adopted(const struct kgenome_diag_walk *wk, uint64_t *n_insn);
/* The phase's open descent given back, its instructions kept (the gate's packer decision: the walk of a packed object is not made, emu_unpack_gate.c). */
void kgenome_diag_walk_ep_drop_graph(struct kgenome_diag_walk *wk);

#endif /* KGENOME_DIAG_WALK_EP_H */
