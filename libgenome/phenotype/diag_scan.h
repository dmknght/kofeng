/*
 * libgenome/phenotype/diag_scan.h - the nodes an object holds: what the
 * genotyping of code finds, before anything is matched against it.
 *
 * This is the analysis half of what used to be one header. The nodes, their
 * inputs and the scan that fills them are facts about the object and carry no
 * verdict; the matcher that walks a diagnose over them is
 * detectors/linkage/kofdiag.h, which includes this one. The FORMAT a diagnose
 * is stored in is module ABI and lives in kofmod/kofdiagtree.h.
 */

#ifndef KGENOME_DIAG_SCAN_H
#define KGENOME_DIAG_SCAN_H

#include <genotype/image/funcs.h>
#include <stdint.h>
#include "../kgenome_budget.h"   /* struct kgenome_budget, enum kgenome_status */

#include <genotype/image/obj.h>   /* struct kgenome_obj */
#include <kofcore.h>            /* kof_buf */
#include <phenotype/diag_vocab.h>   /* KOF_DIAG_ROLE_*, KOF_DIAG_LINK_* */
#include <celllysis/capability.h>   /* KOF_NUCLEO_*, KOF_FLOWF_* */
#include <celllysis/celllysis.h>    /* kgenome_cell_insn_fn */
#include <textual/textual.h>        /* kgenome_textual_apply_fn */

/*
 * ONE NODE FOUND IN AN OBJECT.
 *
 * `in[]` IS WHY THIS IS NOT THE SAME STRUCT AS kof_diag_node. A node in a
 * DIAGNOSE has one parent, because a diagnose is a tree. A node in an
 * OBJECT may take values from several places at once - a `read` has both a
 * buffer and a descriptor, and each came from somewhere - so what is found
 * is a small set of inputs and the diagnose selects among them.
 */

/*
 * THE STACK IS AN ORIGIN WITH NO NODE.
 *
 * msfvenom's i386 payloads make the stack executable and then jump into
 * it: `mprotect(esp & ~0xfff, len, RWX)` returns 0, not a pointer, so
 * there is no value to follow from the allocation to the jump. What the
 * two share is that both addresses are derived from the stack pointer, and
 * that is enough to link them - MEASURED, it is the only thing that links
 * them, and without it one rule cannot cover both architectures.
 */
#define KGENOME_DIAG_FROM_STACK 0xfffeu

/*
 * WHICH OF TWO RELATIONS A LINK IS.
 *
 * The model had one: the parent returned the value the child's input holds.
 * That is provenance, and it is not the only way two calls are related.
 *
 *   PRODUCED  kzalloc hands back a buffer and copy_from_user is given it;
 *             prepare_creds hands back credentials and commit_creds
 *             installs them. The child holds what the parent MADE.
 *   SHARED    both halves of the kprobe pair are handed the same struct
 *             kprobe. Neither made it - it is a module global - and what
 *             relates them is that it is the SAME OBJECT. The same is true
 *             of the two copies in a hooked getdents: the listing is read
 *             into a buffer and the same buffer is written back out, and
 *             the editing in between is the whole of the hook.
 *
 * WITH ONE KIND FOR BOTH they collide. A buffer produced once and received
 * twice put three nodes in the table, and an argument came back with two
 * parents wearing one role - so the code picked one, which meant recording
 * a RECEIVER as the producer of a buffer something else had produced. That
 * was tidying the output, not describing the program.
 *
 * Kept apart, both are said: copy_to_user holds what kzalloc produced AND
 * holds the same object copy_from_user filled, and neither statement has to
 * be dropped for the other.
 */
enum kgenome_diag_kind {
	KGENOME_DIAG_KIND_PRODUCED = 0,
	KGENOME_DIAG_KIND_SHARED
};

struct kgenome_diag_in {
	uint16_t from;          /* index of the origin node, or the two above */
	uint8_t  role;          /* enum kgenome_diag_role                         */
	uint8_t  how;           /* enum kgenome_diag_link                         */
	uint8_t  kind;          /* enum kgenome_diag_kind                         */
	uint8_t  flags;         /* KGENOME_DIAG_IN_* (was the padding byte: the layout did not move) */
};
/*
 * THIS LINK IS NOT DRAWN: a later consumer of a value that an earlier consumer also used, the earlier one dominating it, is drawn from that earlier
 * consumer (its USE CHAIN link, kind SHARED, the same role), and its direct link from the producer stays a fact (a row) with this bit set. Decided once,
 * after the links are final (diag_scan.c, use_chain_settle); a viewer only reads it.
 */
#define KGENOME_DIAG_IN_UNDRAWN 0x01u
/*
 * THIS LINK COMES ROUND A LOOP: the consumer runs before the producer on every path into the producer (the function's dominators; diag_scan.c,
 * retreat_settle), so the value it holds is the one the producer made on an earlier turn. Decided once by the engine, from the graph and not
 * from the addresses (LGC-9, lgfix1); a viewer draws it as a back edge and every other link forward.
 */
#define KGENOME_DIAG_IN_RETREAT 0x02u

/* Bits in kgenome_diag_hit.bits. */
/*
 * THE NUMBER COULD NOT BE READ, and the node is emitted anyway.
 *
 * A `syscall` whose number is computed, or left in a register by an
 * earlier call, or simply decoded out of data. Dropping it would make a
 * program with unreadable syscalls indistinguishable from one with none -
 * and the first of those is the more interesting object. It is also a
 * discriminator in its own right: measured, 24 of 103 syscall sites in one
 * real sample came back this way.
 */
#define KGENOME_DIAG_H_OPAQUE (1u << 0)
/*
 * THE REGION THIS NODE ESTABLISHED IS THE STACK.
 *
 * mprotect names its region in an argument and returns zero, so a later
 * node cannot be linked to it by following a value. When the argument came
 * off the stack pointer, "the same stack" is what links them - and MEASURED
 * on msfvenom's i386 stagers it is the ONLY thing that does. Without it one
 * diagnose cannot cover both architectures.
 */
#define KGENOME_DIAG_H_REGION_STACK (1u << 1)
/* This call returns zero when it succeeds, so the number for the NEXT
 * syscall may already be in the result register - see kgenome_nucleo_sys_zero_on_success. */
#define KGENOME_DIAG_H_ZERO_OK (1u << 2)
/*
 * AN ARGUMENT THAT DECIDES WHAT THIS CALL MEANS COULD NOT BE READ.
 *
 * mmap's prot is the case that matters: with PROT_EXEC it is a region
 * about to hold code, without it a buffer, and the vocabulary has a
 * different word for each. An unreadable prot is NEITHER of those - but
 * the refinement is written as "upgrade when the bit is set", so an
 * unknown argument silently produces the no-execute answer.
 *
 * MEASURED on msfvenom's x86_nonalpha payload: the engine called its
 * mprotect a plain allocation and the stager shape did not match, because
 * a value the decoder could not follow had been read as a zero. Saying
 * nothing would have been right; saying "no execute permission" was not.
 */
#define KGENOME_DIAG_H_ARG_UNKNOWN (1u << 3)
/*
 * A DIRECT SYSTEM CALL WHOSE NUMBER WAS READ AND WHOSE VOCABULARY DOES NOT
 * APPLY - which today means a `syscall` in a PE.
 *
 * NOT THE SAME AS OPAQUE, and keeping them apart is the whole point. Opaque
 * says the number could not be read; this says it could, and that the
 * engine refuses to name it because the number space is not the one the
 * vocabulary knows. A Windows service number resolved through the Linux
 * table does not fail, it ANSWERS - measured, a Hell's Gate shaped stub
 * with `mov eax,0x3b` came back as proc-start, because 0x3b is execve on
 * Linux x86-64.
 *
 * AND A READ NUMBER IS ITSELF THE SIGNAL on Windows. A program that reaches
 * the kernel without going through ntdll is doing the thing hook-evading
 * loaders do; a `0f 05` sitting in packed data is not. Folded into OPAQUE
 * the two are one answer, and the interesting one is lost in the noise -
 * MEASURED on 300 PE samples, where every site was opaque, so a real
 * direct call would have had nothing to stand out against.
 */
#define KGENOME_DIAG_H_RAW_SYSCALL (1u << 4)

/*
 * BIT 5 WAS KOF_DIAG_H_ATTR_STR - `attr` held the OFFSET IN THE FILE of a name
 * a call was handed. It is gone, and the number is left unused rather than
 * reused so nothing built against it reads a different bit.
 *
 * A name cannot be an offset into the file: one built at run time is not in
 * the file, and one that is there may be encoded until the code in front of
 * the call has run over it. Names are now copies read out of the emulator's
 * memory and kept in the scan - see kgenome_diag_str_at.
 */

/*
 * `val` HOLDS THE VALUE THIS NODE WROTE, and it was a constant in the
 * instruction rather than something the run worked out.
 *
 * ONLY A LITERAL COUNTS. A value that arrived in a register is one the
 * model may have lost track of, and "zero because we could not tell" and
 * "zero because the program wrote zero" are the same bit pattern - the
 * second is evidence and the first is the absence of it. What Diamorphine
 * needs is `mov QWORD PTR [rax+0x4],0x0`, where the zero is four bytes of
 * the instruction.
 */
/*
 * THE NODE AT A WRAPPER'S OWN SYSCALL, once its callers have nodes of their own.
 * One node there spoke for every caller at once and for none of them; it stays
 * in the list (a dump should show what the sweep saw) and is not matched.
 */
#define KGENOME_DIAG_H_SUPERSEDED (1u << 5)
#define KGENOME_DIAG_H_VAL (1u << 6)

/*
 * AN ARGUMENT OF THIS CALL NAMED A SYMBOL - `symref` is the file offset of
 * that symbol's name and `symadd` how far into it the address pointed.
 *
 * THE ONLY WAY TO READ A RELOCATABLE OBJECT'S OPERANDS, and the reason is in
 * the file format: a .ko is unlinked, so an operand naming a symbol is a
 * hole, and the name is in the relocation beside the instruction. See
 * struct kgenome_diag_org.
 *
 * WHY THE OFFSET INTO THE SYMBOL IS KEPT SEPARATELY. It is the whole of the
 * claim in the case this was written for: a module hands THIS_MODULE to the
 * kernel all day long, and reaching into a FIELD of it is a different act.
 */
#define KGENOME_DIAG_H_SYMREF (1u << 7)

/*
 * WHAT KIND OF INSTRUCTION A NODE'S SITE IS (kgenome_diag_hit.ikind). ONE SITE CONVENTION (lgfix1, 2026-11-26): `at` is ALWAYS the file
 * offset of the FIRST BYTE of the instruction that makes the node - a call, a tail jump, a kernel entry, a branch through a register, a
 * memory access - and `ilen` its length, set by kgenome_diag_hit_insn from the decoded instruction (diag_hit.c), the one place. The
 * relocatable object's symbol route put its nodes at the call's END (the next instruction): a tail call's node then sat on the next
 * function or a padding gap (8 of 36 nodes of a gcc -O2 .o), a call that ends its block sat in the successor block (a false use-chain
 * link, an unchained commit_creds: LG-DIAM-2), and the lineage solve never found a .o's call (LGC-1, lgcause). I_NONE: a node of no
 * instruction of the file (a script's token, a site a run produced at KGENOME_BROKEN) or a route that has no decoded instruction at
 * hand; its `at` is still the first byte when it has one.
 */
enum kgenome_diag_ikind {
	KGENOME_DIAG_I_NONE = 0,
	KGENOME_DIAG_I_CALL,            /* a call */
	KGENOME_DIAG_I_TAILJMP,         /* a direct jump out of the function: a tail call */
	KGENOME_DIAG_I_KENTRY,          /* syscall, sysenter, int 0x80, svc */
	KGENOME_DIAG_I_BRANCH,          /* a jump through a register or memory */
	KGENOME_DIAG_I_MEM              /* any other instruction: a memory access the node is about */
};

struct kgenome_diag_hit {
	uint64_t at;            /* where: the file offset of the FIRST BYTE of the instruction (enum kgenome_diag_ikind) */
	/*
	 * THE CONSTANT THAT NAMES WHICH PART OF AN OBJECT, and 0 when the
	 * node is not about one.
	 *
	 * A node used to be able to say "something was read out of the thing
	 * that call produced" and no more. The number is the whole of the
	 * meaning in every case measured here:
	 *
	 *   cred + 8, +0x10, +0x18, +0x20   the uid and gid fields - the
	 *                                   difference between copying
	 *                                   credentials and taking root
	 *   kp + 0x2d                       the probe's resolved address -
	 *                                   the reason the probe exists
	 *   dirent + 0x10                   d_reclen, the record length a
	 *                                   rootkit edits to splice an entry
	 *                                   out of a directory listing
	 *   table + 0x270, 0x6c8, 0x1f0     which syscall is being hooked
	 *
	 * It is a VALUE and not a class, which kofdiag.h's note on attributes
	 * says belongs in a report rather than in matching - and that note is
	 * about a value the AUTHOR chose, like a path or an address. A
	 * structure offset is chosen by the kernel's ABI and is as fixed as a
	 * syscall number.
	 */
	uint64_t attr;
	/* The constant this node wrote - see KGENOME_DIAG_H_VAL. */
	uint64_t val;
	/* The symbol an argument named, and how far into it - see
	 * KGENOME_DIAG_H_SYMREF. */
	uint64_t symref;
	int32_t  symadd;
	uint16_t cap;           /* enum kgenome_nucleo_cap, or KGENOME_NUCLEO_NONE       */
	uint16_t flags;         /* KOF_FLOWF_* observed at this site        */
	uint8_t  bits;          /* KOF_DIAG_H_*                             */
	uint8_t  n_in;
	struct kgenome_diag_in in[4];
	/* A SYSTEM CALL'S NUMBER (diag_vocab.h, enum kgenome_diag_nr): its class; when RESULT, the node whose result it is (the lowest index of
	 * those that reached it), how sure (KGENOME_DIAG_LINK_PROVEN: that one on every path; MAY) and how many producers reached it. Last, in
	 * the struct's tail padding: every member above keeps its offset. */
	uint8_t  nr, nr_n;
	uint16_t nr_from;
	uint8_t  nr_how;
	/*
	 * THE ROW OF THE CALL this node is (kgenome_nucleo_row_of: the spelling of the import it goes through, by name or by an ordinal the
	 * library's ABI fixes, kgenome_nucleo_ordinal_name), 0 when the route that made the node knows only a capability (a system call, a
	 * value the emulator compared). Decided ONCE, by the route that read the name, and read by everyone that asks which argument is
	 * which input or whether the result is an object (kgenome_nucleo_call_role / kgenome_nucleo_call_hands_on with h->cap, h->row).
	 * It is not `symref`: that is the symbol an ARGUMENT named (a kernel module's operand), and reading it as the callee's name was a
	 * second carrier of this fact with another meaning. Appended after the members above, so none of them moves (72 -> 80 bytes a node).
	 */
	uint16_t row;
	/*
	 * THE SPELLING OF THE CALL when `row` does not name it (row 0): a system call's name in the table its route read the number with
	 * (kgenome_nucleo_sys_name, _abi). A string of the vocabulary's static tables (never the object's bytes, never a route's buffer),
	 * NULL when the route had none (an opaque number, a memory access, a jump). LIMIT: a script's node has none - the text route spells its
	 * callee in a buffer of its own and keeps it in the scan's name store (kgenome_diag_str); next: name it from that store. Decided by the route
	 * that read it (the fold of two nodes at one site keeps the first node's: the sweep and the emulate route spell a number from the same
	 * table, kgenome_nucleo_sys_name, so the two agree); read through kgenome_diag_hit_call, which answers the row's name first, so a node's name has one answer. Appended
	 * (80 -> 88 bytes a node, 2026-11-26: the viewer's box names the original call, owner).
	 */
	const char *callee;
	/* THE INSTRUCTION `at` IS THE FIRST BYTE OF: its kind (enum kgenome_diag_ikind) and length, 0 when the route had none (above). Appended
	 * (lgfix1): every member above keeps its offset. */
	uint8_t ikind, ilen;
	/* THE ROUTE THAT MADE IT (the low byte of one KGENOME_DIAG_RUN_* bit's index + 1, 0 = made outside a route: a stage, the settling): so a walk's product
	 * made for a set of routes gives a scan that runs fewer of them its own (kgenome_diag_nodes_of_routes, E24). In the tail padding: neither the size
	 * nor any offset moves. */
	uint8_t route;
};

struct kgenome_cell_insn;
/* Place node `h` on an instruction: `at` its first byte, `op` its KGENOME_CELL_* class (`indirect`: through a register or memory), `len`
 * its length - the one place a site's kind is decided. kgenome_diag_hit_insn is the same from a decoded instruction. */
void kgenome_diag_hit_site(struct kgenome_diag_hit *h, uint64_t at, unsigned op, int indirect, unsigned len);
void kgenome_diag_hit_insn(struct kgenome_diag_hit *h, const struct kgenome_cell_insn *in);

/* The name of the call node `h` is: its row's spelling (kgenome_nucleo_name_of) when it has a row, else `callee`, else NULL (the engine has none). */
const char *kgenome_diag_hit_call(const struct kgenome_diag_hit *h);
/*
 * WHICH PARAMETER of node `h`'s call an input of role `role` is: the argument index (0..7) from the shape the routes read the roles from
 * (kgenome_nucleo_call_arg(h->cap, h->row, role)); KGENOME_DIAG_PARAM_NONE when the input is no argument (role NUMBER or CONTENT, or a node
 * whose shape names no argument at all: a memory access, a jump through a register); KGENOME_DIAG_PARAM_UNKNOWN when the shape names
 * arguments and none plays `role` (a route that read the role from another shape than the node's).
 */
#define KGENOME_DIAG_PARAM_NONE    0xfeu
#define KGENOME_DIAG_PARAM_UNKNOWN 0xffu
unsigned kgenome_diag_hit_param(const struct kgenome_diag_hit *h, uint8_t role);

struct kgenome_diag_scan;

/*
 * EVERY INPUT OF A NODE. `in[]` above is a VIEW: the first four inputs of the roles a diagnose pack can name, which the graph block and its
 * matcher read (kofdiag.c). A node has as many inputs as the program gives it - a read has its descriptor and its buffer, MAY producers on
 * both, and its system call NUMBER (KGENOME_DIAG_ROLE_NUMBER) - and the rest are kept by the scan, as many as there are, charged to the
 * scan's ledger: a fixed four per node dropped what did not fit (MEASURED on 356 files: 98 links in 21 files, and four files said
 * TRUNCATED for it). Only the ledger bounds them; a refusal is KGENOME_OVER_BUDGET and the input is said lost (KGENOME_TRUNCATED).
 * kgenome_diag_in_count / kgenome_diag_in_at read all of them, the view first.
 */
struct kgenome_diag_xin {
	uint32_t hit;           /* the node the input is of */
	struct kgenome_diag_in in;
};
uint32_t kgenome_diag_in_count(const struct kgenome_diag_scan *s, uint32_t node);
const struct kgenome_diag_in *kgenome_diag_in_at(const struct kgenome_diag_scan *s, uint32_t node, uint32_t k);

/*
 * ---- THE ANALYSIS ROUTINES, ONE BIT EACH ----------------------------------
 *
 * Reading an object's nodes is not one algorithm and should never have been
 * written as one. A userspace stager is found by sweeping for syscalls; a
 * kernel module makes none and is found by its imports; a value that passes
 * through memory is found by neither and needs the interpreter. The three
 * cost different amounts, apply to different objects, and break in different
 * ways.
 *
 * SO THEY ARE SEPARATE ROUTINES BEHIND SEPARATE BITS, and the reason is not
 * tidiness: it is that one of them must be switchable off without the others
 * changing their answer. A scenario that cannot be disabled cannot be
 * measured - there is nothing to compare its output against - and a bug in it
 * is a bug in the whole walk.
 *
 * The bits are the same question KOF_DIAG_ANALYSIS_* asks of a diagnose, from the
 * other side: via says which routine COULD satisfy a rule, this says which
 * one a caller is willing to pay for.
 */
#define KGENOME_DIAG_RUN_SYSCALL (1u << 0)  /* sweep code for syscall sites   */
#define KGENOME_DIAG_RUN_SYMBOL  (1u << 1)  /* imports and their call sites   */
#define KGENOME_DIAG_RUN_EMULATE (1u << 2)  /* run the gaps, to link nodes    */
#define KGENOME_DIAG_RUN_APIHASH (1u << 3)  /* name what a PE resolves itself */
/*
 * A SCRIPT'S CALLS, and not part of RUN_ALL: it reads text, not an object model, and has its own entry point
 * (kgenome_diag_scan_text) because what it needs is the language, which no kgenome_obj holds.
 */
#define KGENOME_DIAG_RUN_TEXT    (1u << 4)
/*
 * THE LINEAGE STAGES (diag_lineage.h): which node's value reaches which node's argument through the program,
 * by following control flow. A stage over the nodes the other routes made - it makes none and runs after
 * they are folded - so it is a bit of its own for the reason the others are: it must be switchable off
 * without the others changing their answer, and the cost of it is not theirs. Which stages run is the class
 * table's (kgenome_diag_lineage_plan) unless the caller names them (kgenome_diag_inputs.lineage_stages).
 */
#define KGENOME_DIAG_RUN_LINEAGE (1u << 5)
#define KGENOME_DIAG_RUN_ALL     (KGENOME_DIAG_RUN_SYSCALL | KGENOME_DIAG_RUN_SYMBOL | \
			      KGENOME_DIAG_RUN_EMULATE | KGENOME_DIAG_RUN_APIHASH | \
			      KGENOME_DIAG_RUN_LINEAGE)
/*
 * WHAT kgenome_diag_scan RUNS, WHICH IS NOT EVERYTHING THAT EXISTS.
 *
 * EMULATE is written and is NOT in here, for two reasons that are both
 * measured and both about to be fixed rather than argued with:
 *
 *   IT DOUBLES THE NODES. It reports what a RUN called, in call order; the
 *   syscall routine reports what the CODE contains, at file offsets. The two
 *   describe the same mmap and have no way yet to say so, so a scan with both
 *   on returns it twice.
 *   IT REPEATS A LOOP. meter1_x86 retries connect ten times and the run logs
 *   all ten - thirty nodes where the file has three sites.
 *
 * Until a node from a run and a node from a sweep can be recognised as one,
 * turning this on by default would make every count wrong. It is reachable
 * through kgenome_diag_scan_with, which is what it was built switchable for.
 */
#define KGENOME_DIAG_RUN_DEFAULT (KGENOME_DIAG_RUN_SYSCALL | KGENOME_DIAG_RUN_SYMBOL)

/*
 * READ AN OBJECT'S NODES. NULL when there is nothing this can read - a
 * format with no code regions, or an architecture the value model does not
 * have. That is NOT the same as an object with no nodes, and a caller must
 * not treat it as such.
 *
 * kgenome_diag_scan runs every routine that applies. kgenome_diag_scan_with runs the
 * ones named, and is how a measurement isolates one.
 */
struct kgenome_diag_scan *kgenome_diag_scan(const struct kgenome_obj *obj,
				    const uint8_t *base, uint64_t size);
/*
 * ---- THERE IS NO CAPABILITY FILTER, AND THERE CANNOT BE ONE -------------
 *
 * This took a `want` set - the capabilities some loaded diagnose named -
 * on the argument that a node nobody asked about cannot end a link. The
 * argument is the retired prune's argument word for word, and it died the
 * same way: A VERDICT IS NOT A TREE. It counts, it asks whether something
 * is merely present, and the things it asks about are exactly the ones no
 * diagnose names - the cr0 write a syscall-table verdict needs is nobody's
 * child, so no diagnose can mention it, and filtering it out takes the
 * detection with it.
 *
 * The parameter survived the prune's removal, was stored on the scan and
 * READ BY NOTHING, while three comments went on describing a graph that
 * had been filtered. A scanner was still paying a loop per object to build
 * the set.
 *
 * WHAT BOUNDS THE COST IS THE DEMAND GATE, which the engine owns. An
 * object no rule asks about pays nothing at all, which is a bigger saving
 * than any filter inside the walk, and it is the only one that cannot cost
 * a detection.
 */
struct kgenome_diag_scan *kgenome_diag_scan_with(const struct kgenome_obj *obj,
					 const uint8_t *base, uint64_t size,
					 unsigned run);

/*
 * ---- WHAT A CALLER MAY HAND OVER, BECAUSE IT HAS IT ALREADY ---------------
 *
 * Each is BORROWED and must outlive the scan. Two kinds (PIPE-32, 2026-12-06):
 *   - BUILT BY THE SCAN when NULL (the first route that needs one builds it, and
 *     the scan owns what it built; kgenome_diag_scan_own says which): funcs (or
 *     funcs_fn), walk, apihash.
 *   - NEVER BUILT BY THE SCAN: relocs, imports. They are the object's owner's (the
 *     engine's); a valid object of their format handed none is read as having
 *     none, and the scan says BAD_INPUT (PIPE-2 imports, PIPE-6 relocs).
 *
 *   relocs  - the ELF's CODE relocation table; the scanner builds it for its gate
 *             and every route reads the same one.
 *   imports - the PE's import table; the symbol block spells it as records and
 *             the PE route matches call sites against its slots, one walk.
 *   apihash - what a PE resolves for itself - see struct kgenome_diag_apihash_set. An
 *             ANALYSIS RESULT, computed once per object and read by the graph
 *             and by the object's symbols alike.
 */
struct kgenome_elf_relocs;
/*
 * THE WALK - every instruction of the executable segments, decoded once: the
 * call targets (the entries), the kernel-entry sites and, for whoever reads the
 * code again, the decode trace. An analysis result of the object, like the
 * relocations beside it; opaque, made by kgenome_diag_walk_new and filled by the
 * first reader that needs it.
 */
struct kgenome_diag_walk;
struct kgenome_diag_walk *kgenome_diag_walk_new(void);
/* How many times the walk decoded the object, over its whole life. A walk is a
 * product of the object and is meant to decode it once: a second pass is a
 * defect or a request for more than the first kept (the trace). */
uint32_t kgenome_diag_walk_runs(const struct kgenome_diag_walk *wk);
/* 1 when the walk was built over exactly these bytes (the same buffer and size): what it holds (trace, blocks) describes them. A view of the object is another
 * buffer, and a walk of the parent says nothing about it. (Public since BLOCK step 2: a tool that holds a walk asks it before the signing of a function.) */
int kgenome_diag_walk_is_of(const struct kgenome_diag_walk *wk, const uint8_t *base, uint64_t size);
void kgenome_diag_walk_free(struct kgenome_diag_walk *);
/* Give back the decode trace (a cache: a later reader that wants it decodes again, the answer unchanged) and what the walk charged for it. Entries and sites stay. */
void kgenome_diag_walk_trim(struct kgenome_diag_walk *);
/* Give back the codemap and transfer tables once their last reader ran (the engine: pipeline end); asked after, a reader gets BAD_INPUT (not registered), not an empty table. */
void kgenome_diag_walk_tables_free(struct kgenome_diag_walk *);
/* The most the trace may grow to, from the caller's own allowance (0 = the default,
 * 32 MiB; a larger number is cut to it). `capped` says the trace was refused room, by
 * this cap or by the ledger: a cache that was cut, the answer unchanged. */
void kgenome_diag_walk_set_cap(struct kgenome_diag_walk *, uint64_t trace_bytes);
uint32_t kgenome_diag_walk_capped(const struct kgenome_diag_walk *);
/* THE HOLDER'S LEDGER FOR THE WALK'S WHOLE LIFE (T1-D1B, 2026-12-01): every byte the walk holds or works with (its descent, its trace, its bitmap) is
 * charged to `lg` from now on, whoever reads the walk; a diagnose scan handed this walk charges none of it to its own ledger. The ledger's limit is the
 * walk's allowance: a descent past it is cut OVER_BUDGET (said on the ledger and in the function table's state). NULL lets go (what was charged is given back). */
void kgenome_diag_walk_hold_ledger(struct kgenome_diag_walk *, struct kgenome_ledger *lg);
/*
 * THE WALK'S DECODE AS THE DECODE SOURCE OF A CURSOR (celllysis's kgenome_cell_space.held). A cursor over
 * the object the walk decoded - the same bytes, the same size, the same architecture - is answered with
 * the instruction the walk already decoded at an offset it holds, and by the decoder at every other
 * offset, so that code is decoded once however many readers walk it. 1 when `sp` now takes its decodes
 * from the walk's trace, 0 and `sp` untouched when the walk holds none of these bytes (no walk made, no
 * trace asked for or given back, other bytes - a normalised view is another buffer - or another mode).
 * The answer is the decoder's to the field (tests/lib/genome/decode_held.c). Single-threaded, like the
 * walk. kgenome_diag_walk_held_count: how many answers the trace gave (the return) of how many asked.
 */
struct kgenome_cell_space;
int kgenome_diag_walk_hold(struct kgenome_cell_space *sp, struct kgenome_diag_walk *wk);
uint64_t kgenome_diag_walk_held_count(const struct kgenome_diag_walk *wk, uint64_t *asked);
/*
 * THE WALK REPORTS WHAT IT DECODES, ONCE (E2, 2026-12-07; owner: "cơ chế tạo API, báo với engine và dùng lại kết quả"). A reader of every instruction does
 * not read the code again after the walk: it is registered on the walk BEFORE the walk is made, the walk's one decode hands it each instruction it decodes
 * (in the order read, `path_start` on the first of a path the descent follows), and what it keeps is its own table, read later through its own API.
 *   kgenome_diag_walk_want     the lib's own tables, KGENOME_DIAG_WALK_T_*: the codemap's references (kgenome_codemap_build reads them) and every call and
 *                              jmp (the PE and ELF import routes read them).
 *   kgenome_diag_walk_observe  a caller's observer (the engine's data-address map, scan_routine_elf.c); `reset` (may be NULL) is called when the walk is
 *                              made again, what it kept being of the old walk.
 * Both last for the walk's life and answer 0 when the walk is made already without them: a table not registered is a missing product its reader is told
 * of (KGENOME_BAD_INPUT), never a second read. diag_walk_obs.c.
 */
#define KGENOME_DIAG_WALK_T_CODEMAP 1u
#define KGENOME_DIAG_WALK_T_XFER    2u
/* (4: the block records, deleted E22; the wrapper analysis reads the instructions of one group in hand, diag_wrapper_unit.c) */
/* (8: the blocks' facts, deleted E22: made for the function in hand, kgenome_diag_fn_bits) */
/* what each block writes (E15 step 2c: a callee's answer to a call, struct kgenome_diag_walk_bw), every architecture: the sweep's and the symbol route's */
#define KGENOME_DIAG_WALK_T_CWR     16u
/* (32: the trace kept after the making for the lineage, deleted E29: no instruction outlives the making on the scan path, diag_wrapper_walk.c) */
#define KGENOME_DIAG_WALK_OBS_MAX   4u
struct kgenome_cell_insn;
typedef void (*kgenome_diag_walk_obs_fn)(void *user, const struct kgenome_cell_insn *in, int path_start);
struct kgenome_diag_walk_obs {
	kgenome_diag_walk_obs_fn fn;
	void (*reset)(void *user);
	void *user;
};
int kgenome_diag_walk_want(struct kgenome_diag_walk *wk, unsigned tables);
/* THE TABLES A DIAGNOSE SCAN READS, from the routes it runs (KGENOME_DIAG_RUN_*): the symbol routes read the call table (T_XFER), the lineage the codemap
 * (T_CODEMAP). The one rule for a walk the scan makes (kgenome_diag_scan_walk) and for one its caller makes before it (the engine, from the routes the
 * object's diagnoses could run: E2b, a table no reader reads is not made). */
unsigned kgenome_diag_walk_tables_for(unsigned run);
int kgenome_diag_walk_observe(struct kgenome_diag_walk *wk, const struct kgenome_diag_walk_obs *o);
/* The object can be walked: the test kgenome_diag_walk_ensure makes (a valid ELF; a valid PE of x86 or x64). */
int kgenome_diag_walkable(const struct kgenome_obj *obj);
struct kgenome_pe_imptab;
struct kgenome_diag_scan;
/*
 * THE PRODUCTS A SCAN BUILT FOR ITSELF. The caller hands a scan the products of
 * the object it already holds (the relocations, the functions, the walk, the
 * imports, the API-hash set); one it does not hand over is built here, once, and
 * the bit says so. The engine reads it to count a product that ran twice on one
 * object: it built it, and so did the scan.
 */
/* bit 0 was KGENOME_DIAG_OWN_RELOCS: the scan builds no relocation table of its own (PIPE-6, 2026-12-06); the bit is not reused */
#define KGENOME_DIAG_OWN_FUNCS    (1u << 1)
#define KGENOME_DIAG_OWN_WALK     (1u << 2)
#define KGENOME_DIAG_OWN_APIHASH  (1u << 4)
/* bit 5 was KGENOME_DIAG_OWN_FRAMES: a scan keeps no frames (BLOCK step 2, 2026-12-07: a frame is a layout of the walk's blocks, made for one use); the bit is not reused */
unsigned kgenome_diag_scan_own(const struct kgenome_diag_scan *s);
/* A head, and the two calls it is made of - see KOF_DIAG_DECLARE_SEQUENCE. */
struct kgenome_diag_seq {
	uint16_t made;
	uint16_t first;
	uint16_t then;
};
struct kgenome_diag_inputs {
	const struct kgenome_elf_relocs *relocs;
	const struct kgenome_diag_apihash_set    *apihash;
	/* The PE's import table, walked once for the symbol block and read here
	 * for the slots - see kgenome_pe_imptab. NULL: never built here; a valid PE
	 * handed none has no import table, and the scan says BAD_INPUT (PIPE-2). */
	const struct kgenome_pe_imptab  *imports;
	/* The object's functions - see funcs.h. The scanner builds them once beside
	 * its symbol block; a caller with none leaves this NULL and the first route
	 * that needs them builds its own. */
	const struct kgenome_func_set   *funcs;
	/* The object's walk - an empty one is filled by the first route that
	 * needs it, and every later reader (the functions, the wrapper
	 * resolution) reads that one. NULL: the scan owns one. */
	struct kgenome_diag_walk        *walk;
	/*
	 * THE HEADS THE ENGINE BUILDS OUT OF TWO CALLS - one per diagnose that
	 * declared a sequence and whose gate is open. Without one, no such node
	 * is made: it exists because something asked for it.
	 */
	const struct kgenome_diag_seq   *seq;
	uint32_t                     n_seq;
	/*
	 * WHAT THE SCAN MAY COST, from the caller - see kgenome_budget.h. NULL is
	 * the ordinary answer for a tool: the limits are then the defaults for this
	 * object (kgenome_budget_default over its size and its code). A field of
	 * the struct left at zero is filled the same way, so a caller that only
	 * knows its memory allowance sets max_bytes and nothing else.
	 */
	const struct kgenome_budget     *budget;
	/*
	 * APPENDED. NULL return of the scan means "nothing this can read" (no code, an
	 * architecture the model does not have) - and also, before this, "the scan object
	 * could not be allocated", which a caller could not tell apart. When this points at a
	 * status the call writes KGENOME_NOMEM there for the second and leaves it alone for the
	 * first. Not read when NULL (the ordinary answer for a tool).
	 */
	enum kgenome_status             *refused;
	/*
	 * THE LINEAGE STAGES TO RUN (KGENOME_LINEAGE_S_*), when KGENOME_DIAG_RUN_LINEAGE is asked: zero is the
	 * ordinary answer and means the class table's plan for this object; a measurement that wants one stage
	 * on or off names it here. APPENDED to the struct: a caller built before it left it zero.
	 */
	unsigned                     lineage_stages;
	/*
	 * THE OBJECT'S FUNCTION TABLE, ASKED FOR ONLY IF SOMETHING READS IT. `funcs` above is a table the caller already holds; this is the caller's way to make it when the first
	 * reader asks (`funcs_fn(funcs_user)`: the engine's own product, one table for the object). A scan that never reads the table - the lineage returns before it for an object of
	 * another architecture or with no node on a call - then makes none: handing the table over eagerly was measured to cost the decode of every such object's code (+12% of
	 * the 300-file corpus, agent-reported). Used only when `funcs` is NULL. APPENDED.
	 */
	const struct kgenome_func_set *(*funcs_fn)(void *user);
	void                         *funcs_user;
	/*
	 * THE CAPABILITIES A LOADED DIAGNOSE NAMES (a node's cap, exact or its group, and the two calls of a sequence): a node of one of them is
	 * kept by the table's management even when nothing links it (kgenome_diag_nodes_keep, diag_hit.c) - a one-node diagnose needs exactly
	 * that node. NULL / 0: none is named.
	 */
	const uint16_t               *keep_caps;
	uint32_t                      n_keep_caps;
};

/*
 * WHAT THE NODE TABLE'S MANAGEMENT DID (kgenome_diag_scan_drops): nodes refused a slot when the table or the ledger was full, and, of the
 * nodes the table held, those the keep rule dropped afterwards - with no link, or with no capability. Zero in all when the table never
 * refused (the ordinary case: the fullest of 348 executables was 26.8% of the 65534 index space).
 */
struct kgenome_diag_drops {
	uint32_t refused;               /* refused a slot: the table or the ledger was full when the node was made */
	uint32_t unlinked;              /* dropped by the keep rule: a capability, no link, no diagnose names it */
	uint32_t nocap;                 /* dropped by the keep rule: no capability (the cap-0 nodes), no diagnose names it */
};
void kgenome_diag_scan_drops(const struct kgenome_diag_scan *s, struct kgenome_diag_drops *out);
/*
 * THE SAME SCAN OF A SCRIPT: its nodes are the calls whose names its language's table (nucleo_names_<lang>.c) has, its links are
 * a value flowing into an argument - see diag_text.c. `lang` is an enum kgenome_textual_lang_id; a language the table does
 * not cover gives a scan with no nodes. NULL for no text or no memory (`refused` says which, as for the other entry).
 */
struct kgenome_diag_text_work {
	uint64_t probes;        /* slots looked at by the open-addressing lookups and rehashes of every table of the route (variables, functions, paths, keys, the shell reader's variables) */
	uint64_t edges;         /* the edges the summaries kept (a function's parameter or return slot and a producer that flowed into it) */
	uint64_t steps;         /* tokens the constant evaluator spent */
	uint64_t listed;        /* tokens the scope pass read for the names of `global` and `Dim` lists (each token of a list once: a list is not read again by the one after it) */
};
struct kgenome_diag_text_island_set;
struct kgenome_diag_text_req {
	const uint8_t                 *base;
	uint64_t                       size;
	uint32_t                       lang;
	const struct kgenome_budget   *budget;
	enum kgenome_status           *refused;
	/* Told the table's spelling of each node as it is made, when set (kgenome_diag_text_names): the names a script "imports",
	 * found by the walk that makes the nodes, so the two cannot differ. */
	void                         (*on_node)(void *user, const char *name);
	void                          *user;
	/* What a call on constants does (str_replace, base64_decode ...): the engine's algorithms, run through this hook so that the
	 * evaluator and the form read the same bytes. NULL: a name a script builds with a call is not followed, and is not found. */
	kgenome_textual_apply_fn       apply;
	void                          *apply_user;
	/*
	 * THE CONSTANTS THE SCRIPT COMPUTES, told once the walk is over: every assignment of the file whose right side is not one literal and
	 * that the evaluator followed to a constant text - `$u = str_replace('T|', '', $a . $b . $c)`. `off`/`len` are the right side's bytes in
	 * the file and `value` what it comes to (valid for the call only). The ranges are in order and none holds another. This is the evaluator
	 * the route reads names and code with, handed to whoever needs the value - the engine's view puts it where it was computed - so there
	 * is one place that knows what str_replace and a join come to. NULL: not asked for.
	 */
	void                         (*on_const)(void *user, uint64_t off, uint64_t len, const uint8_t *value, uint32_t n);
	void                          *const_user;
	/*
	 * THE NAMES A CALL IS MADE WITH, told once the walk is over (php): a call whose head is a variable - `$l('', $c)` - where the variable has ONE producer
	 * (assigned once, never appended to) and the evaluator follows it to a constant that is a plain name (kgenome_textual_name_ok): `off`/`len` are the
	 * variable's bytes with its "$" and `value` the name. Written where it stands as a BARE name (kgenome_textual_subst, `bare`), so that the view says
	 * `create_function('', $c)`. A variable with two possible producers, or whose value is not a name, is left. NULL: not asked for. Same `const_user`.
	 */
	void                         (*on_head)(void *user, uint64_t off, uint64_t len, const uint8_t *value, uint32_t n);
	/* WHAT THE SCAN COST, when set (APPENDED: a caller built before it leaves it NULL): the work counters of the route, written when the scan ends. A bound of work is
	 * asserted on these and not on a clock - a table whose entries share a hash is quadratic in a count and invisible to a timer on a small input. */
	struct kgenome_diag_text_work *work;
	/*
	 * ISLANDS, APPENDED (2026-11-10): a call's argument the evaluator followed through a variable, a wrapper or a concatenation - never a bare
	 * literal, which has a file offset already and is Merge 167's own domain (celllysis/script_funcs.c's find_eval_islands) - to a constant text
	 * that an eval()/create_function() RUNS (kgenome_dtx_target_node/layer_of_call, diag_text_walk.c: the SAME following the capability graph
	 * already does, kept instead of freed). NULL is the ordinary answer: the 3 existing capability-graph call sites are unchanged: this is
	 * collected only when a caller hands over a set to fill (kgenome_diag_text_islands). See struct kgenome_diag_text_island below for why it
	 * carries no file offset of its own.
	 */
	struct kgenome_diag_text_island_set *islands;
};
struct kgenome_diag_scan *kgenome_diag_scan_text(const struct kgenome_diag_text_req *rq);

/*
 * THE OBFUSCATION SCORES OF A SCRIPT, AS WRITTEN (owner 2026-11-22: "implement s1 + m1a, s5 + m3"; diag_text_obf*.c). Two numbers per unit of the text,
 * each the measured method of the experiment that chose it, read on the TEXT route's own tokens of the text as written - nothing is evaluated, decoded
 * or deobfuscated first ("tính toán sau norm cơ bản ... sau đó mới đến deobfuscate"), and no layer the program computes is scored:
 *   `malewo`  MaLeWo: the 18 features of the unit, each mapped through the clean fit set's ECDF to a normal score, and the Mahalanobis distance of that
 *             vector under a Ledoit-Wolf shrunk covariance of the transformed fit set. 0 and up; the same unit always gets the same number.
 *   `jsd3`    3-g Jen-Shannon: the Jensen-Shannon divergence of the unit's character 3-grams from the clean fit set's, as its Mondrian conformal position
 *             among the clean calibration files of its size bucket: -log10 p, 0 (as common as a clean file) up to log10 of the bucket's size plus one.
 * The model of each language (php, javascript, python, shell) is constant tables in the lib, generated from the clean corpus by tools/obfmodel; any
 * other language gets the record state NO_MODEL, never a zero.
 *
 * THE UNITS (owner: "nếu script chỉ có 1 island là cả file thì chỉ show điểm island đó. nếu nhiều hơn thì show điểm cả file và điểm từng island"): the
 * FILE record first, always; then, when the caller names TWO OR MORE islands, one ISLAND record per island, in its order. An island is the tokens whose
 * first byte lies in it, scored with the same model; its size bucket is its own length. An island that is empty, out of order, overlapping the one
 * before or reaching past the text is not taken and the set's status says KGENOME_TRUNCATED. The 3-grams read the first 64 KiB of a unit's normalised
 * text (the bound the model was measured under): a unit cut there carries KGENOME_DIAG_TEXT_OBF_F_JSD_CUT.
 */
#define KGENOME_DIAG_TEXT_OBF_FILE   0u
#define KGENOME_DIAG_TEXT_OBF_ISLAND 1u
/* What a record's two numbers are. */
enum kgenome_diag_text_obf_state {
	KGENOME_DIAG_TEXT_OBF_SCORED = 0,       /* both numbers are the unit's */
	KGENOME_DIAG_TEXT_OBF_NO_MODEL,         /* the language has no model */
	KGENOME_DIAG_TEXT_OBF_NO_CODE,          /* the unit holds no code token (markup, comments, blanks): nothing to score */
	KGENOME_DIAG_TEXT_OBF_LIMIT             /* the budget or memory refused the unit: the set's status says which */
};
#define KGENOME_DIAG_TEXT_OBF_F_JSD_CUT 0x1u    /* the 3-grams read the first 64 KiB of the unit's normalised text only */
struct kgenome_diag_text_obf_rec {
	uint64_t at, len;       /* the unit's bytes: [0, size) for the FILE, the island as the caller named it */
	uint8_t  kind;          /* KGENOME_DIAG_TEXT_OBF_FILE / _ISLAND */
	uint8_t  state;         /* enum kgenome_diag_text_obf_state; the numbers are 0 unless SCORED */
	uint8_t  flags;         /* KGENOME_DIAG_TEXT_OBF_F_* */
	double   malewo;
	double   jsd3;
};
struct kgenome_diag_text_obf_set {
	struct kgenome_diag_text_obf_rec *v;
	uint32_t n;
	enum kgenome_status status;     /* KGENOME_OK, or what cut the answer short (rule 4): an island not taken, a unit refused */
};
/* One island of a text the caller names: its bytes [off, off + len) in the file. */
struct kgenome_diag_text_place {
	uint64_t off, len;
};
struct kgenome_diag_text_obf_req {
	const uint8_t *in;
	uint64_t       n;
	uint32_t       lang;            /* enum kgenome_textual_lang_id */
	uint32_t       flags;           /* KGENOME_TEXTUAL_FRAGMENT: the text is code from its first byte */
	/* the caller's islands of the text, in file order (the engine hands its island table: kof_script_places) */
	const struct kgenome_diag_text_place *isl;
	uint32_t       n_isl;
	const struct kgenome_budget *budget;    /* NULL: kgenome_budget_default over the text's size */
};
/* The scores of `rq`'s text into `out` (zeroed first). Scanner-free: one lex, no walk. kgenome_diag_text_obf_free gives back what `out` holds. */
void kgenome_diag_text_obf(const struct kgenome_diag_text_obf_req *rq, struct kgenome_diag_text_obf_set *out);
void kgenome_diag_text_obf_free(struct kgenome_diag_text_obf_set *s);

/*
 * ONE ISLAND: the bytes of a value the evaluator resolved to a constant that a call RUNS (eval's text, create_function's body) - NOT a bare
 * literal (Merge 167's find_eval_islands already turns that case into real kgenome_func entries, because a literal's bytes sit at a real file
 * offset). hoho.php's `create_function('', $U)` is the case this answers: `$U` is joined out of seven variables at seven different file offsets,
 * so there is no single (off, len) into the object for its value - inventing one would be exactly the "bent kgenome_func_set entry" funcs.h's own
 * PLACE contract (genotype/image/funcs.h: "off is a FILE offset") warns against. An island is an ANSWER (objprod.h's own distinction: "what is an
 * answer... has no offset to move"), not a PLACE: `at` is the call site's OWN file offset - honest provenance, where the value came FROM, never a
 * fabricated offset for the value itself - and `data`/`len` is a fresh, self-contained buffer a caller can hand to the same lexical machinery any
 * other script buffer already goes through (kgenome_script_funcs_build, kgenome_mutation_pool, kof_func_name all take a plain (data, len) and do
 * not care where it came from), so a function found inside one is a real, nameable unit without widening kgenome_func_set's own contract at all.
 */
struct kgenome_diag_text_island {
	uint64_t at;            /* the call's own file offset, honestly labelled provenance - not the value's (it has none) */
	uint8_t *data;
	uint32_t len;
	/*
	 * THE ARGUMENT EXPRESSION'S OWN SOURCE TEXT (2026-11-10), for a caller that names the island for a reader rather
	 * than for the matcher: `name_off`/`name_len` are the token span kgenome_dtx_arg_range already found for this
	 * call's argument - `$U` in hoho.php's `create_function('', $U)` - read from the OBJECT's own bytes (the same
	 * domain as `at`, never the resolved value: a label is provenance, not an answer). Zero `name_len` only when the
	 * object was too short to charge the walk at all (the island itself was still collected; naming is best effort).
	 */
	uint64_t name_off;
	uint32_t name_len;
};

struct kgenome_diag_text_island_set {
	struct kgenome_diag_text_island *v;
	uint32_t n, cap;
	/*
	 * KGENOME_OK, or the worst limit the collection hit - the SAME layering room every layer of the scan already shares (diag_text_walk.c's
	 * LAYER_DEPTH / kgenome_dtx_layers.room), no second cap invented: a cap bounds cost, never deletes evidence silently (rule 4), so a caller
	 * that wants to know reads this.
	 */
	enum kgenome_status status;
};

/*
 * EVERY ISLAND of a script's text, collected: the SAME capability-graph walk (kgenome_diag_run_text) that already follows an eval()/
 * create_function() argument through variables and string functions to a constant, this time keeping what it resolves instead of freeing it the
 * moment one C call returns (diag_text_walk.c's layer_of_call). Scanner-free, like kgenome_diag_text_names beside it: a tool with no live scan
 * (kofexaminer) asks the same question a real scan would. `out` is the caller's, zeroed by this call; `kgenome_diag_text_islands_free` returns
 * what it holds.
 */
void kgenome_diag_text_islands(const uint8_t *base, uint64_t size, uint32_t lang, kgenome_textual_apply_fn apply,
			       struct kgenome_diag_text_island_set *out);
void kgenome_diag_text_islands_free(struct kgenome_diag_text_island_set *out);

/*
 * CAN THE TEXT ROUTE READ THIS LANGUAGE, and against which table of names (an enum kgenome_nucleo_target; 0 for a language that is not served).
 * The one question the engine's gate, its symbol block and the route's own selection ask - every served language has a profile row
 * (diag_text_lang.c), so the answer is the same everywhere and a language is added in one place.
 */
int kgenome_diag_text_serves(uint32_t lang);
/* Does the route read the normalised view of a script of this language as well as the script (php), or only the script (the others: see the row's `reads_view`). */
int kgenome_diag_text_reads_view(uint32_t lang);
unsigned kgenome_diag_text_target(uint32_t lang);
/* The capability of a name the route told for a script of this language: by the language's own table and then by the tables of the objects it makes (COM: the VBS table). KGENOME_NUCLEO_NONE when no table has it. */
uint16_t kgenome_diag_text_cap_of_name(uint32_t lang, const char *name);

/*
 * THE NAMES A SCRIPT CALLS THAT ITS LANGUAGE'S TABLE HAS, each once, spelled as the table spells it: what a binary's import table
 * is to the gate that decides whether a diagnose is worth the analysis. `fn` is called for each; the bytes are the library's
 * and are not kept.
 */
void kgenome_diag_text_names(const uint8_t *base, uint64_t size, uint32_t lang, kgenome_textual_apply_fn apply,
			     void (*fn)(void *user, const char *name, uint32_t len), void *user);

struct kgenome_diag_scan *kgenome_diag_scan_with_inputs(const struct kgenome_obj *obj,
						const uint8_t *base,
						uint64_t size, unsigned run,
						const struct kgenome_diag_inputs *in);

/*
 * ---- THE APIS A PE RESOLVES FOR ITSELF - see diag_apihash.c ---------------
 *
 * The product of an analysis and not of a route: the calls a program makes
 * through a resolver of its own, found by running that resolver against the
 * modelled loader, so no hash, seed or rotation appears here.
 */
struct kgenome_diag_apihash_call {
	uint64_t site;          /* the address of the call, in the image  */
	uint64_t arg[4];
	uint64_t ret;
	char     api[40];       /* "VirtualAlloc"                          */
	char     dll[16];       /* "kernel32.dll"                          */
};

struct kgenome_diag_apihash_set {
	uint64_t *peb;          /* file offsets of the reads that led to it */
	uint32_t  n_peb, cap_peb;
	uint32_t  n_ldr;        /* ...of which a load of PEB.Ldr followed   */
	struct kgenome_diag_apihash_call *call;
	uint32_t  n_call;
	uint64_t  end_rip;      /* where the run ended, and the instruction */
	uint64_t  end_from;     /* that last transferred control            */
	/*
	 * KGENOME_OK, or why the list may be short: KGENOME_TRUNCATED when the run
	 * was stopped while it was still going (the instruction ceiling or after a
	 * silence), KGENOME_OVER_BUDGET when the caller's instruction budget ended
	 * it, KGENOME_NOMEM when the result could not be held. Read by the graph
	 * (the scan's status) and by the symbols (truncated). It was an `int
	 * budget` that only said "stopped"; the status says which limit.
	 */
	enum kgenome_status status;
};

/*
 * Analyse a PE. NULL for anything that is not one or on allocation failure;
 * otherwise a product whose n_call may be zero - a program that does not read
 * the loader data costs a decode and is never run.
 */
/* `imports` is the object's import table (kgenome_pe_imptab, walked once by whoever
 * asked first); the run's emulator reads its IAT from it. NULL: it builds one.
 * `budget` bounds the run (max_insn, deadline_ms); NULL is the default for this
 * object. */
struct kgenome_diag_apihash_set *kgenome_diag_apihash_run(const struct kgenome_obj *obj,
				    const uint8_t *base, uint64_t size,
				    const struct kgenome_pe_imptab *imports,
				    const struct kgenome_budget *budget);
/*
 * THE SAME ANALYSIS, AS ONE REQUEST, WITH THE MACHINE KEPT (EA8). kgenome_diag_apihash_run is this
 * with `keep` NULL. When `keep` is set and the program is run, the machine is not freed: it is left in
 * `*keep` (emu_unpack.h, struct kgenome_emu_unp_kept) for the object's unpack run to carry on, so a PE
 * is run from its entry once. The run is then built with the budget's `max_bytes` and `account` (the
 * pages of a machine that outlives the analysis are the caller's to charge), and the instructions it
 * executed are added to `*budget->insn_spent` before it is handed over (the machine counts nothing
 * more to it). A `keep` that already holds a machine is freed first.
 */
struct kgenome_emu_unp_kept;
struct kgenome_diag_apihash_req {
	const struct kgenome_obj       *obj;
	const uint8_t                  *base;
	uint64_t                        size;
	const struct kgenome_pe_imptab *imports;
	const struct kgenome_budget    *budget;
	struct kgenome_emu_unp_kept    *keep;
};
struct kgenome_diag_apihash_set *kgenome_diag_apihash_make(const struct kgenome_diag_apihash_req *rq);
void kgenome_diag_apihash_free(struct kgenome_diag_apihash_set *a);
/*
 * The DISTINCT APIs of a product - once each however many places call it - as
 * parallel arrays the caller sized to a->n_call. Returns how many. The one
 * place that decides what "the same API" means, read by a module that reports them
 * (oc_api_resolved), which is the one way they reach the symbol block.
 */
uint32_t kgenome_diag_apihash_distinct(const struct kgenome_diag_apihash_set *a, const char **dll,
			      const char **name);
/* The product the scan reads: handed over by the caller, else built once and
 * owned by the scan. NULL for a non-PE. */
const struct kgenome_diag_apihash_set *kgenome_diag_apihash(struct kgenome_diag_scan *s,
					   const struct kgenome_obj *obj);

/* Which routines actually ran on this object - a caller asking "is this
 * capability absent" must know whether the routine that would have found it
 * was among them. */
unsigned kgenome_diag_scan_ran(const struct kgenome_diag_scan *);

uint32_t kgenome_diag_scan_count(const struct kgenome_diag_scan *);
const struct kgenome_diag_hit *kgenome_diag_scan_at(const struct kgenome_diag_scan *,
					    uint32_t i);

/*
 * THE NAMES CALLS OF `cap` WERE GIVEN, in the order they were first seen.
 * `i` runs from zero; NULL past the end. The string is the scan's and lives
 * until kgenome_diag_scan_free.
 */
const char *kgenome_diag_str_at(const struct kgenome_diag_scan *, uint16_t cap,
			    uint32_t i);
uint32_t    kgenome_diag_str_count(const struct kgenome_diag_scan *, uint16_t cap);

/*
 * WHETHER THE SCAN'S ANSWER IS WHOLE. KGENOME_OK, or the worst status any
 * limit that fired set - nodes, names, links, windows, the wrapper walk, the
 * emulated run, the ledger. A caller asking "is this capability absent" must
 * read this first and answer "cannot say" for anything but KGENOME_OK.
 * A NULL scan is KGENOME_BAD_INPUT.
 */
enum kgenome_status kgenome_diag_scan_status(const struct kgenome_diag_scan *);
/* Expressions the constant evaluator (on_const, the names a script builds) left unread because a bound of it fired - nesting past its bound, a value past 1 MiB, a chain of
 * variables past its depth (a variable that is its own right side is no chain), the work it may spend on a text, a call with more arguments than it is run with, the
 * shell reader's own bounds: the answer is true and partial for them. What a caller that writes the constants into a text reports as a cut. */
uint32_t kgenome_diag_scan_eval_cut(const struct kgenome_diag_scan *);
/* Names refused because they were too long or the store was at its limit. */
uint32_t kgenome_diag_scan_refused(const struct kgenome_diag_scan *);
/* Bytes charged to the scan's ledger now (the most it held: *peak). A caller
 * charges its own scan for them. */
uint64_t kgenome_diag_scan_bytes(const struct kgenome_diag_scan *, uint64_t *peak);
/* Whose account the scan's ledger tells (kgenome_budget.led_account; NULL: nobody), from now on; the answer is what the scan holds now, which the
 * caller charges when it takes the scan into its account and gives back when it lets it go (a scan moved to a product, handed on, freed). */
uint64_t kgenome_diag_scan_account(struct kgenome_diag_scan *, void (*fn)(void *user, uint64_t n, int give), void *user);
/* The executable bytes of an object - the `code_bytes` of its budget. */
uint64_t kgenome_diag_code_bytes(const struct kgenome_obj *obj, uint64_t size);
/* THIN WRAPPER, kept for the callers that only ask "did a limit fire": non-zero
 * when kgenome_diag_scan_status is not KGENOME_OK. */
int kgenome_diag_scan_full(const struct kgenome_diag_scan *);

void kgenome_diag_scan_free(struct kgenome_diag_scan *);

void kgenome_diag_funcs_of(const struct kgenome_obj *obj, const uint8_t *data,
		       uint64_t data_n, struct kgenome_func_set *out);
/* The same, reading the entries from `walk` (filled here when it is empty, and always WITH the trace: the table is the first reader of the one decode and
 * the readers after it - the signing of a function, the codemap - read the trace, kgenome_diag_walk_ensure). */
void kgenome_diag_funcs_with_walk(const struct kgenome_obj *obj, const uint8_t *data,
			      uint64_t data_n, struct kgenome_diag_walk *walk,
			      struct kgenome_func_set *out);
void kgenome_diag_funcs_of_view(const struct kgenome_obj *parent_obj, kof_buf parent,
			    const struct kgenome_func_set *parent_funcs, kof_buf view,
			    struct kgenome_func_set *out);

/*
 * THE INSTRUCTIONS OF ONE RUN OF AN OBJECT'S CODE, handed to an observer: the
 * file bytes [off, off + n), read as a linear sweep that starts at `off` and
 * decodes each instruction as if it ran at `va` + (its offset - off), on a
 * window that ends with the run. `wk` is the object's walk and may be NULL; when
 * it holds a live trace for these bytes the instructions the trace holds are
 * served from it, every other position is decoded - the answer is the same
 * either way (see "THE INSTRUCTIONS OF ONE RUN" in diag_wrapper_walk.c). `st` may be
 * NULL; it counts where the instructions came from.
 */
struct kgenome_diag_code_run_stats {
	uint64_t from_trace, decoded, skipped;
};
/*
 * ONE RUN, as a request: the object and its bytes, the run's window and address,
 * the observer, and the two things the caller keeps - the object's walk (the
 * trace to serve from; NULL for none) and the stats ledger (NULL for none).
 */
struct kgenome_diag_code_req {
	/* the object */
	const struct kgenome_obj           *obj;
	const uint8_t                      *base;
	uint64_t                            size;
	/* the run: file bytes [off, off + n), decoded as if at `va` */
	uint64_t                            off;
	uint64_t                            n;
	uint64_t                            va;
	/* the observer */
	kgenome_cell_insn_fn                fn;
	void                               *user;
	/* the caller's */
	struct kgenome_diag_walk           *wk;
	struct kgenome_diag_code_run_stats *st;
};
void kgenome_diag_code_run(const struct kgenome_diag_code_req *rq);
struct kgenome_elf_info;
/*
 * THE CODE RANGE OF AN ELF SEGMENT: the executable segment `i`'s bytes past the
 * headers, clipped to the object - the one definition of where code can be. The
 * xref sweep reads it as it is. Returns the length, 0 for a segment that is not
 * code, and writes the offset to `*at`.
 */
uint64_t kgenome_diag_code_range(const struct kgenome_elf_info *e, uint32_t i,
			     uint64_t size, uint64_t *at);

/* A limit fired: say so on the scan. The one way a routine reports that its
 * answer is partial - see kgenome_status.h. */
/* Note a status on the scan. The macro carries the place that said it, so a DEBUG build
 * prints one "[cut] file:line status" line per report (a release build prints nothing). */
void kgenome_diag_note_at(struct kgenome_diag_scan *s, enum kgenome_status st,
			  const char *file, int line);
#define kgenome_diag_note(s, st) kgenome_diag_note_at((s), (st), __FILE__, __LINE__)

/* Does the node `b` of capability `cap` carry the name `name`: a place that name
 * was seen. The matcher asks it; the scan owns the table it reads. */
int kgenome_diag_str_at_node(const struct kgenome_diag_scan *s, uint16_t cap, uint16_t node,
			 const char *name);

#endif /* KGENOME_DIAG_SCAN_H */
