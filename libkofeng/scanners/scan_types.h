/*
 * scan_types.h - the constants, enums and small types the scan state is built from.
 *
 * Split out of scan.h with the includes those types need. The state itself is
 * scan_state.h (struct kof_scanner and the sub-structs it is made of); the
 * functions are scan.h. Include scan.h, not this file.
 */

#ifndef KOFENG_SCAN_TYPES_H
#define KOFENG_SCAN_TYPES_H

#include "objsrc.h"
#include "objprod.h"
#include "../analyzers/parsers/binaries/funcs.h"
#include <celllysis/celllysis.h>
#include "../analyzers/parsers/binaries/elf/elf_parse.h"
#include <genotype/image/pe_rebuild.h>
#include <genotype/image/impsearch.h>
#include "../kofcore/koftypes.h"
#include "../kofcore/kofhash.h"   /* KOF_ERR_*, SHA-256 */
/* KGENOME_EMU_EXEC_WATCH bounds the per-object list below; the interpreter owns
 * the number because it owns the list it is copied into. */
#include <phenotype/emu.h>
#include <phenotype/emu_unpack.h>
#include "../databases/dbloader.h"
#include "../detectors/pattern/kofmatch.h"
#include "../detectors/mutations/kofmutation.h"
#include "../analyzers/parsers/binaries/pe/pe_parse.h"
#include "../analyzers/parsers/containers/gzip_parse.h"
#include "../analyzers/parsers/containers/docole_parse.h"
#include "../analyzers/parsers/containers/zip_parse.h"
#include "../analyzers/parsers/containers/tar_parse.h"
#include "../analyzers/parsers/containers/sevenzip_parse.h"
#include "../analyzers/parsers/containers/rar_parse.h"
#include "../analyzers/parsers/containers/xz_parse.h"
#include "../analyzers/parsers/containers/rtf_parse.h"
#include "../analyzers/parsers/containers/pdf_parse.h"
#include <uncoat.h>

/*
 * THE SWEPT CALL CHAINS OF ONE OBJECT STOOD HERE, and the set that held
 * them, and the sweep that filled it. All of it is gone - see the note on
 * the removed macros in kofmod/kofsig.h for why a chain could not hold a
 * producer with several consumers, a step joined by control, or a rule that
 * an inserted instruction cannot shift.
 *
 * TWO THINGS THE SET GOT WRONG ARE WORTH KEEPING, because the replacement
 * has to not repeat them. It capped the RESULT at eight chains and evicted
 * the weakest by a count of distinct words - MEASURED on one bot, the chain
 * joining `pipe` to the `dup2` on it, the whole of a redirected shell, was
 * stored and then thrown away for a longer chain that listed more words and
 * joined none of them. And choosing between shapes at all is a selection the
 * engine has no business making: what replaces this stores NODES AND TYPED
 * EDGES and offers all of them.
 */

/*
 * "This child is raw, and I mean it" - see pend_fmt below. Out of the range of
 * enum kof_format on purpose: it is a declaration, not a format, and identify
 * turns it back into KOF_FMT_UNKNOWN once it has skipped the sniff.
 */
#define KOF_FMT_DECLARED_RAW 0xffu

/* How many regions one run may report, and what each one is. */
/*
 * How many interpreter runs one TREE (a top-level object and what it holds) will
 * spend, whatever asks (the rule's ask for the emulator).
 *
 * A number and not a fraction of the tree, because the thing being bounded is
 * wall time on a tree of any size. 512 is what the measured population supports
 * with room to spare: the rule that asks today fires on 18 of 4398 malware
 * objects and on none of 5252 clean ones, so a tree that reaches this ceiling
 * is looking at something no measured corpus resembles - and the honest thing
 * then is to stop interpreting, say so (the object that was refused reads
 * KOF_BROKEN_LIMIT, and kof_stats.limit_hits moves), and not to keep going. It
 * was per scanner LIFETIME, which a long-lived scanner reached and then refused
 * every ask in silence.
 */
#define KOF_SCAN_EMU_MAX 512u

/*
 * THE WORK A TREE'S METADATA OBJECT IDS MAY DO (kof_scan_ledger.meta_work_left, objctx_diag_form.c): a step is one node of a form's
 * expression evaluated over one 64-bit word of objects, and a form with k IDs of groups of n objects tries up to n^(k-1) assignments. A
 * DoS bound and nothing else: a form that would pass it answers no and the object says Limit (oc_scan_limit, limit_hits). 16 Mi steps is
 * about 50 ms (agent-reported: a scan of tests/unit/diag_metaid.c's file that spends it took 42 to 71 ms; not a corpus figure); a real rule of two or three IDs over a few dozen sections costs
 * thousands. Per tree, given again with the rest of a top-level object's budget (kof_scan_budget), so a child does not restart it.
 */
#define KOF_SCAN_META_WORK (16ull << 20)

/*
 * THE BYTES A TREE'S METADATA ENTROPY MAY COUNT (kof_scan_ledger.entropy_left): a DoS bound sized from the ROOT (CLAUDE.md 4), because the ranges an
 * entropy is asked of are the header's and may all name the whole file (up to 192 sections and segments of one object). A well-formed file asks about
 * twice its size (the sections, then the segments over them), so the allowance is four times the root and a floor of 64 MiB for a small one. A range
 * it does not hold is not counted: the value is absent (KOF_MM_CUT) and the object says Limit. The cost of a histogram is an estimate here, not a figure
 * measured in this tree.
 */
#define KOF_SCAN_ENTROPY_FLOOR (64ull << 20)

/* How many of a tree's first interpreter runs keep their floor when the tree's
 * instruction allowance (kof_scan_ledger.emu_insn_left) is spent: the root's and the first
 * four children's. See the block above emu_grant in objctx_emu.c. */
#define KOF_SCAN_EMU_FLOOR_RUNS 5u

/*
 * WHAT THE NAMES OF ONE TREE MAY HOLD, in bytes: the labels of the children and the
 * composed names of the layers waiting to be walked. A name is allocated to its real
 * length (a member name is up to 65535 bytes, and a layer's name is the whole of its
 * parent's, then its own), so what bounds them is this quota, which is RESERVED in the
 * scanner's fixed cost (kof_scan_fixed, inside its round 12 MiB) and so is charged to the
 * engine's budget when the scanner is made. It is a quota of its own and not part of the resident ceiling
 * (kof_scan_ledger.resident) for a measured reason: a name is charged at the moment a
 * child exists, when the ceiling is by construction nearly full of the children
 * themselves, so charging it there pushed the peak past the ceiling (tests/unit/
 * budget.c, child_fuzz.c). 1 MiB holds 4096 children (the default per tree) of 250
 * bytes each; past it a name is refused and SAID - the label is dropped and the object
 * reads KOF_BROKEN_LIMIT, a layer whose name does not fit is not walked and the file is
 * not cached as clean.
 */
#define KOF_SCAN_NAMES (1ull << 20)

/*
 * WHERE A REGION RESOLVE PUTS ITS EXTENTS - a buffer that can grow (scan_ext.c).
 *
 * `v` is the buffer in use and `cap` its length in ranges. For the scanner's own two it
 * starts as the arrays in struct kof_scan_cache (KOF_SCAN_MAX_EXTENTS ranges, the size
 * the scan used to be limited to) and is replaced by a heap buffer, charged to the
 * ledger, when a resolve fills it: `heap` is what it points at once grown and `charged`
 * what the ledger holds for it. A caller that owns its buffer (a tool's) sets `fixed` and
 * is never grown. Read the answer from `v` after the call.
 */
struct kof_ext_buf {
	struct kof_range *v;
	uint32_t cap;
	uint32_t fixed;
	struct kof_range *heap;
	uint64_t charged;
};

#define KOF_EMU_RGN_MAX 64u
/* KOF_EMU_RGN_IMAGE / _EXEC / _WRITTEN, the kinds of a region, are defined once
 * in the module ABI (kofmod/kofmodemu.h) and come in with kofsig.h. */

/*
 * ---- WHAT IS COMPUTED AT MOST ONCE FOR ONE OBJECT -------------------------
 *
 * Each is a result the scanner derives from the object's bytes the first time
 * something asks and then keeps, so a second rule asking the same question does
 * not pay for it twice. They used to be nine fields, each with its own spelling
 * (`_done`, `_ready`) and each cleared at a place of its own; one was never
 * cleared at all (the serialised graph, so every object after the first read the
 * FIRST object's graph block). One array, one `memset` in obj_begin, and a new
 * latch that is not listed here cannot exist - which is the point.
 *
 * A latch says "has been computed for THIS object". What it guards - a buffer, a
 * table - is released by obj_begin as well, and that is the only place.
 */
/*
 * THE PRODUCTS OF AN OBJECT AND HOW OFTEN EACH WAS MADE.
 *
 * Every product below is the object's: made once, from the object's bytes, and
 * read by everyone who needs it. kof_prod_ran counts a build in sc->obj.prod_runs
 * (per object, wiped with the rest of sc->obj) and a build past the first in
 * sc->prod_repeat (the scanner's whole life), which a test reads. A repeat is a
 * defect, or it is one of the tasks that exist to run again - see kof_prod_again,
 * which names those and is the only way to run a product a second time without
 * being counted.
 */
enum kof_prodkind {
	KOF_PROD_SYMS,          /* the symbol block                         */
	KOF_PROD_FUNCS,         /* the functions                            */
	KOF_PROD_WALK,          /* the decode walk of the code              */
	KOF_PROD_RELOCS,        /* the relocation table                     */
	KOF_PROD_PE_IMPORTS,    /* the PE's import directory                */
	KOF_PROD_APIHASH,       /* what a PE resolves for itself            */
	KOF_PROD_DIAG,          /* the diagnose scan                        */
	KOF_PROD_USE,           /* the address-use map of the code          */
	KOF_PROD_IMPSEARCH,     /* the import set (genotype/image/impsearch.h) */
	KOF_PROD_COUNT
};

enum kof_obj_latch {
	KOF_OL_SYM,             /* the symbol block                         */
	KOF_OL_FUNCS,           /* the functions those symbols name         */
	KOF_OL_USE,             /* the address-use map of the code          */
	KOF_OL_DIAG_GATE,       /* which diagnoses' signs are present       */
	KOF_OL_DIAG,            /* the diagnose walk has run                */
	KOF_OL_RELOCS,          /* the relocation table                     */
	KOF_OL_APIHASH,         /* what a PE resolves for itself            */
	KOF_OL_PE_IMPORTS,      /* the PE's import directory, walked        */
	KOF_OL_GRAPH_BLOCK,     /* the graph serialised for a rule          */
	KOF_OL_MULTI,           /* the multi-pattern set is bound           */
	KOF_OL_MUTATION,          /* the similarity set is bound              */
	KOF_OL_IMPSEARCH,       /* the import set is made                   */
	KOF_OL_TABLES,          /* the object's tables are gathered (oc_tables) */
	KOF_OL_LIB,             /* the library spans are worked out (sx_lib_facts) */
	KOF_OL_COUNT
};

/*
 * WHAT A STEP SAYS ABOUT THE EVIDENCE, read off the declared step and kept
 * nowhere else: an UNPACK or DECRYPT module took a wrapper off a program that
 * was hidden, which is a layer of packing a heuristic may weigh. A container's
 * members, and what a carve found, are not.
 */
/*
 * THE LEVEL OF A CHILD A MODULE PRODUCES IS ITS DECLARED STEP - the one mapping from the
 * step a module declares (KOF_ANALYZE_STEP, required by the build) to the level its children
 * carry (enum kof_child_level, kofentry.h). RECOVER produces nothing, and so has no level:
 * a child it makes is refused (oc_kid_push), as is one a detector makes (no step at all).
 */
/* KNOWN DEFECT PIPE-21 (2026-12-06, R) [sev L]: DECRYPT maps to level UNPACK for every module of the step, and strxor_tab_00 decrypts a STRING table, which
 * is normalisation, not packing (owner 2026-12-06: "decrypt string thuộc norm mà"). Trigger: a 111.exe-family PE (strxor_tab_00 opens it). Effect: packed_here and
 * kof_result.opened_by_packer are true for a string decrypt. Reproducer: tests/unit/strxor_tab.c. TODO(owner-decided): Fix: wire strxor_tab into kuncoat decryptors with a
 * gate, called from the string/norm path ("cái strxor tab kia phải nối vào trong uncoat và có gate", owner 2026-12-06); the gate's signs are not decided. */
static inline uint32_t kof_level_of_step(uint32_t step)
{
	switch (step) {
	case KOF_ANALYZE_UNWRAP:  return KOF_LEVEL_CONTAINER;
	case KOF_ANALYZE_UNPACK:
	case KOF_ANALYZE_DECRYPT: return KOF_LEVEL_UNPACK;
	case KOF_ANALYZE_CARVE:   return KOF_LEVEL_EMBEDDED;
	case KOF_ANALYZE_NORMZ:   return KOF_LEVEL_NORMALIZE;
	default:                  return KOF_LEVEL_NONE;
	}
}

static inline int kof_step_hides_program(uint32_t step)
{
	return kof_level_of_step(step) == KOF_LEVEL_UNPACK;
}

/*
 * What the interpreter may do on the object in front of the unpack stage. The
 * values are ORDERED BY WHAT THEY PERMIT and the question each one answers is
 * the one oc_emu_run asks:
 *
 *   BANNED       --emu never, or this is a payload of a payload (the packer-depth
 *                ceiling). No vouch talks past it and it is not a budget.
 *   NOBODY       not banned, and nobody spoke for the run: only a module that
 *                vouches may start it. What --heur 1 leaves behind.
 *   GUESS        the generic receiver may try an object nothing recognised:
 *                emu_use above NEVER.
 *   ASKED        a rule that fired on this object, or the producer that made it,
 *                asked for the interpreter. The run is forced - the entropy gate
 *                is an estimate about objects nobody spoke for.
 *   ONLY         --emu only: the interpreter stands in for the packer modules, so
 *                a static unpacker having opened the object is not a refusal.
 *   ONLY_ASKED   both.
 */
enum kof_emu_stance {
	KOF_EMU_STANCE_BANNED = 0,
	KOF_EMU_STANCE_NOBODY,
	KOF_EMU_STANCE_GUESS,
	KOF_EMU_STANCE_ASKED,
	KOF_EMU_STANCE_ONLY,
	KOF_EMU_STANCE_ONLY_ASKED
};

static inline int kof_emu_stance_asked(enum kof_emu_stance s)
{
	return s == KOF_EMU_STANCE_ASKED || s == KOF_EMU_STANCE_ONLY_ASKED;
}

static inline int kof_emu_stance_only(enum kof_emu_stance s)
{
	return s == KOF_EMU_STANCE_ONLY || s == KOF_EMU_STANCE_ONLY_ASKED;
}


#endif
