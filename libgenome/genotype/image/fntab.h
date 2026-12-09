#ifndef KGENOME_IMAGE_FNTAB_H
#define KGENOME_IMAGE_FNTAB_H

/*
 * fntab.h - THE FUNCTION TABLE OF AN OBJECT, built once, case by case.
 *
 * The product is struct kgenome_func_set (funcs.h): entries (off, len, kind, source, end_source, isa_mode, flags), sorted
 * by off, and the state of the answer (complete / partial and what is missing / over budget). This header is the part
 * that does not need the walk's decode: the TYPES the cases share and the pieces they are made of.
 *
 * THE CASE OF AN OBJECT is decided once: a PROBE reads cheap metadata into a plain struct (kgenome_fntab_meta), the SELECTOR (kgenome_fntab_select, pure,
 * its decision table at the head of fntab_select.c / fntab_pe_select.c) answers the case. Every ELF and every x86 / x64 PE is ONE case, WALK (owner
 * 2026-11-30: "đưa tầng 1 vào là thay thế luôn thuật toán cũ", "bỏ luôn cái hàm có metadata chính xác", and for a PE "đáng lẽ giờ này là PE cũng phải dùng
 * thuật toán mới luôn rồi"): the table is the tier-1 walk's blocks (phenotype/fntab_build_walk.c). The loader's tables (the exports, the TLS callbacks, the
 * load configuration's lists below; an ELF's .dynsym) are read as the walk's SEEDS, not as functions. The readers that stay here for other callers: .pdata
 * and the merge (kgenome_funcs_build), the COFF symbols (their names, pe_coff_sym.c).
 */

#include <stdint.h>
#include <kofcore.h>
#include "funcs.h"

struct kgenome_elf_info;
struct kgenome_pe_info;

/* A DoS bound, not a table size: the entries of ONE build. A hit is reported (KGENOME_FNTAB_P_CAP, state OVER_BUDGET),
 * never silent. 2^20 entries are 32 MiB (sizeof struct kgenome_func is 32); the largest measured binary holds 7.7e4 functions (exp_fnsize corpus). */
#define KGENOME_FNTAB_MAX (1u << 20)
/* A DoS bound, not a table size: what the walk's one descent may hold (phenotype/diag_wrapper_reach.c: five bytes per byte of code and 32 per instruction
 * read, celllysis/cfg.h). A hit is reported (KGENOME_FNTAB_P_DERIVE_CAP, state OVER_BUDGET) and keeps what was read before it. The descent's memory is charged
 * to the ledger that holds the walk, and its allowance is the smaller of this and what that ledger has left (T1-D1, fixed 2026-11-30). */
#define KGENOME_FNTAB_DERIVE_BYTES (128ull << 20)

/* Entries a strategy appends; the orchestrator owns it. `partial` and `bad` are the strategy's own report. */
struct kgenome_fntab_list {
	struct kgenome_func *v;
	uint32_t n, cap;
	uint16_t partial;               /* KGENOME_FNTAB_P_* the strategy itself knows */
	uint32_t n_bad;                 /* records the strategy refused */
	enum kgenome_status status;     /* KGENOME_NOMEM: the list is short for want of memory */
};

/* Append `f`; 0 when it does not fit (no memory, or KGENOME_FNTAB_MAX: then P_CAP is set). */
int kgenome_fntab_list_add(struct kgenome_fntab_list *l, const struct kgenome_func *f);
void kgenome_fntab_list_free(struct kgenome_fntab_list *l);

struct kgenome_fntab_extent { uint64_t at, len; };

/* ---- the selector ---------------------------------------------------------------------------------------------- */

#define KGENOME_FNTAB_X_WALK   0x08u        /* the tier-1 walk's blocks (phenotype/fntab_build_walk.c): every ELF, every x86 / x64 PE */

struct kgenome_fntab_meta {
	uint8_t format;         /* KGENOME_FMT_* */
	uint8_t elf_rel;        /* ET_REL: an object file, no loadable segments */
	uint8_t pe_x86;         /* machine i386 or amd64: the walk decodes it (x86 and x64 are one decoder) */
	uint8_t pe_clr;         /* a CLI header: a managed image */
	uint8_t pe_nocode;      /* a PE with no executable section that holds a byte of the file */
};

struct kgenome_fntab_plan {
	uint8_t ccase;          /* enum kgenome_fntab_case */
	uint16_t run;           /* KGENOME_FNTAB_X_*: strategies to run */
};

/* Pure. The decision table is written at the definition (fntab_select.c). */
struct kgenome_fntab_plan kgenome_fntab_select(const struct kgenome_fntab_meta *m);

/* The probe: cheap metadata of an object. `info` is the format's info (struct kgenome_elf_info / kgenome_pe_info). */
void kgenome_fntab_probe(uint32_t format, kof_buf file, const void *info, struct kgenome_fntab_meta *m);

/* ---- the readers of the image's tables (none decodes code) ------------------------------------------------------- */

/* The symbol table (`dyn` 0: .symtab, 1: .dynsym): start and END from st_size (an ELF's walk reads .dynsym's starts as seeds). */
void kgenome_fntab_symtab(kof_buf file, const struct kgenome_elf_info *e, const struct kgenome_elf_tables *tabs, int dyn,
			  struct kgenome_fntab_list *out);


/* .pdata of an x64 PE (fntab_pe_pdata.c): RUNTIME_FUNCTION entries with the unwind info checked (version, flags, bounds); a chained entry is a FRAGMENT
 * (kind) of the function it names; an entry that does not validate is counted (out->n_bad, P_BAD_FDE) and refused. Exact start and end. */
void kgenome_fntab_pdata(kof_buf file, const struct kgenome_pe_info *p, struct kgenome_fntab_list *out);

/* The export address table (fntab_pe_export.c): every entry that is an address in a code section, named or by ordinal; a forwarder (an RVA inside the
 * export directory) and a data export are counted in out->n_bad and left out. Starts only. */
void kgenome_fntab_pe_export(kof_buf file, const struct kgenome_pe_info *p, struct kgenome_fntab_list *out);

/* The TLS callbacks (fntab_pe_tls.c): the loader calls them before the entry point. Starts only; the array is bounded (KGENOME_FNTAB_TLS_MAX, said). */
#define KGENOME_FNTAB_TLS_MAX 256u
void kgenome_fntab_pe_tls(kof_buf file, const struct kgenome_pe_info *p, struct kgenome_fntab_list *out);

/* The load configuration's function tables (fntab_pe_cfg.c): the Control Flow Guard target list and, on x86, the safe exception handlers: exact starts, addresses the program takes. */
void kgenome_fntab_pe_cfg(kof_buf file, const struct kgenome_pe_info *p, struct kgenome_fntab_list *out);

/* The COFF symbol table (fntab_pe_coff.c): function-typed symbols with a section number. The length is the aux record's TotalSize when the toolchain wrote
 * one (exact); otherwise the entry has no end (flag SIZE0) and the ends step closes it. */
void kgenome_fntab_pe_coff(kof_buf file, const struct kgenome_pe_info *p, struct kgenome_fntab_list *out);

/* ---- merge ------------------------------------------------------------------------------------------------------ */

/*
 * THE ONE PLACE TWO SOURCES MEET. `l` holds every strategy's entries (unsorted). Sorts, keeps one function per start and
 * no label inside another body of the same rank, ranks the sources (exact ends before open ones: SYMTAB > PDATA > DYNSYM >
 * FDE > WALK/ENTRY), drops a lower-ranked start that lies inside an exact body, and where two exact sources give one start
 * with different ends keeps the better rank and records it (flag DISAGREE, set->n_disagree). An entry whose only sources
 * are in `check_only` is counted in set->n_extra and not kept. Takes `l->v` (frees it when nothing is kept).
 */
void kgenome_fntab_merge(struct kgenome_fntab_list *l, uint32_t check_only, struct kgenome_func_set *out);   /* check_only: KGENOME_FN_S_* bits */

#endif /* KGENOME_IMAGE_FNTAB_H */
