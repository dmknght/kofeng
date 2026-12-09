#ifndef KGENOME_FNTAB_BUILD_PRIVATE_H
#define KGENOME_FNTAB_BUILD_PRIVATE_H

/*
 * fntab_build_private.h - what the parts of the function table's builder share (fntab_build.c: the run, the dispatch and what every format ends with;
 * fntab_build_walk.c: the table of the walk's blocks; fntab_derive.c: the functions of the blocks). One run of the builder is one `struct kgenome_fntab_run`.
 */
#include "diag_scan_private.h"
#include <genotype/image/fntab.h>

struct kgenome_fntab_run {
	const struct kgenome_obj *obj;
	const uint8_t *data;
	uint64_t data_n;
	kof_buf file;
	struct kgenome_diag_walk *walk;         /* the caller's, or `own` */
	struct kgenome_diag_walk *own;
	struct kgenome_fntab_meta meta;
	struct kgenome_fntab_plan plan;
};

/* THE PARTS OF FUNCTIONS: an extent that belongs to the function starting at `root` but is not its first range - a derived function's block run that is not
 * contiguous with its entry's. They cover code, and they become ranges of their root (kgenome_funcs_set_ranges) once the table's indices are final. */
struct kgenome_fntab_parts {
	struct kgenome_fntab_extent *at;
	uint64_t *root;
	uint32_t n, cap;
};

/* Append a part; 0 when memory was refused (nothing appended). */
int kgenome_fntab_parts_add(struct kgenome_fntab_parts *p, uint64_t at, uint64_t len, uint64_t root);

/* WHAT THE DERIVATION FOUND (fntab_derive.c), for the builder to put in the table: the functions (trust DERIVED, sorted by off), their further ranges (appended
 * to the builder's `parts`), and what it counted. `status` KGENOME_NOMEM: the derivation could not be held and derived nothing. */
struct kgenome_fntab_derived {
	struct kgenome_fntab_list fn;
	struct kgenome_fntab_parts *parts;
	int over;                       /* a bound fired (KGENOME_FNTAB_P_DERIVE_CAP): the promotion passes', or the ledger refused the working arrays (status OVER_BUDGET) */
	enum kgenome_status status;
	struct kgenome_ledger *lg;      /* the ledger of the walk the blocks are (NULL: none): the derivation's working arrays are charged to it while they live */
};

/* The owner of every block of the walk (kgenome_cfg_obj_block.fn, fn_made / fn_status / fn_over; fntab_derive.c), made once by the walk. Nothing is decoded; the
 * working arrays are charged to `lg` (NULL: none) while they live. */
void kgenome_fntab_blocks_own(struct kgenome_cfg_obj *g, struct kgenome_ledger *lg);
/* The functions of the walk's blocks (fntab_derive.c), read from the owners kgenome_fntab_blocks_own wrote. Nothing is decoded. */
void kgenome_fntab_blocks_derive(const struct kgenome_cfg_obj *g, struct kgenome_fntab_derived *d);

/* THE TABLE OF THE WALK (fntab_build_walk.c): the tier-1 walk's blocks; every ELF and every x86 / x64 PE, one row each (owner 2026-11-30). */
void kgenome_fntab_build_walk(struct kgenome_fntab_run *r, struct kgenome_func_set *out);
/* What every format ends with (fntab_build.c): the code extents of the table (metadata only), the code no function holds as NONE units, the parts as ranges. */
uint32_t kgenome_fntab_code_extents(const struct kgenome_obj *obj, uint64_t size, struct kgenome_fntab_extent *ext, uint32_t cap);
uint32_t kgenome_fntab_undeclared_fill(struct kgenome_func_set *out, const struct kgenome_fntab_extent *ext, uint32_t n_ext, const struct kgenome_fntab_parts *pt);
void kgenome_fntab_parts_attach(struct kgenome_func_set *out, const struct kgenome_fntab_parts *pt);
/* The bound of the table's extents: an ELF's sections or segments, a PE's sections. */
#define KGENOME_FNTAB_EXT_MAX (KGENOME_ELF_MAX_SECTIONS > KGENOME_ELF_MAX_SEGMENTS ? (KGENOME_ELF_MAX_SECTIONS > KGENOME_PE_MAX_SECTIONS ? KGENOME_ELF_MAX_SECTIONS : KGENOME_PE_MAX_SECTIONS) : \
			       (KGENOME_ELF_MAX_SEGMENTS > KGENOME_PE_MAX_SECTIONS ? KGENOME_ELF_MAX_SEGMENTS : KGENOME_PE_MAX_SECTIONS))

#endif /* KGENOME_FNTAB_BUILD_PRIVATE_H */
