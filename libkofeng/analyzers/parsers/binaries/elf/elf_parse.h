/*
 * elf_parse.h - ELF collector entry point.
 *
 * Fills both tiers in one call: the common scan context and the ELF specific
 * view. Keeping it in one function means one place knows how an ELF fact maps
 * onto a common one - e_machine to kgenome_arch, e_entry to entry_off - instead of
 * that mapping being duplicated by every caller.
 *
 * Handles ELF32 and ELF64, little and big endian, and never fails: on hostile
 * or truncated input it reports what it recovered plus an anomaly bitmask.
 */


#ifndef KOFENG_ELF_PARSE_H
#define KOFENG_ELF_PARSE_H

#include <genotype/image/elf_image.h>
#include <kofmod/kofsig.h>   /* struct kof_obj_ctx */

/*
 * Returns non-zero if the object is ELF at all (magic matched), zero otherwise.
 *
 * On a non-zero return, ctx->fmt points at info and ctx->format is
 * KOF_FMT_ELF. A non-zero return does not mean the facts are complete: check
 * info->anomalies. On a zero return both structs are zeroed and safe to read,
 * ctx->fmt is NULL, and ctx->format is left KOF_FMT_UNKNOWN for whoever
 * identifies the object next.
 *
 * ctx->src_type is not set here: only the caller knows where the bytes came
 * from.
 */
int kof_elf_parse(kof_buf file, struct kgenome_elf_info *info,
		  struct kof_obj_ctx *ctx);

/*
 * THE VIEW THE PARSER TABLE MAKES (2026-12-02: the section and segment tables are the caller's, sized to the file).
 *
 * kof_elf_parse fills the tables it is GIVEN (kgenome_elf_info_bind); a caller that parses directly binds storage first, and a view with none reads
 * empty with the cut said. The row of the parser table is the other way in, and it owns its block as the zip and PDF views do: the view is this
 * struct, whose first member is the lib's view (so ctx->file_header and kof_elf(ctx) are unchanged), the parse allocates exactly the entries the
 * file can fill (kgenome_elf_tabs_need) inside the room the host set, `release` frees the block at the end of the object, and `mem` is the account
 * (kof_view_ops, kofformat.h). Never copy this struct by assignment: the copy would share the block.
 */
#include <range.h>
struct kof_elf_view {
	struct kgenome_elf_info info;
	struct kof_view_mem     mem;
	void                   *tabs;
	uint32_t                refused;        /* entries the ledger or the allocator would not hold (the object says Limit: view_charge) */
};
int kof_elf_view_parse(kof_buf file, struct kof_elf_view *v, struct kof_obj_ctx *ctx);
void kof_elf_view_release(struct kof_elf_view *v);

/* Names for the region and anomaly bits. See the note in pe_parse.h: a module
 * cannot print, so these are for tools and live on the internal side. */
const char *kof_elf_region_name(uint32_t bit);
const char *kof_elf_anomaly_name(unsigned index);

/*
 * Every region bit the format defines, in bit order.
 *
 * Exported because three separate callers had each written this list out by hand -
 * the examiner, the partition test and the fuzzer - and a list written three times
 * is a list where adding a region silently stops it being dumped and stops it being
 * checked. The same shape of copy in the signature compiler once made every PE
 * signature fail to compile. Here it is defined once, beside the name function, and
 * both are generated from the same list.
 */
/* THE REGION LIST, where everything that needs it can see it.
 * It lived in the .c, so ksigbuilder - which has to turn the name a
 * signature writes back into a bit - kept a hand copy in rgn_names[]
 * with, in its own words, no build-time check that it had not fallen
 * behind. Now there is one list and one place to add to. */
/*
 * The regions, once. The bit list and the names are both generated from it, so
 * they cannot disagree and adding a region is one line.
 */
/* The entries are the bare suffix: the bit is KGENOME_##x and the name a signature source
 * writes is "KOF_" #x (see the two macros in the .c). */
#define ELF_REGIONS(X)          \
	X(SCAN_ELF_HEADERS)   \
	X(SCAN_ELF_CODE)      \
	X(SCAN_ELF_DATA)      \
	X(SCAN_ELF_NOLOAD)    \
	X(SCAN_ELF_UNCLAIMED) \
	X(SCAN_ELF_SLIB_CODE) \
	X(SCAN_ELF_SLIB_DATA)

extern const uint32_t kof_elf_region_bits[];
#define KOF_ELF_REGION_COUNT 7u   /* asserted against the array in the .c */

#endif /* KOFENG_ELF_PARSE_H */
