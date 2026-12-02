/*
 * pe_parse.h - PE collector entry point.
 *
 * Fills both tiers in one call: the common scan context and the PE specific view.
 * Keeping it in one function means one place knows how a PE fact maps onto a
 * common one - Machine to kgenome_arch, AddressOfEntryPoint to entry_off - instead of
 * that mapping being duplicated by every caller.
 *
 * Handles PE32 and PE32+, and never fails: on hostile or truncated input it
 * reports what it recovered plus an anomaly bitmask.
 */


#ifndef KOFENG_PE_PARSE_H
#define KOFENG_PE_PARSE_H

#include <genotype/image/pe_image.h>
#include <kofmod/kofsig.h>   /* struct kof_obj_ctx */
/* For KGENOME_CLR_REGIONS, which PE_REGIONS below splices into its own list. */
#include <kofmod/clr.h>

/*
 * Returns non-zero if the object is PE at all - MZ and PE\0\0 both matched.
 *
 * On a non-zero return, ctx->file_header points at info and ctx->format is
 * KOF_FMT_PE. A non-zero return does not mean the facts are complete: check
 * info->anomalies. On a zero return both structs are zeroed and safe to read,
 * ctx->file_header is NULL, and ctx->format is left for whoever identifies the
 * object next.
 *
 * An MZ with no usable PE header is not PE: it is a DOS executable, and claiming
 * it would hand a module a view with nothing in it.
 */
int kof_pe_parse(kof_buf file, struct kgenome_pe_info *info,
		 struct kof_obj_ctx *ctx);

/*
 * THE VIEW THE PARSER TABLE MAKES, as for ELF (elf_parse.h): the lib's view first, the account of its section table, and the block the parse
 * allocated to the entries the file can fill. kof_pe_parse itself fills the table it is GIVEN (kgenome_pe_info_bind). Never copy by assignment.
 */
#include <range.h>
struct kof_pe_view {
	struct kgenome_pe_info info;
	struct kof_view_mem    mem;
	void                  *tabs;
	uint32_t               refused;        /* entries the ledger or the allocator would not hold (the object says Limit: view_charge) */
};
int kof_pe_view_parse(kof_buf file, struct kof_pe_view *v, struct kof_obj_ctx *ctx);
void kof_pe_view_release(struct kof_pe_view *v);

/*
 * Names for the region bits and the anomaly bits.
 *
 * A region's name is its enum identifier, spelled out. It ends up as a filename
 * when a tool dumps regions, and a name somebody can paste straight into grep
 * finds the enum, the CLAIMED mask and the resolver branch at once. A shortened
 * form would read better in a column and would cost a mental step exactly when
 * somebody is trying to find out where a byte came from.
 *
 * Here rather than in kofmod/pe.h because a module cannot print: it has no libc
 * and no output. These exist for tools that describe a file to a person, so they
 * live with the collector, on the internal side.
 *
 * NULL for a bit with no name, which is the failure mode to want. A tool printing
 * "bit19" for an anomaly somebody added and did not name is a tool that shows the
 * omission; a table silently one entry short would print the wrong name for every
 * bit above the gap.
 */
const char *kof_pe_region_name(uint32_t bit);
const char *kof_pe_anomaly_name(unsigned index);

/* Every region bit the format defines, in bit order. See the note on
 * kof_elf_region_bits: one list, so a region added here cannot go untested. */
/* THE REGION LIST, where everything that needs it can see it.
 * It lived in the .c, so ksigbuilder - which has to turn the name a
 * signature writes back into a bit - kept a hand copy in rgn_names[]
 * with, in its own words, no build-time check that it had not fallen
 * behind. Now there is one list and one place to add to. */
/* The regions, once: bit list and names generated from the same line each. */
/*
 * THE CLR REGIONS ARE IN THIS LIST AND ARE NOT PE'S OWN.
 *
 * They are declared in kofmod/clr.h, they keep their bit numbers in every
 * format that can host an assembly, and they are here because PE is the format
 * that hosts one today - ECMA-335 puts .NET metadata inside a PE, so this is
 * where it is met. An ELF that learns to carry an assembly appends the same
 * KGENOME_CLR_REGIONS to its own list and nothing else changes.
 *
 * They are empty for a native image, which is most of them, and a region that
 * resolves to nothing costs a caller nothing.
 */
/* The entries are the bare suffix: the bit is KGENOME_##x and the name a signature source
 * writes is "KOF_" #x (see the two macros in the .c). */
#define PE_REGIONS(X)           \
	X(SCAN_PE_HEADERS)    \
	X(SCAN_PE_CODE)       \
	X(SCAN_PE_DATA)       \
	X(SCAN_PE_RESOURCE)   \
	X(SCAN_PE_SIGNATURE)  \
	X(SCAN_PE_OVERLAY)    \
	KGENOME_CLR_REGIONS(X)            \
	X(SCAN_PE_UNCLAIMED)

extern const uint32_t kof_pe_region_bits[];
#define KOF_PE_REGION_COUNT 13u  /* asserted against the array in the .c */

#endif /* KOFENG_PE_PARSE_H */