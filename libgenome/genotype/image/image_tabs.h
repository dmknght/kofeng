/*
 * image_tabs.h - THE TABLES OF AN ELF OR PE VIEW: who supplies them, how many the file can fill, how a view is copied and packed.
 *
 * Section and segment tables used to be arrays inside the view (ELF 64 and 128, PE 96), so every view cost its full size whatever the file had
 * (16,304 B for an ELF, 7,904 B for a PE) and a file with more sections lost the rest (METAENG-D2). They are now pointers into storage the CALLER
 * supplies, bound before the parse:
 *
 *   need    how many entries the file can fill (its header's claim, the bound KGENOME_*_MAX_*, and how many fit in the file). Cheap: it reads
 *           the header and nothing else.
 *   bytes   what a block holding that many costs.
 *   bind    give a view a block (`mem` of `bytes`, 8-aligned) with its capacities. The block's contents are not cleared: a parse fills only
 *           what it counts and a reader never reads past the count.
 *   parse   (kgenome_elf_image_parse / kgenome_pe_image_parse) fills what it is given, never allocates, and says when a table was cut
 *           (SHNUM_CLAMPED, PHNUM_CLAMPED, NSEC_CLAMPED) - at the bound, or at the caller's capacity.
 *   copy    a view is copied only through here: a struct assignment copies the pointers, so the copy would read (and write) the original's
 *           tables. The destination is bound first and keeps its own tables; 0 when they hold fewer entries than the source counts.
 *   pack    the view and its tables in ONE block of exactly their used size (what a normalised view's description is made of), and unpack
 *           makes a view over a block with NO copy of the tables: the pointers point into the block, which must outlive the view and is
 *           read-only to it.
 *
 * The lib never allocates here (CLAUDE.md 12: the caller owns the output); the engine sizes the block from `need` and charges it to its ledger.
 */
#ifndef KGENOME_IMAGE_TABS_H
#define KGENOME_IMAGE_TABS_H

#include <stdint.h>
#include <kofcore.h>

#include <genotype/image/elf_types.h>
#include <genotype/image/pe_types.h>

/* The tag a bound view carries (kgenome_elf_info.tab_tag): its own address, mixed so that an all-zero or pointer-shaped garbage word is not it. */
static inline uint64_t kgenome_tab_tag(const void *view)
{
	return (uint64_t)(uintptr_t)view ^ 0x7ab1e5eed5a17ab1ull;
}

/* The most a block can be: a stack block for a caller that has no allocator and runs per candidate (image_embed.c), sized at the bound. */
#define KGENOME_ELF_TABS_MAX_BYTES ((uint64_t)KGENOME_ELF_MAX_SEGMENTS * sizeof(struct kgenome_elf_seg) + \
	(uint64_t)KGENOME_ELF_MAX_SECTIONS * (sizeof(struct kgenome_elf_sec) + 2u * sizeof(uint32_t)))
#define KGENOME_PE_TABS_MAX_BYTES ((uint64_t)KGENOME_PE_MAX_SECTIONS * sizeof(struct kgenome_pe_sec))

/* ---- ELF ---- */

/* How many segments and sections `file`'s header lets a parse fill: min(claimed, KGENOME_ELF_MAX_*, entries that fit in the file). 0 and 0 for
 * anything that is not an ELF. */
void kgenome_elf_tabs_need(kof_buf file, uint32_t *n_seg, uint32_t *n_sec);
uint64_t kgenome_elf_tabs_bytes(uint32_t n_seg, uint32_t n_sec);
/* `mem` is `kgenome_elf_tabs_bytes(n_seg, n_sec)` bytes, 8-aligned, or NULL with both counts 0 (a view with no tables: every table reads empty and a
 * parse says it cut them). A count past KGENOME_ELF_MAX_* is the maximum. */
void kgenome_elf_info_bind(struct kgenome_elf_info *info, void *mem, uint32_t n_seg, uint32_t n_sec);
int kgenome_elf_info_copy(struct kgenome_elf_info *dst, const struct kgenome_elf_info *src);
uint64_t kgenome_elf_info_packed(const struct kgenome_elf_info *info);
uint64_t kgenome_elf_info_pack(const struct kgenome_elf_info *info, void *out, uint64_t cap);
int kgenome_elf_info_unpack(struct kgenome_elf_info *dst, const void *blob, uint64_t n);

/* ---- PE ---- */

void kgenome_pe_tabs_need(kof_buf file, uint32_t *n_sec);
uint64_t kgenome_pe_tabs_bytes(uint32_t n_sec);
void kgenome_pe_info_bind(struct kgenome_pe_info *info, void *mem, uint32_t n_sec);
int kgenome_pe_info_copy(struct kgenome_pe_info *dst, const struct kgenome_pe_info *src);
uint64_t kgenome_pe_info_packed(const struct kgenome_pe_info *info);
uint64_t kgenome_pe_info_pack(const struct kgenome_pe_info *info, void *out, uint64_t cap);
int kgenome_pe_info_unpack(struct kgenome_pe_info *dst, const void *blob, uint64_t n);

#endif /* KGENOME_IMAGE_TABS_H */
