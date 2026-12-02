/*
 * image_tabs.c - bind, copy, pack and unpack of the tables of an ELF or PE view (image_tabs.h). Plain struct work: nothing here reads a file.
 *
 * A block is [segments][sections][sh_link][sh_info] for an ELF and [sections] for a PE, each part exactly as long as its count, so the block
 * a pack writes is the block a bind of the same counts would be handed.
 */
#include <genotype/image/image_tabs.h>
#include <genotype/image/elf_types.h>
#include <genotype/image/pe_types.h>
#include <string.h>

static uint32_t cap_to(uint32_t n, uint32_t max)
{
	return n < max ? n : max;
}

/* ---- ELF ---- */

uint64_t kgenome_elf_tabs_bytes(uint32_t n_seg, uint32_t n_sec)
{
	n_seg = cap_to(n_seg, KGENOME_ELF_MAX_SEGMENTS);
	n_sec = cap_to(n_sec, KGENOME_ELF_MAX_SECTIONS);
	return (uint64_t)n_seg * sizeof(struct kgenome_elf_seg) + (uint64_t)n_sec * (sizeof(struct kgenome_elf_sec) + 2u * sizeof(uint32_t));
}

void kgenome_elf_info_bind(struct kgenome_elf_info *info, void *mem, uint32_t n_seg, uint32_t n_sec)
{
	uint8_t *p = mem;

	if (!info)
		return;
	if (!mem) {
		n_seg = n_sec = 0;
	}
	n_seg = cap_to(n_seg, KGENOME_ELF_MAX_SEGMENTS);
	n_sec = cap_to(n_sec, KGENOME_ELF_MAX_SECTIONS);
	info->seg = n_seg ? (struct kgenome_elf_seg *)(void *)p : NULL;
	p += (uint64_t)n_seg * sizeof(struct kgenome_elf_seg);
	info->sec = n_sec ? (struct kgenome_elf_sec *)(void *)p : NULL;
	p += (uint64_t)n_sec * sizeof(struct kgenome_elf_sec);
	info->sec_link = n_sec ? (uint32_t *)(void *)p : NULL;
	p += (uint64_t)n_sec * sizeof(uint32_t);
	info->sec_info = n_sec ? (uint32_t *)(void *)p : NULL;
	info->seg_cap = n_seg;
	info->sec_cap = n_sec;
	info->tab_tag = kgenome_tab_tag(info);
	info->seg_count = info->seg_count < n_seg ? info->seg_count : n_seg;
	info->sec_count = info->sec_count < n_sec ? info->sec_count : n_sec;
}

/* The tables of `src` (its counts) into `dst`'s own, and `dst`'s binding kept; the rest of the struct is `src`'s. A destination that holds fewer
 * entries than the source counts gets what fits, its counts say so, and the answer is 0 (a view that lost entries is said, not passed). */
int kgenome_elf_info_copy(struct kgenome_elf_info *dst, const struct kgenome_elf_info *src)
{
	struct kgenome_elf_seg *seg = dst->seg;
	struct kgenome_elf_sec *sec = dst->sec;
	uint32_t *lk = dst->sec_link, *in = dst->sec_info;
	const uint32_t scap = dst->seg_cap, ccap = dst->sec_cap;
	uint32_t ns = src->seg_count < scap ? src->seg_count : scap;
	uint32_t nc = src->sec_count < ccap ? src->sec_count : ccap;
	const int whole = ns == src->seg_count && nc == src->sec_count;

	if (dst == src)
		return 1;
	if (dst->tab_tag != kgenome_tab_tag(dst))
		return 0;       /* not bound to this view: nothing to copy into */
	*dst = *src;
	dst->seg = seg;
	dst->sec = sec;
	dst->sec_link = lk;
	dst->sec_info = in;
	dst->seg_cap = scap;
	dst->sec_cap = ccap;
	dst->tab_tag = kgenome_tab_tag(dst);
	dst->seg_count = ns;
	dst->sec_count = nc;
	if (ns)
		memcpy(seg, src->seg, (size_t)ns * sizeof *seg);
	if (nc) {
		memcpy(sec, src->sec, (size_t)nc * sizeof *sec);
		memcpy(lk, src->sec_link, (size_t)nc * sizeof *lk);
		memcpy(in, src->sec_info, (size_t)nc * sizeof *in);
	}
	return whole;
}

uint64_t kgenome_elf_info_packed(const struct kgenome_elf_info *info)
{
	return sizeof *info + kgenome_elf_tabs_bytes(info->seg_count, info->sec_count);
}

/* The struct (its pointers cleared: they mean nothing in a block that moves) and the used part of each table. Returns the bytes written, 0 when
 * `cap` is smaller than kgenome_elf_info_packed. */
uint64_t kgenome_elf_info_pack(const struct kgenome_elf_info *info, void *out, uint64_t cap)
{
	const uint64_t n = kgenome_elf_info_packed(info);
	struct kgenome_elf_info *h = out;

	if (!out || cap < n)
		return 0;
	*h = *info;
	h->seg = NULL;
	h->sec = NULL;
	h->sec_link = h->sec_info = NULL;
	h->seg_cap = h->seg_count;
	h->sec_cap = h->sec_count;
	kgenome_elf_info_bind(h, (uint8_t *)out + sizeof *h, h->seg_count, h->sec_count);
	if (h->seg_count)
		memcpy(h->seg, info->seg, (size_t)h->seg_count * sizeof *h->seg);
	if (h->sec_count) {
		memcpy(h->sec, info->sec, (size_t)h->sec_count * sizeof *h->sec);
		memcpy(h->sec_link, info->sec_link, (size_t)h->sec_count * sizeof *h->sec_link);
		memcpy(h->sec_info, info->sec_info, (size_t)h->sec_count * sizeof *h->sec_info);
	}
	/* a packed view carries no pointer: the block can move and be read again */
	h->seg = NULL;
	h->sec = NULL;
	h->sec_link = h->sec_info = NULL;
	return n;
}

/* A view over `blob` (what pack wrote, n bytes): its tables are in the block, not copied, and read-only to the view. 0 when the block is not a pack
 * of this size (a count past the bound, a length that is not the one its counts give). */
int kgenome_elf_info_unpack(struct kgenome_elf_info *dst, const void *blob, uint64_t n)
{
	struct kgenome_elf_info h;
	uint32_t ns, nc;

	/* The tables are read in place, so the block must be aligned for them; the header is copied out first, never read through a cast of an address
	 * that may not be aligned (a block is bytes from outside: a pack of a description, or whatever a caller passes). */
	if (!dst || !blob || n < sizeof h || ((uintptr_t)blob & (sizeof(uint64_t) - 1u)))
		return 0;
	memcpy(&h, blob, sizeof h);
	ns = h.seg_count;
	nc = h.sec_count;
	if (ns > KGENOME_ELF_MAX_SEGMENTS || nc > KGENOME_ELF_MAX_SECTIONS || n != sizeof h + kgenome_elf_tabs_bytes(ns, nc))
		return 0;
	*dst = h;
	/* the block is the view's for its life and nothing writes through these pointers (a reader holds the view const) */
	kgenome_elf_info_bind(dst, (void *)(uintptr_t)((const uint8_t *)blob + sizeof h), ns, nc);
	dst->seg_count = ns;
	dst->sec_count = nc;
	return 1;
}

/* ---- PE ---- */

uint64_t kgenome_pe_tabs_bytes(uint32_t n_sec)
{
	return (uint64_t)cap_to(n_sec, KGENOME_PE_MAX_SECTIONS) * sizeof(struct kgenome_pe_sec);
}

void kgenome_pe_info_bind(struct kgenome_pe_info *info, void *mem, uint32_t n_sec)
{
	if (!info)
		return;
	if (!mem)
		n_sec = 0;
	n_sec = cap_to(n_sec, KGENOME_PE_MAX_SECTIONS);
	info->sec = n_sec ? (struct kgenome_pe_sec *)mem : NULL;
	info->sec_cap = n_sec;
	info->tab_tag = kgenome_tab_tag(info);
	info->sec_count = info->sec_count < n_sec ? info->sec_count : n_sec;
}

int kgenome_pe_info_copy(struct kgenome_pe_info *dst, const struct kgenome_pe_info *src)
{
	struct kgenome_pe_sec *sec = dst->sec;
	const uint32_t cap = dst->sec_cap;
	const uint32_t n = src->sec_count < cap ? src->sec_count : cap;

	if (dst == src)
		return 1;
	if (dst->tab_tag != kgenome_tab_tag(dst))
		return 0;       /* not bound to this view: nothing to copy into */
	*dst = *src;
	dst->sec = sec;
	dst->sec_cap = cap;
	dst->tab_tag = kgenome_tab_tag(dst);
	dst->sec_count = n;
	if (n)
		memcpy(sec, src->sec, (size_t)n * sizeof *sec);
	return n == src->sec_count;
}

uint64_t kgenome_pe_info_packed(const struct kgenome_pe_info *info)
{
	return sizeof *info + kgenome_pe_tabs_bytes(info->sec_count);
}

uint64_t kgenome_pe_info_pack(const struct kgenome_pe_info *info, void *out, uint64_t cap)
{
	const uint64_t n = kgenome_pe_info_packed(info);
	struct kgenome_pe_info *h = out;

	if (!out || cap < n)
		return 0;
	*h = *info;
	if (h->sec_count)
		memcpy((uint8_t *)out + sizeof *h, info->sec, (size_t)h->sec_count * sizeof *info->sec);
	h->sec = NULL;
	h->sec_cap = h->sec_count;
	return n;
}

int kgenome_pe_info_unpack(struct kgenome_pe_info *dst, const void *blob, uint64_t n)
{
	struct kgenome_pe_info h;
	uint32_t ns;

	if (!dst || !blob || n < sizeof h || ((uintptr_t)blob & (sizeof(uint64_t) - 1u)))
		return 0;       /* aligned for the table read in place, and the header copied out (see the ELF one) */
	memcpy(&h, blob, sizeof h);
	ns = h.sec_count;
	if (ns > KGENOME_PE_MAX_SECTIONS || n != sizeof h + kgenome_pe_tabs_bytes(ns))
		return 0;
	*dst = h;
	kgenome_pe_info_bind(dst, (void *)(uintptr_t)((const uint8_t *)blob + sizeof h), ns);
	dst->sec_count = ns;
	return 1;
}
