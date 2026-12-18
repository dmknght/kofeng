/*
 * elf_image.c - the structure of an ELF: header, program and section tables,
 * claims, and the tables walked on demand (symbols, imports, relocations).
 *
 * The BODY of what libkofeng/analyzers/parsers/binaries/elf/elf_parse.c was.
 * What stayed there is the engine side: the scan-region partition
 * (elf_resolve_scan), the names for tools and kof_elf_parse, the adapter that
 * calls kgenome_elf_image_parse and attaches the partition. Nothing here includes
 * the engine. The original file comment follows, unchanged.
 */

/*
 * elf_parse.c - ELF header, program header and section header collector.
 *
 * Segments are read before sections and treated as authoritative. That is not
 * an ordering convenience: the kernel loader needs only the program headers, so
 * an object whose section table has been stripped or forged still runs. Any
 * reasoning about what executes should come from segments, with section
 * disagreement reported as signal rather than resolved silently.
 *
 * Two rules hold throughout:
 *
 *   - never fail, always describe. A malformed field produces an anomaly bit,
 *     not an early return. Refusing would go blind on exactly the inputs worth
 *     looking at, and the malformation is itself evidence.
 *
 *   - every read goes through kofcore. No pointer arithmetic, no local bounds
 *     checks, and no count taken from the file is trusted before it is clamped.
 */

#include "elf_image.h"
#include "elf_private.h"
#include <kofcmp.h>
#include <kofdebug.h>
#include <rangelist.h>
#include <kgenome_budget.h>   /* the caller's ledger the table is charged to */

#include <stddef.h>
#include <stdlib.h>
#include <string.h>


/* See elf.h for which view is which, and why both exist. */
int kgenome_elf_seg_is_code(const struct kgenome_elf_seg *g)
{
	return g->type == KGENOME_ELF_PT_LOAD && (g->perm & KGENOME_PERM_X) != 0;
}

uint64_t kgenome_elf_seg_extent(const struct kgenome_elf_seg *g, uint64_t obj_size,
			    uint64_t *off)
{
	*off = g->file_off;
	return kof_clip_len(obj_size, g->file_off, g->file_size);
}

int kgenome_elf_sec_is_code(const struct kgenome_elf_sec *s)
{
	return s->type == KGENOME_ELF_SHT_PROGBITS && (s->flags & KGENOME_ELF_SHF_EXEC) != 0;
}

int kgenome_elf_sec_is_stub(const struct kgenome_elf_info *e, uint32_t i)
{
	uint32_t k, home = e->sec_count;
	uint64_t best = 0;

	if (!e->valid || i >= e->sec_count || i >= KGENOME_ELF_MAX_SECTIONS ||
	    !kgenome_elf_sec_is_code(&e->sec[i]))
		return 0;
	/* The program's own code is the executable section the entry point is in; the
	 * others are the loader's and the linker's (.init, .fini, the PLT, ...). */
	for (k = 0; e->entry_addr && k < e->sec_count && k < KGENOME_ELF_MAX_SECTIONS; k++) {
		const struct kgenome_elf_sec *s = &e->sec[k];

		if (kgenome_elf_sec_is_code(s) && e->entry_addr >= s->mem_addr &&
		    e->entry_addr - s->mem_addr < s->file_size) {
			home = k;
			break;
		}
	}
	/* An entry in none (a shared library has e_entry 0, a packed file can point into
	 * data) says nothing about which is which: the body is then the largest executable
	 * section, a decision by size and never by name. It only decides which sections are
	 * stubs, never whether an import has one. */
	if (home >= e->sec_count)
		for (k = 0; k < e->sec_count && k < KGENOME_ELF_MAX_SECTIONS; k++)
			if (kgenome_elf_sec_is_code(&e->sec[k]) && e->sec[k].file_size >= best) {
				best = e->sec[k].file_size;
				home = k;
			}
	return home < e->sec_count && home != i;
}

uint64_t kgenome_elf_sec_extent(const struct kgenome_elf_sec *s, uint64_t obj_size,
			    uint64_t *off)
{
	*off = s->file_off;
	return kof_clip_len(obj_size, s->file_off, s->file_size);
}

static uint32_t perm_from_pflags(uint32_t f)
{
	uint32_t p = 0;
	if (f & KGENOME_ELF_PF_X) p |= KGENOME_PERM_X;
	if (f & KGENOME_ELF_PF_W) p |= KGENOME_PERM_W;
	if (f & KGENOME_ELF_PF_R) p |= KGENOME_PERM_R;
	return p;
}

/*
 * Normalise e_machine. Only the common tier uses this; a module that needs the
 * exact value reads e_machine from the ELF view, where the constant it compares
 * against is an ELF constant and therefore comparable.
 *
 * MIPS and RISC-V name one machine for both widths, so the class decides which it
 * is. PowerPC names two. Getting the width from the class rather than defaulting
 * to 64 is what makes an m32 object report m32 instead of being filed with m64 -
 * and a precondition on architecture is only worth declaring if it is that exact.
 */
static uint8_t arch_from_machine(uint16_t m, int is64)
{
	switch (m) {
	case KGENOME_ELFRAW_EM_386:     return KGENOME_ARCH_X86;
	case KGENOME_ELFRAW_EM_X86_64:  return KGENOME_ARCH_X86_64;
	case KGENOME_ELFRAW_EM_ARM:     return KGENOME_ARCH_ARM;
	case KGENOME_ELFRAW_EM_AARCH64: return KGENOME_ARCH_ARM64;
	case KGENOME_ELFRAW_EM_RISCV:   return is64 ? KGENOME_ARCH_RISCV64 : KGENOME_ARCH_RISCV32;
	case KGENOME_ELFRAW_EM_MIPS:    return is64 ? KGENOME_ARCH_MIPS64  : KGENOME_ARCH_MIPS;
	case KGENOME_ELFRAW_EM_PPC:     return KGENOME_ARCH_PPC;
	case KGENOME_ELFRAW_EM_PPC64:   return KGENOME_ARCH_PPC64;
	/*
	 * ARC IS THREE MACHINE NUMBERS FOR ONE ARCHITECTURE. 45 is the
	 * original, 93 is ARCompact and 195 is ARCv2; a toolchain picks one and
	 * a rule written about "arc" means whichever it was built with. They
	 * are not different targets to anything that reads this - a precondition
	 * on architecture is about which instruction set the bytes are, and all
	 * three are ARC.
	 */
	case KGENOME_ELFRAW_EM_ARC:
	case KGENOME_ELFRAW_EM_ARC_COMPACT:
	case KGENOME_ELFRAW_EM_ARC_COMPACT2: return KGENOME_ARCH_ARC;
	/*
	 * The rest of the cross-compile set a botnet makefile ships. See
	 * KGENOME_ARCH_LIST for the counts these were chosen from and for the
	 * three that were deliberately left reporting OTHER.
	 */
	case KGENOME_ELFRAW_EM_SH:      return KGENOME_ARCH_SH;
	case KGENOME_ELFRAW_EM_68K:     return KGENOME_ARCH_M68K;
	/* v8plus is 32-bit SPARC with v9 instructions available; the object
	 * is still a 32-bit one and every existing pair in this switch is
	 * split by width. */
	case KGENOME_ELFRAW_EM_SPARC:
	case KGENOME_ELFRAW_EM_SPARC32PLUS: return KGENOME_ARCH_SPARC;
	case KGENOME_ELFRAW_EM_SPARCV9: return KGENOME_ARCH_SPARC64;
	case KGENOME_ELFRAW_EM_MICROBLAZE: return KGENOME_ARCH_MICROBLAZE;
	case KGENOME_ELFRAW_EM_XTENSA:  return KGENOME_ARCH_XTENSA;
	case KGENOME_ELFRAW_EM_CRIS:    return KGENOME_ARCH_CRIS;
	case KGENOME_ELFRAW_EM_OPENRISC: return KGENOME_ARCH_OR1K;
	default:         return KGENOME_ARCH_OTHER;
	}
}

/* FNV-1a over a NUL terminated name, bounded by the buffer it lives in. Used so
 * a name comparison survives the truncation applied to the stored copy. */
static uint32_t name_hash(kof_buf strtab, uint64_t off, int *out_truncated)
{
	uint32_t h = KOF_HASH_INIT;
	uint64_t i;

	*out_truncated = 0;
	for (i = 0; i < KGENOME_ELF_SECNAME_SCAN; i++) {
		uint8_t c;
		if (!kof_rd_u8(strtab, off + i, &c) || c == 0)
			break;
		h = kof_hash_step(h, c);
	}
	/*
	 * Truncated whether the name outran the stored copy or the scan bound: both
	 * mean the printed name is shorter than the real one, and the second is also
	 * how a hostile string table is stopped from being scanned end to end. See
	 * KGENOME_ELF_SECNAME_SCAN.
	 */
	if (i >= KGENOME_ELF_SECNAME_MAX)
		*out_truncated = 1;
	return h;
}

/*
 * Read one program header. The field order differs between classes in a way
 * that is easy to get wrong: p_flags sits after p_type in ELF64 but after
 * p_memsz in ELF32. Keeping both layouts in one place makes the difference
 * reviewable instead of scattered.
 */
static int read_phdr(kof_buf ph, int is64, int be, struct kgenome_elf_seg *s,
		     uint32_t *out_flags)
{
	if (is64) {
		return kof_rd_u32(ph,  0, be, &s->type)      &&
		       kof_rd_u32(ph,  4, be, out_flags)     &&
		       kof_rd_u64(ph,  8, be, &s->file_off)  &&
		       kof_rd_u64(ph, 16, be, &s->mem_addr)  &&
		       kof_rd_u64(ph, 32, be, &s->file_size) &&
		       kof_rd_u64(ph, 40, be, &s->mem_size);
	}
	{
		uint32_t off32, vaddr32, filesz32, memsz32;
		if (!(kof_rd_u32(ph,  0, be, &s->type)  &&
		      kof_rd_u32(ph,  4, be, &off32)    &&
		      kof_rd_u32(ph,  8, be, &vaddr32)  &&
		      kof_rd_u32(ph, 16, be, &filesz32) &&
		      kof_rd_u32(ph, 20, be, &memsz32)  &&
		      kof_rd_u32(ph, 24, be, out_flags)))
			return 0;
		s->file_off  = off32;
		s->mem_addr  = vaddr32;
		s->file_size = filesz32;
		s->mem_size  = memsz32;
		return 1;
	}
}

/* sh_link and sh_info, which sit after the fields the section needs to be counted at
 * all: a caller handing a SHORTER buffer than a whole header gets the two words zero, which no
 * consumer reads as a link. (parse_sections never does: kof_slice answers an empty buffer for a header
 * that is not wholly inside the object, so a cut header is the end of the table, said - the comment
 * here used to promise a section, image_elf_attack Q2.) */
static int link_info(kof_buf sh, uint64_t at, int be, uint32_t *link, uint32_t *info)
{
	if (!kof_rd_u32(sh, at, be, link))
		*link = 0;
	if (!kof_rd_u32(sh, at + 4u, be, info))
		*info = 0;
	return 1;
}

/* Read one section header. Returns the name index separately: resolving it
 * needs the string table, which is itself one of the sections. */
static int read_shdr(kof_buf sh, int is64, int be, struct kgenome_elf_sec *s,
		     uint32_t *out_name_idx, uint32_t *out_link, uint32_t *out_info)
{
	if (is64) {
		return kof_rd_u32(sh,  0, be, out_name_idx)  &&
		       kof_rd_u32(sh,  4, be, &s->type)      &&
		       kof_rd_u64(sh,  8, be, &s->flags)     &&
		       kof_rd_u64(sh, 16, be, &s->mem_addr)  &&
		       kof_rd_u64(sh, 24, be, &s->file_off)  &&
		       kof_rd_u64(sh, 32, be, &s->file_size) &&
		       link_info(sh, 40, be, out_link, out_info) &&
		       (kof_rd_u64(sh, 48, be, &s->align) || (s->align = 0, 1));
	}
	{
		uint32_t flags32, addr32, off32, size32;
		if (!(kof_rd_u32(sh,  0, be, out_name_idx) &&
		      kof_rd_u32(sh,  4, be, &s->type)     &&
		      kof_rd_u32(sh,  8, be, &flags32)     &&
		      kof_rd_u32(sh, 12, be, &addr32)      &&
		      kof_rd_u32(sh, 16, be, &off32)       &&
		      kof_rd_u32(sh, 20, be, &size32)      &&
		      link_info(sh, 24, be, out_link, out_info)))
			return 0;
		s->flags     = flags32;
		s->mem_addr  = addr32;
		s->file_off  = off32;
		s->file_size = size32;
		{
			uint32_t al32 = 0;

			s->align = kof_rd_u32(sh, 32, be, &al32) ? al32 : 0;      /* sh_addralign: unread is 0, not a bad header */
		}
		return 1;
	}
}

/* Overlap in the virtual address space of two PT_LOAD segments. */
static int vaddr_overlap(const struct kgenome_elf_seg *a, const struct kgenome_elf_seg *b)
{
	uint64_t a_end, b_end;
	if (a->mem_size == 0 || b->mem_size == 0)
		return 0;
	/* mem_size is untrusted; saturate instead of wrapping. */
	a_end = kof_sat_add(a->mem_addr, a->mem_size);
	b_end = kof_sat_add(b->mem_addr, b->mem_size);
	return a->mem_addr < b_end && b->mem_addr < a_end;
}

static void parse_sections(kof_buf file, struct kgenome_elf_info *info,
			   int is64, int be, uint64_t *anom)
{
	uint64_t shdr_size = is64 ? KGENOME_ELFRAW_SHDR64_SIZE : KGENOME_ELFRAW_SHDR32_SIZE;
	uint32_t name_idx[KGENOME_ELF_MAX_SECTIONS];
	kof_buf strtab;
	uint32_t i;

	if (info->shentsize != 0 && info->shentsize != shdr_size)
		*anom |= KGENOME_ELF_ANOM_SHENTSIZE_ODD;

	info->shnum = info->shnum_claimed;
	if (info->shnum > KGENOME_ELF_MAX_SECTIONS) {
		info->shnum = KGENOME_ELF_MAX_SECTIONS;
		*anom |= KGENOME_ELF_ANOM_SHNUM_CLAMPED;
	}
	if (info->shnum != 0 && info->shoff >= file.n) {
		*anom |= KGENOME_ELF_ANOM_SHOFF_PAST_EOF;
		info->shnum = 0;
	}
	if (info->shnum == 0) {
		/* Stripped, or the table was unusable. Either way the section
		 * view is absent and only segments can be trusted. */
		*anom |= KGENOME_ELF_ANOM_SECTAB_MISSING;
		return;
	}

	/*
	 * Stride by the size this class mandates, not by the header's claim: a
	 * wrong shentsize would otherwise walk arbitrary offsets. The claim is
	 * still reported.
	 */
	for (i = 0; i < info->shnum; i++) {
		kof_buf sh = kof_slice(file, info->shoff + i * shdr_size,
				       shdr_size);
		struct kgenome_elf_sec *s = &info->sec[info->sec_count];

		if (sh.n == 0) {
			*anom |= KGENOME_ELF_ANOM_SEC_PAST_EOF;
			break;
		}
		/* The caller's table is full and the file has more: cut, and said (the count past the bound was said above). Past the end of the
		 * file came first, so a header that lies about its count still reads SEC_PAST_EOF, as it always did. */
		if (info->sec_count >= info->sec_cap) {
			*anom |= KGENOME_ELF_ANOM_SHNUM_CLAMPED;
			break;
		}
		memset(s, 0, sizeof *s);
		if (!read_shdr(sh, is64, be, s, &name_idx[info->sec_count],
			       &info->sec_link[info->sec_count],
			       &info->sec_info[info->sec_count])) {
			*anom |= KGENOME_ELF_ANOM_SEC_PAST_EOF;
			break;
		}

		/* SHT_NOBITS occupies no file bytes, so its file_off says
		 * nothing and must not be range checked as if it did. */
		if (s->type != KGENOME_ELF_SHT_NOBITS && s->type != KGENOME_ELF_SHT_NULL &&
		    !kof_in_range(file, s->file_off, s->file_size))
			*anom |= KGENOME_ELF_ANOM_SEC_PAST_EOF;

		info->sec_count++;
	}

	/* Resolve names. The string table is one of the sections just read, so
	 * this cannot be folded into the loop above. */
	if (info->shstrndx == KGENOME_ELF_SHN_UNDEF || info->shstrndx >= info->sec_count) {
		if (info->shstrndx != KGENOME_ELF_SHN_UNDEF)
			*anom |= KGENOME_ELF_ANOM_SHSTRNDX_BAD;
		return;
	}

	strtab = kof_slice(file, info->sec[info->shstrndx].file_off,
			   info->sec[info->shstrndx].file_size);
	if (strtab.n == 0) {
		*anom |= KGENOME_ELF_ANOM_SHSTRNDX_BAD;
		return;
	}

	for (i = 0; i < info->sec_count; i++) {
		struct kgenome_elf_sec *s = &info->sec[i];
		int truncated = 0;
		uint32_t k;

		if (name_idx[i] >= strtab.n) {
			*anom |= KGENOME_ELF_ANOM_SECNAME_UNREAD;
			continue;
		}
		s->name_hash = name_hash(strtab, name_idx[i], &truncated);
		if (truncated)
			*anom |= KGENOME_ELF_ANOM_SECNAME_TRUNC;

		for (k = 0; k + 1 < KGENOME_ELF_SECNAME_MAX; k++) {
			uint8_t c;
			if (!kof_rd_u8(strtab, name_idx[i] + k, &c) || c == 0)
				break;
			s->name[k] = (char)c;
		}
		s->name[k] = 0;
	}
}

/*
 * Region resolution.
 *
 * Nothing is stored on the context. Every range is computed from info->seg[] and
 * info->sec[], which the parse already filled and which hold every fact needed. A
 * stored region table was tried and removed: it duplicated resident data, so it could
 * disagree with its source, and it needed a cap on extents per region - which for a
 * complement like UNCLAIMED meant merging across claimed bytes.
 *
 * The five ELF regions partition the object: HEADERS, CODE, DATA, NOLOAD and
 * UNCLAIMED cover every byte and overlap in none. So OR-ing bits together scans no
 * byte twice, which is why coalescing is all the deduplication a union needs.
 */

static uint64_t front_end(const struct kgenome_elf_info *e);

/*
 * Settle which bytes each structure owns.
 *
 * The regions have to be disjoint or they are not a partition, and ELF
 * guarantees the opposite: segments and sections describe the same file twice,
 * on purpose, and a normal object has them overlapping everywhere. What kept the
 * property before was one trim of DATA against the header block - one of four
 * ways two regions can collide, and generated hostile headers found the others
 * within twenty thousand tries:
 *
 *   an executable load at offset zero        CODE against HEADERS
 *   a non-allocated section inside a load    NOLOAD against CODE or DATA
 *   a section header table inside a load     HEADERS against CODE or DATA
 *   an executable and a data load overlapping   CODE against DATA
 *
 * So ownership is decided once, here, rather than by each region trimming
 * against whichever neighbour someone remembered. Claimants are taken in offset
 * order and the earlier one keeps the bytes; ties go to the more authoritative,
 * which is why the header block outranks a segment that also starts at zero.
 *
 * Front trimming alone is enough to leave every claim contiguous: sorted by
 * offset, a claimant can only ever collide with what is already behind it.
 *
 * What a structure declared stays in file_off and file_size for a module to read.
 * What it owns goes in claim_off and claim_len.
 */
enum {
	CL_HDR = 0,     /* the ELF header plus the program header table */
	CL_SHTAB,       /* the section header table */
	CL_SEG,         /* a PT_LOAD segment */
	CL_SEC          /* a section not covered by any load */
};

/* Which structure a settled claim belongs to, packed into the tag the settler
 * carries through: the kind in the low bits, the index above it. */
#define CL_TAG(kind, idx) (((uint32_t)(idx) << 2) | (uint32_t)(kind))
#define CL_KIND(tag)      ((tag) & 3u)
#define CL_IDX(tag)       ((tag) >> 2)

static void settle_claims(struct kgenome_elf_info *e, uint64_t obj_size)
{
	struct kof_claim c[2 + KGENOME_ELF_MAX_SEGMENTS + KGENOME_ELF_MAX_SECTIONS];
	const uint32_t cap = (uint32_t)(sizeof c / sizeof c[0]);
	uint32_t n = 0, i;

	e->hdr_claim_off = e->hdr_claim_len = 0;
	e->shtab_claim_off = e->shtab_claim_len = 0;
	for (i = 0; i < e->seg_count; i++)
		e->seg[i].claim_off = e->seg[i].claim_len = 0;
	for (i = 0; i < e->sec_count; i++)
		e->sec[i].claim_off = e->sec[i].claim_len = 0;

	c[n].off = 0;
	c[n].len = front_end(e);
	c[n].rank = CL_HDR;
	c[n].tag = CL_TAG(CL_HDR, 0);
	n++;

	if (e->shnum && e->shentsize) {
		c[n].off = e->shoff;
		c[n].len = (uint64_t)e->shnum * e->shentsize;
		c[n].rank = CL_SHTAB;
		c[n].tag = CL_TAG(CL_SHTAB, 0);
		n++;
	}
	for (i = 0; i < e->seg_count && n < cap; i++) {
		if (!kgenome_elf_seg_is_load(&e->seg[i]))
			continue;
		c[n].off = e->seg[i].file_off;
		c[n].len = e->seg[i].file_size;
		c[n].rank = CL_SEG;
		c[n].tag = CL_TAG(CL_SEG, i);
		n++;
	}
	for (i = 0; i < e->sec_count && n < cap; i++) {
		/*
		 * A section that will be loaded is normally left to the segment that
		 * loads it - two claims on the same bytes, and the segment is the one
		 * a loader acts on.
		 *
		 * Unless there are no segments. A relocatable object has none: a
		 * kernel module is ET_REL, its sections are the ONLY description of
		 * it, and skipping the allocatable ones left .text and .data claimed
		 * by nothing at all. On diamorphine.ko that put 6472 bytes - every
		 * byte of the module's actual code - into UNCLAIMED, with CODE and
		 * DATA empty, so the prefilter ruled out every module targeting ELF
		 * code before it ran. A Linux rootkit is exactly this file shape.
		 */
		if (e->sec[i].type == KGENOME_ELF_SHT_NULL || e->sec[i].type == KGENOME_ELF_SHT_NOBITS ||
		    !e->sec[i].file_size)
			continue;
		if (e->seg_count && (e->sec[i].flags & KGENOME_ELF_SHF_ALLOC))
			continue;
		c[n].off = e->sec[i].file_off;
		c[n].len = e->sec[i].file_size;
		c[n].rank = CL_SEC;
		c[n].tag = CL_TAG(CL_SEC, i);
		n++;
	}

	kof_rl_settle(c, n, obj_size);

	for (i = 0; i < n; i++) {
		uint32_t idx = CL_IDX(c[i].tag);

		switch (CL_KIND(c[i].tag)) {
		case CL_HDR:
			e->hdr_claim_off = c[i].got_off;
			e->hdr_claim_len = c[i].got_len;
			break;
		case CL_SHTAB:
			e->shtab_claim_off = c[i].got_off;
			e->shtab_claim_len = c[i].got_len;
			break;
		case CL_SEG:
			e->seg[idx].claim_off = c[i].got_off;
			e->seg[idx].claim_len = c[i].got_len;
			break;
		default:
			e->sec[idx].claim_off = c[i].got_off;
			e->sec[idx].claim_len = c[i].got_len;
			break;
		}
	}
}

/* End of the front header structures: the ELF header plus the program header
 * table. Where DATA starts, since the first load usually begins at offset 0 and
 * those bytes belong to HEADERS. */
static uint64_t front_end(const struct kgenome_elf_info *e)
{
	uint64_t h = (e->elf_class == KGENOME_ELFCLASS_64) ? KGENOME_ELFRAW_EHDR64_SIZE : KGENOME_ELFRAW_EHDR32_SIZE;

	if (e->phnum && e->phentsize) {
		uint64_t t = e->phoff + (uint64_t)e->phnum * e->phentsize;
		if (t > h)
			h = t;
	}
	return h;
}


/* The header fields the tables are found by, read once for the parse and for the question of how big they are (kgenome_elf_tabs_need): one
 * set of offsets, not two. A field the file is too short to hold stays 0, as the parse always left it. */
struct elf_hdr {
	uint64_t entry, phoff, shoff;
	uint32_t e_flags;
	uint16_t phentsize, phnum, shentsize, shnum, shstrndx;
};

static void elf_hdr_read(kof_buf file, int is64, int be, struct elf_hdr *h)
{
	memset(h, 0, sizeof *h);
	if (is64) {
		kof_rd_u64(file, 24, be, &h->entry);
		kof_rd_u64(file, 32, be, &h->phoff);
		kof_rd_u64(file, 40, be, &h->shoff);
		kof_rd_u16(file, 54, be, &h->phentsize);
		kof_rd_u16(file, 56, be, &h->phnum);
		kof_rd_u16(file, 58, be, &h->shentsize);
		kof_rd_u16(file, 60, be, &h->shnum);
		kof_rd_u16(file, 62, be, &h->shstrndx);
		kof_rd_u32(file, 48, be, &h->e_flags);
	} else {
		uint32_t v;

		if (kof_rd_u32(file, 24, be, &v)) h->entry = v;
		if (kof_rd_u32(file, 28, be, &v)) h->phoff = v;
		if (kof_rd_u32(file, 32, be, &v)) h->shoff = v;
		kof_rd_u16(file, 42, be, &h->phentsize);
		kof_rd_u16(file, 44, be, &h->phnum);
		kof_rd_u16(file, 46, be, &h->shentsize);
		kof_rd_u16(file, 48, be, &h->shnum);
		kof_rd_u16(file, 50, be, &h->shstrndx);
		kof_rd_u32(file, 36, be, &h->e_flags);
	}
}

/* How many entries of a table the file lets a parse fill: what the header claims, at most `max`, and no more than fit between the table's
 * offset and the end of the file at the class's own entry size (the stride the parse walks by, not the header's claim). */
static uint32_t elf_tab_fit(kof_buf file, uint64_t off, uint64_t claimed, uint64_t stride, uint32_t max)
{
	uint64_t n = claimed < max ? claimed : max;

	if (!n || off >= file.n)
		return 0;
	return (uint32_t)(n < (file.n - off) / stride ? n : (file.n - off) / stride);
}

void kgenome_elf_tabs_need(kof_buf file, uint32_t *n_seg, uint32_t *n_sec)
{
	struct elf_hdr h;
	uint8_t cls = 0, data = 0;
	int is64;

	*n_seg = *n_sec = 0;
	if (!kof_in_range(file, KGENOME_ELFRAW_EI_MAG0, 4) || memcmp(file.p + KGENOME_ELFRAW_EI_MAG0, kgenome_elf_magic, 4) != 0)
		return;
	kof_rd_u8(file, KGENOME_ELFRAW_EI_CLASS, &cls);
	kof_rd_u8(file, KGENOME_ELFRAW_EI_DATA, &data);
	is64 = cls == KGENOME_ELFRAW_ELFCLASS64;       /* any other class is read as 32 bit, as the parse does */
	elf_hdr_read(file, is64, data == KGENOME_ELFRAW_ELFDATA2MSB, &h);
	*n_seg = elf_tab_fit(file, h.phoff, h.phnum, is64 ? KGENOME_ELFRAW_PHDR64_SIZE : KGENOME_ELFRAW_PHDR32_SIZE, KGENOME_ELF_MAX_SEGMENTS);
	*n_sec = elf_tab_fit(file, h.shoff, h.shnum, is64 ? KGENOME_ELFRAW_SHDR64_SIZE : KGENOME_ELFRAW_SHDR32_SIZE, KGENOME_ELF_MAX_SECTIONS);
}

/*
 * IMPROVE embed-excess-1 (owner, 2026-11-01; NOTE ONLY, nothing built): the analysis of the file must compute the part of the file that is left over compared with what the headers point to
 * (the size): logical end = the greatest end of {ELF header, program header table, every PT_LOAD file extent, section header table, every non-NOBITS section}, each counted only when whole inside
 * the file; excess = EOF - logical end (the UNCLAIMED region computed below is NOT that: it is any gap anywhere). Measured (MalwareLab header scan): 214 files have a validated ELF header in
 * the excess, 200 of them the dataset-packed-elf `ward` stub + payload: the embedded ELF starts EXACTLY at the host's logical end (0xdb828 in the samples run) and the carve module cuts exactly the
 * size its header declares; the rule is trustworthy only when the tables are not flagged (SHSTRNDX_BAD, SEC/SHOFF/SEG/PHOFF_PAST_EOF, SECTAB_MISSING): on Ark the declared table lies and the tail is
 * the file's own .strtab. See IMPROVE appended-carve-1 (bases/decomp/appended_00.c) for the corpus numbers. */
int kgenome_elf_image_parse(kof_buf file, struct kgenome_elf_info *info,
		  struct kgenome_obj *obj)
{
	uint64_t anom = 0;
	int is64, be;
	uint64_t ehdr_size, phdr_size;
	uint8_t cls, data, ver, osabi, abiver;
	uint32_t i, j;

	/*
	 * Only the header and the counts are cleared. The segment and section
	 * arrays are left alone: nothing past seg_count or sec_count is ever
	 * read, and zeroing 11KB for every file in a scan would be pure waste.
	 */
	memset(info, 0, offsetof(struct kgenome_elf_info, seg));
	/* A view nobody bound to it, or a copy of one, has no tables: the pointers it holds are not read (kgenome_elf_info.tab_tag). */
	if (info->tab_tag != kgenome_tab_tag(info)) {
		info->seg = NULL;
		info->sec = NULL;
		info->sec_link = info->sec_info = NULL;
		info->seg_cap = info->sec_cap = 0;
		info->tab_tag = kgenome_tab_tag(info);
	}
	info->version = KGENOME_ELF_INFO_VERSION;
	info->min_vaddr = KGENOME_NA;
	info->kind = KGENOME_ELF_K_NONE;        /* appended past the arrays: assigned on every path */
	memset(&info->starts, 0, sizeof info->starts);

	obj->obj_size = file.n;
	obj->entry_off = KGENOME_NA;
	obj->arch = KGENOME_ARCH_ANY;
	obj->file_header = 0;
	obj->tables = NULL;     /* a new description has no tables yet: they are read from the contents after it (kgenome_obj.tables) */
	/* The engine's adapter (kof_elf_parse) clears the region resolver on the
	 * way in: a failed identification must not leave a resolver from a
	 * previous file on a reused context. KOF_SCAN_ALL still works without
	 * one, since the host answers that itself. */

	/* Magic is the only thing that decides "is this ELF". */
	if (!kof_in_range(file, KGENOME_ELFRAW_EI_MAG0, 4) ||
	    memcmp(file.p + KGENOME_ELFRAW_EI_MAG0, kgenome_elf_magic, 4) != 0) {
		info->anomalies = KGENOME_ELF_ANOM_BAD_MAGIC;
		return 0;
	}
	info->valid    = 1;
	obj->format = KGENOME_FMT_ELF;
	obj->file_header = info;

	if (!kof_rd_u8(file, KGENOME_ELFRAW_EI_CLASS, &cls))         cls = 0;
	if (!kof_rd_u8(file, KGENOME_ELFRAW_EI_DATA, &data))         data = 0;
	if (!kof_rd_u8(file, KGENOME_ELFRAW_EI_VERSION, &ver))       ver = 0;
	if (!kof_rd_u8(file, KGENOME_ELFRAW_EI_OSABI, &osabi))       osabi = 0;
	if (!kof_rd_u8(file, KGENOME_ELFRAW_EI_ABIVERSION, &abiver)) abiver = 0;

	info->os_abi      = osabi;
	info->abi_version = abiver;

	switch (cls) {
	case KGENOME_ELFRAW_ELFCLASS32: info->elf_class = KGENOME_ELFCLASS_32; is64 = 0; break;
	case KGENOME_ELFRAW_ELFCLASS64: info->elf_class = KGENOME_ELFCLASS_64; is64 = 1; break;
	default:
		info->elf_class = KGENOME_ELFCLASS_NONE;
		anom |= KGENOME_ELF_ANOM_BAD_CLASS;
		/* Assume 32 bit to keep collecting. Widths may be wrong but the
		 * anomaly says so, and partial facts beat none. */
		is64 = 0;
		break;
	}

	switch (data) {
	case KGENOME_ELFRAW_ELFDATA2LSB: info->elf_data = KGENOME_ELFDATA_LE; be = 0; break;
	case KGENOME_ELFRAW_ELFDATA2MSB: info->elf_data = KGENOME_ELFDATA_BE; be = 1; break;
	default:
		info->elf_data = KGENOME_ELFDATA_NONE;
		anom |= KGENOME_ELF_ANOM_BAD_ENDIAN;
		be = 0;
		break;
	}

	if (ver != KGENOME_ELFRAW_EV_CURRENT)
		anom |= KGENOME_ELF_ANOM_BAD_VERSION;

	ehdr_size = is64 ? KGENOME_ELFRAW_EHDR64_SIZE : KGENOME_ELFRAW_EHDR32_SIZE;
	phdr_size = is64 ? KGENOME_ELFRAW_PHDR64_SIZE : KGENOME_ELFRAW_PHDR32_SIZE;

	if (file.n < ehdr_size)
		anom |= KGENOME_ELF_ANOM_TRUNCATED_HEADER;

	/* Offsets 16..24 are class independent. */
	kof_rd_u16(file, 16, be, &info->e_type);
	/*
	 * e_type verbatim, as the prefilter's subtype. Here and not beside
	 * obj->format above, because that runs before the header has been read.
	 *
	 * Clamped to what a 32 bit mask can name; a value above it is one no module
	 * can have declared, so it matches nothing - the same treatment an
	 * architecture outside the mask already gets. Two objects in a 7221 file
	 * collection carry one.
	 */
	/* ONE CARRIER (PIPE-36, fixed 2026-12-06): `obj` is the head of the engine's context (kof_obj_ctx, kofctx.h), written here in place, so the
	 * prefilter's subtype is stored once; e_type above stays the header field the lib itself reads (kind, wrappers), the subtype is its clamp. */
	obj->subtype = info->e_type < 32u ? (uint8_t)info->e_type : 0xffu;
	kof_rd_u16(file, 18, be, &info->e_machine);
	kof_rd_u32(file, 20, be, &info->e_version);

	{
		struct elf_hdr h;

		elf_hdr_read(file, is64, be, &h);
		info->entry_addr = h.entry;
		info->phoff = h.phoff;
		info->shoff = h.shoff;
		info->phentsize = h.phentsize;
		info->phnum_claimed = h.phnum;
		info->shentsize = h.shentsize;
		info->shnum_claimed = h.shnum;
		info->shstrndx = h.shstrndx;
		info->e_flags = h.e_flags;
	}

	obj->arch = arch_from_machine(info->e_machine, is64);

	/* ---- program headers -------------------------------------------- */

	if (info->phnum_claimed == KGENOME_ELFRAW_PN_XNUM)
		anom |= KGENOME_ELF_ANOM_PHNUM_CLAMPED; /* real count is in shdr[0] */

	if (info->phentsize != 0 && info->phentsize != phdr_size)
		anom |= KGENOME_ELF_ANOM_PHENTSIZE_ODD;

	info->phnum = info->phnum_claimed;
	if (info->phnum > KGENOME_ELF_MAX_SEGMENTS) {
		info->phnum = KGENOME_ELF_MAX_SEGMENTS;
		anom |= KGENOME_ELF_ANOM_PHNUM_CLAMPED;
	}
	if (info->phnum != 0 && info->phoff >= file.n) {
		anom |= KGENOME_ELF_ANOM_PHOFF_PAST_EOF;
		info->phnum = 0;
	}

	for (i = 0; i < info->phnum; i++) {
		kof_buf ph = kof_slice(file, info->phoff + i * phdr_size,
				       phdr_size);
		struct kgenome_elf_seg *s = &info->seg[info->seg_count];
		uint32_t flags = 0;

		if (ph.n == 0) {
			anom |= KGENOME_ELF_ANOM_SEG_PAST_EOF;
			break;
		}
		/* the caller's table is full and the file has more: cut, and said (end of file first, as for the sections) */
		if (info->seg_count >= info->seg_cap) {
			anom |= KGENOME_ELF_ANOM_PHNUM_CLAMPED;
			break;
		}
		memset(s, 0, sizeof *s);
		if (!read_phdr(ph, is64, be, s, &flags)) {
			anom |= KGENOME_ELF_ANOM_SEG_PAST_EOF;
			break;
		}
		s->perm = perm_from_pflags(flags);
		info->seg_count++;

		if (s->type != KGENOME_ELF_PT_LOAD)
			continue;

		if (s->file_size > s->mem_size)
			anom |= KGENOME_ELF_ANOM_SEG_FILESZ_GT_MEM;
		if (!kof_in_range(file, s->file_off, s->file_size))
			anom |= KGENOME_ELF_ANOM_SEG_PAST_EOF;

		if (info->min_vaddr == KGENOME_NA || s->mem_addr < info->min_vaddr)
			info->min_vaddr = s->mem_addr;
		{
			uint64_t end = (s->mem_addr > UINT64_MAX - s->mem_size)
					? UINT64_MAX : s->mem_addr + s->mem_size;
			if (end > info->max_vaddr)
				info->max_vaddr = end;
		}
		info->load_count++;
	}

	/* Pairwise overlap over PT_LOAD only. seg_count is clamped, so bounded. */
	for (i = 0; i < info->seg_count && !(anom & KGENOME_ELF_ANOM_SEG_OVERLAP); i++) {
		if (info->seg[i].type != KGENOME_ELF_PT_LOAD)
			continue;
		for (j = i + 1; j < info->seg_count; j++) {
			if (info->seg[j].type != KGENOME_ELF_PT_LOAD)
				continue;
			if (vaddr_overlap(&info->seg[i], &info->seg[j])) {
				anom |= KGENOME_ELF_ANOM_SEG_OVERLAP;
				break;
			}
		}
	}

	/* ---- entry point ------------------------------------------------- */

	/*
	 * Three outcomes are kept distinct because they mean different things:
	 * not mapped at all, mapped but only as zero fill so the bytes are
	 * absent from the file, and mapped into a region that is not executable.
	 * Collapsing them would discard the strongest signals available here.
	 */
	/* KNOWN DEFECT ELF-ANOM-ENTRY-OUTSIDE-SECTIONS (2026-12-16, M) [sev M]: no bit says the entry lies outside every executable SECTION, nor that a PT_LOAD
	 * is covered by no section (bytes appended past the section layout); the anomaly list of a crypted ELF is empty. Trigger: varlab K1-K7 (entry 0x6008a0 in
	 * an added 0x230 B PT_LOAD, no section) - anom "-" on all; AUTO then gates on entropy only (K6 7.2 < 7.5, never emulated). Reproducer: readelf -lS
	 * /mnt/games/normtest/varlab/corpus/eragon.static.strip.K7. Fix: two bits, set only when the section table is present and unflagged; measure them on a
	 * clean corpus first (as ENTRY_ZERO was: 42%). An RWE segment alone is not a sure sign (owner); Inference: -N/omagic links one: keep it out. */
	if (info->entry_addr != 0 && info->load_count != 0) {
		int found = 0;
		for (i = 0; i < info->seg_count; i++) {
			const struct kgenome_elf_seg *s = &info->seg[i];
			uint64_t delta;

			if (s->type != KGENOME_ELF_PT_LOAD || info->entry_addr < s->mem_addr)
				continue;
			delta = info->entry_addr - s->mem_addr;
			if (delta >= s->mem_size)
				continue;

			found = 1;
			info->entry_perm = s->perm;
			if (!kgenome_elf_seg_is_code(s))
				anom |= KGENOME_ELF_ANOM_ENTRY_NOT_EXEC;

			if (delta >= s->file_size) {
				anom |= KGENOME_ELF_ANOM_ENTRY_ZEROFILL;
				obj->entry_off = KGENOME_BROKEN;
			} else {
				uint64_t off = s->file_off + delta;
				if (kof_in_range(file, off, 1))
					obj->entry_off = off;
				else {
					anom |= KGENOME_ELF_ANOM_SEG_PAST_EOF;
					obj->entry_off = KGENOME_BROKEN;
				}
			}
			break;
		}
		if (!found) {
			anom |= KGENOME_ELF_ANOM_ENTRY_UNMAPPED;
			obj->entry_off = KGENOME_BROKEN;
		}
	} else if (info->entry_addr != 0) {
		/* Declares an entry but has nothing loaded to resolve it in. */
		obj->entry_off = KGENOME_BROKEN;
	}

	/* ---- section headers -------------------------------------------- */

	parse_sections(file, info, is64, be, &anom);

	/* After every structure has been read, and before any region can be asked
	 * for: the regions are defined in terms of what settling decided. */
	settle_claims(info, file.n);

	/* WHAT THE OBJECT IS AND WHERE IT STARTS: decided once, from what was just read (elf_kind.c). */
	kgenome_elf_kind_decide(file, info);

	/*
	 * A zero entry point is only anomalous for an ET_EXEC (kind EXEC or EXEC_DYN). Measured over /usr/bin and
	 * /usr/lib, 535 of 1316 objects are shared libraries with a legitimately zero e_entry and 12 more are
	 * relocatable objects; an unconditional bit fires on 42% of clean files and discriminates nothing.
	 */
	if (info->entry_addr == 0 &&
	    (info->kind == KGENOME_ELF_K_EXEC || info->kind == KGENOME_ELF_K_EXEC_DYN))
		anom |= KGENOME_ELF_ANOM_ENTRY_ZERO;
	/* Relocatable objects have no PT_LOAD by design, and a truncated header already reports itself. Only
	 * an executable or shared object (every kind a loader maps) with nothing to load is odd. */
	if (info->load_count == 0 &&
	    (kgenome_elf_kind_program(info->kind) || info->kind == KGENOME_ELF_K_SHARED))
		anom |= KGENOME_ELF_ANOM_NO_LOAD_SEGMENT;

	/* The region resolver is NOT set here: the region partition is the engine's,
	 * attached by the adapter kof_elf_parse in elf_parse.c. */

	info->anomalies = anom;
	return 1;
}


const uint8_t kgenome_elf_magic[4] = { 0x7f, 'E', 'L', 'F' };   /* the one spelling: sniff, parse, xor-coded probe */
int kgenome_elf_sniff(kof_buf file)
{
	return file.n >= 4 && memcmp(file.p, kgenome_elf_magic, 4) == 0;
}

