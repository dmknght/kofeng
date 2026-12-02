/*
 * image_tabs_dos - THE BOUNDS OF THE SECTION AND SEGMENT TABLES (2026-12-02): what a hostile header can make a parse read or write.
 *
 * The tables are the caller's block, sized by kgenome_*_tabs_need and capped at 256 entries (a denial-of-service bound, not a format limit). Every case
 * here puts a CANARY after the block: a parse that writes one byte past what it was given, or an unpack that reads a table past its block, changes the
 * canary or faults under a sanitizer.
 *
 *   header claims 65535 entries in a file that holds none      need 0, nothing written, the cut said
 *   exactly 256 entries and 257                                 256 whole, no anomaly; 257 -> 256 and the clamp anomaly
 *   a table offset at 2^64 - 4096 and at the file's size        need 0, past-EOF anomaly, no read
 *   a header with entry size 0                                  the class's own stride, no division
 *   the caller binds fewer entries than the file holds          the parse fills what it was given and says it cut (clamp anomaly)
 *   a view nobody bound, or copied by assignment               reads as no tables, the parse answers
 *   pack / unpack                                               exactly the used size; a wrong length, a count past the bound, a misaligned block: refused
 */
#include <kgenome.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned fails;
#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

#define CANARY 0xa5u
#define CAN_N 64u

static void p16(uint8_t *b, size_t at, uint16_t v) { b[at] = (uint8_t)v; b[at + 1] = (uint8_t)(v >> 8); }
static void p32(uint8_t *b, size_t at, uint32_t v) { p16(b, at, (uint16_t)v); p16(b, at + 2, (uint16_t)(v >> 16)); }
static void p64(uint8_t *b, size_t at, uint64_t v) { p32(b, at, (uint32_t)v); p32(b, at + 4, (uint32_t)(v >> 32)); }

/* A block of `bytes` followed by CAN_N canary bytes; the block is what a bind is given. */
struct blk {
	uint8_t *mem;           /* 8-aligned */
	size_t   bytes;
};

static int blk_make(struct blk *b, uint64_t bytes)
{
	b->bytes = (size_t)bytes;
	b->mem = aligned_alloc(8, ((size_t)bytes + CAN_N + 7u) & ~(size_t)7u);
	if (!b->mem)
		return 0;
	memset(b->mem, 0, b->bytes);
	memset(b->mem + b->bytes, CANARY, CAN_N);
	return 1;
}

static int blk_intact(const struct blk *b)
{
	size_t i;

	for (i = 0; i < CAN_N; i++)
		if (b->mem[b->bytes + i] != CANARY)
			return 0;
	return 1;
}

/* ---- ELF64 little endian: `nph` program headers at 64, `nsh` section headers at `shoff`, the file `n` bytes ---- */

static uint8_t elf_a[1u << 16];

static size_t elf_make(unsigned nph, unsigned nsh, uint64_t shoff, size_t n, unsigned shentsize)
{
	memset(elf_a, 0, sizeof elf_a);
	memcpy(elf_a, "\177ELF\2\1\1", 7);
	p16(elf_a, 16, 2);
	p16(elf_a, 18, 62);
	p32(elf_a, 20, 1);
	p64(elf_a, 32, 64);                     /* e_phoff */
	p64(elf_a, 40, shoff);                  /* e_shoff */
	p16(elf_a, 52, 64);
	p16(elf_a, 54, 56);
	p16(elf_a, 56, (uint16_t)nph);
	p16(elf_a, 58, (uint16_t)shentsize);
	p16(elf_a, 60, (uint16_t)nsh);
	return n;
}

static int elf_parse_with(const struct blk *b, uint32_t ns, uint32_t nc, size_t n, struct kgenome_elf_info *info)
{
	struct kgenome_obj o;

	memset(&o, 0, sizeof o);
	memset(info, 0, sizeof *info);
	kgenome_elf_info_bind(info, b->mem, ns, nc);
	return kgenome_elf_image_parse(kof_buf_make(elf_a, n), info, &o);
}

static void elf_cases(void)
{
	struct kgenome_elf_info info;
	struct blk b;
	uint32_t ns, nc;
	size_t n;

	/* 65535 of each in a file of 64 bytes: nothing can be held */
	n = elf_make(0xfffeu, 0xfffeu, 64, 64, 64);
	kgenome_elf_tabs_need(kof_buf_make(elf_a, n), &ns, &nc);
	CK(ns == 0 && nc == 0);
	CK(blk_make(&b, kgenome_elf_tabs_bytes(ns, nc)));
	CK(elf_parse_with(&b, ns, nc, n, &info) && info.seg_count == 0 && info.sec_count == 0 && info.seg == NULL && info.sec == NULL);
	CK(blk_intact(&b));
	free(b.mem);

	/* exactly 256 section headers: whole; 257: cut at 256, said */
	n = elf_make(0, 256, 0x1000, 0x1000 + 256u * 64u, 64);
	kgenome_elf_tabs_need(kof_buf_make(elf_a, n), &ns, &nc);
	CK(nc == 256u);
	CK(blk_make(&b, kgenome_elf_tabs_bytes(ns, nc)));
	CK(elf_parse_with(&b, ns, nc, n, &info) && info.sec_count == 256u && !(info.anomalies & KGENOME_ELF_ANOM_SHNUM_CLAMPED));
	CK(blk_intact(&b));
	free(b.mem);
	n = elf_make(0, 257, 0x1000, 0x1000 + 257u * 64u, 64);
	kgenome_elf_tabs_need(kof_buf_make(elf_a, n), &ns, &nc);
	CK(nc == 256u);
	CK(blk_make(&b, kgenome_elf_tabs_bytes(ns, nc)));
	CK(elf_parse_with(&b, ns, nc, n, &info) && info.sec_count == 256u && (info.anomalies & KGENOME_ELF_ANOM_SHNUM_CLAMPED));
	CK(blk_intact(&b));
	free(b.mem);
	/* the same for segments */
	n = elf_make(257, 0, 0, 64u + 257u * 56u, 64);
	kgenome_elf_tabs_need(kof_buf_make(elf_a, n), &ns, &nc);
	CK(ns == 256u && nc == 0);
	CK(blk_make(&b, kgenome_elf_tabs_bytes(ns, nc)));
	CK(elf_parse_with(&b, ns, nc, n, &info) && info.seg_count == 256u && (info.anomalies & KGENOME_ELF_ANOM_PHNUM_CLAMPED));
	CK(blk_intact(&b));
	free(b.mem);

	/* a table offset near 2^64, and at the file's size: no entry, no read, said */
	n = elf_make(0, 4, 0xfffffffffffff000ull, 0x400, 64);
	kgenome_elf_tabs_need(kof_buf_make(elf_a, n), &ns, &nc);
	CK(nc == 0);
	CK(blk_make(&b, kgenome_elf_tabs_bytes(ns, nc)));
	CK(elf_parse_with(&b, ns, nc, n, &info) && info.sec_count == 0 && (info.anomalies & KGENOME_ELF_ANOM_SHOFF_PAST_EOF));
	free(b.mem);
	n = elf_make(0, 4, 0x400, 0x400, 64);
	kgenome_elf_tabs_need(kof_buf_make(elf_a, n), &ns, &nc);
	CK(nc == 0);

	/* an entry size of 0 in the header: the class's stride is used, no division */
	n = elf_make(0, 4, 0x400, 0x400 + 4u * 64u, 0);
	kgenome_elf_tabs_need(kof_buf_make(elf_a, n), &ns, &nc);
	CK(nc == 4u);
	CK(blk_make(&b, kgenome_elf_tabs_bytes(ns, nc)));
	CK(elf_parse_with(&b, ns, nc, n, &info) && info.sec_count == 4u);
	CK(blk_intact(&b));
	free(b.mem);

	/* a header that claims more than the file holds: the entries that fit, then the end of the file said */
	n = elf_make(0, 100, 0x400, 0x400 + 10u * 64u, 64);
	kgenome_elf_tabs_need(kof_buf_make(elf_a, n), &ns, &nc);
	CK(nc == 10u);
	CK(blk_make(&b, kgenome_elf_tabs_bytes(ns, nc)));
	CK(elf_parse_with(&b, ns, nc, n, &info) && info.sec_count == 10u && (info.anomalies & KGENOME_ELF_ANOM_SEC_PAST_EOF));
	CK(blk_intact(&b));
	free(b.mem);

	/* the caller binds LESS than the file holds: it fills what it was given, never past, and says it cut */
	n = elf_make(0, 20, 0x400, 0x400 + 20u * 64u, 64);
	CK(blk_make(&b, kgenome_elf_tabs_bytes(0, 3)));
	CK(elf_parse_with(&b, 0, 3, n, &info) && info.sec_count == 3u && info.sec_cap == 3u && (info.anomalies & KGENOME_ELF_ANOM_SHNUM_CLAMPED));
	CK(blk_intact(&b));
	free(b.mem);
	/* and a view with NO table at all */
	memset(&info, 0, sizeof info);
	{
		struct kgenome_obj o;

		memset(&o, 0, sizeof o);
		kgenome_elf_info_bind(&info, NULL, 0, 0);
		CK(kgenome_elf_image_parse(kof_buf_make(elf_a, n), &info, &o) && info.sec_count == 0 && (info.anomalies & KGENOME_ELF_ANOM_SHNUM_CLAMPED));
	}

	/* a view nobody bound (garbage in the pointers) and a copy by assignment: no table is read or written */
	{
		struct kgenome_elf_info junk, twin;
		struct kgenome_obj o;

		memset(&junk, 0xa5, sizeof junk);
		memset(&o, 0, sizeof o);
		CK(kgenome_elf_image_parse(kof_buf_make(elf_a, n), &junk, &o) && junk.sec_count == 0 && junk.sec == NULL);
		CK(blk_make(&b, kgenome_elf_tabs_bytes(0, 20)));
		CK(elf_parse_with(&b, 0, 20, n, &info) && info.sec_count == 20u);
		twin = info;            /* the pointers are copied, the tag is not this view's */
		CK(kgenome_elf_image_parse(kof_buf_make(elf_a, n), &twin, &o) && twin.sec_count == 0 && twin.sec == NULL);
		CK(blk_intact(&b));
		free(b.mem);
	}
}

/* ---- pack and unpack ---- */

static void pack_cases(void)
{
	struct kgenome_elf_info info, out;
	struct kgenome_obj o;
	struct blk b;
	uint8_t *pk;
	uint64_t want;
	size_t n = elf_make(2, 5, 0x400, 0x400 + 5u * 64u, 64);

	/* 2 program headers of 56 bytes fit at 64..176 and 5 section headers at 0x400 */
	memset(&o, 0, sizeof o);
	CK(blk_make(&b, kgenome_elf_tabs_bytes(2, 5)));
	CK(elf_parse_with(&b, 2, 5, n, &info) && info.seg_count == 2u && info.sec_count == 5u);
	want = sizeof info + kgenome_elf_tabs_bytes(2, 5);
	CK(kgenome_elf_info_packed(&info) == want);
	pk = aligned_alloc(8, ((size_t)want + 8u + 7u) & ~(size_t)7u);
	CK(pk != NULL);
	if (pk) {
		memset(pk + want, CANARY, 8);
		CK(kgenome_elf_info_pack(&info, pk, want - 1u) == 0);                    /* one byte short: refused */
		CK(kgenome_elf_info_pack(&info, pk, want) == want);
		CK(pk[want] == CANARY && pk[want + 7] == CANARY);                        /* nothing past the pack */
		memset(&out, 0, sizeof out);
		CK(kgenome_elf_info_unpack(&out, pk, want) && out.seg_count == 2u && out.sec_count == 5u && out.seg == (void *)(pk + sizeof out));
		CK(!kgenome_elf_info_unpack(&out, pk, want - 1u) && !kgenome_elf_info_unpack(&out, pk, want + 8u));  /* a length that is not the counts' */
		CK(!kgenome_elf_info_unpack(&out, pk + 1, want - 1u));                   /* a block not aligned for the tables */
		/* a count past the bound in the block: refused, never read */
		{
			struct kgenome_elf_info hostile = info;

			hostile.sec_count = 0xffffffffu;
			hostile.seg_count = 0xffffffffu;
			memcpy(pk, &hostile, sizeof hostile);
			CK(!kgenome_elf_info_unpack(&out, pk, want));
		}
		free(pk);
	}
	free(b.mem);
}

/* ---- PE: a section count of 65535 in a small file, and exactly 256 and 257 ---- */

static uint8_t pe_a[1u << 15];

static size_t pe_make(unsigned nsec, size_t n)
{
	memset(pe_a, 0, sizeof pe_a);
	pe_a[0] = 'M';
	pe_a[1] = 'Z';
	p32(pe_a, 0x3c, 0x40);
	memcpy(pe_a + 0x40, "PE\0\0", 4);
	p16(pe_a, 0x44, 0x8664);
	p16(pe_a, 0x46, (uint16_t)nsec);
	p16(pe_a, 0x54, 0xf0);                  /* SizeOfOptionalHeader */
	p16(pe_a, 0x58, 0x20b);
	return n;
}

static int pe_parse_with(const struct blk *b, uint32_t ns, size_t n, struct kgenome_pe_info *info)
{
	struct kgenome_obj o;

	memset(&o, 0, sizeof o);
	memset(info, 0, sizeof *info);
	kgenome_pe_info_bind(info, b->mem, ns);
	return kgenome_pe_image_parse(kof_buf_make(pe_a, n), info, &o);
}

static void pe_cases(void)
{
	struct kgenome_pe_info info;
	struct blk b;
	uint32_t ns;
	size_t n;

	n = pe_make(0xfffeu, 0x150);                    /* 65534 sections in a file that ends 8 bytes into the table: room for none */
	kgenome_pe_tabs_need(kof_buf_make(pe_a, n), &ns);
	CK(ns == 0);
	CK(blk_make(&b, kgenome_pe_tabs_bytes(ns)));
	CK(pe_parse_with(&b, ns, n, &info) && info.sec_count == 0);
	CK(blk_intact(&b));
	free(b.mem);

	n = pe_make(256, 0x188 + 256u * 40u);
	kgenome_pe_tabs_need(kof_buf_make(pe_a, n), &ns);
	CK(ns == 256u);
	CK(blk_make(&b, kgenome_pe_tabs_bytes(ns)));
	CK(pe_parse_with(&b, ns, n, &info) && info.sec_count == 256u && !(info.anomalies & KGENOME_PE_ANOM_NSEC_CLAMPED));
	CK(blk_intact(&b));
	free(b.mem);

	n = pe_make(257, 0x188 + 257u * 40u);
	kgenome_pe_tabs_need(kof_buf_make(pe_a, n), &ns);
	CK(ns == 256u);
	CK(blk_make(&b, kgenome_pe_tabs_bytes(ns)));
	CK(pe_parse_with(&b, ns, n, &info) && info.sec_count == 256u && (info.anomalies & KGENOME_PE_ANOM_NSEC_CLAMPED));
	CK(blk_intact(&b));
	free(b.mem);

	/* the caller binds fewer than the file holds */
	n = pe_make(20, 0x188 + 20u * 40u);
	CK(blk_make(&b, kgenome_pe_tabs_bytes(3)));
	CK(pe_parse_with(&b, 3, n, &info) && info.sec_count == 3u && (info.anomalies & KGENOME_PE_ANOM_NSEC_CLAMPED));
	CK(blk_intact(&b));
	free(b.mem);

	/* an optional header size that puts the table at the end of the file, and one past it */
	n = pe_make(4, 0x188 + 4u * 40u);
	p16(pe_a, 0x54, 0xffff);
	kgenome_pe_tabs_need(kof_buf_make(pe_a, n), &ns);
	CK(ns == 0);
}

int main(void)
{
	elf_cases();
	pack_cases();
	pe_cases();
	printf("image_tabs_dos: %u failure(s)\n", fails);
	return fails != 0;
}
