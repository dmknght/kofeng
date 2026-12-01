/*
 * elf_eh.c - WHERE AN ELF'S UNWIND TABLE IS (.eh_frame): by its section, or, with no section table, through PT_GNU_EH_FRAME's search header. The tier-1 walk
 * (phenotype/diag_wrapper_reach.c) reads no pointer-sized word inside it: an FDE's pc_begin is an address only in the absolute encoding, and the owner ruled the
 * unwind table out as a source of functions (2026-11-30). Nothing of the table's records is interpreted beyond their lengths.
 *
 * HOSTILE INPUT: the header's encodings are read only when pcrel or absolute; the records are stepped by their length words inside the bytes located, each step
 * at least 4 bytes, so the walk is bounded by the table's size; a 64-bit length (0xffffffff) ends the read there (the rest is not excluded: said by its end).
 */
#include <stdlib.h>
#include <string.h>

#include <kofcore.h>
#include <genotype/image/elf_types.h>
#include "elf_image.h"
#include "fntab_private.h"

struct rd {
	const uint8_t *p;
	uint64_t n;         /* bytes of the section */
	int be;
	int wide;           /* ELFCLASS64: an absolute address is 8 bytes */
};

static int rd_u(const struct rd *r, uint64_t pos, unsigned w, uint64_t *v)
{
	uint64_t x = 0;
	unsigned i;

	if (pos > r->n || w > r->n - pos)
		return 0;
	for (i = 0; i < w; i++)
		x |= (uint64_t)r->p[pos + (r->be ? w - 1u - i : i)] << (8u * i);
	*v = x;
	return 1;
}

static int rd_uleb(const struct rd *r, uint64_t *pos, uint64_t end, uint64_t *v)
{
	uint64_t x = 0;
	unsigned sh = 0;

	while (*pos < end && *pos < r->n) {
		uint8_t b = r->p[(*pos)++];

		if (sh < 64)
			x |= (uint64_t)(b & 0x7fu) << sh;
		sh += 7u;
		if (!(b & 0x80u)) {
			*v = x;
			return 1;
		}
	}
	return 0;
}

static int rd_sleb(const struct rd *r, uint64_t *pos, uint64_t end, int64_t *v)
{
	uint64_t x = 0;
	unsigned sh = 0;

	while (*pos < end && *pos < r->n) {
		uint8_t b = r->p[(*pos)++];

		if (sh < 64)
			x |= (uint64_t)(b & 0x7fu) << sh;
		sh += 7u;
		if (!(b & 0x80u)) {
			if (sh < 64 && (b & 0x40u))
				x |= ~(uint64_t)0 << sh;
			*v = (int64_t)x;
			return 1;
		}
	}
	return 0;
}

/* The size in bytes of a fixed-width encoding format (DW_EH_PE_* low nibble); 0 for the variable ones and the ones not defined. */
static unsigned enc_width(const struct rd *r, int enc)
{
	switch (enc & 0x0f) {
	case 0x00: return r->wide ? 8u : 4u;
	case 0x02: case 0x0a: return 2u;
	case 0x03: case 0x0b: return 4u;
	case 0x04: case 0x0c: return 8u;
	}
	return 0;
}

/* One encoded value at `pos` (advancing it): the raw number, sign-extended for the signed formats. */
static int enc_read(const struct rd *r, uint64_t *pos, uint64_t end, int enc, uint64_t *v)
{
	unsigned w = enc_width(r, enc);
	uint64_t x;

	if (w) {
		if (*pos > end || w > end - *pos || !rd_u(r, *pos, w, &x))
			return 0;
		*pos += w;
		if ((enc & 0x08) && w < 8u && (x >> (8u * w - 1u) & 1u))      /* sdata2/4 */
			x |= ~(uint64_t)0 << (8u * w);
		*v = x;
		return 1;
	}
	if ((enc & 0x0f) == 0x01)
		return rd_uleb(r, pos, end, v);
	if ((enc & 0x0f) == 0x09) {
		int64_t s;

		if (!rd_sleb(r, pos, end, &s))
			return 0;
		*v = (uint64_t)s;
		return 1;
	}
	return 0;
}

/* The bytes and the address of the unwind table, or 0. */
static int eh_locate(kof_buf file, const struct kgenome_elf_info *e, struct rd *r, uint64_t *va)
{
	uint32_t i;
	uint64_t off, n;

	if (kgenome_fntab_eh_section(e, &i)) {
		const struct kgenome_elf_sec *s = &e->sec[i];

		if (s->file_off >= file.n)
			return 0;
		off = s->file_off;
		n = s->file_size < file.n - off ? s->file_size : file.n - off;
		*va = s->mem_addr;
	} else if (kgenome_fntab_eh_segment(e, &i)) {
		/* The search header: version, the encodings of three fields, then the address of .eh_frame. Without a section table
		 * the table's size is not told: it runs to the end of the segment that holds it, and its own terminator ends it. */
		const struct kgenome_elf_seg *g = &e->seg[i];
		struct rd h;
		uint64_t pos = 4u, v, hva, eva, eoff;
		const struct kgenome_elf_seg *host;
		int enc;

		if (g->file_off >= file.n)
			return 0;
		h.p = file.p + g->file_off;
		h.n = g->file_size < file.n - g->file_off ? g->file_size : file.n - g->file_off;
		h.be = e->elf_data == KGENOME_ELFDATA_BE;
		h.wide = e->elf_class == KGENOME_ELFCLASS_64;
		if (h.n < 8u || h.p[0] != 1u)
			return 0;
		enc = h.p[1];
		if ((enc & 0x70) != 0x10 && (enc & 0x70) != 0x00)       /* pcrel or absolute; the rest is not read */
			return 0;
		if (!enc_read(&h, &pos, h.n, enc & 0x8f, &v))
			return 0;
		hva = g->mem_addr + 4u;                                  /* the address of the field */
		eva = (enc & 0x70) == 0x10 ? hva + v : v;
		if (!kgenome_elf_va_to_off(e, eva, 1, &eoff) || eoff >= file.n)
			return 0;
		host = kgenome_elf_load_at_off(e, eoff);        /* never NULL: va_to_off answered with an offset inside the file half of a load segment, and that segment holds it */
		off = eoff;
		n = host->file_off + host->file_size - eoff;
		if (n > file.n - off)
			n = file.n - off;
		*va = eva;
	} else {
		return 0;
	}
	r->p = file.p + off;
	r->n = n;
	r->be = e->elf_data == KGENOME_ELFDATA_BE;
	r->wide = e->elf_class == KGENOME_ELFCLASS_64;
	return 1;
}

int kgenome_elf_eh_frame(kof_buf file, const struct kgenome_elf_info *e, uint64_t *off, uint64_t *n)
{
	struct rd r;
	uint64_t va, q = 0;

	*off = *n = 0;
	if (!e || !e->valid || !eh_locate(file, e, &r, &va))
		return 0;
	while (q + 4u <= r.n) {
		uint64_t len;

		if (!rd_u(&r, q, 4u, &len) || !len || len == 0xffffffffu) {
			q += 4u;
			break;
		}
		if (len > r.n - q - 4u) {
			q = r.n;
			break;
		}
		q += 4u + len;
	}
	*off = (uint64_t)(r.p - file.p);
	*n = q < r.n ? q : r.n;
	return 1;
}
