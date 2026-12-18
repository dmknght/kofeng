/*
 * elf_walk.c - THE TABLES OF AN ELF, WALKED ON DEMAND: the symbol tables, the imports and the relocations, read from the sections the parse
 * (elf_image.c) already settled. Split from it by purpose (2026-12-02: the parse grew past the file ceiling when the tables became the caller's): the
 * parse knows where a table is and how big; what follows knows how to read its rows, and nothing here knows what any name MEANS.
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

/*
 * ---- THE TABLES, WALKED ON DEMAND -----------------------------------------
 *
 * See elf_parse.h for why these are here and what the line is between what
 * they answer and what a caller decides. Below this point nothing knows what
 * any name MEANS.
 */

/* The string section a symbol table's sh_link names, or NULL when it names none (zero,
 * past the table, or a section that is not a string table). */
static const struct kgenome_elf_sec *sec_strtab_of(const struct kgenome_elf_info *p, uint32_t i)
{
	uint32_t l = p->sec_link[i];

	if (!l || l >= p->sec_count || l >= KGENOME_ELF_MAX_SECTIONS ||
	    p->sec[l].type != KGENOME_ELF_SHT_STRTAB)
		return NULL;
	return &p->sec[l];
}

/* THE LOCATOR. The records it locates are parsed once per object, by the walker (kgenome_elf_tables_make, elf_tables.c: PIPE-5 fixed
 * 2026-12-06); a reader reads that product, and only a lookup by index (a relocation's r_sym) calls kgenome_elf_symbol_at itself. */
int kgenome_elf_symtab_of(kof_buf f, const struct kgenome_elf_info *p,
		      enum kgenome_elf_symtab_want want,
		      struct kgenome_elf_symtab *t)
{
	static const struct { uint32_t sht; uint8_t origin; }
	tab[2] = {
		{ KGENOME_ELF_SHT_SYMTAB, 1u },   /* KOF_SYM_ORIGIN_SYMTAB */
		{ KGENOME_ELF_SHT_DYNSYM, 2u }    /* KOF_SYM_ORIGIN_DYNSYM */
	};
	uint32_t k, lo = want == KGENOME_ELF_SYMTAB_DYN ? 1u : 0u;
	uint32_t hi = want == KGENOME_ELF_SYMTAB_FULL ? 0u : 1u;

	if (!t)
		return 0;
	memset(t, 0, sizeof *t);
	if (!f.p || !p || !p->valid)
		return 0;
	t->elf64 = p->elf_class == KGENOME_ELFCLASS_64;
	t->be = p->elf_data == KGENOME_ELFDATA_BE;
	t->mips64 = t->elf64 && p->e_machine == KGENOME_ELFRAW_EM_MIPS;
	t->recsize = t->elf64 ? 24u : 16u;

	/*
	 * .symtab first and .dynsym only when there is none - .symtab is the
	 * whole table and .dynsym the part dynamic linking needs, so a
	 * stripped file keeps the second and loses the first. A caller that
	 * must have one or the other says so.
	 *
	 * A TABLE WITHOUT ITS STRINGS IS STILL A TABLE, and `strn` zero is
	 * how that is said. The pairing is by sh_link, which is what the
	 * format says a symbol table's strings are (info->sec_link), and NOT by
	 * the section's name: ".strtab" and ".dynstr" are the linker's
	 * spelling, a file that renames them runs the same, and a pairing by
	 * name lost every symbol name of such a file (measured by the test
	 * names_structural: the same object with its string sections renamed
	 * gave strn 0). A file that dropped the string section, or whose
	 * sh_link names something that is not one, still has addresses, sizes
	 * and types, and a caller after function BOUNDARIES needs none of the
	 * names.
	 *
	 * It is still the weaker find, so a nameless .symtab does not beat a
	 * complete .dynsym: the loop remembers it and only falls back to it
	 * once nothing better turns up. Refusing it outright is what this
	 * did for one revision, and it cost the function boundaries of every
	 * object whose string section was gone.
	 */
	for (k = lo; k <= hi; k++) {
		uint32_t i;
		const struct kgenome_elf_sec *sym = 0, *str = 0;

		for (i = 0; i < p->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
			if (p->sec[i].type == tab[k].sht) {
				sym = &p->sec[i];
				str = sec_strtab_of(p, i);
				break;
			}
		}
		if (!sym)
			continue;
		if (!str && k < hi && !t->off) {
			/* Remembered, in case the other table is no better. */
			t->off = sym->file_off;
			t->n_decl = sym->file_size / t->recsize;
			t->n = kof_clip_len(f.n, sym->file_off,
					    sym->file_size) / t->recsize;
			t->origin = tab[k].origin;
			continue;
		}
		t->off = sym->file_off;
		t->n_decl = sym->file_size / t->recsize;
		t->n = kof_clip_len(f.n, sym->file_off, sym->file_size) /
		       t->recsize;
		t->str = str ? str->file_off : 0;
		t->strn = str ? str->file_size : 0;
		t->origin = tab[k].origin;
		return 1;
	}
	return t->off != 0;
}

int kgenome_elf_symbol_at(kof_buf f, const struct kgenome_elf_symtab *t, uint64_t i,
		      struct kgenome_elf_symbol *s)
{
	uint64_t at;

	/* SYM-IDX-1 (fixed 2026-12-01): an r_sym past the records the table holds (n <= n_decl) is no symbol, not the bytes after it */
	if (!t || !s || !t->off || i >= t->n)
		return 0;
	memset(s, 0, sizeof *s);
	/* The record's offset is table + i*recsize and an index near 2^64 wraps it onto a
	 * record of the table: refuse what does not fit in the address space. */
	if (t->recsize && i > (UINT64_MAX - t->off) / t->recsize)
		return 0;
	at = t->off + i * t->recsize;
	/*
	 * TWO ORDERS, NOT TWO WIDTHS. Elf64_Sym is name,info,other,shndx,
	 * value,size; Elf32_Sym is name,value,size,info,other,shndx. The
	 * fields are the same and only their places move, which is why this
	 * is one function and not two files.
	 */
	if (t->elf64) {
		if (!kof_rd_u32(f, at + 0u,  t->be, &s->nameoff) ||
		    !kof_rd_u8 (f, at + 4u,         &s->info)    ||
		    !kof_rd_u8 (f, at + 5u,         &s->other)   ||
		    !kof_rd_u16(f, at + 6u,  t->be, &s->shndx)   ||
		    !kof_rd_u64(f, at + 8u,  t->be, &s->value)   ||
		    !kof_rd_u64(f, at + 16u, t->be, &s->size))
			return 0;
	} else {
		uint32_t v32 = 0, s32 = 0;

		if (!kof_rd_u32(f, at + 0u,  t->be, &s->nameoff) ||
		    !kof_rd_u32(f, at + 4u,  t->be, &v32)        ||
		    !kof_rd_u32(f, at + 8u,  t->be, &s32)        ||
		    !kof_rd_u8 (f, at + 12u,        &s->info)    ||
		    !kof_rd_u8 (f, at + 13u,        &s->other)   ||
		    !kof_rd_u16(f, at + 14u, t->be, &s->shndx))
			return 0;
		s->value = v32;
		s->size  = s32;
	}
	return 1;
}

/* A NUL-terminated name out of a string table, into the caller's buffer.
 * Empty rather than absent on a read that is refused: a visitor is never
 * handed a pointer that has not been written. */
static int str_read(kof_buf f, uint64_t at, char *dst, uint32_t dstn)
{
	uint32_t q;
	int cut = 0;

	for (q = 0; q + 1u < dstn; q++) {
		uint8_t c8 = 0;

		if (!kof_rd_u8(f, at + q, &c8) || !c8)
			break;
		dst[q] = (char)c8;
	}
	dst[q] = 0;
	if (dstn && q + 1u == dstn) {           /* full, and the name goes on: cut */
		uint8_t c8 = 0;

		cut = kof_rd_u8(f, at + q, &c8) && c8;
	}
	return cut;
}

/*
 * One relocation, unpacked. r_info is the type in the low word and the symbol
 * in the high one on 64-bit, and a byte of type under three of symbol on
 * 32-bit - a different packing, not a narrower one.
 */
static int rel_at(kof_buf f, const struct kgenome_elf_symtab *t, uint64_t base,
		  uint64_t *roff, uint32_t *rty, uint32_t *si)
{
	if (t->mips64) {
		/* The symbol is a word in the file's order; the type is the last byte, which
		 * is the same byte in both orders. r_type2 and r_type3 compose further
		 * relocations on the same site and are not read. */
		uint8_t ty = 0;

		if (!kof_rd_u64(f, base, t->be, roff) ||
		    !kof_rd_u32(f, base + 8u, t->be, si) ||
		    !kof_rd_u8(f, base + 15u, &ty))
			return 0;
		*rty = ty;
	} else if (t->elf64) {
		uint64_t info = 0;

		if (!kof_rd_u64(f, base, t->be, roff) ||
		    !kof_rd_u64(f, base + 8u, t->be, &info))
			return 0;
		*rty = (uint32_t)(info & 0xffffffffu);
		*si = (uint32_t)(info >> 32);
	} else {
		uint32_t lo = 0, info = 0;

		if (!kof_rd_u32(f, base, t->be, &lo) ||
		    !kof_rd_u32(f, base + 4u, t->be, &info))
			return 0;
		*roff = lo;
		*rty = info & 0xffu;
		*si = info >> 8;
	}
	return 1;
}

#define REL_STEP(t, rela) ((rela) ? ((t)->elf64 ? 24u : 12u) \
				  : ((t)->elf64 ? 16u : 8u))

/*
 * WHICH SECTION A RELOCATION SECTION APPLIES TO is its sh_info (info->sec_info),
 * which is what the format says - and not its NAME. `.rela.text` relocating
 * `.text` was a convention of the linker, read off the spelling; renaming the
 * sections (which breaks nothing that runs) emptied the relocation table, and
 * with it every call to an import of a relocatable object (measured by the test
 * names_structural).
 *
 * Returns the target's FILE OFFSET and says whether it holds code, so a
 * caller picks its own reading - a call graph wants code only, an image that
 * must run wants the tables too. A target with no bytes in the file (.bss) is
 * refused: there is nothing to patch at a file offset that does not exist. A
 * section that names itself, or none (sh_info 0), or one past the table, has no
 * target.
 */
static uint64_t rel_target(const struct kgenome_elf_info *p, uint32_t i, int *is_code)
{
	uint32_t j = p->sec_info[i];

	if (!j || j == i || j >= p->sec_count || j >= KGENOME_ELF_MAX_SECTIONS)
		return 0;
	if (p->sec[j].type == KGENOME_ELF_SHT_NOBITS)
		return 0;
	*is_code = kgenome_elf_sec_is_code(&p->sec[j]);
	return p->sec[j].file_off;
}

static int reloc_section(const struct kgenome_elf_info *p, uint32_t i,
			 unsigned want, uint32_t of, uint64_t *tgt_off, int *is_code)
{
	*is_code = 0;
	if (p->sec[i].type != KGENOME_ELF_SHT_RELA)
		return 0;               /* REL has no addend to report */
	if (of && p->sec_info[i] != of)
		return 0;               /* (one section's relocations asked: kgenome_elf_reloc_table_of) */
	*tgt_off = rel_target(p, i, is_code);
	if (!*tgt_off)
		return 0;
	if ((want & KGENOME_ELF_RELOC_LOADED) && !(p->sec[p->sec_info[i]].flags & KGENOME_ELF_SHF_ALLOC))
		return 0;               /* (a section the loader does not load: KGENOME_ELF_RELOC_LOADED) */
	return (want & (*is_code ? KGENOME_ELF_RELOC_CODE : KGENOME_ELF_RELOC_DATA)) != 0;
}

/*
 * IS THIS RELOCATION THE ONE A CALL COMPILES TO - decided once, when the table
 * is built, and kept in `call`.
 *
 * Only on the architectures whose displacement rule is written down in
 * kgenome_elf_reloc_call_at: the numbers are reused - type 2 is R_386_PC32 and also
 * R_PPC_ADDR32 - so a machine this does not know is a machine where every
 * match would be a coincidence. Only in a relocatable object, because only
 * there is `where` a file offset. The symbol must have a name (an undefined
 * one is known by nothing else), and a DEFINED one must be code: a call to a
 * data symbol, or to SHN_ABS or SHN_COMMON, is not a call graph edge.
 *
 * PC32 and PLT32 are 2 and 4 on both x86-64 and i386; the agreement is luck, so
 * it is written down rather than relied on silently. ARM's PLT32, CALL and
 * JUMP24 are 27, 28 and 29.
 *
 * MIPS WILL NEVER BE HERE. R_MIPS_26 leaves a 26-bit field of zero, so `jal 0`
 * resolves to the same address for every call site in the section - there is
 * no unique target to report, and the whole trick this rests on does not hold.
 */
static int reloc_is_call(const struct kgenome_elf_info *p,
			 const struct kgenome_elf_symtab *t, uint32_t rty,
			 uint32_t si, const struct kgenome_elf_symbol *sy)
{
	if (!kgenome_elf_kind_relocatable(p->kind))
		return 0;
	if (p->e_machine == 40u) {
		if (rty != 27u && rty != 28u && rty != 29u)
			return 0;
	} else if (p->e_machine == 3u || p->e_machine == 62u) {
		if (rty != 2u && rty != 4u)
			return 0;
	} else {
		return 0;
	}
	if (!si || si >= t->n)
		return 0;
	if (!sy->nameoff || sy->nameoff >= t->strn)
		return 0;
	if (sy->shndx) {
		if (sy->shndx >= p->sec_count ||
		    sy->shndx >= KGENOME_ELF_MAX_SECTIONS)
			return 0;
		if (!kgenome_elf_sec_is_code(&p->sec[sy->shndx]))
			return 0;
	}
	return 1;
}

/* Ordered by `where`, which kof_cmp_u64 reads as the first member. */
_Static_assert(offsetof(struct kgenome_elf_reloc, where) == 0,
	       "kof_cmp_u64 reads the key from the start of the element");

uint32_t kgenome_elf_reloc_table(kof_buf f, const struct kgenome_elf_info *p,
			     unsigned want, struct kgenome_elf_relocs *out)
{
	return kgenome_elf_reloc_table_led(f, p, want, out, NULL);
}

static uint32_t reloc_build(kof_buf f, const struct kgenome_elf_info *p, unsigned want, uint32_t of, struct kgenome_elf_relocs *out,
			    struct kgenome_ledger *led);

uint32_t kgenome_elf_reloc_table_led(kof_buf f, const struct kgenome_elf_info *p, unsigned want, struct kgenome_elf_relocs *out,
				     struct kgenome_ledger *led)
{
	return reloc_build(f, p, want, 0, out, led);
}

uint32_t kgenome_elf_reloc_table_of(kof_buf f, const struct kgenome_elf_info *p, uint32_t sec, struct kgenome_elf_relocs *out,
				    struct kgenome_ledger *led)
{
	if (!sec) {
		*out = (struct kgenome_elf_relocs){ .led = led, .status = KGENOME_OK };
		return 0;
	}
	return reloc_build(f, p, KGENOME_ELF_RELOC_CODE | KGENOME_ELF_RELOC_DATA, sec, out, led);
}

/* The one builder: every RELA section of the kinds in `want` (and, `of` not 0, only those that patch section `of`). */
static uint32_t reloc_build(kof_buf f, const struct kgenome_elf_info *p, unsigned want, uint32_t of, struct kgenome_elf_relocs *out,
			    struct kgenome_ledger *led)
{
	struct kgenome_elf_symtab t;
	uint32_t i, total = 0, n = 0;

	*out = (struct kgenome_elf_relocs){ .led = led, .status = KGENOME_OK };
	if (!p || !p->valid || !kgenome_elf_symtab_of(f, p, KGENOME_ELF_SYMTAB_FULL, &t))
		return 0;

	for (i = 0; i < p->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
		uint64_t tgt_off;
		int is_code;

		if (!reloc_section(p, i, want, of, &tgt_off, &is_code))
			continue;
		total += (uint32_t)(kof_clip_len(f.n, p->sec[i].file_off,
						 p->sec[i].file_size) /
				    REL_STEP(&t, 1));
	}
	if (!total)
		return 0;
	out->held = led ? (uint64_t)total * sizeof *out->v : 0;
	if (out->held && !kgenome_ledger_charge(led, out->held)) {
		KOF_TRACE("[cut] %s:%d elf relocations: the table of %u records (%llu bytes) is refused by the ledger\n", __FILE__, __LINE__, (unsigned)total, (unsigned long long)out->held);
		out->status = KGENOME_OVER_BUDGET;     /* the caller's ceiling refused the table: said, not an empty table */
		out->held = 0;
		return 0;
	}
	out->v = malloc((size_t)total * sizeof *out->v);
	if (!out->v) {
		/* "could not build" is not "no relocations": an ET_REL's every call to an import is in this table, and an empty one reads as a
		 * program that calls nothing. */
		kgenome_elf_reloc_table_free(out);
		out->status = KGENOME_NOMEM;
		KOF_TRACE("[cut] kgenome_elf_reloc_table: %u records not allocated\n", total);
		return 0;
	}

	for (i = 0; i < p->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
		uint64_t k, step, have, tgt_off;
		int is_code;

		if (!reloc_section(p, i, want, of, &tgt_off, &is_code))
			continue;
		step = REL_STEP(&t, 1);
		have = kof_clip_len(f.n, p->sec[i].file_off,
				    p->sec[i].file_size);
		for (k = 0; k + step <= have && n < total; k += step) {
			struct kgenome_elf_symbol sy;
			struct kgenome_elf_reloc *r = &out->v[n];
			uint64_t roff = 0, add = 0;
			uint32_t rty = 0, si = 0;

			if (!rel_at(f, &t, p->sec[i].file_off + k,
				    &roff, &rty, &si))
				break;
			if (t.elf64) {
				if (!kof_rd_u64(f, p->sec[i].file_off + k + 16u,
						t.be, &add))
					break;
			}
			/* A site is a place in the object. r_offset is the file's number: past the
			 * end it names nothing, and the sum with the section's offset must not wrap. */
			if (tgt_off >= f.n || roff >= f.n - tgt_off)
				continue;
			r->where = tgt_off + roff;
			r->type = rty;
			r->addend = (int64_t)add;
			r->sym = 0;
			r->nameoff = 0;
			r->defined = 0;
			r->call = 0;
			r->code = (uint8_t)(is_code != 0);
			if (kgenome_elf_symbol_at(f, &t, si, &sy)) {
				if (sy.nameoff && sy.nameoff < t.strn)
					r->nameoff = t.str + sy.nameoff;
				if (sy.shndx &&
				    sy.shndx < p->sec_count &&
				    sy.shndx < KGENOME_ELF_MAX_SECTIONS) {
					r->sym = p->sec[sy.shndx].file_off +
						 sy.value;
					r->defined = 1;
				}
				r->call = (uint8_t)(is_code &&
					reloc_is_call(p, &t, rty, si, &sy));
			}
			n++;
		}
	}
	out->n = n;
	if (n > 1u)
		qsort(out->v, n, sizeof *out->v, kof_cmp_u64);
	return n;
}

void kgenome_elf_reloc_table_free(struct kgenome_elf_relocs *t)
{
	if (!t)
		return;
	free(t->v);
	if (t->led && t->held)
		kgenome_ledger_release(t->led, t->held);
	t->held = 0;
	t->v = NULL;
	t->n = 0;
}

const struct kgenome_elf_reloc *kgenome_elf_reloc_in(const struct kgenome_elf_relocs *t,
					     uint64_t at, uint8_t len)
{
	uint32_t lo = 0, hi;

	if (!t || !t->n)
		return NULL;
	hi = t->n;
	while (lo < hi) {                       /* first record with where >= at */
		uint32_t mid = lo + (hi - lo) / 2u;

		if (t->v[mid].where < at)
			lo = mid + 1u;
		else
			hi = mid;
	}
	for (; lo < t->n && t->v[lo].where < at + (uint64_t)len; lo++)
		if (t->v[lo].code && t->v[lo].nameoff)
			return &t->v[lo];
	return NULL;
}

/* KNOWN DEFECT SYM-ADDEND-1 (2026-11-12, R) [sev M]: assumes the compiler's standard addend (-4 x86/i386, -8 ARM), never reads the relocation's own addend; a non-standard addend computes a site matching no real instruction, so diag_sym.c's `by_at` lookup never finds it and the call's evidence drops with no status. Trigger: a .ko whose relocation addend differs from the toolchain default. Fix: read and apply the real addend instead of assuming -4/-8. */
static uint64_t kgenome_elf_reloc_call_at(const struct kgenome_elf_info *p,
			       const struct kgenome_elf_reloc *r)
{
	/*
	 * WHERE THE DECODER WILL THINK THE CALL GOES.
	 *
	 * An unlinked `call` is `e8 00000000`, so its target reads as the next
	 * instruction, and the relocation sits on the four displacement bytes -
	 * r_offset + 4. ARM reads PC as the instruction plus eight and its
	 * relocations sit on the `bl` itself, so there it is r_offset + 8.
	 */
	return r->where + (p->e_machine == 40u /* KGENOME_ELFRAW_EM_ARM */ ? 8u : 4u);
}

uint32_t kgenome_elf_relcalls(kof_buf f, const struct kgenome_elf_info *p,
			  const struct kgenome_elf_relocs *t,
			  kgenome_elf_relcall_fn fn, void *user,
			  enum kgenome_status *status)
{
	uint32_t i, n = 0;

	if (status)
		*status = KGENOME_OK;
	if (!f.p || !p || !t || !fn)
		return 0;
	for (i = 0; i < t->n; i++) {
		const struct kgenome_elf_reloc *r = &t->v[i];
		char nm[KGENOME_SYMNAME_MAX];

		if (!r->call)
			continue;
		if (str_read(f, r->nameoff, nm, sizeof nm) && status)
			*status = kgenome_status_merge(*status, KGENOME_TRUNCATED);
		/* `sym` is the symbol's section plus its value when this
		 * object defines it - an ET_REL section declares address zero,
		 * so the file offset is the address - and zero when it does
		 * not. */
		fn(user, kgenome_elf_reloc_call_at(p, r), r->sym, nm);
		n++;
	}
	return n;
}

/*
 * THE IMPORTS OF A LINKED OBJECT: the dynamic relocations that fill a GOT slot with the address
 * of a named symbol - GLOB_DAT (6) and JUMP_SLOT (7), the same two numbers on x86-64 and on i386.
 * A relocation section is told by its sh_link naming the dynamic symbol table, not by its name
 * (.rela.plt, .rel.plt, .rela.dyn are the linker's spelling), and either form is read - RELA on
 * x86-64, REL on i386 - at either width through the same record reader the relocatable table uses.
 * `r_offset` of a linked object is the slot's ADDRESS, so it is reported as it is; mapping it to
 * a file offset is the caller's, because a caller wants the address (a call through the slot
 * computes it) and not the byte.
 */
/* KNOWN DEFECT EMU-IMPORTS-SECTAB (2026-12-16, M) [sev M]: imports are read only through relocation SECTIONS linked to SHT_DYNSYM; a linked object
 * with no section table (e_shnum 0, legal: the loader needs only PT_DYNAMIC) has no import, so the emulator binds no libc stub. Trigger: dyn ELF
 * without section headers (varlab N0, K5). Effect: HLT at insn 49 (N0), 13 insns after the OEP (K5); the run ends before main.
 * Reproducer: /mnt/games/normtest/varlab/tools/vprobe /mnt/games/normtest/varlab/corpus/eragon.dyn.plain.N0 1000000. Fix: fall back to PT_DYNAMIC (DT_JMPREL/DT_PLTRELSZ, DT_RELA/DT_RELASZ or
 * DT_REL/DT_RELSZ, DT_SYMTAB, DT_STRTAB) when no relocation section names the dynamic symbol table. */
uint32_t kgenome_elf_imports(kof_buf f, const struct kgenome_elf_info *p,
			 kgenome_elf_import_fn fn, void *user,
			 enum kgenome_status *status)
{
	struct kgenome_elf_symtab t;
	uint32_t i, n = 0;

	if (status)
		*status = KGENOME_OK;
	if (!f.p || !p || !p->valid || !fn || kgenome_elf_kind_relocatable(p->kind) ||
	    (p->e_machine != 3u && p->e_machine != 62u))
		return 0;
	if (!kgenome_elf_symtab_of(f, p, KGENOME_ELF_SYMTAB_DYN, &t) || !t.n || !t.strn)
		return 0;
	for (i = 0; i < p->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
		const int rela = p->sec[i].type == KGENOME_ELF_SHT_RELA;
		uint32_t lk = p->sec_link[i];
		uint64_t k, step, have;

		if (!rela && p->sec[i].type != KGENOME_ELF_SHT_REL)
			continue;
		if (lk >= p->sec_count || lk >= KGENOME_ELF_MAX_SECTIONS ||
		    p->sec[lk].type != KGENOME_ELF_SHT_DYNSYM)
			continue;
		step = REL_STEP(&t, rela);
		have = kof_clip_len(f.n, p->sec[i].file_off, p->sec[i].file_size);
		for (k = 0; k + step <= have; k += step) {
			struct kgenome_elf_symbol sy;
			uint64_t roff = 0;
			uint32_t rty = 0, si = 0;
			char nm[KGENOME_SYMNAME_MAX];

			if (!rel_at(f, &t, p->sec[i].file_off + k, &roff, &rty, &si))
				break;
			if ((rty != 6u && rty != 7u) || !si ||
			    !kgenome_elf_symbol_at(f, &t, si, &sy) ||
			    !sy.nameoff || sy.nameoff >= t.strn)
				continue;
			if (str_read(f, t.str + sy.nameoff, nm, sizeof nm) && status)
				*status = kgenome_status_merge(*status, KGENOME_TRUNCATED);
			fn(user, roff, t.str + sy.nameoff, rty, sy.info & 0xfu, nm);
			n++;
		}
	}
	return n;
}

/*
 * One header record of the table at `base`, the way the parse located it: `i` times the
 * stride the class mandates, added without wrapping. 0 when the record is not wholly in
 * `f`. kof_slice answers an empty buffer for a range that is not inside, which also
 * covers a base so large that the sum would wrap (the saturated sum is past the end).
 */
static kof_buf elf_hdr_rec(kof_buf f, uint64_t base, uint32_t i, uint64_t size)
{
	return kof_slice(f, kof_sat_add(base, (uint64_t)i * size), size);
}

int kgenome_elf_seg_align(kof_buf f, const struct kgenome_elf_info *e, uint32_t i,
			  uint64_t *align)
{
	int is64, be;
	kof_buf ph;

	if (!e->valid || i >= e->seg_count || i >= KGENOME_ELF_MAX_SEGMENTS)
		return 0;
	is64 = e->elf_class == KGENOME_ELFCLASS_64;
	be = e->elf_data == KGENOME_ELFDATA_BE;
	ph = elf_hdr_rec(f, e->phoff, i, is64 ? KGENOME_ELFRAW_PHDR64_SIZE : KGENOME_ELFRAW_PHDR32_SIZE);
	if (!ph.n)
		return 0;
	if (is64)
		return kof_rd_u64(ph, 48, be, align);
	{
		uint32_t a;

		if (!kof_rd_u32(ph, 28, be, &a))
			return 0;
		*align = a;
		return 1;
	}
}

int kgenome_elf_sec_layout(kof_buf f, const struct kgenome_elf_info *e, uint32_t i,
			   uint64_t *addralign, uint64_t *entsize)
{
	int is64, be;
	kof_buf sh;

	if (!e->valid || i >= e->sec_count || i >= KGENOME_ELF_MAX_SECTIONS)
		return 0;
	is64 = e->elf_class == KGENOME_ELFCLASS_64;
	be = e->elf_data == KGENOME_ELFDATA_BE;
	sh = elf_hdr_rec(f, e->shoff, i, is64 ? KGENOME_ELFRAW_SHDR64_SIZE : KGENOME_ELFRAW_SHDR32_SIZE);
	if (!sh.n)
		return 0;
	if (is64)
		return kof_rd_u64(sh, 48, be, addralign) && kof_rd_u64(sh, 56, be, entsize);
	{
		uint32_t a, s;

		if (!kof_rd_u32(sh, 32, be, &a) || !kof_rd_u32(sh, 36, be, &s))
			return 0;
		*addralign = a;
		*entsize = s;
		return 1;
	}
}
