/*
 * objctx_emu_rebuild_elf.c - the ELF child of a forced run's capture (objctx_emu_rebuild.h): the parent's layout with every
 * written byte at its place, the bss of the segment that ends the file grown, each allocation run a section AND a PT_LOAD in a
 * program header table of its own at the end (UNP-4), and the entry the run was seen to start at.
 */
#define _GNU_SOURCE

#include "objctx_emu_rebuild.h"
#include <kofmod/elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * THE CHILD. Answers the child's bytes (malloc'd, *out_n), or NULL; FILE mappings are appended to sc->emu.rgn by
 * the caller from r->x[].file.
 */
/* An ELF segment that ends the file and was written past its file bytes: its p_filesz follows (bss, design 4). */
static void rb_grow_seg(const struct oc_rb *r, const struct kgenome_elf_info *ei, uint8_t *o, uint64_t n0, kof_buf b)
{
	const int c64 = ei->elf_class == KGENOME_ELFCLASS_64;
	uint8_t *ph;

	if (r->grow_end <= b.n || !ei->phoff || ei->phoff + (uint64_t)(r->grow_ph + 1u) * (c64 ? 56u : 32u) > n0)
		return;
	ph = o + ei->phoff + (uint64_t)r->grow_ph * (c64 ? 56u : 32u);
	if (c64)
		oc_rb_put64(ph + 32, r->grow_end - kof_ld_le64(ph + 8));
	else
		oc_rb_put32(ph + 16, (uint32_t)(r->grow_end - kof_ld_le32(ph + 4)));
}

/*
 * Which extras of an ELF child are PT_LOAD segments of their own (UNP-4), and at which address of the child each extra stands
 * (x->va). The child's addresses are the parent's link addresses: a run address less the run's
 * base (the bias of a PIE, 0 for ET_EXEC), as the parent's segments and the entry are. An extra at or above the base that fits the
 * class keeps its address less the base; one BELOW the base (a fixed mapping under a PIE's bias, an ELF32's mmap area under it) or
 * past 4 GiB in an ELF32 has no such address and is placed at the next free page above everything else, counted in r->moved, as
 * rb_build_pe places a section that cannot be at its RVA. Segments: a program allocation's written run (an export buffer may lie
 * inside a segment of the parent and stays a section only); the parser reads at most KGENOME_ELF_MAX_SEGMENTS rows, so the run
 * holding the entry is taken first and the rest in address order while rows are left; one past them keeps its bytes and its
 * section, with no segment (counted in *unmapped). pick[i] is 1 for a segment. Answers how many.
 */
struct rb_elf_map { const struct oc_rb_lay *L; uint32_t nl; uint64_t base; int c64; uint32_t old_ph; };

static uint32_t rb_elf_loads(struct oc_rb *r, const struct rb_elf_map *m, uint8_t *pick, uint64_t *unmapped)
{
	const uint64_t lim = m->c64 ? ~0ull : 0xffffffffull;
	uint32_t i, n = 0, room = m->old_ph < KGENOME_ELF_MAX_SEGMENTS ? KGENOME_ELF_MAX_SEGMENTS - m->old_ph : 0u;
	uint64_t vend = 0;

	for (i = 0; i < m->nl; i++)
		if (m->L[i].hi > m->base && m->L[i].hi - m->base > vend)
			vend = m->L[i].hi - m->base;
	for (i = 0; i < r->n_x; i++) {
		const uint64_t sz = r->x[i].hi - r->x[i].lo;

		r->x[i].va = ~0ull;
		if (r->x[i].lo >= m->base && r->x[i].lo - m->base <= lim - sz) {
			r->x[i].va = r->x[i].lo - m->base;
			if (r->x[i].va + sz > vend)
				vend = r->x[i].va + sz;
		}
	}
	for (i = 0; i < r->n_x; i++)
		if (r->x[i].va == ~0ull) {
			r->x[i].va = oc_rb_up(vend, KGENOME_EMU_PAGE);
			vend = r->x[i].va + (r->x[i].hi - r->x[i].lo);
			r->moved++;
		}
	for (i = 0; i < r->n_x; i++)
		if (!r->x[i].file && r->x[i].vma != ~0u && room && r->entry_va >= r->x[i].lo && r->entry_va < r->x[i].hi) {
			pick[i] = 1;
			room--;
			n++;
		}
	for (i = 0; i < r->n_x; i++) {
		if (pick[i] || r->x[i].file || r->x[i].vma == ~0u)
			continue;
		if (!room) {
			*unmapped += r->x[i].hi - r->x[i].lo;
			continue;
		}
		pick[i] = 1;
		room--;
		n++;
	}
	return n;
}

/*
 * The child's e_entry: where the run was seen to start (r->entry_va: the handover target, or the last layer's start), in the child's
 * addresses - inside a parent segment its address less the base, inside an allocation that is a segment of the child the address that
 * segment stands at (rb_elf_loads). Nothing else is written: with no start (a case no layer decided), or one the child maps nowhere
 * (the stack, an allocation past the segment rows), the parent's entry stays and r->entry_lost says so (the trace). One place for it.
 */
static void rb_elf_entry(struct oc_rb *r, const struct rb_elf_map *m, const uint8_t *pick, uint8_t *o)
{
	uint64_t ent = ~0ull;
	uint32_t i;

	if (!r->entry_va)
		return;
	for (i = 0; pick && i < r->n_x && ent == ~0ull; i++)
		if (pick[i] && r->entry_va >= r->x[i].lo && r->entry_va < r->x[i].hi)
			ent = r->x[i].va + (r->entry_va - r->x[i].lo);
	for (i = 0; i < m->nl && ent == ~0ull; i++)
		if (r->entry_va >= m->L[i].lo && r->entry_va < m->L[i].hi && r->entry_va >= m->base)
			ent = r->entry_va - m->base;
	if (ent == ~0ull || (!m->c64 && ent > 0xffffffffu)) {
		r->entry_lost = 1;
		return;
	}
	if (m->c64)
		oc_rb_put64(o + 24, ent);
	else
		oc_rb_put32(o + 24, (uint32_t)ent);
}

/* One PT_LOAD row (RWX, the bytes at file offset `off`, `sz` of them, at `va` in the child). */
static void rb_put_load(uint8_t *ph, int c64, uint64_t off, uint64_t va, uint64_t sz)
{
	oc_rb_put32(ph, 1);                                                /* PT_LOAD */
	if (c64) {
		oc_rb_put32(ph + 4, 7);                                    /* PF_R | PF_W | PF_X */
		oc_rb_put64(ph + 8, off);
		oc_rb_put64(ph + 16, va);
		oc_rb_put64(ph + 24, va);
		oc_rb_put64(ph + 32, sz);
		oc_rb_put64(ph + 40, sz);
		oc_rb_put64(ph + 48, 1);
	} else {
		oc_rb_put32(ph + 4, (uint32_t)off);
		oc_rb_put32(ph + 8, (uint32_t)va);
		oc_rb_put32(ph + 12, (uint32_t)va);
		oc_rb_put32(ph + 16, (uint32_t)sz);
		oc_rb_put32(ph + 20, (uint32_t)sz);
		oc_rb_put32(ph + 24, 7);
		oc_rb_put32(ph + 28, 1);
	}
}

uint8_t *oc_rb_build_elf(struct oc_rb *r, const struct kof_obj_ctx *ctx, const struct oc_rb_lay *L, uint32_t nl, kof_buf b,
			     uint64_t base, uint64_t *out_n, uint64_t *copied)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);
	const int c64 = ei->elf_class == KGENOME_ELFCLASS_64;
	struct rb_elf_map m = { L, nl, base, c64, 0 };
	const uint64_t shent = c64 ? 64u : 40u, phent = c64 ? 56u : 32u;
	uint64_t ex_bytes = 0, names = 0, total, at, oldstr_off = 0, oldstr_n = 0, shoff, phoff, n0;
	uint32_t i, n_ex = 0, oldsh = 0, oldph = 0, n_ld, k_ph;
	uint8_t *o, *pick;
	/* r->pc is NULL while no patch was recorded, and qsort's first argument is declared nonnull even for 0 elements (UBSAN, FM-A1) */
	if (r->n_pc > 1u)
		qsort(r->pc, r->n_pc, sizeof *r->pc, oc_rb_cmp);
	for (i = 0; i < r->n_x; i++)
		if (!r->x[i].file) {
			ex_bytes += r->x[i].hi - r->x[i].lo;
			names += 24u;
			n_ex++;
		}
	n0 = r->grow_end > b.n ? r->grow_end : b.n;
	if (!n_ex) {
		o = calloc(1, (size_t)n0);
		if (!o)
			return NULL;
		*copied += oc_rb_fill(o, n0, r->pc, r->n_pc, 0, b.p, b.n);
		rb_grow_seg(r, ei, o, n0, b);
		rb_elf_entry(r, &m, NULL, o);
		*out_n = n0;
		return o;
	}
	/* the parent's section headers and string table, kept; one more table at the end */
	if (ei->shoff && ei->shnum && ei->shoff + (uint64_t)ei->shnum * shent <= b.n) {
		oldsh = ei->shnum;
		if (ei->shstrndx < ei->shnum) {
			const uint8_t *s = b.p + ei->shoff + (uint64_t)ei->shstrndx * shent;

			oldstr_off = c64 ? kof_ld_le64(s + 24) : kof_ld_le32(s + 16);
			oldstr_n = c64 ? kof_ld_le64(s + 32) : kof_ld_le32(s + 20);
			if (oldstr_off > b.n || oldstr_n > b.n - oldstr_off)
				oldstr_off = oldstr_n = 0;
		}
	}
	names += oldstr_n + 11u;
	/* the parent's program headers, kept, and a PT_LOAD for each allocation run after them, in a table at the end (UNP-4) */
	if (ei->phoff && ei->phnum && ei->phoff + (uint64_t)ei->phnum * phent <= b.n)
		oldph = ei->phnum;
	pick = calloc(r->n_x, 1);
	if (!pick)
		return NULL;
	m.old_ph = oldph;
	n_ld = rb_elf_loads(r, &m, pick, &r->unmapped);
	total = n0 + ex_bytes + names;
	total = (total + 7u) & ~7ull;
	shoff = total;
	total += (uint64_t)(oldsh ? oldsh : 1u) * shent + (uint64_t)(n_ex + 1u) * shent;
	phoff = total;
	if (n_ld)
		total += (uint64_t)(oldph + n_ld) * phent;
	o = calloc(1, (size_t)total);
	if (!o) {
		free(pick);
		return NULL;
	}
	k_ph = oldph;
	*copied += oc_rb_fill(o, n0, r->pc, r->n_pc, 0, b.p, b.n);
	rb_grow_seg(r, ei, o, n0, b);
	/* the table as the child holds it NOW - the bss growth (rb_grow_seg) and any byte the run wrote over it - not the parent's */
	if (n_ld && oldph) {
		memcpy(o + phoff, o + ei->phoff, (size_t)((uint64_t)oldph * phent));
		*copied += (uint64_t)oldph * phent;
	}
	at = n0;
	{
		uint64_t str_at, str_n = 0;
		uint8_t *sh = o + shoff;
		uint32_t k = oldsh ? oldsh : 1u;
		char nm[24];

		if (oldsh) {
			memcpy(sh, b.p + ei->shoff, (size_t)((uint64_t)oldsh * shent));
			*copied += (uint64_t)oldsh * shent;
		}
		/* extras first, their names after the old string table */
		str_at = n0 + ex_bytes;
		if (oldstr_n) {
			memcpy(o + str_at, b.p + oldstr_off, (size_t)oldstr_n);
			*copied += oldstr_n;
		} else {
			o[str_at] = 0;
			oldstr_n = 1;
		}
		str_n = oldstr_n;
		for (i = 0; i < r->n_x; i++) {
			uint8_t *e = sh + (uint64_t)k * shent, *bx;
			const uint64_t sz = r->x[i].hi - r->x[i].lo;

			if (r->x[i].file)
				continue;
			bx = oc_rb_extra_bytes(r, &r->x[i], copied);
			if (!bx) {
				free(pick);
				free(o);
				return NULL;
			}
			if (pick[i])
				rb_put_load(o + phoff + (uint64_t)k_ph++ * phent, c64, at, r->x[i].va, sz);
			memcpy(o + at, bx, (size_t)sz);
			free(bx);
			snprintf(nm, sizeof nm, r->x[i].vma == ~0u ? ".kofexp%u" : ".kofmap%u", i);
			memcpy(o + str_at + str_n, nm, strlen(nm) + 1u);
			oc_rb_put32(e, (uint32_t)str_n);
			oc_rb_put32(e + 4, 1);                                     /* SHT_PROGBITS */
			if (c64) {
				oc_rb_put64(e + 8, 0x7);                           /* WRITE | ALLOC | EXECINSTR */
				oc_rb_put64(e + 16, r->x[i].va);           /* the address its segment stands at (rb_elf_loads) */
				oc_rb_put64(e + 24, at);
				oc_rb_put64(e + 32, sz);
				oc_rb_put64(e + 48, 1);
			} else {
				oc_rb_put32(e + 8, 0x7);
				oc_rb_put32(e + 12, (uint32_t)r->x[i].va);
				oc_rb_put32(e + 16, (uint32_t)at);
				oc_rb_put32(e + 20, (uint32_t)sz);
				oc_rb_put32(e + 32, 1);
			}
			str_n += strlen(nm) + 1u;
			at += sz;
			k++;
		}
		memcpy(o + str_at + str_n, ".shstrtab", 10);
		{
			uint8_t *e = sh + (uint64_t)k * shent;

			oc_rb_put32(e, (uint32_t)str_n);
			oc_rb_put32(e + 4, 3);                                     /* SHT_STRTAB */
			str_n += 10u;
			if (c64) {
				oc_rb_put64(e + 24, str_at);
				oc_rb_put64(e + 32, str_n);
				oc_rb_put64(e + 48, 1);
			} else {
				oc_rb_put32(e + 16, (uint32_t)str_at);
				oc_rb_put32(e + 20, (uint32_t)str_n);
				oc_rb_put32(e + 32, 1);
			}
		}
		/* the ONE header points at the new tables */
		if (c64) {
			oc_rb_put64(o + 0x28, shoff);
			oc_rb_put16(o + 0x3a, (uint16_t)shent);
			oc_rb_put16(o + 0x3c, (uint16_t)(k + 1u));
			oc_rb_put16(o + 0x3e, (uint16_t)k);
		} else {
			oc_rb_put32(o + 0x20, (uint32_t)shoff);
			oc_rb_put16(o + 0x2e, (uint16_t)shent);
			oc_rb_put16(o + 0x30, (uint16_t)(k + 1u));
			oc_rb_put16(o + 0x32, (uint16_t)k);
		}
		if (n_ld) {
			if (c64) {
				oc_rb_put64(o + 0x20, phoff);
				oc_rb_put16(o + 0x36, (uint16_t)phent);
				oc_rb_put16(o + 0x38, (uint16_t)k_ph);
			} else {
				oc_rb_put32(o + 0x1c, (uint32_t)phoff);
				oc_rb_put16(o + 0x2a, (uint16_t)phent);
				oc_rb_put16(o + 0x2c, (uint16_t)k_ph);
			}
		}
	}
	rb_elf_entry(r, &m, pick, o);
	free(pick);
	*out_n = total;
	return o;
}
