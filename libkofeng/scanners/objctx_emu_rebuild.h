/*
 * objctx_emu_rebuild.h - what the units of a forced run's capture share (routine v2, objctx_emu_rebuild.c).
 *
 * The capture was one file holding the events, the snapshots, the PE writer and the ELF writer. It is split by WHAT FILE IT
 * WRITES, and what both writers need is here:
 *
 *   objctx_emu_rebuild.c      the events and their dispatch, the snapshots, the export buffers, the PE child, the capture
 *   objctx_emu_rebuild_elf.c  the ELF child: the parent's layout with the written bytes, each allocation run a section and a
 *                             PT_LOAD, and its entry
 *
 * Internal to scanners/, like objctx_int.h. The byte writers are inline, as they were static in the one file.
 */
#ifndef KOF_SCANNERS_OBJCTX_EMU_REBUILD_H
#define KOF_SCANNERS_OBJCTX_EMU_REBUILD_H

#include "objctx_int.h"
#include <stdint.h>

/* One piece of the child: `n` bytes from `src` at child offset `dst`. */
struct oc_rb_piece { uint64_t dst, n; const uint8_t *src; };

/* An extra section: where it sits in memory and the pieces that fill it (child offsets relative to the section). */
struct oc_rb_extra {
	uint64_t va, lo, hi;            /* [lo, hi) in memory; va: PE its raw offset (rb_build_pe), ELF its child address (rb_elf_loads) */
	uint32_t vma;                   /* the region label it came from; ~0u an export buffer */
	int      file;                  /* unused on this path */
};

struct oc_rb {
	struct oc_rb_piece *pc;  uint32_t n_pc, cap_pc;        /* layout overlays: dst = parent file offset */
	struct oc_rb_piece *xp;  uint32_t n_xp, cap_xp;        /* extra pieces: dst = memory address */
	struct oc_rb_extra *x;   uint32_t n_x, cap_x;
	struct oc_rb_piece *tp;  uint32_t n_tp, cap_tp;        /* PE: past a section's raw bytes; dst = memory address */
	struct oc_rb_piece *sk;  uint32_t n_sk, cap_sk;        /* DECRYPT: ranges an image child already holds (dst = start, n = length): not placed again */
	uint64_t *tail;                                     /* PE: per layout region, the end of its written tail */
	uint32_t n_lay;                                     /* PE: entries of tail[] */
	uint64_t moved;                                     /* extras whose address could not be their RVA (PE) or link address (ELF) */
	uint64_t entry_va, entry_rva;                       /* PE UNPACK: the target, and its RVA in the child (0: none) */
	uint64_t dropped, unknown, bss_out, export_dropped;
	uint64_t unmapped;                                  /* ELF: allocation bytes kept as a section with no PT_LOAD (rb_elf_loads) */
	int entry_lost;                                     /* ELF: the run's start is mapped nowhere in the child: e_entry kept (rb_elf_entry) */
	uint64_t grow_end;                                  /* ELF: the file grows to here (bss of the last segment) */
	uint32_t grow_ph;
	int is_pe;
};

/* The parent's layout at the run's base: which memory range each region is and where it sits in the file. */
struct oc_rb_lay { uint64_t lo, hi, off, fsz; uint32_t ph; };

static inline void oc_rb_put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static inline void oc_rb_put32(uint8_t *p, uint32_t v) { oc_rb_put16(p, (uint16_t)v); oc_rb_put16(p + 2, (uint16_t)(v >> 16)); }
static inline void oc_rb_put64(uint8_t *p, uint64_t v) { oc_rb_put32(p, (uint32_t)v); oc_rb_put32(p + 4, (uint32_t)(v >> 32)); }
static inline uint64_t oc_rb_up(uint64_t v, uint64_t a) { return (v + a - 1u) & ~(a - 1u); }

/* Fill dst[0..n) from the sorted, disjoint pieces and, in the gaps, from base (or leave zero). Each byte once. */
uint64_t oc_rb_fill(uint8_t *dst, uint64_t n, const struct oc_rb_piece *pc, uint32_t np, uint64_t shift,
		    const uint8_t *base, uint64_t base_n);
/* The bytes of extra section x, made once: the pieces at their place, zero between. */
uint8_t *oc_rb_extra_bytes(struct oc_rb *r, const struct oc_rb_extra *x, uint64_t *copied);
/* qsort order of pieces by destination. */
int oc_rb_cmp(const void *a, const void *b);
/* The ELF child of a capture (objctx_emu_rebuild_elf.c): malloc'd bytes and *out_n, its e_entry set; NULL on an allocation failure. */
uint8_t *oc_rb_build_elf(struct oc_rb *r, const struct kof_obj_ctx *ctx, const struct oc_rb_lay *L, uint32_t nl, kof_buf b,
			 uint64_t base, uint64_t *out_n, uint64_t *copied);

#endif /* KOF_SCANNERS_OBJCTX_EMU_REBUILD_H */
