/*
 * obj.h - the object kgenome analyses, as kgenome defines it.
 *
 * The lib defines what it reads; the engine's HEAD functions (the ones that
 * take the engine's `struct kof_obj_ctx`) fill this and call the lib. Nothing
 * in libgenome includes the engine's object: every function that used to take
 * a context takes a `const struct kgenome_obj *`. The engine's context HOLDS this
 * struct as its head (kofmod/kofctx.h) and hands `&ctx->obj` (one carrier, fix_pipe
 * SUBTYPE 2026-12-06; the copy kof_genome_obj made is gone).
 *
 * It is plain data: no callback into the engine, no pointer to engine state.
 * It sits in genotype/image because it names the structure of an executable
 * (format, architecture, the parsed header) and celllysis and phenotype already
 * include this directory, never the other way round.
 *
 * `file_header` is the parsed view - a `struct kgenome_elf_info` for
 * KGENOME_FMT_ELF, a `struct kgenome_pe_info` for KGENOME_FMT_PE - and the two
 * accessors below are the only place that cast is made. A plain cast, not a
 * checked one, as the engine's kof_elf()/kof_pe() are.
 *
 * The descriptor is BORROWED by whatever walks the object (a kgenome_cell_space keeps a
 * pointer to it): it must outlive the call that was handed it.
 */
#ifndef KGENOME_IMAGE_OBJ_H
#define KGENOME_IMAGE_OBJ_H

#include <stdint.h>

#include <celllysis/arch.h>          /* KGENOME_NA, KGENOME_BROKEN, enum kgenome_arch */
#include <genotype/image/elf_types.h>
#include <genotype/image/pe_types.h>

struct kgenome_elf_tables;

/*
 * The formats kgenome analyses. The values are the engine's `enum kof_format`
 * values for the same formats (kofsig.h asserts it), so a descriptor field and
 * an engine format are the same number.
 */
enum kgenome_fmt {
	KGENOME_FMT_NONE   = 0,
	KGENOME_FMT_ELF    = 1,
	KGENOME_FMT_PE     = 2,
	KGENOME_FMT_SCRIPT = 4         /* KOF_FMT_SCRIPT; `file_header` is then the engine's opaque struct kof_script_info, not a type kgenome defines - see celllysis/script_funcs.h for the one place inside the lib that reads a script's bytes */
};

/* One run of a payload's bytes and the guest address it was read from. */
struct kgenome_vseg {
	uint64_t off, len, va;
};

struct kgenome_obj {
	uint8_t  format;        /* enum kgenome_fmt */
	uint8_t  arch;          /* enum kgenome_arch */
	uint8_t  subtype;       /* ELF: e_type verbatim; PE: KGENOME_PE_DLL/SYS/... */
	uint8_t  reserved;      /* the engine's (kof_obj_ctx.subfamily: this struct is the head of the engine's context): the lib never writes it */
	uint64_t obj_size;
	uint64_t entry_off;     /* KGENOME_NA if not applicable, KGENOME_BROKEN if unresolved */
	const void *file_header; /* the parsed view, see above; NULL if none */
	/* THE OBJECT'S TABLES, read from its contents once after the header (fix_pipe package 8, PIPE-5): an ELF's symbol records
	 * (kgenome_elf_tables_make, elf_image.h). Made and owned by the caller (the engine: oc_tables), borrowed by every reader in the lib;
	 * NULL until made, and a reader handed none answers nothing for the table and says so. Not written by a parse. */
	const struct kgenome_elf_tables *tables;
	/* WHERE THE BYTES OF A PAYLOAD WITH NO FORMAT (KGENOME_FMT_NONE) WERE IN THE GUEST: its producer's table of [off, off+len) -> va, in the order of
	 * the offsets, borrowed from the object's description. NULL and 0 for every other format and for a payload that declared none, where an address
	 * is its offset (kgenome_image_seg_at). */
	const struct kgenome_vseg *vseg;
	uint32_t n_vseg;
};

static inline const struct kgenome_elf_info *
kgenome_obj_elf(const struct kgenome_obj *obj)
{
	return (const struct kgenome_elf_info *)obj->file_header;
}

static inline const struct kgenome_pe_info *
kgenome_obj_pe(const struct kgenome_obj *obj)
{
	return (const struct kgenome_pe_info *)obj->file_header;
}

/*
 * Which way the object's code and data are written: the ELF header's
 * e_ident[EI_DATA], as the parser recorded it. The one place that asks.
 * PE and an unparsed object are little-endian.
 */
static inline int kgenome_obj_big_endian(const struct kgenome_obj *obj)
{
	return obj && obj->format == KGENOME_FMT_ELF && obj->file_header &&
	       kgenome_obj_elf(obj)->elf_data == KGENOME_ELFDATA_BE;
}

/*
 * HOW WIDE A POINTER OF THE OBJECT IS, from its own class: an ELF's e_ident[EI_CLASS], a PE's optional-header magic (PE32+ or PE32). 0 for an
 * object with no parsed header. The ONE place that asks (fix_pipe P5, PTRW-ARCH-1A..1D: the width was decided from the architecture's name in two
 * places and from the class in a third; the string observer, celllysis/strings.h, reads this one).
 */
static inline unsigned kgenome_obj_ptr_size(const struct kgenome_obj *obj)
{
	if (!obj || !obj->file_header)
		return 0;
	if (obj->format == KGENOME_FMT_ELF)
		return kgenome_obj_elf(obj)->elf_class == KGENOME_ELFCLASS_64 ? 8u : 4u;
	if (obj->format == KGENOME_FMT_PE)
		return kgenome_obj_pe(obj)->pe32_plus ? 8u : 4u;
	return 0;
}

/*
 * Is the CODE little-endian although the object is big-endian: an ARM EABI
 * object linked with --be8 (EF_ARM_BE8 in e_flags) keeps its data big-endian
 * and has its instruction words stored little-endian, which is what the
 * hardware fetches in that mode. An AArch64 object does not need the question:
 * its instructions are little-endian in both byte orders, and its decoder
 * takes no byte-order argument. The ONE place that asks; the cell space carries
 * the answer (kgenome_cell_space.code_le).
 */
#define KGENOME_ELF_EF_ARM_BE8 0x00800000u

static inline int kgenome_obj_code_little_endian(const struct kgenome_obj *obj)
{
	return kgenome_obj_big_endian(obj) && obj->arch == KGENOME_ARCH_ARM &&
	       (kgenome_obj_elf(obj)->e_flags & KGENOME_ELF_EF_ARM_BE8) != 0;
}

#endif /* KGENOME_IMAGE_OBJ_H */
