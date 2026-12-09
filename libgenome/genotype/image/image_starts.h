#ifndef KGENOME_IMAGE_STARTS_H
#define KGENOME_IMAGE_STARTS_H

#include <stdint.h>

/*
 * image_starts.h - WHERE THE LOADER WOULD START RUNNING THIS OBJECT: one product per object, built once when the header is
 * read (kgenome_elf_kind_decide, elf_kind.c; kgenome_pe_kind_decide, pe_kind.c) and carried by the format's view
 * (kgenome_elf_info.starts, kgenome_pe_info.starts). A consumer that asks "is there anything to run, and where" reads this
 * list and nothing else; the declared entry field (e_entry, AddressOfEntryPoint) stays in the view as what the header SAID.
 *
 * It replaced a proxy: the emulate gate answered "nothing to start" from `e_entry == 0` (DMG-1, 2026-11-23), which is wrong
 * both ways - a shared library with entry 0 runs its constructors when it is loaded, and a resource DLL with entry 0 and no
 * TLS callback runs nothing.
 *
 * `at` is an ADDRESS IN THE FORMAT'S OWN NUMBERS, never a file offset, so a normalised view (whose bytes moved) carries the
 * list unchanged: ELF a virtual address as the file declares it (a relocatable object has none, and there `at` is the file
 * offset of the start, which is what a flat map places); PE an RVA.
 *
 * ORDER IS WHERE A RUN STARTS: v[0] is the start an emulated run takes (the order is the kind's, written at the decision
 * table in elf_kind.c and pe_kind.c), the rest follow. A cap of cost bounds the list (KGENOME_STARTS_MAX): more than that is
 * said (`cut`), never dropped silently, and a pointer that names no code of the file is counted in `n_bad`.
 */
enum kgenome_start_src {
	KGENOME_START_NONE    = 0,
	KGENOME_START_ENTRY   = 1,      /* e_entry / AddressOfEntryPoint (a DLL's DllMain, a driver's DriverEntry) */
	KGENOME_START_PREINIT = 2,      /* ELF DT_PREINIT_ARRAY (the main program only) */
	KGENOME_START_INIT    = 3,      /* ELF DT_INIT */
	KGENOME_START_INITARR = 4,      /* ELF DT_INIT_ARRAY (or .init_array when the object has no dynamic table) */
	KGENOME_START_MODINIT = 5,      /* ELF kernel module: struct module's init (its relocation in .gnu.linkonce.this_module) */
	KGENOME_START_TLS     = 6,      /* PE TLS callback */
	KGENOME_START_MODEXIT = 7       /* ELF kernel module: struct module's exit (appended, E18) */
};

/* A cost bound: an emulated run takes v[0]; the rest are kept for a reader that wants them. A longer list is said (`cut`). */
#define KGENOME_STARTS_MAX 16u

struct kgenome_start {
	uint64_t at;            /* see above: ELF VA (ET_REL: file offset), PE RVA */
	uint8_t  src;           /* enum kgenome_start_src */
	uint8_t  thumb;         /* ARM: the pointer had bit 0 set (`at` is the even address) */
	uint8_t  _pad[6];
};

struct kgenome_starts {
	uint32_t n;             /* kept in v[] */
	uint32_t n_bad;         /* pointers refused: zero, the all-ones sentinel, or no executable file-backed code at that address */
	uint8_t  cut;           /* more starts than KGENOME_STARTS_MAX: the list is a prefix */
	uint8_t  _pad[7];
	struct kgenome_start v[KGENOME_STARTS_MAX];
};

/* Add one start; 0 (and `cut` set) when the list is full. */
static inline int kgenome_starts_add(struct kgenome_starts *s, uint64_t at, unsigned src, int thumb)
{
	if (s->n >= KGENOME_STARTS_MAX) {
		s->cut = 1;
		return 0;
	}
	s->v[s->n].at = at;
	s->v[s->n].src = (uint8_t)src;
	s->v[s->n].thumb = (uint8_t)(thumb != 0);
	s->n++;
	return 1;
}

/* What a person reads for a source (enum kgenome_start_src). */
const char *kgenome_start_src_name(unsigned src);

#endif /* KGENOME_IMAGE_STARTS_H */
