/*
 * elf_kind.c - WHAT AN ELF OBJECT IS, AND WHERE THE LOADER WOULD START IT: decided once, when the header is read
 * (kgenome_elf_kind_decide, called by kgenome_elf_image_parse), and carried by the view (kgenome_elf_info.kind, .starts).
 *
 * WHY ONE PLACE (owner, 2026-11-23). About twenty sites read e_type and e_entry raw and each answered its own question;
 * one of them (the emulate gate) took `e_entry == 0` for "nothing to start" and was wrong both ways (DMG-1). The shape is
 * the function table's (fntab_select.c): a PROBE of the header's facts into a plain struct, a PURE selector over it with
 * the table below, and a product the consumers read.
 *
 * THE KIND (kgenome_elf_kind_select; first row that matches wins; '-' is "not asked"):
 *
 *   e_type   PT_INTERP  PT_DYNAMIC  DF_1_PIE  .modinfo   kind
 *   ------   ---------  ----------  --------  --------   ----------
 *   REL      -          -           -         yes        LKM
 *   REL      -          -           -         no         REL
 *   EXEC     yes        -           -         -          EXEC_DYN
 *   EXEC     no         -           -         -          EXEC
 *   DYN      yes        -           -         -          PIE         (a library that asks for an interpreter runs: libc.so.6)
 *   DYN      no         no          -         -          PIE_STATIC  (no table a dynamic loader could link it by: only exec)
 *   DYN      no         yes         yes       -          PIE_STATIC  (static-pie: the linker says DF_1_PIE)
 *   DYN      no         yes         no        -          SHARED      (decided: a DYN with an entry and no PT_INTERP is SHARED
 *                                                                     unless it says DF_1_PIE; its entry is still a start, below)
 *   other    -          -           -         -          NONE        (ET_NONE, ET_CORE, a value no loader reads)
 *
 * e_entry is NOT an input of the kind: whether there is an entry is a fact about the starts.
 *
 * THE STARTS (kgenome_elf_kind_decide; v[0] is where an emulated run starts):
 *
 *   kind                                   order of the list
 *   -------------------------------------  ---------------------------------------------------------------
 *   EXEC, EXEC_DYN, PIE, PIE_STATIC        ENTRY (e_entry != 0), PREINIT array, DT_INIT, INIT array
 *   SHARED                                 DT_INIT, INIT array, ENTRY (e_entry != 0)
 *   LKM                                    MODINIT, MODEXIT (struct module's init and exit: the relocations of .gnu.linkonce.this_module)
 *   REL, NONE                              (none: nothing a loader starts)
 *
 * The arrays are read through the ONE reader of the loader's tables (kgenome_elf_loader_arrays, fntab_elf_initarr.c) in the
 * LOADER's view: the dynamic table when the object has one, else the sections (a static program's own start-up code walks
 * them). A program's entry is listed first because that is where the run has always started (the PREINIT/INIT functions of
 * a program are called around it, by ld.so or by its libc). A SHARED object's DT_PREINIT_ARRAY is not listed: ld.so runs a
 * preinit array of the main program only. The declared entry is listed as declared: whether its bytes are in the file is the
 * run's question (KGENOME_EMU_UNP_REFUSED_PAST_BYTES) and the anomaly bits already say where it points.
 *
 * LIMITS, named: the arrays' slots that a relative relocation fills at load time (AArch64 by default) read as zero and are
 * counted in n_bad (see fntab_elf_initarr.c); an LKM's init and exit are read from the relocations of its struct module (modinit
 * below: RELA only).
 */
#include <string.h>

#include <kofcore.h>
#include <genotype/image/elf_types.h>
#include "elf_image.h"
#include "fntab_private.h"
#include "obj.h"


enum kgenome_elf_kind kgenome_elf_kind_select(const struct kgenome_elf_kind_probe *p)
{
	if (!p)
		return KGENOME_ELF_K_NONE;
	switch (p->e_type) {
	case KGENOME_ELF_REL:
		return p->has_modinfo ? KGENOME_ELF_K_LKM : KGENOME_ELF_K_REL;
	case KGENOME_ELF_EXEC:
		return p->has_interp ? KGENOME_ELF_K_EXEC_DYN : KGENOME_ELF_K_EXEC;
	case KGENOME_ELF_DYN:
		if (p->has_interp)
			return KGENOME_ELF_K_PIE;
		if (!p->has_dynamic || p->df1_pie)
			return KGENOME_ELF_K_PIE_STATIC;
		return KGENOME_ELF_K_SHARED;
	default:
		return KGENOME_ELF_K_NONE;
	}
}

const char *kgenome_elf_kind_name(unsigned k)
{
	static const char *const nm[KGENOME_ELF_K_COUNT] = {
		"none", "exec", "exec-dynamic", "pie", "pie-static", "shared", "relocatable", "kernel-module"
	};

	return k < KGENOME_ELF_K_COUNT ? nm[k] : "-";
}

const char *kgenome_start_src_name(unsigned src)
{
	switch (src) {
	case KGENOME_START_ENTRY:   return "entry";
	case KGENOME_START_PREINIT: return "preinit-array";
	case KGENOME_START_INIT:    return "init";
	case KGENOME_START_INITARR: return "init-array";
	case KGENOME_START_MODINIT: return "init_module";
	case KGENOME_START_TLS:     return "tls-callback";
	case KGENOME_START_MODEXIT: return "cleanup_module";
	default:                    return "-";
	}
}

/* The facts the table reads, from the view the parse just filled. Which program headers exist is read by the one reader of
 * the linking shape (kgenome_elf_shape, elf_semantics.c); DF_1_PIE by the one reader of the dynamic table. */
static void probe(const struct kgenome_elf_info *e, const struct kgenome_elf_dyn *d, struct kgenome_elf_kind_probe *p)
{
	struct kgenome_elf_shape sh;
	uint32_t i;

	memset(p, 0, sizeof *p);
	kgenome_elf_shape(e, &sh);
	p->e_type = e->e_type;
	p->has_interp = sh.linking == KGENOME_ELF_LINK_DYNAMIC;
	p->has_dynamic = d->present;
	p->df1_pie = d->df1_pie;
	for (i = 1; i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++)
		if (!strcmp(e->sec[i].name, ".modinfo"))
			p->has_modinfo = 1;
}

struct st_ctx {
	struct kgenome_elf_info *e;
};

static int add_arr(void *user, unsigned which, uint64_t va, uint64_t off, int thumb)
{
	struct st_ctx *c = user;

	(void)off;
	return kgenome_starts_add(&c->e->starts, va,
				  which == KGENOME_ELF_ARR_PREINIT ? KGENOME_START_PREINIT : KGENOME_START_INITARR, thumb);
}

/* One array kind of the loader's view, into the list; the refused pointers counted. */
static void arrays(kof_buf file, struct kgenome_elf_info *e, const struct kgenome_elf_dyn *d, unsigned which)
{
	struct st_ctx c;

	c.e = e;
	e->starts.n_bad += kgenome_elf_loader_arrays(&(const struct kgenome_elf_arr_req){
		.file = file, .e = e, .dyn = d, .mask = 1u << which, .loader_view = 1, .fn = add_arr, .user = &c });
}

/* DT_INIT: one function, the dynamic table's. Validated as an array's pointer is. */
static void dt_init(struct kgenome_elf_info *e, const struct kgenome_elf_dyn *d)
{
	uint64_t va = d->init, off;
	int thumb = 0;

	if (!d->present || !va)
		return;
	if (e->e_machine == 40u && (va & 1u)) {
		va &= ~(uint64_t)1u;
		thumb = 1;
	}
	if (!kgenome_fntab_elf_code_va(e, va, &off)) {
		e->starts.n_bad++;
		return;
	}
	(void)kgenome_starts_add(&e->starts, va, KGENOME_START_INIT, thumb);
}

static void entry(struct kgenome_elf_info *e)
{
	uint64_t va = e->entry_addr;
	int thumb = 0;

	if (!va)
		return;
	if (e->e_machine == 40u && (va & 1u)) {
		va &= ~(uint64_t)1u;
		thumb = 1;
	}
	(void)kgenome_starts_add(&e->starts, va, KGENOME_START_ENTRY, thumb);
}

/* A KERNEL MODULE'S START AND END (E18, owner: ".ko thì phải đi từ cái init module", "file ko mà strip thì sao? file .o cũng thế"): struct module, the record
 * .gnu.linkonce.this_module holds, names its init and exit through RELOCATIONS (the bytes are zero in the file): each relocation of that section whose symbol
 * is defined in an executable section the file holds is a start, at the symbol's file offset plus the addend (R_X86_64_64 and the other absolute words:
 * S + A). In the order of the fields: init comes before exit in struct module, so the first is MODINIT and any after it MODEXIT. Read from the section's
 * relocations alone (kgenome_elf_reloc_table_of), never by a symbol's NAME: `strip` removes the names but keeps every symbol a relocation needs, so a
 * stripped module starts where its twin does. It was the symbol `init_module` by name (no start for a stripped module).
 * LIMITS: RELA only (an i386 or 32-bit ARM module's REL relocations are not read: no start, n_bad not counted); a module whose struct module has no init
 * but an exit lists its exit first (the fields' order is all that tells them apart). */
/* TODO(owner) (fix_pipe 8, C3; 8b): the header parse (step 1: kgenome_elf_image_parse -> kgenome_elf_kind_decide) reads the .symtab, a table of
 * step 2, for a kernel module only (now through its struct module's relocations), so the records of an LKM are parsed here and again by the tables
 * walker (kgenome_elf_tables_make). Default kept (owner: do not decide in 8b): the module's start is found at the header. Alternative: the start is added
 * at step 2 from the tables. */
static void modinit(kof_buf file, struct kgenome_elf_info *e)
{
	struct kgenome_elf_relocs t;
	uint32_t i, sec = 0, k;

	for (i = 1; i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++)
		if (!strcmp(e->sec[i].name, ".gnu.linkonce.this_module")) {
			sec = i;
			break;
		}
	if (!sec || !kgenome_elf_reloc_table_of(file, e, sec, &t, NULL))
		return;
	for (k = 0; k < t.n; k++) {
		const struct kgenome_elf_reloc *r = &t.v[k];
		const uint64_t at = r->sym + (uint64_t)r->addend;
		uint32_t j;
		int code = 0;

		if (!r->defined)
			continue;
		for (j = 1; j < e->sec_count && j < KGENOME_ELF_MAX_SECTIONS && !code; j++)
			code = kgenome_elf_sec_is_code(&e->sec[j]) && at >= e->sec[j].file_off && at - e->sec[j].file_off < e->sec[j].file_size;
		if (!code || !kof_in_range(file, at, 1)) {
			e->starts.n_bad++;
			continue;
		}
		/* KNOWN DEFECT REV-MODINIT-ORDER (2026-12-08, R) [sev M]: init and exit are told apart by the ORDER of the relocation records (first kept = MODINIT),
		 * not by r_offset inside struct module. Trigger: a .rela.gnu.linkonce.this_module not sorted by r_offset, or a first record skipped (not code, n_bad).
		 * Effect: the exit function is labelled MODINIT (and init MODEXIT). Reproducer: kind_starts.c t_lkm with the two RELA records swapped.
		 * Fix: label by r_offset - the lower of the two code relocations is init (struct module's field order), independent of record order. */
		(void)kgenome_starts_add(&e->starts, at, e->starts.n ? KGENOME_START_MODEXIT : KGENOME_START_MODINIT, 0);
	}
	kgenome_elf_reloc_table_free(&t);
}

void kgenome_elf_kind_decide(kof_buf file, struct kgenome_elf_info *e)
{
	struct kgenome_elf_kind_probe p;
	struct kgenome_elf_dyn d;

	if (!e)
		return;
	e->kind = KGENOME_ELF_K_NONE;
	memset(&e->starts, 0, sizeof e->starts);
	if (!e->valid || !file.p)
		return;
	kgenome_elf_dyn_read(file, e, &d);
	probe(e, &d, &p);
	e->kind = (uint8_t)kgenome_elf_kind_select(&p);
	switch (e->kind) {
	case KGENOME_ELF_K_EXEC:
	case KGENOME_ELF_K_EXEC_DYN:
	case KGENOME_ELF_K_PIE:
	case KGENOME_ELF_K_PIE_STATIC:
		entry(e);
		arrays(file, e, &d, KGENOME_ELF_ARR_PREINIT);
		dt_init(e, &d);
		arrays(file, e, &d, KGENOME_ELF_ARR_INIT);
		break;
	case KGENOME_ELF_K_SHARED:
		dt_init(e, &d);
		arrays(file, e, &d, KGENOME_ELF_ARR_INIT);
		entry(e);
		break;
	case KGENOME_ELF_K_LKM:
		modinit(file, e);
		break;
	default:
		break;
	}
}
