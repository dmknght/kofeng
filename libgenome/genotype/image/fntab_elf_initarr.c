/*
 * fntab_elf_initarr.c - the loader-array strategy of the ELF function table: the functions the dynamic loader (or a static binary's own start-up code) calls from
 * .preinit_array, .init_array and .fini_array, which nothing in the program calls directly (constructors, destructors, frame_dummy).
 *
 * THE FORMAT. Each array is a run of pointers of the class's width (4 or 8 bytes) in the file's byte order, every one the address of a function. Found by section type
 * (SHT_INIT_ARRAY 14, SHT_FINI_ARRAY 15, SHT_PREINIT_ARRAY 16) when the file has a section table; otherwise through PT_DYNAMIC: DT_INIT_ARRAY 25 / DT_INIT_ARRAYSZ 27,
 * DT_FINI_ARRAY 26 / DT_FINI_ARRAYSZ 28, DT_PREINIT_ARRAY 32 / DT_PREINIT_ARRAYSZ 33 (address and size in bytes). Starts only: an array says where a function begins,
 * never where it ends. On ARM a pointer with bit 0 set is a Thumb function (isa_mode THUMB, `off` even).
 *
 * LIMIT (named, not guessed past): a slot of a position-independent file may hold 0 in the file and get its value from a relative relocation at load time (AArch64 by
 * default, any RELA target the linker did not apply in place). Such a slot, and the all-ones sentinel of the old .ctors convention, is counted in out->n_bad and left
 * out: the relocations are not read here. NEXT: read the R_*_RELATIVE relocations that patch the array (the dynamic relocation table is metadata too).
 *
 * ONE READER, TWO CALLERS (2026-11-23): the arrays and the dynamic table are read here and nowhere else. This strategy asks for the LINKER's view (the sections when
 * the file has an array section, the dynamic table only when it has no section table) and keeps every array; the object's start points (elf_kind.c, kgenome_elf_kind_decide)
 * ask for the LOADER's view (the dynamic table when there is one: it is what ld.so reads; the sections otherwise, which is what a static program's own start-up code walks)
 * and only the arrays that run at start. DT_INIT (one function, the dynamic table's) is read for the start points and NOT kept by this strategy: what the function table
 * held before is unchanged (its .init section is a stub section the table already treats as such).
 *
 * HOSTILE INPUT: an array is read only as far as the file holds it (its size bounded by the file), a pointer that is not in an executable, file-backed segment or that
 * lies in a stub section is counted (n_bad) and refused; the dynamic table is read until DT_NULL or its segment's end; the list's own cap is reported (P_CAP).
 */
#include <string.h>

#include <kofcore.h>
#include <genotype/image/elf_types.h>
#include "elf_image.h"
#include "fntab_private.h"

#define SHT_INIT_ARRAY 14u
#define SHT_FINI_ARRAY 15u
#define SHT_PREINIT_ARRAY 16u
#define PT_DYNAMIC 2u
#define EM_ARM 40u
#define DT_INIT 12u
#define DT_INIT_ARRAY 25u
#define DT_FINI_ARRAY 26u
#define DT_INIT_ARRAYSZ 27u
#define DT_FINI_ARRAYSZ 28u
#define DT_PREINIT_ARRAY 32u
#define DT_PREINIT_ARRAYSZ 33u
#define DT_FLAGS_1 0x6ffffffbu
#define DF_1_PIE 0x08000000u

static int rd_word(kof_buf f, uint64_t off, int wide, int be, uint64_t *v)
{
	uint32_t x;

	if (wide)
		return kof_rd_u64(f, off, be, v);
	if (!kof_rd_u32(f, off, be, &x))
		return 0;
	*v = x;
	return 1;
}

/* The first PT_DYNAMIC that the file holds, read until DT_NULL or the end of what the file holds of it. */
/* KNOWN DEFECT KD-KIND-1 (2026-11-23, Inference) [sev L]: kgenome_elf_dyn_read reads the FIRST PT_DYNAMIC of an object with two; glibc's
 * _dl_map_object_from_fd sets l_ld inside its program-header loop, so the LAST would win there (read from the glibc source, not run).
 * Trigger: a hostile ELF with two PT_DYNAMIC whose tables differ. Effect: the starts and the function table name the other table's arrays.
 * Reproducer: none built. Fix: run ld.so on such a file, then read the same header here. */
void kgenome_elf_dyn_read(kof_buf file, const struct kgenome_elf_info *e, struct kgenome_elf_dyn *out)
{
	const int wide = e && e->elf_class == KGENOME_ELFCLASS_64, be = e && e->elf_data == KGENOME_ELFDATA_BE;
	const uint64_t w = wide ? 8u : 4u;
	uint32_t i;

	memset(out, 0, sizeof *out);
	if (!file.p || !e || !e->valid)
		return;
	for (i = 0; i < e->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
		const struct kgenome_elf_seg *g = &e->seg[i];
		uint64_t pos, end;

		if (g->type != PT_DYNAMIC)
			continue;
		out->present = 1;
		if (g->file_off >= file.n)
			continue;       /* as this reader always did: the next PT_DYNAMIC that the file holds */
		end = g->file_size < file.n - g->file_off ? g->file_off + g->file_size : file.n;
		for (pos = g->file_off; pos + 2u * w <= end; pos += 2u * w) {
			uint64_t tag, val;

			if (!rd_word(file, pos, wide, be, &tag) || !rd_word(file, pos + w, wide, be, &val) || !tag)
				break;
			switch (tag) {
			case DT_INIT_ARRAY:      out->addr[KGENOME_ELF_ARR_INIT] = val; break;
			case DT_INIT_ARRAYSZ:    out->size[KGENOME_ELF_ARR_INIT] = val; break;
			case DT_FINI_ARRAY:      out->addr[KGENOME_ELF_ARR_FINI] = val; break;
			case DT_FINI_ARRAYSZ:    out->size[KGENOME_ELF_ARR_FINI] = val; break;
			case DT_PREINIT_ARRAY:   out->addr[KGENOME_ELF_ARR_PREINIT] = val; break;
			case DT_PREINIT_ARRAYSZ: out->size[KGENOME_ELF_ARR_PREINIT] = val; break;
			case DT_INIT:            out->init = val; break;
			case DT_FLAGS_1:         out->df1_pie = (val & DF_1_PIE) != 0; break;
			default: break;
			}
		}
		break;                  /* one dynamic table (KD-KIND-1: which one the loader reads) */
	}
}

/* Is `va` a function a loader table may name: not zero, not the old .ctors sentinel, and in executable file-backed code. The pointer as given (bit 0 already taken off). */
static int start_ok(const struct kgenome_elf_info *e, uint64_t va, uint64_t ones, uint64_t *off)
{
	return va && va != ones && va != (ones & ~(uint64_t)1u) && kgenome_fntab_elf_code_va(e, va, off);
}

/* One array: `n` bytes of pointers at file offset `at`. 0 when the consumer stopped. */
static int read_array(kof_buf file, const struct kgenome_elf_info *e, unsigned which, uint64_t at, uint64_t n,
		      kgenome_elf_arr_fn fn, void *user, uint32_t *n_bad)
{
	const int wide = e->elf_class == KGENOME_ELFCLASS_64, be = e->elf_data == KGENOME_ELFDATA_BE;
	const uint64_t w = wide ? 8u : 4u;
	const uint64_t ones = wide ? UINT64_MAX : 0xffffffffu;
	uint64_t i;

	if (at >= file.n)
		return 1;
	if (n > file.n - at)
		n = file.n - at;
	for (i = 0; i + w <= n; i += w) {
		uint64_t va, off;
		int thumb = 0;

		if (!rd_word(file, at + i, wide, be, &va))
			break;
		if (e->e_machine == EM_ARM && (va & 1u)) {
			va &= ~(uint64_t)1u;
			thumb = 1;
		}
		if (!start_ok(e, va, ones, &off)) {
			(*n_bad)++;
			continue;
		}
		if (!fn(user, which, va, off, thumb))
			return 0;
	}
	return 1;
}

static unsigned arr_of_sht(uint32_t type)
{
	return type == SHT_INIT_ARRAY ? KGENOME_ELF_ARR_INIT : type == SHT_FINI_ARRAY ? KGENOME_ELF_ARR_FINI : KGENOME_ELF_ARR_PREINIT;
}

/* The arrays the dynamic table names, in the order INIT, FINI, PREINIT (the order this strategy has always read them in). */
static void read_dyn_arrays(kof_buf file, const struct kgenome_elf_info *e, const struct kgenome_elf_dyn *d, unsigned mask,
			    kgenome_elf_arr_fn fn, void *user, uint32_t *n_bad)
{
	unsigned k;

	for (k = 0; k < KGENOME_ELF_ARR_COUNT; k++) {
		uint64_t at;

		if (!(mask & (1u << k)) || !d->addr[k] || !d->size[k])
			continue;
		/* the array itself is data (a writable segment, RELRO): placed by any loadable segment's file half, not only an executable one */
		if (!kgenome_elf_va_to_off(e, d->addr[k], 1, &at)) {
			(*n_bad)++;
			continue;
		}
		if (!read_array(file, e, k, at, d->size[k], fn, user, n_bad))
			return;
	}
}

/* The sections of the array types `mask` names, in section order. *any is set when the file has an array section of any type. 0 when the consumer stopped. */
static int read_sec_arrays(kof_buf file, const struct kgenome_elf_info *e, unsigned mask, kgenome_elf_arr_fn fn, void *user,
			   uint32_t *n_bad, int *any)
{
	uint32_t i;

	for (i = 1; i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
		const struct kgenome_elf_sec *s = &e->sec[i];

		if (s->type != SHT_INIT_ARRAY && s->type != SHT_FINI_ARRAY && s->type != SHT_PREINIT_ARRAY)
			continue;
		*any = 1;
		if (!(mask & (1u << arr_of_sht(s->type))) || !s->file_size)
			continue;
		if (!read_array(file, e, arr_of_sht(s->type), s->file_off, s->file_size, fn, user, n_bad))
			return 0;
	}
	return 1;
}

uint32_t kgenome_elf_loader_arrays(const struct kgenome_elf_arr_req *rq)
{
	const struct kgenome_elf_info *e = rq->e;
	uint32_t n_bad = 0;
	int any = 0;

	if (!rq->file.p || !e || !e->valid || !rq->fn || kgenome_elf_kind_relocatable(e->kind))
		return 0;
	if (rq->loader_view && rq->dyn && rq->dyn->present) {
		read_dyn_arrays(rq->file, e, rq->dyn, rq->mask, rq->fn, rq->user, &n_bad);
		return n_bad;
	}
	if (!read_sec_arrays(rq->file, e, rq->mask, rq->fn, rq->user, &n_bad, &any))
		return n_bad;
	if (!any && e->sec_count <= 1u) {
		struct kgenome_elf_dyn d;

		if (rq->dyn)
			d = *rq->dyn;
		else
			kgenome_elf_dyn_read(rq->file, e, &d);
		read_dyn_arrays(rq->file, e, &d, rq->mask, rq->fn, rq->user, &n_bad);
	}
	return n_bad;
}

/* The strategy's consumer: every array, as a function start of source INITARR. */
static int add_fn(void *user, unsigned which, uint64_t va, uint64_t off, int thumb)
{
	struct kgenome_fntab_list *out = user;
	struct kgenome_func f;

	(void)which;
	(void)va;
	memset(&f, 0, sizeof f);
	if (thumb)
		f.isa_mode = KGENOME_FN_ISA_THUMB;
	f.off = off;
	f.source = KGENOME_FN_S_INITARR;
	return kgenome_fntab_list_add(out, &f);
}

void kgenome_fntab_initarr(kof_buf file, const struct kgenome_elf_info *e, struct kgenome_fntab_list *out)
{
	if (!out)
		return;
	out->n_bad += kgenome_elf_loader_arrays(&(const struct kgenome_elf_arr_req){
		.file = file, .e = e, .mask = KGENOME_ELF_ARR_ALL, .fn = add_fn, .user = out });
}
