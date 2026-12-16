/*
 * emu_lin_libc.c - the imports of a dynamically linked ELF guest, answered by the run.
 *
 * WHY. The interpreter runs a dynamic program from its entry with no ld.so and no libc, so every GOT slot holds what the file
 * holds there, 0, and the first call through one jumps to address 0. Measured on a C shellcode loader (sample 513b2dbf...,
 * owner 2026-12-15): _start calls __libc_start_main through its slot and the run ended "unsupported" after 46 instructions,
 * before main and before the shellcode main calls.
 *
 * HOW, the Windows environment's way (emu_unpack_pe_module.c): each distinct import name gets an eight-byte stub, `mov eax,
 * id; syscall; ret` (i386 `int 0x80`), mapped at KGENOME_EMU_LIN_STUBS_*, and the slot (kgenome_elf_imports: GLOB_DAT and
 * JUMP_SLOT records of .dynsym) is written with the stub's address. The trap id reaches syscall_do, which hands it here. A
 * name with a model below gets its answer; any other answers 0 and is counted and said unmodelled, as a Windows export with
 * no model is.
 *
 * The weak hooks a C runtime tests for NULL before calling (__gmon_start__, the transactional-memory clone tables, the Java
 * class registry) are left 0: glibc does not define them, so on Linux the slot is 0 and the program skips the call.
 *
 * MODELS: emu_lin_libc_model.c (which, and why those, and the RULES that answer a name with no model of its own). __libc_start_main runs main(argc, argv, envp) and exit(main's answer);
 *   the initialisers are not called there: the run already calls DT_PREINIT_ARRAY, DT_INIT and DT_INIT_ARRAY before the
 *   entry, as ld.so does (elf_init_thunk).
 * DATA. A slot whose symbol .dynsym declares OBJECT (or COMMON) names a variable of a library, not a function: it gets the address
 * of a zeroed writable cell of KGENOME_EMU_LIN_CELL bytes, one per distinct name, mapped after the stubs. A stub's address there was
 * read-only code: gccgo's main writes `runtime_isarchive` through its slot and faulted (sample 40c849f4, EMU-DATA-IMPORT,
 * tests/lib/genome/emu_libc.c). Zero is a library variable before its library's initialiser ran; a cell does not hold what the
 * library would have put there (stdout's FILE, a gccgo function descriptor's code pointer), and a variable longer than the cell
 * reaches the next one.
 * Limits: x86 and x86-64 only (kgenome_elf_imports); a program that resolves with dlsym gets nothing.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "emu_lin_private.h"
#include "emu_obs_private.h"  /* kgenome_emu_env_add */
#include <genotype/image/elf_image.h>
#include <genotype/image/elf_types.h>
#include <kofdebug.h>

static const char *const lin_weak[] = { "_ITM_deregisterTMCloneTable", "_ITM_registerTMCloneTable", "_Jv_RegisterClasses",
					"__gmon_start__" };

static int lin_is_weak(const char *nm)
{
	unsigned i;

	for (i = 0; i < sizeof lin_weak / sizeof lin_weak[0]; i++)
		if (!strcmp(lin_weak[i], nm))
			return 1;
	return 0;
}

struct lin_slot { uint64_t va; uint32_t id; uint32_t data; };
struct lin_walk {
	const struct kgenome_emu *e;
	struct kgenome_emu_lin *L;
	struct lin_slot *slot;
	uint32_t n_slot, cap_slot;
	uint64_t bias;
	int nomem;
};

/* The id of `nm`: its model's, or the stub of an earlier slot of the same name, or a new one. */
static int lin_id_of(const struct kgenome_emu *e, struct kgenome_emu_lin *L, const char *nm, uint32_t *id)
{
	const int m = kgenome_emu_lin_model_of(nm);
	uint32_t i;

	if (m >= 0) {
		*id = (uint32_t)m;
		return 1;
	}
	for (i = kgenome_emu_lin_n_models(); i < L->n; i++)
		if (!strcmp(L->name[i], nm)) {
			*id = i;
			return 1;
		}
	if (L->n == L->cap) {
		const uint32_t c = L->cap * 2u;
		char **t = realloc(L->name, c * sizeof *t);
		uint32_t *r;

		if (!t)
			return 0;
		memset(t + L->cap, 0, (c - L->cap) * sizeof *t);
		L->name = t;
		if (!(r = realloc(L->rule, c * sizeof *r)))
			return 0;
		memset(r + L->cap, 0, (c - L->cap) * sizeof *r);
		L->rule = r;
		L->cap = c;
	}
	{
		const size_t len = strlen(nm) + 1u;

		L->name[L->n] = malloc(len);
		if (!L->name[L->n])
			return 0;
		memcpy(L->name[L->n], nm, len);
	}
	L->rule[L->n] = kgenome_emu_lin_rule_of(e, nm);
	*id = L->n++;
	return 1;
}

static void lin_on_import(void *user, uint64_t slot, uint64_t nameoff, uint32_t type, uint32_t stt, const char *name)
{
	struct lin_walk *w = user;
	uint32_t id;

	(void)nameoff;
	(void)type;
	if (w->nomem || !name || !name[0] || lin_is_weak(name))
		return;
	if (w->n_slot == w->cap_slot) {
		const uint32_t c = w->cap_slot ? w->cap_slot * 2u : 64u;
		struct lin_slot *t = realloc(w->slot, c * sizeof *t);

		if (!t) {
			w->nomem = 1;
			return;
		}
		w->slot = t;
		w->cap_slot = c;
	}
	if (!lin_id_of(w->e, w->L, name, &id)) {
		w->nomem = 1;
		return;
	}
	w->slot[w->n_slot++] = (struct lin_slot){ slot + w->bias, id, stt == 1u || stt == 5u };   /* STT_OBJECT, STT_COMMON */
}

/* The stubs, then the thunk main returns to (exit with main's answer). */
static int lin_map_stubs(struct kgenome_emu *e, struct kgenome_emu_lin *L)
{
	const int w64 = e->bits == 64;
	const uint64_t size = (uint64_t)L->n * KGENOME_EMU_LIN_STUB + 16u;
	uint8_t *c = calloc(1, (size_t)size);
	uint32_t i;
	uint8_t *p;
	int ok;

	if (!c)
		return 0;
	for (i = 0; i < L->n; i++) {
		p = c + (uint64_t)i * KGENOME_EMU_LIN_STUB;
		p[0] = 0xb8;
		kof_st_le32(p + 1, KGENOME_EMU_LIN_BASE + i);
		if (w64) {
			p[5] = 0x0f; p[6] = 0x05;
		} else {
			p[5] = 0xcd; p[6] = 0x80;
		}
		p[7] = 0xc3;
	}
	p = c + (uint64_t)L->n * KGENOME_EMU_LIN_STUB;
	if (w64) {
		p[0] = 0x89; p[1] = 0xc7;               /* mov edi, eax */
	} else {
		p[0] = 0x50; p[1] = 0x50;               /* push eax; push eax: [esp+4] is the argument */
	}
	p[2] = 0xb8;
	kof_st_le32(p + 3, KGENOME_EMU_LIN_BASE + kgenome_emu_lin_exit_id());
	if (w64) {
		p[7] = 0x0f; p[8] = 0x05;
	} else {
		p[7] = 0xcd; p[8] = 0x80;
	}
	L->stubs = w64 ? KGENOME_EMU_LIN_STUBS_64 : KGENOME_EMU_LIN_STUBS_32;
	L->main_ret = L->stubs + (uint64_t)L->n * KGENOME_EMU_LIN_STUB;
	ok = kgenome_emu_map(e, L->stubs, c, size, (size + KGENOME_EMU_PAGE - 1u) & ~(uint64_t)(KGENOME_EMU_PAGE - 1u),
			     KGENOME_EMU_R | KGENOME_EMU_X);
	if (ok)
		kgenome_emu_env_add(e, L->stubs, size);         /* libc's part: the CALL record says a run through a stub */
	free(c);
	return ok;
}

/* The cells of the DATA imports (header): the address of each distinct name's cell, by stub id, 0 for a name that is code; NULL
 * when there is none or they could not be mapped (the slots then keep the stub's address, as before). */
static uint64_t *lin_map_cells(struct kgenome_emu *e, const struct kgenome_emu_lin *L, const struct lin_walk *w)
{
	const uint64_t stub_end = L->stubs + (((uint64_t)L->n * KGENOME_EMU_LIN_STUB + 16u + KGENOME_EMU_PAGE - 1u) &
					     ~(uint64_t)(KGENOME_EMU_PAGE - 1u));
	uint64_t *cell, size;
	uint32_t i, n = 0;

	for (i = 0; i < w->n_slot && !w->slot[i].data; i++)
		;
	if (i == w->n_slot)
		return NULL;
	cell = calloc(L->n, sizeof *cell);
	if (!cell)
		return NULL;
	for (i = 0; i < w->n_slot; i++)
		if (w->slot[i].data && !cell[w->slot[i].id])
			cell[w->slot[i].id] = stub_end + KGENOME_EMU_PAGE + (uint64_t)n++ * KGENOME_EMU_LIN_CELL;
	size = ((uint64_t)n * KGENOME_EMU_LIN_CELL + KGENOME_EMU_PAGE - 1u) & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
	if (!kgenome_emu_map(e, stub_end + KGENOME_EMU_PAGE, NULL, 0, size, KGENOME_EMU_R | KGENOME_EMU_W)) {
		free(cell);
		return NULL;
	}
	return cell;
}

uint32_t kgenome_emu_lin_imports(struct kgenome_emu *e, const uint8_t *file, uint64_t n, const struct kgenome_elf_info *info,
				 uint64_t bias)
{
	struct kgenome_emu_lin *L;
	struct lin_walk w;
	uint64_t *cells;
	uint32_t i, filled = 0;

	if (!e || e->lin || !info || !kgenome_elf_kind_interp(info->kind) || (e->bits != 32 && e->bits != 64))
		return 0;
	L = calloc(1, sizeof *L);
	if (!L)
		return 0;
	L->cap = 2u * kgenome_emu_lin_n_models();
	L->name = calloc(L->cap, sizeof *L->name);
	L->nr = calloc(kgenome_emu_lin_n_models(), sizeof *L->nr);
	L->rule = calloc(L->cap, sizeof *L->rule);
	if (!L->name || !L->nr || !L->rule) {
		free(L->name);
		free(L->nr);
		free(L->rule);
		free(L);
		return 0;
	}
	L->n = kgenome_emu_lin_n_models();
	memset(&w, 0, sizeof w);
	w.e = e;
	w.L = L;
	w.bias = bias;
	(void)kgenome_elf_imports(kof_buf_make(file, n), info, lin_on_import, &w, NULL);
	e->lin = L;
	if (w.nomem || !w.n_slot || !lin_map_stubs(e, L)) {
		KOF_TRACE("[emu] libc stubs not made: slots=%u nomem=%d\n", w.n_slot, w.nomem);
		free(w.slot);
		kgenome_emu_lin_free(e);
		return 0;
	}
	cells = lin_map_cells(e, L, &w);
	for (i = 0; i < w.n_slot; i++) {
		uint64_t v = L->stubs + (uint64_t)w.slot[i].id * KGENOME_EMU_LIN_STUB;
		const unsigned ws = e->bits == 64 ? 8u : 4u;

		if (w.slot[i].data && cells && cells[w.slot[i].id])
			v = cells[w.slot[i].id];
		filled += kgenome_emu_mem_wr_as(e, w.slot[i].va, &v, ws, 0) != 0;   /* the loader's write: no permission needed */
	}
	free(cells);
	free(w.slot);
	KOF_TRACE("[emu] libc stubs=%u slots filled=%u\n", L->n, filled);
	return filled;
}

int kgenome_emu_lin_id(const struct kgenome_emu *e, unsigned *id)
{
	const uint32_t raw = (uint32_t)e->gpr[KGENOME_EMU_RAX];

	if (!e->lin || raw < KGENOME_EMU_LIN_BASE || raw - KGENOME_EMU_LIN_BASE >= e->lin->n)
		return 0;
	*id = raw - KGENOME_EMU_LIN_BASE;
	return 1;
}

uint64_t kgenome_emu_lin_arg(struct kgenome_emu *e, unsigned k)
{
	static const unsigned r64[6] = { KGENOME_EMU_RDI, KGENOME_EMU_RSI, KGENOME_EMU_RDX, KGENOME_EMU_RCX, KGENOME_EMU_R8,
					 KGENOME_EMU_R9 };
	uint64_t v = 0;

	if (e->bits == 64) {
		if (k < 6u)
			return e->gpr[r64[k]];
		/* the seventh on: the stack above the return address the caller's call pushed (syscall(nr, a1..a6) has seven) */
		return kgenome_emu_mem_rd(e, e->gpr[KGENOME_EMU_RSP] + 8u * (k - 5u), &v, 8u) ? v : 0u;
	}
	/* [esp] is the return address the caller's call pushed; the stub pushes nothing */
	if (!kgenome_emu_mem_rd(e, (e->gpr[KGENOME_EMU_RSP] + 4u + 4u * k) & 0xffffffffu, &v, 4u))
		return 0;
	return v;
}

const char *kgenome_emu_lin_import(const struct kgenome_emu *e, unsigned id)
{
	return e->lin && id >= kgenome_emu_lin_n_models() && id < e->lin->n ? e->lin->name[id] : kgenome_emu_lin_name(e, id);
}

void kgenome_emu_lin_free(struct kgenome_emu *e)
{
	uint32_t i;

	if (!e || !e->lin)
		return;
	for (i = 0; i < e->lin->n; i++)
		free(e->lin->name[i]);
	free(e->lin->name);
	free(e->lin->nr);
	free(e->lin->rule);
	free(e->lin->key);
	free(e->lin);
	e->lin = NULL;
}
