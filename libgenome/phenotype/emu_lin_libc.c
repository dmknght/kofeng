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
 * MODELS (more are added as samples need them; the owner asked for stubs first, 2026-12-15):
 *   __libc_start_main(main, argc, argv, ...) runs main(argc, argv, envp) and exit(main's answer): main is entered with the
 *     stack aligned as the ABI says and returns into a thunk that calls exit. The initialisers are not called here: the run
 *     already calls DT_PREINIT_ARRAY, DT_INIT and DT_INIT_ARRAY before the entry, as ld.so does (elf_init_thunk).
 *   exit, _exit end the run (KGENOME_EMU_STOP_EXIT), as the system call does.
 *   __cxa_finalize answers 0.
 * Limits: x86 and x86-64 only (kgenome_elf_imports); a program that resolves with dlsym, or reads a libc data symbol
 * (stdout, environ) through a GLOB_DAT slot, gets a stub address where data was expected.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "emu_lin_private.h"
#include <genotype/image/elf_image.h>
#include <genotype/image/elf_types.h>
#include <kofdebug.h>

enum { LIN_CXA_FINALIZE, LIN_START_MAIN, LIN__EXIT, LIN_EXIT, LIN_MODELS };

/* Sorted (strcmp): a binary search. The index is the trap id of the modelled name. */
static const struct { const char *name; uint8_t argc; } lin_model[LIN_MODELS] = {
	[LIN_CXA_FINALIZE] = { "__cxa_finalize", 1 },
	[LIN_START_MAIN]   = { "__libc_start_main", 7 },
	[LIN__EXIT]        = { "_exit", 1 },
	[LIN_EXIT]         = { "exit", 1 },
};

static const char *const lin_weak[] = { "_ITM_deregisterTMCloneTable", "_ITM_registerTMCloneTable", "_Jv_RegisterClasses",
					"__gmon_start__" };

static int lin_model_of(const char *nm)
{
	unsigned lo = 0, hi = LIN_MODELS;

	while (lo < hi) {
		const unsigned mid = (lo + hi) / 2u;
		const int c = strcmp(lin_model[mid].name, nm);

		if (!c)
			return (int)mid;
		if (c < 0)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return -1;
}

static int lin_is_weak(const char *nm)
{
	unsigned i;

	for (i = 0; i < sizeof lin_weak / sizeof lin_weak[0]; i++)
		if (!strcmp(lin_weak[i], nm))
			return 1;
	return 0;
}

struct lin_slot { uint64_t va; uint32_t id; };
struct lin_walk {
	struct kgenome_emu_lin *L;
	struct lin_slot *slot;
	uint32_t n_slot, cap_slot;
	uint64_t bias;
	int nomem;
};

/* The id of `nm`: its model's, or the stub of an earlier slot of the same name, or a new one. */
static int lin_id_of(struct kgenome_emu_lin *L, const char *nm, uint32_t *id)
{
	const int m = lin_model_of(nm);
	uint32_t i;

	if (m >= 0) {
		*id = (uint32_t)m;
		return 1;
	}
	for (i = LIN_MODELS; i < L->n; i++)
		if (!strcmp(L->name[i], nm)) {
			*id = i;
			return 1;
		}
	if (L->n == L->cap) {
		const uint32_t c = L->cap * 2u;
		char **t = realloc(L->name, c * sizeof *t);

		if (!t)
			return 0;
		memset(t + L->cap, 0, (c - L->cap) * sizeof *t);
		L->name = t;
		L->cap = c;
	}
	{
		const size_t len = strlen(nm) + 1u;

		L->name[L->n] = malloc(len);
		if (!L->name[L->n])
			return 0;
		memcpy(L->name[L->n], nm, len);
	}
	*id = L->n++;
	return 1;
}

static void lin_on_import(void *user, uint64_t slot, uint64_t nameoff, uint32_t type, const char *name)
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
	if (!lin_id_of(w->L, name, &id)) {
		w->nomem = 1;
		return;
	}
	w->slot[w->n_slot++] = (struct lin_slot){ slot + w->bias, id };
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
	kof_st_le32(p + 3, KGENOME_EMU_LIN_BASE + LIN_EXIT);
	if (w64) {
		p[7] = 0x0f; p[8] = 0x05;
	} else {
		p[7] = 0xcd; p[8] = 0x80;
	}
	L->stubs = w64 ? KGENOME_EMU_LIN_STUBS_64 : KGENOME_EMU_LIN_STUBS_32;
	L->main_ret = L->stubs + (uint64_t)L->n * KGENOME_EMU_LIN_STUB;
	ok = kgenome_emu_map(e, L->stubs, c, size, (size + KGENOME_EMU_PAGE - 1u) & ~(uint64_t)(KGENOME_EMU_PAGE - 1u),
			     KGENOME_EMU_R | KGENOME_EMU_X);
	free(c);
	return ok;
}

uint32_t kgenome_emu_lin_imports(struct kgenome_emu *e, const uint8_t *file, uint64_t n, const struct kgenome_elf_info *info,
				 uint64_t bias)
{
	struct kgenome_emu_lin *L;
	struct lin_walk w;
	uint32_t i, filled = 0;

	if (!e || e->lin || !info || !kgenome_elf_kind_interp(info->kind) || (e->bits != 32 && e->bits != 64))
		return 0;
	L = calloc(1, sizeof *L);
	if (!L)
		return 0;
	L->cap = 2u * LIN_MODELS;
	L->name = calloc(L->cap, sizeof *L->name);
	if (!L->name) {
		free(L);
		return 0;
	}
	L->n = LIN_MODELS;
	memset(&w, 0, sizeof w);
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
	for (i = 0; i < w.n_slot; i++) {
		const uint64_t v = L->stubs + (uint64_t)w.slot[i].id * KGENOME_EMU_LIN_STUB;
		const unsigned ws = e->bits == 64 ? 8u : 4u;

		filled += kgenome_emu_mem_wr_as(e, w.slot[i].va, &v, ws, 0) != 0;   /* the loader's write: no permission needed */
	}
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

	if (e->bits == 64)
		return k < 6u ? e->gpr[r64[k]] : 0u;
	/* [esp] is the return address the caller's call pushed; the stub pushes nothing */
	if (!kgenome_emu_mem_rd(e, (e->gpr[KGENOME_EMU_RSP] + 4u + 4u * k) & 0xffffffffu, &v, 4u))
		return 0;
	return v;
}

/* main(argc, argv, envp) entered from the stub's own `ret`, returning into main_ret: the frame is rebuilt below the caller's,
 * aligned as the ABI wants it at a function's first instruction (rsp+8, esp+4 a multiple of 16). _start's frame is not
 * returned to (__libc_start_main does not return). */
static uint64_t lin_start_main(struct kgenome_emu *e)
{
	const uint64_t main_va = kgenome_emu_lin_arg(e, 0), argc = kgenome_emu_lin_arg(e, 1), argv = kgenome_emu_lin_arg(e, 2);
	const uint64_t sp = e->gpr[KGENOME_EMU_RSP];

	if (e->bits == 64) {
		const uint64_t envp = argv + 8u * (argc + 1u), P = (sp - 64u) & ~(uint64_t)15u;

		if (!kgenome_emu_mem_wr(e, P, &main_va, 8u) || !kgenome_emu_mem_wr(e, P + 8u, &e->lin->main_ret, 8u))
			return 0;
		e->gpr[KGENOME_EMU_RSP] = P;
		e->gpr[KGENOME_EMU_RDI] = argc;
		e->gpr[KGENOME_EMU_RSI] = argv;
		e->gpr[KGENOME_EMU_RDX] = envp;
	} else {
		const uint32_t P = (uint32_t)(((sp - 64u) & ~(uint64_t)15u) + 8u);
		const uint32_t f[5] = { (uint32_t)main_va, (uint32_t)e->lin->main_ret, (uint32_t)argc, (uint32_t)argv,
					(uint32_t)(argv + 4u * (argc + 1u)) };

		if (!kgenome_emu_mem_wr(e, P, f, (unsigned)sizeof f))
			return 0;
		e->gpr[KGENOME_EMU_RSP] = P;
	}
	return 0;
}

uint64_t kgenome_emu_lin_do(struct kgenome_emu *e, unsigned id, int *stop_out)
{
	*stop_out = 0;
	switch (id) {
	case LIN_START_MAIN:
		return lin_start_main(e);
	case LIN_EXIT:
	case LIN__EXIT:
		snprintf(e->detail, sizeof e->detail, "%s", lin_model[id].name);
		*stop_out = KGENOME_EMU_STOP_EXIT + 1;
		return 0;
	case LIN_CXA_FINALIZE:
		return 0;
	default:
		e->unmodelled++;
		return 0;
	}
}

const char *kgenome_emu_lin_name(const struct kgenome_emu *e, unsigned id)
{
	(void)e;
	return id < LIN_MODELS ? lin_model[id].name : NULL;
}

const char *kgenome_emu_lin_import(const struct kgenome_emu *e, unsigned id)
{
	return e->lin && id >= LIN_MODELS && id < e->lin->n ? e->lin->name[id] : kgenome_emu_lin_name(e, id);
}

unsigned kgenome_emu_lin_argc(const struct kgenome_emu *e, unsigned id)
{
	(void)e;
	return id < LIN_MODELS ? lin_model[id].argc : KGENOME_EMU_LIN_ARGC_UNKNOWN;
}

void kgenome_emu_lin_free(struct kgenome_emu *e)
{
	uint32_t i;

	if (!e || !e->lin)
		return;
	for (i = 0; i < e->lin->n; i++)
		free(e->lin->name[i]);
	free(e->lin->name);
	free(e->lin);
	e->lin = NULL;
}
