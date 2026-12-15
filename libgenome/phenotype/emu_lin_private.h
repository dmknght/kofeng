#ifndef KGENOME_EMU_LIN_PRIVATE_H
#define KGENOME_EMU_LIN_PRIVATE_H
/*
 * emu_lin_private.h - the imports of a dynamically linked ELF guest, answered by the run (emu_lin_libc.c). Private to the emulator.
 */
#include "emu_private.h"

struct kgenome_elf_info;

/* The trap ids: 'L','I','B',0 + the stub's index, in eax when a stub executes its syscall (or int 0x80 on i386). The Windows
 * range is 'W','I','N',0 (KGENOME_EMU_WIN_API_BASE); neither is a Linux or NT system call number. */
#define KGENOME_EMU_LIN_BASE 0x4c494200u
/* Where the stubs are mapped: below the 64-bit mmap arena (0x7f0000000000) and below the i386 one (0xb7000000). */
#define KGENOME_EMU_LIN_STUBS_64 0x7e0000000000ull
#define KGENOME_EMU_LIN_STUBS_32 0xb6000000ull
#define KGENOME_EMU_LIN_STUB 8u         /* bytes a stub: mov eax, id; syscall; ret (i386: int 0x80; ret) */

/* What a GOT slot is filled with: one stub per distinct import name (a modelled name keeps its fixed id), and the thunk main
 * returns to (exit(main's answer)). `name` is the import's own spelling, owned here; kgenome_emu_lin_name answers static text
 * for a modelled one only. */
struct kgenome_emu_lin {
	uint64_t stubs;                 /* address of stub 0 */
	uint64_t main_ret;              /* the thunk main returns to */
	uint32_t n, cap;                /* stubs, the modelled ones first */
	char   **name;                  /* NULL for a modelled id: its name is the table's */
};

/* Fill the GOT of a dynamically linked x86 or x86-64 program (kgenome_elf_imports) with stubs, after its segments are mapped at
 * `bias`. Answers the slots filled; 0 for anything else (a static program fills its own GOT). */
uint32_t kgenome_emu_lin_imports(struct kgenome_emu *e, const uint8_t *file, uint64_t n, const struct kgenome_elf_info *info,
				 uint64_t bias);
/* 1 and the stub index when eax holds one of this run's trap ids. */
int kgenome_emu_lin_id(const struct kgenome_emu *e, unsigned *id);
/* The answer of stub `id` (the trap's dispatch, from syscall_do): a model, or 0 for an import with none (said unmodelled). */
uint64_t kgenome_emu_lin_do(struct kgenome_emu *e, unsigned id, int *stop_out);
/* For the observer: the static name of a modelled id (NULL for an import with no model, whose spelling is _import), its
 * argument count (KGENOME_EMU_LIN_ARGC_UNKNOWN for no model), whether it is modelled, and argument `k` by the System V
 * convention (rdi rsi rdx rcx r8 r9; i386 the stack above the return address). */
#define KGENOME_EMU_LIN_ARGC_UNKNOWN 0xffu
const char *kgenome_emu_lin_name(const struct kgenome_emu *e, unsigned id);
const char *kgenome_emu_lin_import(const struct kgenome_emu *e, unsigned id);
unsigned    kgenome_emu_lin_argc(const struct kgenome_emu *e, unsigned id);
uint64_t    kgenome_emu_lin_arg(struct kgenome_emu *e, unsigned k);
void        kgenome_emu_lin_free(struct kgenome_emu *e);

#endif /* KGENOME_EMU_LIN_PRIVATE_H */
