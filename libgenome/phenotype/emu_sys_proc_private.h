#ifndef KGENOME_EMU_SYS_PROC_PRIVATE_H
#define KGENOME_EMU_SYS_PROC_PRIVATE_H
/*
 * emu_sys_proc_private.h - the synthetic /proc files of the Linux guest (emu_sys_proc.c). Private to the emulator.
 */
#include "emu_private.h"

/* The descriptor open() answers for a /proc file this machine serves; every other open is EMU_SELF_FD, the scanned file. */
#define KGENOME_EMU_PROC_FD 4u

/* open(path): KGENOME_EMU_PROC_FD for a path served here (the position starts at 0), else 0. */
uint64_t kgenome_emu_sys_proc_open(struct kgenome_emu *e, uint64_t path_va);

/* read(KGENOME_EMU_PROC_FD, buf, n): the bytes of the file from the position, the count, or -EFAULT. */
uint64_t kgenome_emu_sys_proc_read(struct kgenome_emu *e, uint64_t buf, uint64_t n);

#endif /* KGENOME_EMU_SYS_PROC_PRIVATE_H */
