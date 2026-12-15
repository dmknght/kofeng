#ifndef KGENOME_EMU_SYS_STATE_PRIVATE_H
#define KGENOME_EMU_SYS_STATE_PRIVATE_H
/*
 * emu_sys_state_private.h - the Linux guest's calls that only change state (emu_sys_state.c). Private to the emulator.
 */
#include "emu_private.h"

/* A call that changes the session, the working directory, a mode or a name in the file system: the answer, *mine 1. Any
 * other: *mine 0. `nr` is the dispatcher's canonical number (amd64's; an i386 number with no amd64 row carries bit 32). */
uint64_t kgenome_emu_sys_state(struct kgenome_emu *e, uint64_t nr, int *mine);

#endif /* KGENOME_EMU_SYS_STATE_PRIVATE_H */
