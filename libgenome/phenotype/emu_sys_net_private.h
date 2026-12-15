#ifndef KGENOME_EMU_SYS_NET_PRIVATE_H
#define KGENOME_EMU_SYS_NET_PRIVATE_H
/*
 * emu_sys_net_private.h - the sockets of the Linux guest (emu_sys_net.c). Private to the emulator.
 */
#include "emu_private.h"

/* The descriptors socket() and accept() answer: KGENOME_EMU_NET_FD0, +1, ... in the order made, never reused. Above every
 * other descriptor the guest is handed (0-2 the terminal, EMU_SELF_FD 3, KGENOME_EMU_PROC_FD 4). */
#define KGENOME_EMU_NET_FD0 16u
/* How many a run may make: RLIMIT_NOFILE's usual soft limit, after which socket() is -EMFILE as on Linux. */
#define KGENOME_EMU_NET_FDS 1024u

/* A socket call (socket, connect, bind, listen, accept, accept4, shutdown, setsockopt, sendto, recvfrom; on i386 the same
 * through socketcall and through their own numbers) or a read or write on a socket: the answer, *mine 1. Any other call or
 * descriptor: *mine 0. `nr` is the dispatcher's canonical number (amd64's; an i386 number with no amd64 row carries bit 32). */
uint64_t kgenome_emu_sys_net(struct kgenome_emu *e, uint64_t nr, int *mine);

#endif /* KGENOME_EMU_SYS_NET_PRIVATE_H */
