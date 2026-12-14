/*
 * emu_sig_private.h - the Linux signal model of the interpreter (emu_sig.c). NOT PART OF THE SURFACE.
 *
 * A guest that installs a handler with rt_sigaction expects a fault to reach it, as a Windows guest expects one to
 * reach its SEH chain: the machine builds the frame the kernel would have built, calls the handler on it and carries
 * on where the handler left the saved context (rt_sigreturn).
 */
#ifndef KGENOME_EMU_SIG_PRIVATE_H
#define KGENOME_EMU_SIG_PRIVATE_H

#include "emu_private.h"

enum kgenome_emu_signo { KGENOME_EMU_SIGILL = 4, KGENOME_EMU_SIGTRAP = 5, KGENOME_EMU_SIGBUS = 7, KGENOME_EMU_SIGFPE = 8,
			 KGENOME_EMU_SIGSEGV = 11 };

int kgenome_emu_sig_action(struct kgenome_emu *e, uint64_t sig, uint64_t act, uint64_t old);   /* rt_sigaction: 0 or -errno */
int kgenome_emu_sig_armed(const struct kgenome_emu *e, unsigned sig);   /* a handler is installed for it */
int kgenome_emu_sig_begin(struct kgenome_emu *e);                       /* the fault in hand goes to its handler: 1 when it did */
uint64_t kgenome_emu_sig_return(struct kgenome_emu *e);                 /* rt_sigreturn: the context the handler left, rax of it */
void kgenome_emu_sig_free(struct kgenome_emu *e);

#endif /* KGENOME_EMU_SIG_PRIVATE_H */
