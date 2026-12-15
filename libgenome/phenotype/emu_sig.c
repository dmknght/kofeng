/*
 * emu_sig.c - the Linux signal model of the interpreter: rt_sigaction records a handler, a fault is delivered to it on
 * a frame laid out as the kernel lays it out, and rt_sigreturn resumes from the context in that frame.
 * Part of the interpreter's Linux environment; see emu_sys.c and emu_sig_private.h.
 *
 * WHAT IS MODELLED. One handler per signal, SA_RESTORER required (the frame returns through it, as the C library's
 * does), the registers, rip and eflags in the ucontext and the siginfo's number, code and address. Not modelled: the
 * signal mask (a handler runs with nothing blocked), the alternate stack, the FPU state, SA_RESETHAND and a signal
 * raised by kill/tgkill. A fault with no handler ends the run exactly as before.
 */
#define _POSIX_C_SOURCE 199309L

#include "emu_x86_private.h"
#include "emu_win_private.h"
#include "emu_sig_private.h"
#include "emu_obs_private.h"

#define SIG_MAX      32u
#define SIG_NESTING  4u              /* frames alive at once: a handler that faults inside a handler, and so on */
#define SA_RESTORER  0x04000000u
#define SIG_DFL_IGN  1u              /* handler values 0 (default) and 1 (ignore) are not handlers */

struct kgenome_emu_sig {
	uint64_t handler[SIG_MAX], flags[SIG_MAX], restorer[SIG_MAX], mask[SIG_MAX];
	uint64_t uc[SIG_NESTING];         /* the ucontext of each live frame */
	uint32_t depth;
};

/* What differs between the two frames: sizes, where the registers sit and what the handler is called with. */
struct sig_abi {
	unsigned w;                       /* bytes in a word */
	unsigned head;                    /* bytes before the ucontext: the return address, and on i386 the three arguments */
	unsigned uc_size, info_size;
	unsigned regs_off;                /* offset in the ucontext of the first saved register */
	const unsigned *regs;             /* the emulator register of each saved slot, in memory order */
	unsigned n_regs, ip_off, flags_off, addr_off;
	unsigned align;                   /* rsp modulo 16 when the handler is entered */
	unsigned red;                     /* bytes below rsp the ABI keeps for the running code */
};

/* x86-64 gregs from REG_R8: r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp. */
static const unsigned regs64[16] = {
	KGENOME_EMU_R8,  KGENOME_EMU_R9,  KGENOME_EMU_R10, KGENOME_EMU_R11, KGENOME_EMU_R12, KGENOME_EMU_R13, KGENOME_EMU_R14, KGENOME_EMU_R15,
	KGENOME_EMU_RDI, KGENOME_EMU_RSI, KGENOME_EMU_RBP, KGENOME_EMU_RBX, KGENOME_EMU_RDX, KGENOME_EMU_RAX, KGENOME_EMU_RCX, KGENOME_EMU_RSP
};
/* i386 sigcontext after gs, fs, es, ds: edi, esi, ebp, esp, ebx, edx, ecx, eax. */
static const unsigned regs32[8] = {
	KGENOME_EMU_RDI, KGENOME_EMU_RSI, KGENOME_EMU_RBP, KGENOME_EMU_RSP, KGENOME_EMU_RBX, KGENOME_EMU_RDX, KGENOME_EMU_RCX, KGENOME_EMU_RAX
};
static const struct sig_abi abi64 = { 8, 8, 304, 128, 40, regs64, 16, 168, 176, 16, 8, 128 };
static const struct sig_abi abi32 = { 4, 16, 128, 128, 36, regs32, 8, 76, 80, 12, 12, 0 };

static const struct sig_abi *abi_of(const struct kgenome_emu *e) { return e->bits == 32 ? &abi32 : &abi64; }

static int put(struct kgenome_emu *e, uint64_t va, uint64_t v, unsigned w) { return kgenome_emu_mem_wr(e, va, &v, w); }

static int get(struct kgenome_emu *e, uint64_t va, uint64_t *v, unsigned w)
{
	*v = 0;
	return kgenome_emu_mem_rd(e, va, v, w);
}

/* rt_sigaction: the kernel's struct is handler, flags, restorer, mask - a word each, and an 8-byte mask. */
int kgenome_emu_sig_action(struct kgenome_emu *e, uint64_t sig, uint64_t act, uint64_t old)
{
	const unsigned w = e->bits == 32 ? 4u : 8u;
	struct kgenome_emu_sig *s;

	if (sig == 0 || sig >= SIG_MAX || sig == 9 || sig == 19) {
		/* Not a signal this model delivers (real-time ones, SIGKILL, SIGSTOP): accepted and forgotten, as it always was. */
		const uint64_t none[4] = { 0, 0, 0, 0 };

		return old && !kgenome_emu_mem_wr(e, old, none, 4u * w) ? -14 : 0;
	}
	if (!e->sig && !(e->sig = calloc(1, sizeof *e->sig)))
		return -12;                                           /* ENOMEM */
	s = e->sig;
	if (old) {
		if (!put(e, old, s->handler[sig], w) || !put(e, old + w, s->flags[sig], w) ||
		    !put(e, old + 2u * w, s->restorer[sig], w) || !put(e, old + 3u * w, s->mask[sig], 8u))
			return -14;                                   /* EFAULT */
	}
	if (act) {
		uint64_t h, f, r, m;

		if (!get(e, act, &h, w) || !get(e, act + w, &f, w) || !get(e, act + 2u * w, &r, w) || !get(e, act + 3u * w, &m, 8u))
			return -14;
		s->handler[sig] = h; s->flags[sig] = f; s->restorer[sig] = r; s->mask[sig] = m;
	}
	return 0;
}

int kgenome_emu_sig_armed(const struct kgenome_emu *e, unsigned sig)
{
	return !e->win_k32_base && e->sig && sig < SIG_MAX && e->sig->handler[sig] > SIG_DFL_IGN;
}

/* The signal a fault is, and the si_code under it. */
static unsigned sig_of_fault(const char *kind, unsigned *code)
{
	static const struct { const char *kind; unsigned sig, code; } tab[] = {
		{ "divzero", KGENOME_EMU_SIGFPE, 1 }, { "divovf", KGENOME_EMU_SIGFPE, 2 },      /* FPE_INTDIV, FPE_INTOVF */
		{ "int3", KGENOME_EMU_SIGTRAP, 1 }, { "step", KGENOME_EMU_SIGTRAP, 2 },         /* TRAP_BRKPT, TRAP_TRACE */
		{ "align", KGENOME_EMU_SIGBUS, 1 }
	};
	unsigned i;

	for (i = 0; i < sizeof tab / sizeof *tab; i++)
		if (!strcmp(kind, tab[i].kind)) {
			*code = tab[i].code;
			return tab[i].sig;
		}
	*code = 1;                                                    /* SEGV_MAPERR */
	return KGENOME_EMU_SIGSEGV;
}

/* The frame: return address (and i386's three arguments), the ucontext with the registers, the siginfo. */
static int frame_write(struct kgenome_emu *e, const struct sig_abi *a, uint64_t sp, unsigned sig, unsigned code, uint64_t restorer)
{
	const uint64_t uc = sp + a->head, info = uc + a->uc_size;
	uint8_t zero[512] = { 0 };
	unsigned i, w = a->w;
	int ok = kgenome_emu_mem_wr(e, sp, zero, a->head + a->uc_size + a->info_size);

	ok = ok && put(e, sp, restorer, w);
	if (e->bits == 32)
		ok = ok && put(e, sp + 4, sig, 4) && put(e, sp + 8, info, 4) && put(e, sp + 12, uc, 4);
	for (i = 0; ok && i < a->n_regs; i++)
		ok = put(e, uc + a->regs_off + (uint64_t)i * w, e->gpr[a->regs[i]], w);
	ok = ok && put(e, uc + a->ip_off, e->rip, w) && put(e, uc + a->flags_off, e->flags, w);
	ok = ok && put(e, info, sig, 4) && put(e, info + 8, code, 4) && put(e, info + a->addr_off, e->fault_va, w);
	return ok;
}

/* A fault arrived: hand it to the handler of its signal on a new frame, or say there is none to hand it to. */
int kgenome_emu_sig_begin(struct kgenome_emu *e)
{
	const struct sig_abi *a = abi_of(e);
	struct kgenome_emu_sig *s = e->sig;
	unsigned code, sig;
	uint64_t sp;

	if (!s || e->win_k32_base || !e->fault_kind[0])
		return 0;
	sig = sig_of_fault(e->fault_kind, &code);
	if (!kgenome_emu_sig_armed(e, sig) || !(s->flags[sig] & SA_RESTORER))
		return 0;
	if (s->depth >= SIG_NESTING || kgenome_emu_exc_repeats(e)) {
		e->exc_loop = 1;                                      /* a handler that faults, or one that changed nothing */
		return 0;
	}
	sp = e->gpr[KGENOME_EMU_RSP] - a->red - (a->head + a->uc_size + a->info_size);
	sp = (sp & ~15ull) - ((16u - a->align) & 15u);
	if (!frame_write(e, a, sp, sig, code, s->restorer[sig]))
		return 0;
	s->uc[s->depth++] = sp + a->head;
	e->exc_raised++;
	kgenome_emu_obs_exc_raised(e, sig, e->fault_va, 0);
	kgenome_emu_obs_exc_handler(e, KGENOME_EMU_OBS_E_SIGNAL, s->handler[sig]);
	if (e->bits == 64) {
		e->gpr[KGENOME_EMU_RDI] = sig;
		e->gpr[KGENOME_EMU_RSI] = sp + a->head + a->uc_size;   /* the siginfo */
		e->gpr[KGENOME_EMU_RDX] = sp + a->head;                /* the ucontext */
		e->gpr[KGENOME_EMU_RAX] = 0;
	}
	e->gpr[KGENOME_EMU_RSP] = sp;
	e->rip = s->handler[sig];
	e->fault_kind[0] = 0;
	return 1;
}

/* rt_sigreturn: every register, rip and flags from the context the handler left (it may have edited it). */
uint64_t kgenome_emu_sig_return(struct kgenome_emu *e)
{
	const struct sig_abi *a = abi_of(e);
	struct kgenome_emu_sig *s = e->sig;
	uint64_t uc, v;
	unsigned i;

	if (!s || !s->depth)
		return e->gpr[KGENOME_EMU_RAX];                       /* not in a handler: nothing to return to */
	uc = s->uc[--s->depth];
	for (i = 0; i < a->n_regs; i++)
		if (get(e, uc + a->regs_off + (uint64_t)i * a->w, &v, a->w))
			e->gpr[a->regs[i]] = v;
	if (get(e, uc + a->ip_off, &v, a->w))
		e->rip = v;
	if (get(e, uc + a->flags_off, &v, a->w))
		e->flags = v & 0xffffffffu;
	e->exc_taken++;
	kgenome_emu_obs_exc_close(e, KGENOME_EMU_OBS_EXC_RESUMED);
	return e->gpr[KGENOME_EMU_RAX];
}

void kgenome_emu_sig_free(struct kgenome_emu *e)
{
	free(e->sig);
	e->sig = NULL;
}
