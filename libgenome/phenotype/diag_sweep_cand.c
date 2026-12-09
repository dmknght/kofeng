/*
 * diag_sweep_cand.c - what counts as a kernel entry.
 * Part of the diagnose scan; see diag_scan.c for what it is for and diag_scan_private.h for what the
 * files share.
 */
#include "diag_scan_private.h"

/* (E14) The byte search for candidate positions (kgenome_diag_cand_at, kgenome_diag_cand_fixed) is gone: the sweep's candidates are the kernel entries the
 * walk decoded (kgenome_diag_walk.site), each instruction once, in every architecture and format (diag_sweep.c). */

/*
 * IS THIS INSTRUCTION A WAY INTO THE KERNEL ON *THIS* OBJECT.
 *
 * The three encodings are not interchangeable, and treating them as one set
 * accepts things that cannot execute:
 *
 *   0f 05  syscall    64-bit mode only. In a 32-bit image it is not a way
 *                     into the kernel on any system this engine targets.
 *   0f 34  sysenter   32-bit. Windows x86 uses it, but only inside ntdll;
 *                     Linux i386 reaches it through the vDSO.
 *   cd 80  int 0x80   LINUX's i386 entry, and nothing else's. On a PE it is
 *                     an interrupt into a vector Windows does not serve.
 *
 * MEASURED on 300 PE samples: the only three sites whose syscall number the
 * walk could read were a `cd 80` and an `0f 05` in a 32-bit image, and an
 * `0f 34` outside ntdll - all three coincidental bytes inside packed data,
 * and all three accepted because the test looked at the bytes and not at
 * what the object is. None of them can run.
 *
 * ONE TEST FOR EVERY WALK. The sweep and the wrapper analysis's walk
 * (diag_wrapper.c) each had their own copy; they agreed on every ELF the engine
 * walks, but one of them could have drifted; the walk's descent asks it for every
 * instruction it reaches (diag_wrapper_reach.c on_insn) and the sweep for every
 * instruction it reads. `vec80` is "this is a software interrupt with vector 0x80", which
 * each caller reads from its own form of the instruction.
 *
 * THIS IS NOT THE DIRECT-SYSCALL TEST, and must not be mistaken for one. A
 * Hell's Gate stub is `mov r10,rcx; mov eax,SSN; syscall` in a 64-bit PE,
 * which this accepts - as it should - along with every stray `0f 05` in a
 * 64-bit packed section. Telling those apart needs the r10 shape, and that
 * is a separate piece of work.
 */
int kgenome_diag_kernel_entry(const struct kgenome_obj *obj, unsigned op,
			  int vec80, const uint8_t *p)
{
	int bits64 = obj->arch == KGENOME_ARCH_X86_64;

	if (kgenome_diag_fixed_arch(obj))
		return op == KGENOME_CELL_SYSCALL;
	if (op == KGENOME_CELL_SYSCALL)
		return p[0] == 0x0fu && p[1] == 0x05u ? bits64 : !bits64;
	if (op == KGENOME_CELL_INT && vec80)
		return obj->format == KGENOME_FMT_ELF;
	return 0;
}
