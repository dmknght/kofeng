/*
 * emu_sys_proc.c - /proc/self/status for the Linux guest.
 *
 * Every open() answers the scanned file's own descriptor (emu_sys.c), so a guest that reads /proc/self/status to see
 * whether a debugger is attached read the scanned file's bytes and found no TracerPid line (EMU-E6). This serves the one
 * file such a check reads, with the answers of a process nobody traces. Any other path is still the scanned file.
 */
#include "emu_sys_proc_private.h"

/* What a process of this machine's own pid (getpid answers 1), with no parent and no tracer, reads. */
/* KNOWN DEFECT EMU-PROC-UID (2026-12-16, R) [sev L]: Uid and Gid here are 0 while getuid/geteuid/getgid answer 1000 (emu_sys.c sys_ident).
 * Trigger: a guest that reads /proc/self/status and also calls getuid. Effect: it sees root in one and an ordinary user in the other.
 * Reproducer: open("/proc/self/status") then getuid() in one raw run. Fix: write 1000 in the Uid and Gid lines. */
static const char proc_status[] =
	"Name:\tkofeng\nUmask:\t0022\nState:\tR (running)\nTgid:\t1\nNgid:\t0\nPid:\t1\nPPid:\t0\nTracerPid:\t0\n"
	"Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nFDSize:\t64\nThreads:\t1\n";

uint64_t kgenome_emu_sys_proc_open(struct kgenome_emu *e, uint64_t path_va)
{
	static const char want[] = "/proc/self/status";
	char got[sizeof want];

	if (!path_va || !kgenome_emu_read(e, path_va, got, sizeof got) || memcmp(got, want, sizeof want))
		return 0;
	e->proc_pos = 1u;                       /* position + 1: 0 is "not open" */
	return KGENOME_EMU_PROC_FD;
}

uint64_t kgenome_emu_sys_proc_read(struct kgenome_emu *e, uint64_t buf, uint64_t n)
{
	const uint64_t at = e->proc_pos - 1u, size = sizeof proc_status - 1u;
	const uint64_t take = at >= size ? 0u : (size - at < n ? size - at : n);

	if (take && !kgenome_emu_mem_wr(e, buf, proc_status + at, (unsigned)take))
		return (uint64_t)-14;
	e->proc_pos += take;
	return take;
}
