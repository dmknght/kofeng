/*
 * emu_win_proc.c - the other processes and the threads a program asks for, and the objects it names: CreateProcess,
 * VirtualAllocEx, CreateRemoteThread, ExitThread, CreateSemaphore, CreateMutex, CreateEvent.
 *
 * WHY. The msfvenom DLL and service templates start rundll32, allocate in it, write the payload there and start a
 * thread on it. Every call of that chain was a listed export with no model and answered 0: CreateProcessA "failed",
 * the template went on to ExitThread, which "returned" into the DLL's caller, and the run faulted fetching at the
 * environment's return sentinel (measured: win_x86_dll, 931 instructions; CreateSemaphoreA 0 first).
 *
 * THE ONE PROCESS. There is one address space here, so a process handle names it, as WriteProcessMemory's model
 * already says (kgenome_emu_win_export_do): CreateProcess succeeds and hands out a handle and ids that are not this
 * process's own, VirtualAllocEx is VirtualAlloc (kgenome_emu_win_valloc) and WriteProcessMemory then copies the payload
 * into memory the run can see - which is the point: the bytes a program injects are in a mapping it wrote. A REMOTE
 * THREAD DOES NOT RUN, as CreateThread's model does not (one instruction pointer): it answers NULL, and the call with
 * its start address is in the record. ExitThread ends the run: the one thread is the process.
 */
#include "emu_win_private.h"
#include <stdio.h>
#include <string.h>

/* The handles and ids the environment hands out for what it does not keep (distinct from GetStdHandle's 0x10). */
#define PROC_H_OBJECT   0x7f8u          /* a semaphore, a mutex, an event */

/* PROCESS_INFORMATION { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } at `pi` */
static int proc_info(struct kgenome_emu *e, uint64_t pi)
{
	const unsigned w = e->bits == 32 ? 4u : 8u;
	uint64_t hp = KGENOME_EMU_WIN_H_PROCESS, ht = KGENOME_EMU_WIN_H_THREAD;
	uint32_t pid = KGENOME_EMU_WIN_CHILD_PID, tid = KGENOME_EMU_WIN_CHILD_TID;

	return pi && kgenome_emu_mem_wr(e, pi, &hp, w) && kgenome_emu_mem_wr(e, pi + w, &ht, w) &&
	       kgenome_emu_mem_wr(e, pi + 2u * w, &pid, 4u) && kgenome_emu_mem_wr(e, pi + 2u * w + 4u, &tid, 4u);
}

uint64_t kgenome_emu_win_proc_do(struct kgenome_emu *e, const char *name, int *stop_out, int *mine)
{
	*mine = 1;
	if (!strcmp(name, "CreateProcessA") || !strcmp(name, "CreateProcessW")) {
		/* (app, cmdline, pattr, tattr, inherit, flags, env, cwd, startup, &pi): the tenth is the answer */
		if (!proc_info(e, kgenome_emu_win_arg(e, 9))) {
			e->win_last_error = 998u;       /* ERROR_NOACCESS: the answer has nowhere to go */
			return 0;
		}
		e->win_last_error = 0;
		return 1;
	}
	if (!strcmp(name, "VirtualAllocEx"))    /* (process, at, size, type, prot): the one process */
		return kgenome_emu_win_valloc(e, kgenome_emu_win_arg(e, 1), kgenome_emu_win_arg(e, 2), kgenome_emu_win_arg(e, 3),
					      kgenome_emu_win_arg(e, 4));
	if (!strcmp(name, "CreateRemoteThread") || !strcmp(name, "CreateRemoteThreadEx"))
		return 0;                       /* no thread runs here (CreateThread's answer) */
	if (!strcmp(name, "ExitThread") || !strcmp(name, "RtlExitUserThread") || !strcmp(name, "FreeLibraryAndExitThread")) {
		snprintf(e->detail, sizeof e->detail, "%s", name);
		*stop_out = KGENOME_EMU_STOP_EXIT + 1;
		return 0;
	}
	if (!strcmp(name, "CreateSemaphoreA") || !strcmp(name, "CreateSemaphoreW") || !strcmp(name, "CreateMutexA") ||
	    !strcmp(name, "CreateMutexW") || !strcmp(name, "CreateEventA") || !strcmp(name, "CreateEventW")) {
		e->win_last_error = 0;          /* a new object: not ERROR_ALREADY_EXISTS, no other instance runs */
		return PROC_H_OBJECT;
	}
	*mine = 0;
	return 0;
}
