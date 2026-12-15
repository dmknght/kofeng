/*
 * emu_sys_state.c - the calls of the Linux guest that only change state: its session and process group, its working
 * directory, a file's mode, a name in the file system.
 *
 * WHY. They were -ENOSYS, and a program told that setsid or unlink does not exist takes its failure path: measured
 * (owner, 2026-12-16, tools/emu_unsupported.py over 141 samples) setsid in 3 samples, unlink in 3, chdir and chmod behind
 * the libc wrappers that forward to this chain. A daemon calls setsid and then chdir("/") and umask(0) before its work; a
 * dropper unlinks itself.
 *
 * WHAT IS ANSWERED. Success, as a process of an ordinary user is answered when the change is its own to make, and the
 * value the call returns on success: setsid and the getters the session id, which is the pid (getpid answers 1); umask the
 * mask before, 022 (the usual login default, and what /proc/self/status says: emu_sys_proc.c). Nothing is kept: the
 * file system here has no names (every open is the scanned file), so an unlink, rename, mkdir or rmdir has nothing to
 * change, and a later chdir does not move getcwd's answer. The chown family is not here: its 16-bit i386 rows are absent
 * on purpose (emu_sys.c), and a chown of another user's file is refused to an ordinary user anyway.
 */
#include "emu_sys_state_private.h"

#define ST_I386 (1ull << 32)    /* an i386 number with no amd64 row, as kgenome_emu_sys_i386_nr passes it */

/* amd64 number of each call, then its i386 number (asm/unistd_32.h) */
static const struct { uint16_t amd64, i386; uint8_t answer; } st_calls[] = {
	{ 112, 66, 1 },          /* setsid: the new session's id, the pid */
	{ 124, 147, 1 },         /* getsid */
	{ 121, 132, 1 },         /* getpgid */
	{ 111, 65, 1 },          /* getpgrp */
	{ 109, 57, 0 },          /* setpgid */
	{ 87, 10, 0 },           /* unlink */
	{ 263, 301, 0 },         /* unlinkat */
	{ 84, 40, 0 },           /* rmdir */
	{ 83, 39, 0 },           /* mkdir */
	{ 258, 296, 0 },         /* mkdirat */
	{ 82, 38, 0 },           /* rename */
	{ 264, 302, 0 },         /* renameat */
	{ 80, 12, 0 },           /* chdir */
	{ 81, 133, 0 },          /* fchdir */
	{ 90, 15, 0 },           /* chmod */
	{ 91, 94, 0 },           /* fchmod */
	{ 268, 306, 0 },         /* fchmodat */
	{ 95, 60, 022 },         /* umask: the mask before */
};

uint64_t kgenome_emu_sys_state(struct kgenome_emu *e, uint64_t nr, int *mine)
{
	unsigned i;

	(void)e;
	for (i = 0; i < sizeof st_calls / sizeof st_calls[0]; i++)
		if (nr == st_calls[i].amd64 || nr == (st_calls[i].i386 | ST_I386)) {
			*mine = 1;
			return st_calls[i].answer;
		}
	*mine = 0;
	return 0;
}
