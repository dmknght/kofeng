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
 *
 * AND THE OTHER CALLS WHOSE ANSWER IS ONE VALUE (owner, 2026-12-16: the unmodelled rows of 255 runs, build/release/bin/logs):
 * fork and vfork answer the child's half, 0, as the libc fork model does (fork in 99 of the 255, all of them then waited:
 * wait4 in 89, 77311 calls of a loop retrying -ENOSYS); the run follows the child, which has no child of its own, so wait4,
 * waitid and i386 waitpid are -ECHILD. tkill is 0 as tgkill is (emu_sys.c: no signal is delivered); sched_setaffinity, the
 * mlock family and flock succeed (one CPU, no memory pressure, no other holder); creat is open's one descriptor, 3; getdents
 * and getdents64 are the end of the directory, 0, for the reason above (no names).
 *
 * THE IDS. The process is an ordinary user, 1000 for every id (getuid and the others, emu_sys.c), so it may set an id only to
 * what it already is: setuid, setgid and their re and res forms answer 0 when every id asked is 1000 or -1 (keep), -EPERM
 * otherwise, as Linux does without CAP_SETUID. A program that tries setuid(0) to see whether it is root learns it is not (11
 * of 255 runs asked, all three forms). The i386 16-bit forms stay absent (emu_sys.c).
 */
#include "emu_sys_state_private.h"

#define ST_I386 (1ull << 32)    /* an i386 number with no amd64 row, as kgenome_emu_sys_i386_nr passes it */

/* amd64 number of each call, then its i386 number (asm/unistd_32.h) */
static const struct { uint16_t amd64, i386; int16_t answer; } st_calls[] = {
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
	{ 57, 2, 0 },            /* fork: the child's half */
	{ 58, 190, 0 },          /* vfork */
	{ 61, 114, -10 },        /* wait4: ECHILD */
	{ 61, 7, -10 },          /* i386 waitpid */
	{ 247, 284, -10 },       /* waitid */
	{ 200, 238, 0 },         /* tkill */
	{ 203, 241, 0 },         /* sched_setaffinity */
	{ 149, 150, 0 },         /* mlock */
	{ 150, 151, 0 },         /* munlock */
	{ 151, 152, 0 },         /* mlockall */
	{ 152, 153, 0 },         /* munlockall */
	{ 73, 143, 0 },          /* flock */
	{ 85, 8, 3 },            /* creat: open's descriptor */
	{ 78, 141, 0 },          /* getdents: the end */
	{ 217, 220, 0 },         /* getdents64 */
};

/* amd64 and i386 (32-bit id) numbers of the id setters, and how many ids each takes */
static const struct { uint16_t amd64, i386; uint8_t n; } st_ids[] = {
	{ 105, 213, 1 }, { 106, 214, 1 },       /* setuid, setgid */
	{ 113, 203, 2 }, { 114, 204, 2 },       /* setreuid, setregid */
	{ 117, 208, 3 }, { 119, 210, 3 },       /* setresuid, setresgid */
};

uint64_t kgenome_emu_sys_state(struct kgenome_emu *e, uint64_t nr, int *mine)
{
	unsigned i, k;

	for (i = 0; i < sizeof st_ids / sizeof st_ids[0]; i++)
		if (nr == st_ids[i].amd64 || nr == (st_ids[i].i386 | ST_I386)) {
			*mine = 1;
			for (k = 0; k < st_ids[i].n; k++) {
				const uint32_t id = (uint32_t)kgenome_emu_sys_reg(e, k);

				if (id != 1000u && id != 0xffffffffu)
					return (uint64_t)-1;    /* EPERM */
			}
			return 0;
		}
	for (i = 0; i < sizeof st_calls / sizeof st_calls[0]; i++)
		if (nr == st_calls[i].amd64 || nr == (st_calls[i].i386 | ST_I386)) {
			*mine = 1;
			return (uint64_t)(int64_t)st_calls[i].answer;
		}
	*mine = 0;
	return 0;
}
