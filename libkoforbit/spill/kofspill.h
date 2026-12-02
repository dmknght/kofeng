/*
 * kofspill.h - a place on disk where the engine may keep a produced object too big for
 * memory, checked by the collector of the platform (libkoforbit/antarc/aspill.c on Linux,
 * libkoforbit/grille/wspill.c on Windows; a host compiles exactly one, as with kofwalk.h).
 *
 * WHY THE COLLECTOR AND NOT THE ENGINE. The engine reads no environment and holds no
 * platform's idea of a safe directory; the collectors already speak the platform's file
 * and permission model. The engine takes the answer through its public API
 * (kscan_set_spill, struct kof_spill_provider): kof_spill_dir_file is the provider's
 * `open`, kof_spill_dir_space its `space`, and the dir handle its `user`. Nothing in the
 * engine includes this header (libkoforbit is above the engine).
 *
 * WHAT IS CHECKED, ONCE, WHEN THE DIRECTORY IS OPENED, and why each:
 *   - the path is opened as a directory without following a final symbolic link, and every
 *     file is made RELATIVE TO THAT HANDLE: a path swapped for a link after the check
 *     redirects nothing (the race is on the name, the handle is not a name);
 *   - the directory is owned by the user that runs the scan or by the administrator, and a
 *     directory others may write into must be sticky (Windows: the directory is not a reparse
 *     point and its owner is the user or the administrators); otherwise another account
 *     could replace or watch what is made there;
 *   - the filesystem is not RAM (tmpfs, ramfs; Windows a RAM disk): a "spill" there is memory;
 *   - a file can be made there now (an unwritable or read-only place is refused here, not
 *     at the first big object).
 * EVERY FILE has no name (Linux O_TMPFILE, else a random name unlinked before the call
 * returns; Windows FILE_FLAG_DELETE_ON_CLOSE with no sharing), is readable and writable by
 * its owner only (0600; Windows an owner-only DACL) and is checked after it is made (owner,
 * mode, no link). A killed process leaves nothing behind but, on the fallback, a name for
 * the instant between the create and the unlink.
 */

#ifndef KOFORBIT_KOFSPILL_H
#define KOFORBIT_KOFSPILL_H

#include <stdint.h>

struct kof_spill_dir;

enum kof_spill_dir_why {
	KOF_SPILL_DIR_OK = 0,
	KOF_SPILL_DIR_OPEN,        /* the path cannot be opened as a directory */
	KOF_SPILL_DIR_LINK,        /* the path is a symbolic link (or reparse point) */
	KOF_SPILL_DIR_OWNER,       /* owned by another account */
	KOF_SPILL_DIR_SHARED,      /* others may write into it and it is not sticky */
	KOF_SPILL_DIR_RAM,         /* a RAM filesystem */
	KOF_SPILL_DIR_UNWRITABLE,  /* no file can be made in it */
	KOF_SPILL_DIR_NOMEM
};

/*
 * Open and check `path`; NULL is the platform's persistent temporary directory (Linux
 * /var/tmp, Windows the user's temporary directory). KOF_SPILL_DIR_OK and *out set, or why not.
 */
int kof_spill_dir_open(const char *path, struct kof_spill_dir **out);
const char *kof_spill_dir_why(int why);
/* The free bytes of the filesystem when it was opened (to size a disk bound from). */
uint64_t kof_spill_dir_free(const struct kof_spill_dir *d);
/* struct kof_spill_provider.open: a new unnamed owner-only read-write file, or -1. */
int kof_spill_dir_file(void *dir);
/* struct kof_spill_provider.space: the free bytes where `fd` is; 0 when unknown. */
int kof_spill_dir_space(void *dir, int fd, uint64_t *avail);
void kof_spill_dir_close(struct kof_spill_dir *d);

#endif
