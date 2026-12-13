/*
 * kofscratch.h - an unnamed scratch file, and the directory one may be made in.
 *
 * Moved out of objsrc (scanners/objsrc.h, 2026-12-10): none of it knows what an object is, and a tool that
 * only needs a scratch file (the viewer's spill of a large object, its build log) had to include an engine
 * header for it. The platform's own answer lives in kofplatform_file.h (kof_tmpdir); this is the part that
 * tries directories until one can actually make a file.
 */
#ifndef KOF_KOFSCRATCH_H
#define KOF_KOFSCRATCH_H

/*
 * An unnamed temporary file to write bytes into, or -1. The lifetime is the descriptor's, not a directory
 * entry's: nothing is left behind and nothing can be raced for.
 */
int kof_scratch_file(void);

/* The same, in the host's own directory when it named one and one can be made there; the platform's otherwise
 * (kof_scan_option.scratch_dir). */
int kof_scratch_file_at(const char *dir);

/*
 * The directory a scratch file may be written in, or NULL when none is usable.
 *
 * Exported beside kof_scratch_file because a caller that needs a file it can REOPEN BY NAME - a build log the
 * viewer reads back after the build has finished - cannot use the anonymous one, and would otherwise repeat
 * the search for a writable directory along with the environment variable that differs per platform. One
 * answer, two shapes of caller.
 */
const char *kof_scratch_dir(void);

/* 1 when `fd` is on a filesystem that lives in memory (tmpfs, ramfs): a file spilled there is RAM that is not in the allowance. 0 when it is not, or when the platform cannot say.
 * The ONE test: the engine's spill (objctx_spill.c) asks it of a descriptor it was given, and the search below asks it to prefer a disk directory. */
int kof_scratch_fd_ram(int fd);

#endif /* KOF_KOFSCRATCH_H */
