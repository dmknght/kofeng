/*
 * kofself.h - THE SCANNER ITSELF, as the clean-file cache knows it: the image that is running and the process it runs
 * as, so a sweep does not scan its own pattern tables (every family it knows would be "found") and its own file.
 *
 * BY IDENTITY, NEVER BY NAME. Self is captured once, at start, from the RUNNING image (Linux: /proc/self/exe opened,
 * so a later replace or delete of the path does not change what is captured; Windows: GetModuleFileNameW of the
 * process, its file id, and its bytes): the file's identity (kof_fid: volume, node, size, times), a SHA-256 of its
 * content, and the process key (pid, start_time).
 *
 * A FILE IS SELF ONLY WHEN ITS IDENTITY AND ITS CONTENT ARE THE RUNNING IMAGE'S. A file at the self path whose identity
 * differs (replaced, or the running image was deleted and something else took the name) is NOT self and is scanned;
 * the answer says so (KOF_SELF_REPLACED), so a caller can report it. The hash is computed only when the identity
 * matches, which is the rare case.
 *
 * Children of the scanner are not self (out of scope: a child is another process, with another key).
 *
 * The answers are the fridge's: a tool asks them and never compares identities itself.
 */
#ifndef KOFORBIT_KOFSELF_H
#define KOFORBIT_KOFSELF_H

#include <stddef.h>
#include <stdint.h>

#include "fidset.h"

struct kof_self {
	int            valid;        /* the image was identified */
	struct kof_fid fid;          /* identity of the running image */
	uint8_t        sha256[32];   /* its content */
	uint32_t       pid;
	uint64_t       start_time;   /* the platform's unit, as the process walk reports it */
	char           path[4096];   /* where the image was when captured ("" when unknown) */
};

/* What a file is, measured against self. */
enum kof_self_file {
	KOF_SELF_NO = 0,       /* another file */
	KOF_SELF_YES,          /* the running image: identity and content */
	KOF_SELF_REPLACED      /* the self path now holds another file (or other content): NOT self, scan it */
};

/*
 * Self from the running process (the platform half: libkoforbit/antarc/aself.c on Linux, libkoforbit/grille/wself.c
 * on Windows, one per host like kof_fid_of). 1 when the image was identified; with 0, out->valid is 0 and nothing is
 * ever answered "self".
 */
int kof_self_running(struct kof_self *out);

/* Self from an identity, a content hash and a key the platform half already took from the RUNNING image. */
void kof_self_set(struct kof_self *out, const struct kof_fid *fid, const uint8_t sha256[32], const char *path,
		  uint32_t pid, uint64_t start_time);

/*
 * Self from a given image path and process key (the shared half; kof_self_running ends here). The test seam: a test
 * names a file it made and a key it chose. 1 when identified.
 */
int kof_self_from(const char *path, uint32_t pid, uint64_t start_time, struct kof_self *out);

/* The SHA-256 of an open stream, read to its end (the platform halves hash the running image through it). 1 on
 * success. */
int kof_self_hash_stream(void *stream, uint8_t out[32]);

/* 1 when (pid, start_time) is the scanner's own process. */
int kof_self_is_proc(const struct kof_self *self, uint32_t pid, uint64_t start_time);

/* enum kof_self_file for the file at `path`. */
int kof_self_is_file(const struct kof_self *self, const char *path);

/* "dev:ino size sha256-prefix pid/start" for a report row. Returns the length. */
size_t kof_self_describe(const struct kof_self *self, char *buf, size_t cap);

#endif /* KOFORBIT_KOFSELF_H */
