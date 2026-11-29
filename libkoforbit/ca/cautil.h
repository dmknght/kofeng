/*
 * cautil.h - the small readers every CA collector shares: a bounded file read, a sorted directory listing,
 * a root-relative path, a line iterator, and the text helpers the parsers use. Written once here so that
 * the Linux collectors (antarc/aca_*.c) and the Windows ones (grille/wca_*.c) do not each grow a copy.
 */
#ifndef KOFORBIT_CA_CAUTIL_H
#define KOFORBIT_CA_CAUTIL_H

#include <stddef.h>
#include <stdint.h>

/* A whole file, read up to a cap. `p` is NUL-terminated (the NUL is not counted in `n`). */
struct kof_ca_text {
	char  *p;
	size_t n;
	int    truncated;   /* the file is longer than the cap: `n` is the cap */
	int    err;         /* errno of the failure, 0 on success */
};

/* 0 and *out filled, or -1 with out->err set (ENOENT for a file that is not there). */
int  kof_ca_read_file(const char *path, uint64_t cap, struct kof_ca_text *out);
void kof_ca_text_free(struct kof_ca_text *t);

/* A directory's entry names, sorted bytewise (so every report is in one order), "." and ".." left out. */
struct kof_ca_dir {
	char   **names;
	uint32_t n;
	int      err;
};
int  kof_ca_list_dir(const char *path, struct kof_ca_dir *out);
void kof_ca_dir_free(struct kof_ca_dir *d);

/* `root` + `path`, one separator between them, into out. Returns the length; 0 when it does not fit. A NULL
 * or empty root, or "/", leaves `path` as it is. */
size_t kof_ca_join(char *out, size_t cap, const char *root, const char *path);

/* `dir` + "/" + `name` into out (one separator). Returns the length; 0 when it does not fit, and out is "". */
size_t kof_ca_path2(char *out, size_t cap, const char *dir, const char *name);

/* The next line of [*cur, end): 1 with [*s, *s + *n) (no line end), 0 at the end. CR before LF is dropped. */
int kof_ca_next_line(const char **cur, const char *end, const char **s, size_t *n);

/* [s, s+n) without leading and trailing blanks (space, tab, CR, LF). */
void kof_ca_trim(const char **s, size_t *n);

/* 1 when the line starts (after blanks) with `#` or is blank. */
int kof_ca_is_comment(const char *s, size_t n);

/* The next blank-separated word of [*cur, end): 1 with [*w, *w + *n). Double-quoted words keep their quotes. */
int kof_ca_next_word(const char **cur, const char *end, const char **w, size_t *n);

/* Copy [s, s+n) into out as a C string, cut at cap-1. Returns the bytes copied. */
size_t kof_ca_copy(char *out, size_t cap, const char *s, size_t n);

/* Case-insensitive ASCII prefix test of [s, s+n) against the C string `pre`. */
int kof_ca_prefix_ci(const char *s, size_t n, const char *pre);

/* The basename of a path ('/' or '\\' separated). Never NULL. */
const char *kof_ca_basename(const char *path);

/* `secs` (UTC seconds since 1970) as "2026-11-23T10:00:00Z", or "20261123T100000Z" when `compact` (a name in a
 * path). Returns the length; 0 and "" when it does not fit. */
size_t kof_ca_utc(int64_t secs, int compact, char *out, size_t cap);

#endif /* KOFORBIT_CA_CAUTIL_H */
