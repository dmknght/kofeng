/*
 * datakind.h - WHAT THE BYTES OF A DATUM THE CODE USES ARE, and the strings in it, one at a time.
 *
 * A place (celllysis/strings.h) says where a datum starts and what the code did with it (kgenome_use_sum); this reads the bytes there and says what is in them: a string, the rows of a
 * two-dimensional array, a table of pointers to strings, wide text, or something that is not text. It never reads a NUL as the end of the DATUM (a variable may be binary and a
 * two-dimensional array has a NUL after every row): the extent is the caller's `limit` (the next place, the end of its mapping), cut shorter only by what the bytes and the code say.
 *
 * The result of the experiment this stands on (DESIGN_DATA_KIND_2026-12-09, experiment_data_kind_2026-12-09/): from the instructions alone, on stripped static and dynamic
 * x86-64 builds at -O0 to -O3 and -Os, the kind of a datum is told from how it is indexed (the stride of a row, the width of an element), and the bytes confirm it:
 *   ROWS    the code steps a stride (an index multiplied) and reads bytes, or passes the row: the rows are the items, and the array is one block; or the code reads fields of
 *           mixed widths of each row (an array of records) and text is in the rows: the runs of text inside each row are the items (`records`);
 *   PTRS    the code reads pointer-sized elements by index, or the bytes are a run of addresses of the object's data: the strings they point to are the items;
 *   TEXT    one string, or a pool of them (ASCII or UTF-8): each run of text is an item; a section the linker marked SHF_STRINGS is NUL-terminated by construction;
 *   WIDE    UTF-16 or UTF-32 text, either byte order: the items are narrowed to ASCII;
 *   BLOB    anything else: a table of numbers, a key, a structure; no item.
 *
 * WHAT IS BOUNDED, and says so. One datum is read up to KGENOME_DK_MAX bytes (the rest is TRUNCATED, never "nothing"); a table of pointers is followed for at most KGENOME_DK_PTR_MAX entries;
 * every byte is read a bounded number of times (the encoding is judged on the first KGENOME_DK_SNIFF bytes, the rows once, each pointer target once).
 *
 * NAMED LIMITS: a pointer slot that holds zero in the file and its address in a relocation (an AArch64 or ARM position independent object) is read as NULL: the table ends there; a
 * target in a section the linker did not mark SHF_STRINGS ends at its first NUL or non-text byte (a binary target is not followed); UTF-8 is read as bytes; wide characters above 0x7f
 * are narrowed to '?'.
 */
#ifndef KGENOME_CELLLYSIS_DATAKIND_H
#define KGENOME_CELLLYSIS_DATAKIND_H

#include <stdint.h>

#include <kgenome_status.h>
#include "strings.h"

/* The most bytes of one datum read; the pointers of one table followed (KGENOME_DK_PTR_MAX); the bytes the encoding is judged on; the fewest characters a run of text is an item. */
/* KNOWN DEFECT DK-PTR-MAX-CUT (2026-12-10, M) [sev M]: a table of more than KGENOME_DK_PTR_MAX pointers is cut, so the strings after the 512th are never read (rule 4; owner: "minhash toàn bộ mảng").
 * Trigger: any object with a table of over 512 string pointers (gdb 11.6 MB: 23539 places). Effect: the object says Limit (limit_hits 1) and the rest of the table is not minhashed or pattern-searched.
 * Reproducer: engram harness (string readers forced) on gdb: KGENOME_DK_PTR_MAX 512 -> limit_hits 1; 1000000 -> 0, ledger peak 92.1 MB both, 0.44 s vs 0.48 s (one run each, unrepeated).
 * Fix: bound the table by the work bound the engine already holds (KOF_STRS_WORK_X) and not by a count. Checklist row PIPE-17. */
#define KGENOME_DK_MAX   (1u << 20)
#define KGENOME_DK_PTR_MAX 512u
#define KGENOME_DK_SNIFF 256u
#define KGENOME_DK_ITEM_MIN 3u

enum kgenome_dk_kind { KGENOME_DK_BLOB = 0, KGENOME_DK_TEXT, KGENOME_DK_WIDE, KGENOME_DK_ROWS, KGENOME_DK_PTRS };

/* How the characters of an item are laid out. */
enum kgenome_dk_enc { KGENOME_DK_E_BYTES = 0, KGENOME_DK_E_U16LE, KGENOME_DK_E_U16BE, KGENOME_DK_E_U32LE, KGENOME_DK_E_U32BE };

struct kgenome_dk_req {
	const uint8_t *b;                       /* the object's bytes */
	uint64_t       n;
	uint64_t       off;                     /* where the datum starts */
	uint64_t       limit;                   /* the first byte that is not this datum's: the next place, the end of its mapping (clipped to n) */
	const struct kgenome_use_sum *use;      /* what the code did with it; NULL: nothing known */
	unsigned       ptr;                     /* the object's pointer size, 4 or 8 */
	int            be;                      /* its data is big-endian */
	uint64_t     (*off_of_va)(void *priv, uint64_t va);                 /* the file offset of an address, KGENOME_BROKEN when no byte of the file holds it */
	uint64_t     (*end_of)(void *priv, uint64_t off);                   /* the end of the mapping that holds `off` (NULL: the object's end) */
	uint64_t     (*nul_end)(void *priv, uint64_t off);                  /* when `off` lies in a section whose entries are NUL-terminated by construction (SHF_STRINGS): its end, else 0 (NULL: none) */
	void          *priv;
};

struct kgenome_dk_res {
	uint8_t  kind;                          /* enum kgenome_dk_kind */
	uint8_t  enc;                           /* enum kgenome_dk_enc, of the items (a table of pointers: of the first target) */
	uint32_t stride;                        /* ROWS: the bytes of a row */
	uint8_t  records;                       /* ROWS: the rows are records (the code reads fields of mixed widths): the items are the runs of text inside each row, not the row */
	uint64_t extent;                        /* the bytes of the datum read: ROWS the rows, TEXT/WIDE the text, PTRS the table */
	uint32_t n_ptr;                         /* PTRS: the pointers of the table that name data of the object */
	enum kgenome_status status;             /* TRUNCATED: more than KGENOME_DK_MAX bytes, or more than KGENOME_DK_PTR_MAX pointers */
};

/* One item: a range of the object and how its characters are laid out. Answers 0 to stop (the caller's budget): the walk then says OVER_BUDGET. */
typedef int (*kgenome_dk_item_fn)(void *user, uint64_t off, uint64_t len, unsigned enc);

/* What the bytes at rq->off are. BAD_INPUT for a request that names no byte of the object. */
enum kgenome_status kgenome_dk_classify(const struct kgenome_dk_req *rq, struct kgenome_dk_res *res);

/* Each string of the datum, once, in the object's order. The same `rq` and the `res` classify gave. */
enum kgenome_status kgenome_dk_items(const struct kgenome_dk_req *rq, const struct kgenome_dk_res *res, kgenome_dk_item_fn fn, void *user);

/* The characters of `n` bytes laid out as `enc`, as ASCII bytes in `out` (at most n / width bytes): a character that is not ASCII text becomes '?', a zero stays zero. Returns the length. */
uint64_t kgenome_dk_narrow(unsigned enc, const uint8_t *in, uint64_t n, uint8_t *out);

/* `b` into `a`: what the code did with the datum at `a` and what it did with the one `delta` bytes after it (a field of the same record). */
void kgenome_use_sum_add(struct kgenome_use_sum *a, const struct kgenome_use_sum *b, int64_t delta);

#endif /* KGENOME_CELLLYSIS_DATAKIND_H */
