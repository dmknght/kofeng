/*
 * datakind - what the bytes of a datum the code uses are, and the strings in it (celllysis/datakind.c), against built bytes.
 *
 * The experiment this stands on (experiment_data_kind_2026-12-09/) says what the code does with each kind of datum; here are the bytes behind it. Each row is a buffer built in this
 * file, a `use` summary as the instructions would have made it, and the exact items the walk of the datum must give:
 *   rows            "one","two","three","four" in rows of 16, ROWS stride 16:       four items, one per row, the NULs inside a row are padding and not the end of the array
 *   rows, code gone the same bytes with no use summary:                             the same four strings (a pool of text split at the NULs)
 *   rows then junk  rows of text followed by a row of binary:                       the array ends where the text does
 *   one string      "a plain string" padded with zeros:                             one item
 *   a literal       a string in a section the linker marked as NUL-terminated:      it ends at its NUL even where the next place is further on
 *   binary          a key of 32 bytes:                                              BLOB, no item
 *   pointers        a table of 4 addresses of strings, NULL at the end, 64-bit LE and 32-bit BE:  the strings they name, each to its NUL
 *   not strings     a table of addresses of code:                                  PTRS and no item
 *   wide            UTF-16LE, UTF-16BE, UTF-32LE text:                              WIDE, narrowed to the ASCII text
 * and the hostile ones: a datum that starts outside the object, an empty extent, a stride of 1 or larger than the datum, a pointer table longer than the cap, a callback that refuses.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <celllysis/datakind.h>

static int failures;

static void ok(const char *what, int cond)
{
	if (!cond) {
		printf("  FAIL %s\n", what);
		failures++;
	}
}

#define VA0 0x10000ull
#define N   4096u

static uint8_t buf[N];
static uint64_t nul_from, nul_to;       /* a section of NUL-terminated entries: [nul_from, nul_to) */

static uint64_t off_of_va(void *priv, uint64_t va)
{
	(void)priv;
	return va >= VA0 && va < VA0 + N ? va - VA0 : KGENOME_BROKEN;
}

static uint64_t nul_end(void *priv, uint64_t off)
{
	(void)priv;
	return off >= nul_from && off < nul_to ? nul_to : 0;
}

struct items {
	char text[16][64];
	unsigned n, enc[16];
	int refuse_after;
};

static int on_item(void *user, uint64_t off, uint64_t len, unsigned enc)
{
	struct items *it = user;

	if (it->refuse_after >= 0 && it->n >= (unsigned)it->refuse_after)
		return 0;
	if (it->n < 16u && len < 64u) {
		if (enc == KGENOME_DK_E_BYTES) {
			memcpy(it->text[it->n], buf + off, (size_t)len);
			it->text[it->n][len] = 0;
		} else {
			const uint64_t k = kgenome_dk_narrow(enc, buf + off, len, (uint8_t *)it->text[it->n]);

			it->text[it->n][k] = 0;
		}
		it->enc[it->n] = enc;
	}
	it->n++;
	return 1;
}

static struct kgenome_dk_req req(uint64_t off, uint64_t limit, const struct kgenome_use_sum *use, unsigned ptr, int be)
{
	struct kgenome_dk_req r;

	memset(&r, 0, sizeof r);
	r.b = buf;
	r.n = N;
	r.off = off;
	r.limit = limit;
	r.use = use;
	r.ptr = ptr;
	r.be = be;
	r.off_of_va = off_of_va;
	r.nul_end = nul_end;
	return r;
}

/* the sum the code leaves for rows of `stride` read a byte at a time */
static struct kgenome_use_sum rows_use(uint32_t stride)
{
	struct kgenome_use_sum u;
	struct kgenome_strings_use a = { 0, 0, stride, 0, KGENOME_USE_LOAD, 1, 1, 0 };

	memset(&u, 0, sizeof u);
	kgenome_use_merge(&u, &a);
	return u;
}

static struct kgenome_use_sum ptrs_use(unsigned w)
{
	struct kgenome_use_sum u;
	struct kgenome_strings_use a = { 0, 0, 0, 0, KGENOME_USE_LOAD, (uint8_t)w, (uint8_t)w, 0 };

	memset(&u, 0, sizeof u);
	kgenome_use_merge(&u, &a);
	return u;
}

static int has(const struct items *it, const char *t)
{
	unsigned i;

	for (i = 0; i < it->n && i < 16u; i++)
		if (!strcmp(it->text[i], t))
			return 1;
	return 0;
}

static void put_ptr(uint64_t at, uint64_t off, unsigned w, int be)
{
	const uint64_t v = off ? VA0 + off : 0;
	unsigned i;

	for (i = 0; i < w; i++)
		buf[at + i] = (uint8_t)(v >> (8u * (be ? w - 1u - i : i)));
}

static void rows(void)
{
	static const char *const w[] = { "one", "two", "three", "four" };
	const struct kgenome_use_sum u = rows_use(16);
	struct kgenome_dk_res res;
	struct items it;
	struct kgenome_dk_req r;
	unsigned i;

	memset(buf, 0, sizeof buf);
	for (i = 0; i < 4u; i++)
		memcpy(buf + 0x100 + 16u * i, w[i], strlen(w[i]));
	r = req(0x100, 0x400, &u, 8, 0);
	ok("rows: classify", kgenome_dk_classify(&r, &res) == KGENOME_OK);
	ok("rows: ROWS, stride 16, 64 bytes", res.kind == KGENOME_DK_ROWS && res.stride == 16u && res.extent == 64u);
	memset(&it, 0, sizeof it);
	it.refuse_after = -1;
	ok("rows: items", kgenome_dk_items(&r, &res, on_item, &it) == KGENOME_OK && it.n == 4u && has(&it, "one") && has(&it, "two") && has(&it, "three") && has(&it, "four"));
	/* the same bytes, the code gone: a pool of text split at the NULs, the same four strings */
	r = req(0x100, 0x140, NULL, 8, 0);
	ok("rows, no use: classify", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_TEXT);
	memset(&it, 0, sizeof it);
	it.refuse_after = -1;
	kgenome_dk_items(&r, &res, on_item, &it);
	ok("rows, no use: the same four strings", it.n == 4u && has(&it, "one") && has(&it, "two") && has(&it, "three") && has(&it, "four"));
	/* rows then junk: a row of binary ends the array where the text does */
	for (i = 0; i < 16u; i++)
		buf[0x100 + 64u + i] = (uint8_t)(0xa0u + i * 7u);
	r = req(0x100, 0x400, &u, 8, 0);
	ok("rows then junk: classify", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_ROWS && res.extent == 64u);
	/* a row that fills the stride up to the last byte, and a long string in a short stride (no NUL at the end of the row) */
	memset(buf, 0, sizeof buf);
	memcpy(buf + 0x200, "abcdefghijklmno", 15);
	memcpy(buf + 0x210, "pqrstuvwxyzABCD", 15);
	r = req(0x200, 0x220, &u, 8, 0);
	kgenome_dk_classify(&r, &res);
	memset(&it, 0, sizeof it);
	it.refuse_after = -1;
	kgenome_dk_items(&r, &res, on_item, &it);
	ok("rows full: two rows", res.kind == KGENOME_DK_ROWS && it.n == 2u && has(&it, "abcdefghijklmno") && has(&it, "pqrstuvwxyzABCD"));
	/* an array of records {char name[12]; int id}: the code reads a byte and an int of each, with a stride of 16; the names are the items, the ids are not */
	{
		static const char *const nm[] = { "root", "daemon", "bin", "sys" };
		struct kgenome_use_sum ru;
		struct kgenome_strings_use a = { 0, 0, 16, 0, KGENOME_USE_LOAD, 1, 1, 0 }, b = { 0, 12, 16, 0, KGENOME_USE_LOAD, 4, 0, 0 };

		memset(buf, 0, sizeof buf);
		for (i = 0; i < 4u; i++) {
			memcpy(buf + 0x200 + 16u * i, nm[i], strlen(nm[i]));
			buf[0x200 + 16u * i + 12u] = (uint8_t)i;
		}
		memset(&ru, 0, sizeof ru);
		kgenome_use_merge(&ru, &a);
		kgenome_use_merge(&ru, &b);
		r = req(0x200, 0x300, &ru, 8, 0);
		ok("records: ROWS of records, 4 rows", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_ROWS && res.records == 1u && res.extent == 64u);
		memset(&it, 0, sizeof it);
		it.refuse_after = -1;
		kgenome_dk_items(&r, &res, on_item, &it);
		ok("records: the four names and nothing of the ids", it.n == 4u && has(&it, "root") && has(&it, "daemon") && has(&it, "bin") && has(&it, "sys"));
	}
	/* a stride of 1 and a stride larger than the datum are not rows */
	{
		const struct kgenome_use_sum u1 = rows_use(1), uh = rows_use(1000);

		r = req(0x200, 0x220, &u1, 8, 0);
		ok("stride 1: not ROWS", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind != KGENOME_DK_ROWS);
		r = req(0x200, 0x220, &uh, 8, 0);
		ok("stride beyond the datum: not ROWS", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind != KGENOME_DK_ROWS);
	}
}

static void texts(void)
{
	struct kgenome_dk_res res;
	struct items it;
	struct kgenome_dk_req r;
	uint64_t i;

	memset(buf, 0, sizeof buf);
	memcpy(buf + 0x300, "a plain string", 14);
	r = req(0x300, 0x340, NULL, 8, 0);
	ok("string: TEXT, 14 bytes", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_TEXT && res.extent == 14u);
	memset(&it, 0, sizeof it);
	it.refuse_after = -1;
	kgenome_dk_items(&r, &res, on_item, &it);
	ok("string: one item", it.n == 1u && has(&it, "a plain string"));
	/* a literal in a string section ends at its NUL, though the next place is far on and binary follows */
	memset(buf, 0, sizeof buf);
	memcpy(buf + 0x400, "literal\0\x01\x02\x03\xfe\xfd\xfc\xfb", sizeof "literal\0\x01\x02\x03\xfe\xfd\xfc\xfb" - 1u);
	nul_from = 0x400;
	nul_to = 0x420;
	r = req(0x400, 0x420, NULL, 8, 0);
	ok("literal: TEXT up to its NUL", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_TEXT && res.extent == 7u);
	nul_from = nul_to = 0;
	/* a string followed by binary the code does not name: the text runs are the items */
	memset(buf, 0, sizeof buf);
	memcpy(buf + 0x500, "first part\0\x01\x02\0second part", sizeof "first part\0\x01\x02\0second part" - 1u);
	r = req(0x500, 0x540, NULL, 8, 0);
	kgenome_dk_classify(&r, &res);
	memset(&it, 0, sizeof it);
	it.refuse_after = -1;
	kgenome_dk_items(&r, &res, on_item, &it);
	ok("string then binary then string: both runs", it.n == 2u && has(&it, "first part") && has(&it, "second part"));
	/* binary: a key */
	for (i = 0; i < 32u; i++)
		buf[0x600 + i] = (uint8_t)(i * 37u + 11u);
	r = req(0x600, 0x620, NULL, 8, 0);
	ok("key: BLOB", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_BLOB);
	memset(&it, 0, sizeof it);
	it.refuse_after = -1;
	ok("key: no item", kgenome_dk_items(&r, &res, on_item, &it) == KGENOME_OK && it.n == 0);
	/* wide text, three layouts */
	{
		const char *t = "wide text here";
		unsigned k, len = (unsigned)strlen(t);

		memset(buf, 0, sizeof buf);
		for (k = 0; k < len; k++)
			buf[0x700 + 2u * k] = (uint8_t)t[k];
		r = req(0x700, 0x740, NULL, 8, 0);
		ok("UTF-16LE: WIDE", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_WIDE && res.enc == KGENOME_DK_E_U16LE);
		memset(&it, 0, sizeof it);
		it.refuse_after = -1;
		kgenome_dk_items(&r, &res, on_item, &it);
		ok("UTF-16LE: narrowed", it.n == 1u && has(&it, t));
		memset(buf, 0, sizeof buf);
		for (k = 0; k < len; k++)
			buf[0x700 + 2u * k + 1u] = (uint8_t)t[k];
		r = req(0x700, 0x740, NULL, 8, 0);
		ok("UTF-16BE: WIDE", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_WIDE && res.enc == KGENOME_DK_E_U16BE);
		memset(&it, 0, sizeof it);
		it.refuse_after = -1;
		kgenome_dk_items(&r, &res, on_item, &it);
		ok("UTF-16BE: narrowed", it.n == 1u && has(&it, t));
		memset(buf, 0, sizeof buf);
		for (k = 0; k < len; k++)
			buf[0x700 + 4u * k] = (uint8_t)t[k];
		r = req(0x700, 0x780, NULL, 8, 0);
		ok("UTF-32LE: WIDE", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_WIDE && res.enc == KGENOME_DK_E_U32LE);
		memset(&it, 0, sizeof it);
		it.refuse_after = -1;
		kgenome_dk_items(&r, &res, on_item, &it);
		ok("UTF-32LE: narrowed", it.n == 1u && has(&it, t));
	}
}

static void pointers(void)
{
	static const char *const w[] = { "red", "green", "blue", "yellow-ish" };
	const struct kgenome_use_sum u = ptrs_use(8);
	struct kgenome_dk_res res;
	struct items it;
	struct kgenome_dk_req r;
	unsigned i;

	/* the strings are literals of a string section: each ends at its NUL */
	memset(buf, 0, sizeof buf);
	nul_from = 0x800;
	nul_to = 0x840;
	{
		unsigned at = 0x800;

		for (i = 0; i < 4u; i++) {
			memcpy(buf + at, w[i], strlen(w[i]));
			put_ptr(0x900 + 8u * i, at, 8, 0);
			at += (unsigned)strlen(w[i]) + 1u;
		}
	}
	r = req(0x900, 0xa00, &u, 8, 0);
	ok("pointers 64 LE: PTRS with 4 targets", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_PTRS && res.n_ptr == 4u && res.extent == 40u);
	memset(&it, 0, sizeof it);
	it.refuse_after = -1;
	ok("pointers 64 LE: the four strings", kgenome_dk_items(&r, &res, on_item, &it) == KGENOME_OK && it.n == 4u && has(&it, "red") && has(&it, "green") && has(&it, "blue") && has(&it, "yellow-ish"));
	/* the same by the bytes alone: no use summary */
	r = req(0x900, 0xa00, NULL, 8, 0);
	ok("pointers, no use: PTRS", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_PTRS && res.n_ptr == 4u);
	/* 32-bit big-endian */
	memset(buf + 0x900, 0, 0x100);
	{
		unsigned at = 0x800;

		for (i = 0; i < 4u; i++) {
			put_ptr(0x900 + 4u * i, at, 4, 1);
			at += (unsigned)strlen(w[i]) + 1u;
		}
	}
	{
		const struct kgenome_use_sum u4 = ptrs_use(4);

		r = req(0x900, 0xa00, &u4, 4, 1);
		ok("pointers 32 BE: PTRS with 4 targets", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_PTRS && res.n_ptr == 4u);
		memset(&it, 0, sizeof it);
		it.refuse_after = -1;
		kgenome_dk_items(&r, &res, on_item, &it);
		ok("pointers 32 BE: the four strings", it.n == 4u && has(&it, "red") && has(&it, "yellow-ish"));
	}
	/* a pointer to a variable that is not in a string section: the text to the next boundary (the next target), to its NUL */
	nul_from = nul_to = 0;
	memset(buf + 0x900, 0, 0x100);
	put_ptr(0x900, 0x800, 8, 0);
	put_ptr(0x908, 0x804, 8, 0);
	r = req(0x900, 0xa00, &u, 8, 0);
	kgenome_dk_classify(&r, &res);
	memset(&it, 0, sizeof it);
	it.refuse_after = -1;
	kgenome_dk_items(&r, &res, on_item, &it);
	ok("pointers outside a string section: two items", res.kind == KGENOME_DK_PTRS && it.n == 2u);
	/* a table of addresses of code is a table and has no string in it */
	memset(buf, 0, sizeof buf);
	for (i = 0; i < 0x40u; i++)
		buf[0xb00 + i] = (uint8_t)(0x90u + (i & 0x7u));         /* nop-ish bytes: not text */
	put_ptr(0x900, 0xb00, 8, 0);
	put_ptr(0x908, 0xb10, 8, 0);
	put_ptr(0x910, 0xb20, 8, 0);
	r = req(0x900, 0x920, &u, 8, 0);
	ok("code pointers: PTRS", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.kind == KGENOME_DK_PTRS && res.n_ptr == 3u);
	memset(&it, 0, sizeof it);
	it.refuse_after = -1;
	ok("code pointers: no string", kgenome_dk_items(&r, &res, on_item, &it) == KGENOME_OK && it.n == 0);
	/* a table longer than the cap says so (32-bit pointers: the object has room for more than KGENOME_DK_PTR_MAX of them) */
	{
		const struct kgenome_use_sum u4 = ptrs_use(4);
		unsigned k;

		memset(buf, 0, sizeof buf);
		memcpy(buf + 0xf00, "tgt", 3);
		for (k = 0; 0x40u + 4u * k + 4u <= 0xe00u; k++)
			put_ptr(0x40 + 4u * k, 0xf00, 4, 0);
		r = req(0x40, 0xe00, &u4, 4, 0);
		ok("a table longer than the cap: TRUNCATED, said", kgenome_dk_classify(&r, &res) == KGENOME_TRUNCATED && res.kind == KGENOME_DK_PTRS && res.n_ptr == KGENOME_DK_PTR_MAX);
	}
}

static void hostile(void)
{
	struct kgenome_dk_res res;
	struct kgenome_dk_req r;
	struct items it;
	const struct kgenome_use_sum u = rows_use(16);

	memset(buf, 0, sizeof buf);
	memcpy(buf + 0x100, "text text text", 14);
	r = req(N, N + 16, NULL, 8, 0);
	ok("outside the object: BAD_INPUT", kgenome_dk_classify(&r, &res) == KGENOME_BAD_INPUT);
	r = req(0x100, 0x100, NULL, 8, 0);
	ok("empty extent: BAD_INPUT", kgenome_dk_classify(&r, &res) == KGENOME_BAD_INPUT);
	r = req(0x100, 0x80, NULL, 8, 0);
	ok("limit below the start: BAD_INPUT", kgenome_dk_classify(&r, &res) == KGENOME_BAD_INPUT);
	ok("NULL request and result", kgenome_dk_classify(NULL, &res) == KGENOME_BAD_INPUT && kgenome_dk_classify(&r, NULL) == KGENOME_BAD_INPUT);
	r = req(0x100, N * 4u, &u, 8, 0);
	ok("a limit past the object is clipped to it", kgenome_dk_classify(&r, &res) == KGENOME_OK && res.extent <= N - 0x100u);
	/* a refusing callback stops the walk and says so */
	{
		static const char *const w[] = { "one", "two", "three", "four" };
		unsigned i;

		memset(buf, 0, sizeof buf);
		for (i = 0; i < 4u; i++)
			memcpy(buf + 0x100 + 16u * i, w[i], strlen(w[i]));
		r = req(0x100, 0x140, &u, 8, 0);
		kgenome_dk_classify(&r, &res);
		memset(&it, 0, sizeof it);
		it.refuse_after = 2;
		ok("a refusal: OVER_BUDGET, after two items", kgenome_dk_items(&r, &res, on_item, &it) == KGENOME_OVER_BUDGET && it.n == 2u);
	}
	/* a datum larger than the cap is read to the cap and says so */
	{
		static uint8_t big[KGENOME_DK_MAX + 4096u];
		struct kgenome_dk_req b = req(0, KGENOME_DK_MAX + 1024u, NULL, 8, 0);

		memset(big, 'x', sizeof big);
		b.b = big;
		b.n = sizeof big;
		ok("beyond the cap: TRUNCATED, extent at the cap", kgenome_dk_classify(&b, &res) == KGENOME_TRUNCATED && res.extent == KGENOME_DK_MAX);
	}
	/* narrowing */
	{
		const uint8_t in[] = { 'a', 0, 0x80, 0, 0, 0 };
		uint8_t out[8];

		ok("narrow: ASCII stays, non-ASCII is '?', zero is zero", kgenome_dk_narrow(KGENOME_DK_E_U16LE, in, 6, out) == 3u && out[0] == 'a' && out[1] == '?' && out[2] == 0);
		ok("narrow: NULL is nothing", kgenome_dk_narrow(KGENOME_DK_E_U16LE, NULL, 6, out) == 0);
	}
	/* the sums of two fields of one record */
	{
		struct kgenome_use_sum a, b;
		struct kgenome_strings_use x = { 0, 0, 16, 0, KGENOME_USE_LOAD, 1, 1, 0 }, y = { 0, 0, 16, 0, KGENOME_USE_LOAD, 4, 0, 0 };

		memset(&a, 0, sizeof a);
		memset(&b, 0, sizeof b);
		kgenome_use_merge(&a, &x);
		kgenome_use_merge(&b, &y);
		kgenome_use_sum_add(&a, &b, 12);
		ok("sum_add: a field 12 bytes in joins the record: STRUCT", kgenome_use_kind_of(&a, 8) == KGENOME_UK_STRUCT && a.dmax == 12);
		kgenome_use_sum_add(NULL, &b, 0);
		kgenome_use_sum_add(&a, NULL, 0);
	}
}

int main(void)
{
	printf("datakind: what the bytes of a datum are, and the strings in it\n");
	rows();
	texts();
	pointers();
	hostile();
	printf("datakind: %s\n", failures ? "FAILED" : "ok");
	return failures != 0;
}
