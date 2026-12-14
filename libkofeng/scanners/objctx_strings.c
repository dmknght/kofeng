/*
 * objctx_strings.c - the strings observer of the object's walk, and the end of it (split from objctx_diag.c by purpose: oc_walk registers it).
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include <genotype/image/image_addr.h>
#include <genotype/image/obj.h>
#include <phenotype/diag_scan.h>
#include <celllysis/datakind.h>
#include "../analyzers/normalize/executables.h"
#include <stdlib.h>
#include <string.h>

/*
 * THE STRINGS THE CODE NAMES, read from the walk's one decode as it is made (owner 2026-12-09: "pipeline đang là walk rồi lấy được data/string
 * call -> phần này đưa vào các phân tích như shellcode, sniff, norm ... gọi api engine khai báo string"). The observer (celllysis/strings.h)
 * says two things: a PLACE (the file offset of a datum the code names) and a string the code BUILT on the stack (its bytes in hand). A built
 * string is identified and decoded by the observer itself (its bytes are the value the stores made), so it is declared at once
 * (sx_string_declare) and not kept.
 */
/* MISSING(E40-M2): shellcode, sniff and norm of a built string: no engine analysis takes a string (R: the shellcode finder is the examiner's
 * kofscfind.c; the sniff is EMBED's, over file offsets; the norm is NORMZ's, over the whole object), and which of them applies to a stack
 * string, in which order, is not said. The string is declared as the observer built it. */
/* KNOWN DEFECT STRS-BUILT-ORDER (2026-12-10, R) [sev L]: a string built on the stack is declared at once, while the walk is being made, and not in its function's turn after the CFG.
 * Trigger: a function that builds a string on the stack. Effect: its minhash and pattern search come before the function's CFG and before the datums of earlier functions.
 * Reproducer: none (read). Fix: keep the built run with its site (first) and declare it in oc_strings_function. Checklist row PIPE-17c. */
static int strs_built(void *user, const struct kgenome_strings_built *b)
{
	struct kof_obj_ctx *ctx = user;

	sx_string_declare(kof_scan_of(ctx), ctx, b->bytes, b->n);
	return 1;
}

/*
 * THE PLACES THE CODE NAMES, AND WHAT THE CODE DID WITH EACH (owner 2026-12-09: "chỗ code tham chiếu data chưa trả về addr và size theo end-of-string. Mảng 2 chiều chưa lấy cả block"; "NULL
 * terminate không phải thứ đáng tin cậy"; "collect strings đã decode và normalize thực hiện ngay trong lúc phân tích block code xong, ... so khớp pattern và minhash rồi bỏ, không lưu trong memory").
 *
 * The observer says a place and a use of it (celllysis/strings.h). What the engine keeps of them is a table of places and, for each, the sum of how it was used (kgenome_use_sum): 72 bytes a place,
 * charged to the object's ledger, and given back when the walk is over. It keeps no string. When the walk is over (oc_strings_end) the places are sorted, the fields of one record are joined to it
 * (a place with a row stride owns the places inside one row after it), and each datum is read: celllysis/datakind.c says what it is (rows, a table of pointers, text, wide text, binary) and walks
 * its strings, each one is narrowed (normalised by its encoding) in a buffer the size of the largest datum, appended to the buffer of its datum (the strings of one array are one block: the minhash of
 * an array is of the array), and the block is declared (sx_string_array: one minhash, per-item pattern search) and dropped. The extent of a datum is the next place or the end of its mapping,
 * and never a NUL.
 *
 * WHAT IS BOUNDED, and says so (rule 4): the table by the ledger (a refusal stops the recording and the observer says OVER_BUDGET); the bytes read by identification by KOF_STRS_WORK_X times the
 * object's size plus KOF_STRS_WORK_MIN (a hostile file of pointer tables that all name large data could otherwise read each of them once per table), reached it is said and the rest of the
 * places are not read; the buffer by the ledger (a datum is declared in pieces when the ledger cannot hold a whole one).
 */
#define KOF_STRS_WORK_X   8u
#define KOF_STRS_WORK_MIN (4u << 20)
#define KOF_STRS_BUF_MAX  (KGENOME_DK_MAX + 16u)
#define KOF_STRS_BUF_MIN  4096u
#define KOF_STRS_BUF_START 256u

/* KNOWN DEFECT STRS-PLACE-ENTRY-72 (2026-12-09, M) [sev L]: a place costs 72 bytes (an offset and a whole use sum) and the table is an index of 4 bytes a slot besides; measured on the engine's own static build 2665 places (0.2 MB), but a 50 MB program names about 100000 (7 MB), held until the walk is over.
 * Trigger: a large object with many places. Effect: the ledger carries it for the whole walk (not per place); a refusal stops the recording (said). Reproducer: none (read).
 * Fix: record a compact sum (the fields kgenome_use_kind_of reads, 16 bytes) or process places as the walk goes. Checklist row PIPE-17. */
struct oc_pl {
	uint64_t off;
	struct kgenome_use_sum sum;
	uint64_t first_at;      /* the lowest offset of an instruction that named it: the function that reads it (~0: none seen) */
	uint64_t limit;         /* the end of the datum, set when the places are made into datums (strs_prepare) */
};

static uint32_t pl_hash(uint64_t off, uint32_t mask)
{
	return (uint32_t)((off * 0x9e3779b97f4a7c15ull) >> 32) & mask;
}

static int pl_grow(struct kof_scanner *sc, struct oc_pltab *t)
{
	const uint32_t ncap = t->cap ? t->cap * 2u : 1024u;
	const uint64_t add = (uint64_t)(ncap - t->cap) * (sizeof(struct oc_pl) + sizeof(uint32_t));
	struct oc_pl *nv;
	uint32_t *ni, i;

	if (ncap < t->cap || add > oc_scan_room(sc)) {
		oc_scan_limit(sc);
		return 0;
	}
	nv = realloc(t->v, (size_t)ncap * sizeof *nv);
	if (!nv) {
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		return 0;
	}
	t->v = nv;
	ni = calloc(ncap, sizeof *ni);
	if (!ni) {
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		return 0;
	}
	for (i = 0; i < t->n; i++) {
		uint32_t h = pl_hash(t->v[i].off, ncap - 1u);

		while (ni[h])
			h = (h + 1u) & (ncap - 1u);
		ni[h] = i + 1u;
	}
	free(t->idx);
	t->idx = ni;
	scan_charge(sc, add);
	t->held += add;
	t->cap = ncap;
	return 1;
}

/* The entry of the place at `off`, made when there is none; NULL when the ledger has no room for it. */
static struct oc_pl *pl_get(struct kof_scanner *sc, uint64_t off)
{
	struct oc_pltab *t = &sc->obj.diag.strs_pl;
	uint32_t h;

	if (t->full)
		return NULL;
	if (t->cap) {
		h = pl_hash(off, t->cap - 1u);
		while (t->idx[h]) {
			if (t->v[t->idx[h] - 1u].off == off)
				return &t->v[t->idx[h] - 1u];
			h = (h + 1u) & (t->cap - 1u);
		}
	}
	if (t->n * 4u >= t->cap * 3u && !pl_grow(sc, t)) {
		t->full = 1;
		return NULL;
	}
	h = pl_hash(off, t->cap - 1u);
	while (t->idx[h])
		h = (h + 1u) & (t->cap - 1u);
	memset(&t->v[t->n], 0, sizeof t->v[t->n]);
	t->v[t->n].off = off;
	t->v[t->n].first_at = ~0ull;
	t->idx[h] = ++t->n;
	return &t->v[t->n - 1u];
}

static int strs_place_nop(void *user, uint64_t off)
{
	(void)user;
	(void)off;
	return 1;
}

static int strs_place(void *user, uint64_t off)
{
	struct kof_obj_ctx *ctx = user;
	struct kof_scanner *sc = kof_scan_of(ctx);
	struct oc_pl *e;

	e = pl_get(sc, off);
	if (!e)
		return 0;
	if (sc->obj.diag.strs.at < e->first_at)
		e->first_at = sc->obj.diag.strs.at;
	return 1;
}

static int strs_use(void *user, const struct kgenome_strings_use *u)
{
	struct kof_obj_ctx *ctx = user;
	struct kof_scanner *sc = kof_scan_of(ctx);
	struct oc_pl *e = pl_get(sc, u->off);

	if (!e)
		return 0;
	if (sc->obj.diag.strs.at < e->first_at)
		e->first_at = sc->obj.diag.strs.at;
	kgenome_use_merge(&e->sum, u);
	return 1;
}

/* ---- reading a datum ---- */

struct strs_rd {
	struct kof_scanner *sc;
	struct kof_obj_ctx *ctx;
	kof_buf data;
	uint8_t *buf;                   /* the strings of one datum, narrowed and normalised, a NUL after each */
	uint64_t cap, len;              /* cap: what is allocated now, grown to what a block needs (rd_room); max: the bound it grows to */
	uint64_t max;
	uint64_t left;                  /* the bytes identification may still read (KOF_STRS_WORK_*) */
	unsigned declared;
	int said;
};

static uint64_t rd_end_of(void *priv, uint64_t off)
{
	const struct strs_rd *r = priv;
	struct kgenome_image_seg seg;

	if (!kgenome_image_seg_at(&r->ctx->obj, off, &seg))
		return r->data.n;
	return seg.hi < r->data.n ? seg.hi : r->data.n;
}

/* The end of the section of NUL-terminated entries (SHF_STRINGS) that holds `off`, or 0. */
static uint64_t rd_nul_end(void *priv, uint64_t off)
{
	const struct strs_rd *r = priv;
	const struct kgenome_elf_info *e;
	uint32_t i;

	if (r->ctx->format != KOF_FMT_ELF || !r->ctx->file_header)
		return 0;
	e = kgenome_obj_elf(&r->ctx->obj);
	for (i = 0; e && i < e->sec_count && e->sec; i++) {
		const struct kgenome_elf_sec *s = &e->sec[i];

		if ((s->flags & 0x20u) && s->type == 1u && off >= s->file_off && off - s->file_off < s->file_size)
			return s->file_off + s->file_size;
	}
	return 0;
}

static uint64_t rd_off_of_va(void *priv, uint64_t va)
{
	const struct strs_rd *r = priv;

	return kgenome_image_addr_to_off(&r->ctx->obj, va);
}

/* The buffer of a block grows to what the block needs and no further than `max` (the buffer cap, or what the ledger has left, half of it): a datum of a few tens of bytes costs a few
 * hundred, not the megabyte it may reach (owner 2026-12-09: allocation follows the string, with a cap). The growth is charged as it is made. Returns the bytes free after `len`. */
static uint64_t rd_room(struct strs_rd *r, uint64_t need)
{
	uint64_t want = r->len + need, ncap;
	uint8_t *nb;

	if (!r->max) {
		const uint64_t room = oc_scan_room(r->sc) / 2u;

		r->max = room < KOF_STRS_BUF_MIN ? KOF_STRS_BUF_MIN : room < KOF_STRS_BUF_MAX ? room : KOF_STRS_BUF_MAX;
	}
	if (want > r->max)
		want = r->max;
	if (want <= r->cap)
		return r->cap - r->len;
	ncap = r->cap ? r->cap : KOF_STRS_BUF_START;
	while (ncap < want)
		ncap *= 2u;
	if (ncap > r->max)
		ncap = r->max;
	nb = realloc(r->buf, (size_t)ncap);
	if (!nb) {
		oc_scan_broken(r->sc, KOF_BROKEN_LIMIT);
		return r->cap - r->len;
	}
	scan_charge(r->sc, ncap - r->cap);
	r->buf = nb;
	r->cap = ncap;
	return r->cap - r->len;
}

/* The block of the datum is declared and the buffer is empty again. */
static void rd_flush(struct strs_rd *r)
{
	if (r->len) {
		sx_string_array(r->sc, r->ctx, r->buf, r->len - 1u);       /* the last NUL is a separator, not text */
		r->declared++;
	}
	r->len = 0;
}

static int rd_item(void *user, uint64_t off, uint64_t len, unsigned enc)
{
	struct strs_rd *r = user;
	uint8_t *out;
	uint64_t k;

	if (r->left < len) {
		if (!r->said) {
			OC_LIMIT(r->sc, "string identification: the work bound (KOF_STRS_WORK_X times the object)");
			r->said = 1;
		}
		return 0;
	}
	r->left -= len;
	if (len + 1u > rd_room(r, len + 1u)) {
		/* the block of the datum does not fit the buffer (a pointer table whose targets add up past it, or the buffer cut to what the ledger has left):
		 * the datum is declared in parts, so its minhash is of each part and not of the whole; said, never silent (rule 4) */
		OC_LIMIT(r->sc, "string identification: a datum declared in parts (its block is larger than the buffer)");
		rd_flush(r);
	}
	if (len + 1u > rd_room(r, len + 1u)) {
		if (r->cap <= r->len) {
			/* A failed first allocation leaves no room even for the separator. */
			r->sc->obj.values.failed = 1;
			oc_scan_limit(r->sc);
			return 0;
		}
		len = r->cap - r->len - 1u;                      /* a string longer than the buffer: its first part (said) */
		OC_LIMIT(r->sc, "string identification: a string longer than the buffer");
	}
	out = r->buf + r->len;
	k = kgenome_dk_narrow(enc, r->data.p + off, len, out);
	/* THE DECODE (owner 2026-12-10: the minhash is taken after the string is normalised AND decoded): the layered decode of the item (base64, hex, escape, percent; the routine of
	 * analyzers/normalize, the string decoder until it moves) rewrites it in place and 1:1, the decoded run packed left and the rest zero, so the zeros are collapsed to one. What was not
	 * decoded is left as it is. */
	if (kof_exe_decode_would_change(out, k)) {
		struct kof_exe_decode_res dr;
		uint64_t i, o = 0;

		memset(&dr, 0, sizeof dr);
		if (kof_exe_decode_ex(out, k, &dr)) {
			for (i = 0; i < k; i++)
				if (out[i] || (o && out[o - 1u]))
					out[o++] = out[i];
			k = o;
		}
		if (dr.limit)
			OC_LIMIT(r->sc, "string identification: a bound of the decode fired");
	}
	r->len += k;
	r->buf[r->len++] = 0;
	return 1;
}

/* Only places reported by the walk reach this classifier. A missing
 * seed, an unresolved address or an unmapped target can leave readable
 * text outside the candidate set. In declared_values (diag_form_engine.c)
 * the same ELF datum matches STRING only when the code references it.
 * When testing extraction from memory, count referenced values and
 * printable runs separately. An unused copy can match a byte pattern
 * without ever being read by the program. */
/* KNOWN DEFECT RAWDUMP-STRING-TIERS (2026-12-14, R) [sev M]: the strings declared here are only those a decoded instruction names (the walk's places), and nothing tells the verdict how strong a string is: a string the guest was seen to read, one only referenced by code the walk inferred, and an unused printable run are not told apart.
 * Trigger: a dump whose walk started from a guess (RAWDUMP-WALK-SEED) or whose addresses do not resolve (RAWDUMP-ADDR-IDENTITY). Effect: strings are missed (no place) or invented (places from junk blocks), and either looks like an ordinary string to the pattern tables.
 * Reproducer: none yet. Fix: three declared tiers (OBSERVED, REFERENCED, PRINTABLE_RUN) carried to the matcher; count them separately in any test (owner decides whether the verdict weighs them). */
static void strs_datum(struct strs_rd *r, struct oc_pl *e, uint64_t limit)
{
	struct kgenome_dk_req rq;
	struct kgenome_dk_res res;

	memset(&rq, 0, sizeof rq);
	rq.b = r->data.p;
	rq.n = r->data.n;
	rq.off = e->off;
	rq.limit = limit;
	rq.use = &e->sum;
	rq.ptr = kgenome_obj_ptr_size(&r->ctx->obj);
	rq.be = kgenome_obj_big_endian(&r->ctx->obj);
	rq.off_of_va = rd_off_of_va;
	rq.end_of = rd_end_of;
	rq.nul_end = rd_nul_end;
	rq.priv = r;
	if (kgenome_dk_classify(&rq, &res) == KGENOME_BAD_INPUT || res.kind == KGENOME_DK_BLOB)
		return;
	if (res.status == KGENOME_TRUNCATED)
		OC_LIMIT(r->sc, "string identification: a datum or a table past its bound");
	(void)kgenome_dk_items(&rq, &res, rd_item, r);
	rd_flush(r);
}

static int pl_cmp(const void *a, const void *b)
{
	const struct oc_pl *x = a, *y = b;

	return x->off < y->off ? -1 : x->off > y->off;
}

/* The datums in the order their FIRST SITE comes (a site no function holds, or none, last), the index of the place breaking a tie. */
static int pl_cmp_site(const void *a, const void *b, void *arg)
{
	const struct oc_pl *v = arg;
	const uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

	if (v[x].first_at != v[y].first_at)
		return v[x].first_at < v[y].first_at ? -1 : 1;
	return x < y ? -1 : x > y;
}

/*
 * THE PLACES ARE MADE INTO DATUMS ONCE, when the walk is over: sorted by offset, the fields of one record joined to it (a place with a row stride owns the places inside one row after it),
 * the end of each datum (the next datum, or the end of the object) kept with it, and the datums put in the order of the FIRST INSTRUCTION that named them (owner 2026-12-10: "walk sẽ
 * disasm, collect string và data của từng hàm. Cfg, minhash, pattern matching được so khớp trong quá trình cfg"). A datum is read by the function that names it first - with its use summed
 * over EVERY function, which is why it waits for the whole walk (owner: the use of a datum is across functions) - and then it is gone: no string is kept after it is declared.
 */
static int strs_prepare(struct kof_scanner *sc, struct kof_obj_ctx *ctx)
{
	struct oc_pltab *t = &sc->obj.diag.strs_pl;
	struct strs_rd *r;
	uint32_t i, j, n = t->n, live = 0;
	const uint64_t add = (uint64_t)n * sizeof(uint32_t) + sizeof *r;

	(void)kgenome_strings_end(&sc->obj.diag.strs);          /* the walk is over: a stack run still open is the last string */
	if (t->ready)
		return t->order != NULL;
	t->ready = 1;
	if (add > oc_scan_room(sc)) {
		oc_scan_limit(sc);
		return 0;
	}
	r = calloc(1, sizeof *r);
	t->order = malloc((size_t)n * sizeof *t->order);
	if (!r || !t->order) {
		free(r);
		free(t->order);
		t->order = NULL;
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		return 0;
	}
	scan_charge(sc, add);
	t->held += add;
	r->sc = sc;
	r->ctx = ctx;
	r->data = sc->match.m.data;
	r->left = (uint64_t)r->data.n * KOF_STRS_WORK_X + KOF_STRS_WORK_MIN;
	t->rd = r;
	qsort(t->v, n, sizeof *t->v, pl_cmp);
	for (i = 0; i < n; i++) {
		struct oc_pl *a = &t->v[i];

		if (!a->sum.n || a->sum.stride < 2u)
			continue;
		for (j = i + 1u; j < n && t->v[j].off < a->off + a->sum.stride; j++) {
			if (t->v[j].sum.n) {
				kgenome_use_sum_add(&a->sum, &t->v[j].sum, (int64_t)(t->v[j].off - a->off));
				if (t->v[j].first_at < a->first_at)
					a->first_at = t->v[j].first_at;
				t->v[j].sum.n = 0;
				t->v[j].sum.n_addr = 0;
				t->v[j].off = ~0ull;            /* joined: not a datum of its own */
			}
		}
	}
	for (i = 0; i < n; i++) {
		if (t->v[i].off == ~0ull)
			continue;
		for (j = i + 1u; j < n && t->v[j].off == ~0ull; j++)
			;
		/* KNOWN DEFECT STRS-EXTENT-NEXT-PLACE (2026-12-13, Inference) [sev M]: a datum extent is "up to the next place" (t->v[j].off or data.n), not up to its own end, so bytes after the string are offered to strs_datum as its own.
		 * Trigger: one instruction names a string in a pool and the next place lies far on. Effect: p1_O2 (aarch64 static) declares 1665 items, 1633 in library ranges, where the sized OBJECT symbols name 476; only 22% of the bytes coincide (inferred from counts, no item read).
		 * Reproducer: none yet (read ten items of p1_O2 whose extent crosses a symbol or a section end). Fix: take the smallest of the section end, the covering STT_OBJECT size (kgenome_elf_tables_of) and, for TEXT, the NUL (nul_end). Checklist row STRS-EXTENT-NEXT-PLACE. */
		t->v[i].limit = j < n ? t->v[j].off : r->data.n;
		t->order[live++] = i;
	}
	qsort_r(t->order, live, sizeof *t->order, pl_cmp_site, t->v);
	t->n_live = live;
	return 1;
}

/* The datums whose first site lies before `end` and are not read yet are read, declared and dropped; `end` ~0 is all that are left. */
static void strs_consume(struct kof_scanner *sc, uint64_t end)
{
	struct oc_pltab *t = &sc->obj.diag.strs_pl;
	struct strs_rd *r = t->rd;

	while (t->next < t->n_live && t->v[t->order[t->next]].first_at < end) {
		struct oc_pl *e = &t->v[t->order[t->next]];

		if (!r->left) {
			if (!r->said)
				OC_LIMIT(sc, "string identification: the work bound (KOF_STRS_WORK_X times the object)");
			r->said = 1;
			t->next = t->n_live;
			break;
		}
		strs_datum(r, e, e->limit);
		t->next++;
	}
}

/* ONE FUNCTION'S STRINGS (owner 2026-12-10): the function [.., end) has been signed; the strings its instructions named first are identified, decoded, normalised and declared now. */
void oc_strings_function(struct kof_scanner *sc, struct kof_obj_ctx *ctx, uint64_t end)
{
	struct oc_pltab *t = &sc->obj.diag.strs_pl;

	if (!t->n || !sc->obj.diag.strs_cb.user || !strs_prepare(sc, ctx))
		return;
	strs_consume(sc, end);
}

/* The places are read, the table is given back. */
static void strs_places(struct kof_scanner *sc, struct kof_obj_ctx *ctx)
{
	struct oc_pltab *t = &sc->obj.diag.strs_pl;
	struct strs_rd *r;

	if (!t->n || !strs_prepare(sc, ctx))
		return;
	r = t->rd;
	strs_consume(sc, ~0ull);
	KOF_TRACE("[strings] %u place(s) read, %u block(s) declared\n", (unsigned)t->n, r->declared);
}

/* THE RANGES A MODULE DECLARED AS DECRYPTED (the `norm_patch` slot, kind KOF_STORE_PATCH): each is plaintext with exact bounds, so it is read as text at once, not as a datum of the object
 * (no place, no use): its encoding is sniffed (wide text is narrowed by the same routine as any other item), its strings are one block, declared and dropped. Nothing is written into a
 * copy of the object: the whole-object view these were written into is gone (owner 2026-12-09). Called once per object, by the EMBED stage, before the places. */
void oc_strings_patches(struct kof_scanner *sc, struct kof_obj_ctx *ctx)
{
	const uint32_t nr = oc_store_n(sc, KOF_STORE_PATCH);
	struct strs_rd r;
	uint32_t i;

	if (!nr || !sx_string_readers(sc))
		return;
	memset(&r, 0, sizeof r);
	r.sc = sc;
	r.ctx = ctx;
	r.left = (uint64_t)ctx->obj_size * KOF_STRS_WORK_X + KOF_STRS_WORK_MIN;
	for (i = 0; i < nr && r.left; i++) {
		const struct kof_store_row *row = oc_store_row(sc, KOF_STORE_PATCH, i);
		struct kgenome_dk_req rq;
		struct kgenome_dk_res res;

		if (!row->n)
			continue;
		r.data = kof_buf_make(oc_store_value(sc, row), row->n);
		memset(&rq, 0, sizeof rq);
		rq.b = r.data.p;
		rq.n = r.data.n;
		rq.limit = r.data.n;
		rq.ptr = kgenome_obj_ptr_size(&ctx->obj);
		rq.be = kgenome_obj_big_endian(&ctx->obj);
		rq.priv = &r;
		if (kgenome_dk_classify(&rq, &res) == KGENOME_BAD_INPUT || res.kind == KGENOME_DK_BLOB)
			continue;
		(void)kgenome_dk_items(&rq, &res, rd_item, &r);
		rd_flush(&r);
	}
	if (r.buf) {
		free(r.buf);
		oc_scan_release(sc, r.cap);
	}
}

void oc_strings_drop(struct kof_scanner *sc)
{
	struct oc_pltab *t = &sc->obj.diag.strs_pl;

	if (t->rd) {
		struct strs_rd *r = t->rd;

		if (r->buf) {
			free(r->buf);
			oc_scan_release(sc, r->cap);
		}
		free(r);
	}
	free(t->order);
	free(t->v);
	free(t->idx);
	oc_scan_release(sc, t->held);
	memset(t, 0, sizeof *t);
}

static uint64_t strs_off_of_va(void *priv, uint64_t va)
{
	return kgenome_image_addr_to_off(priv, va);
}

static void strs_begin(struct kof_scanner *sc)
{
	const struct kgenome_strings_req rq = sc->obj.diag.strs.rq;   /* begin wipes the state it is kept in */

	(void)kgenome_strings_begin(&sc->obj.diag.strs, &rq);
}

static void strs_observe(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct kof_scanner *sc = user;

	kgenome_strings_feed(&sc->obj.diag.strs, in, path_start);
}

/* The walk is made again: what the observer held is of the walk that went. */
static void strs_reset(void *user)
{
	strs_begin(user);
}

/* Registered before the walk is made, for an architecture the observer reads; a walk made already without it is not read again (rule 10).
 *
 * TRIED AND REJECTED (2026-12-13, measured on 16 aarch64 static samples): taking the strings from METADATA (sized STT_OBJECT symbols, SHF_STRINGS sections) so that no instruction is decoded for them.
 *   - a linked .rodata has no SHF_STRINGS (flags `A` only; only .comment, 37 bytes): stripped, 1 item against about 1200 from the code. The author literals have no symbol (.LC labels are local): 0 of 19..44.
 *   - the sets differ (p1_O2: code 1665 items, metadata 476, 437 inside the code ranges); the saving on a file with symbols was 5.2M against 6.27M Ir (1.6%), and the walk runs for the other readers anyway.
 *   Do not try it as a replacement; metadata CAN bound a datum extent (STRS-EXTENT-NEXT-PLACE), not do the decode. */
/* KNOWN DEFECT STRS-OBSERVER-IDLE (2026-12-13, M) [sev L]: oc_strings_register registers the observer when nothing reads a string (rd == 0), so kgenome_strings_feed runs on every decoded instruction for nothing.
 * Trigger: no string pattern table or similarity block loaded. Effect: 11.7M of 196.7M Ir (p1_O2_s, 6.0%) and 14.1M of 230.6M (p3_O2_s, 6.1%); wall clock inside the noise.
 * Reproducer: callgrind on ~/stt/ro/p1_O2_s with sx_string_readers 0. Fix: return before kgenome_strings_begin when !rd, after the frozen-corpus comparison and a check that strs_built has no other reader. Checklist row STRS-OBSERVER-IDLE. */
void oc_strings_register(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	struct kgenome_strings_req rq;

	if (!kgenome_strings_supported(ctx->arch))
		return;
	/* what the places are read for: when no pattern table and no similarity block reads a string, no place is recorded and no use is read (the walk's cost is what it was) */
	{
		const unsigned rd = sx_string_readers(sc);

		sc->obj.diag.strs_cb = (struct kgenome_strings_cb){ rd ? strs_place : strs_place_nop,
								    strs_built, (void *)(uintptr_t)ctx,
								    rd && kgenome_strings_use_supported(ctx->arch) ? strs_use : NULL };
	}
	memset(&rq, 0, sizeof rq);
	rq.arch = ctx->arch;
	rq.ptr = kgenome_obj_ptr_size(&ctx->obj);
	rq.be = kgenome_obj_big_endian(&ctx->obj);
	rq.base = sc->match.m.data.p;
	rq.size = sc->match.m.data.n;
	rq.off_of_va = strs_off_of_va;
	rq.priv = (void *)(uintptr_t)&ctx->obj;
	rq.cb = &sc->obj.diag.strs_cb;
	if (kgenome_strings_begin(&sc->obj.diag.strs, &rq) != KGENOME_OK)
		return;
	(void)kgenome_diag_walk_observe(sc->obj.diag.walk, &(const struct kgenome_diag_walk_obs){ strs_observe, strs_reset, sc });
}

/* The walk is over: a stack run still open is the last string, declared now. */
void oc_strings_end(struct kof_scanner *sc)
{
	(void)kgenome_strings_end(&sc->obj.diag.strs);
	if (sc->obj.diag.strs_pl.n && sc->obj.diag.strs_cb.user) {
		strs_places(sc, (struct kof_obj_ctx *)(uintptr_t)sc->obj.diag.strs_cb.user);
		oc_strings_drop(sc);
	}
}
