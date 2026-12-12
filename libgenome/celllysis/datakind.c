/* datakind.c - what the bytes of a datum the code uses are, and the strings in it. See datakind.h. */

#include <string.h>

#include "datakind.h"
#include "cell.h"
#include <kofdebug.h>

#define BROKEN KGENOME_BROKEN

static int ptext(uint8_t c)
{
	return (c >= 0x20u && c < 0x7fu) || c == 9u || c == 10u || c == 13u;
}

/* The length of a valid UTF-8 multi-byte sequence at b[i], or 0. */
static unsigned u8len(const uint8_t *b, uint64_t i, uint64_t z)
{
	unsigned need = b[i] >= 0xf0u && b[i] <= 0xf4u ? 4u : b[i] >= 0xe0u ? 3u : b[i] >= 0xc2u ? 2u : 0u;
	unsigned k;

	if (b[i] >= 0xf5u || !need || z - i < need)
		return 0;
	for (k = 1; k < need; k++)
		if ((b[i + k] & 0xc0u) != 0x80u)
			return 0;
	return need;
}

/* One character of text at b[i] (ASCII, or a UTF-8 sequence): its length in bytes, 0 when it is not text. */
static unsigned tchar(const uint8_t *b, uint64_t i, uint64_t z)
{
	if (ptext(b[i]))
		return 1u;
	return b[i] >= 0x80u ? u8len(b, i, z) : 0u;
}

/* Units of `unit` bytes from `s` in [s, z) (at most KGENOME_DK_SNIFF bytes): the ones that are not all zero, and of those the ones whose byte `pos` is a printable ASCII character and the rest zero. */
static void units(const uint8_t *b, uint64_t s, uint64_t z, unsigned unit, unsigned pos, unsigned *good, unsigned *total)
{
	uint64_t i, end = z - s > KGENOME_DK_SNIFF ? s + KGENOME_DK_SNIFF : z;

	*good = *total = 0;
	for (i = s; i + unit <= end; i += unit) {
		unsigned k, nz = 0, ok = ptext(b[i + pos]) ? 1u : 0u;

		for (k = 0; k < unit; k++) {
			if (b[i + k])
				nz++;
			if (k != pos && b[i + k])
				ok = 0;
		}
		if (!nz)
			continue;
		(*total)++;
		*good += ok;
	}
}

static int pattern(const uint8_t *b, uint64_t s, uint64_t z, unsigned unit, unsigned pos)
{
	unsigned good, total;

	units(b, s, z, unit, pos, &good, &total);
	return good >= 4u && good * 100u >= 85u * total;
}

/* The encoding of the text in [a, z): an enum kgenome_dk_enc, or -1 when it is not text. Zero bytes are padding and do not count against it. */
static int sniff(const uint8_t *b, uint64_t a, uint64_t z)
{
	uint64_t f = a, i, end;
	unsigned p = 0, o = 0;

	while (f < z && !b[f])
		f++;
	if (f >= z)
		return -1;
	/* the text of a wide datum starts on a unit of the datum: its first character is at a multiple of the width from the start (little-endian) or one byte before the end of the unit (big-endian) */
	if (!((f - a) & 3u) && pattern(b, f, z, 4u, 0u))
		return KGENOME_DK_E_U32LE;
	if (((f - a) & 3u) == 3u && !b[f - 1u] && !b[f - 2u] && !b[f - 3u] && pattern(b, f - 3u, z, 4u, 3u))
		return KGENOME_DK_E_U32BE;
	if (!((f - a) & 1u) && pattern(b, f, z, 2u, 0u))
		return KGENOME_DK_E_U16LE;
	if (((f - a) & 1u) && !b[f - 1u] && pattern(b, f - 1u, z, 2u, 1u))
		return KGENOME_DK_E_U16BE;
	end = z - f > KGENOME_DK_SNIFF ? f + KGENOME_DK_SNIFF : z;
	for (i = f; i < end;) {
		const unsigned t = tchar(b, i, z);

		if (t) {
			p += t;
			i += t;
		} else {
			if (b[i])
				o++;
			i++;
		}
	}
	return p >= 4u && p * 100u >= 90u * (p + o) ? (int)KGENOME_DK_E_BYTES : -1;
}

static unsigned enc_width(unsigned enc)
{
	return enc == KGENOME_DK_E_U16LE || enc == KGENOME_DK_E_U16BE ? 2u : enc == KGENOME_DK_E_U32LE || enc == KGENOME_DK_E_U32BE ? 4u : 1u;
}

/* One row is text of the encoding the array's first rows showed: every unit that is not zero is a character (a row may be one character long, so no floor on the count). */
static int rowtext(const uint8_t *b, uint64_t a, uint64_t z, int enc)
{
	const unsigned w = enc_width((unsigned)enc);
	unsigned good = 0, total = 0;

	if (w == 1u) {
		uint64_t i = a;
		unsigned bad = 0;

		while (i < z) {
			unsigned t;

			if (!b[i]) {
				i++;
				continue;
			}
			t = tchar(b, i, z);
			if (t) {
				good += t;
				i += t;
			} else {
				bad++;
				i++;
			}
		}
		return good >= 1u && good * 100u >= 90u * (good + bad);
	}
	units(b, a, z, w, enc == KGENOME_DK_E_U16BE ? 1u : enc == KGENOME_DK_E_U32BE ? 3u : 0u, &good, &total);
	return good >= 1u && good == total;
}

uint64_t kgenome_dk_narrow(unsigned enc, const uint8_t *in, uint64_t n, uint8_t *out)
{
	const unsigned w = enc_width(enc);
	uint64_t i, k = 0;

	if (!in || !out)
		return 0;
	if (w == 1u) {
		memmove(out, in, (size_t)n);
		return n;
	}
	for (i = 0; i + w <= n; i += w, k++) {
		const int be = enc == KGENOME_DK_E_U16BE || enc == KGENOME_DK_E_U32BE;
		uint32_t v = 0;
		unsigned q;

		for (q = 0; q < w; q++)
			v |= (uint32_t)in[i + q] << (8u * (be ? w - 1u - q : q));
		out[k] = v == 0 ? 0 : v < 0x80u && ptext((uint8_t)v) ? (uint8_t)v : (uint8_t)'?';
	}
	return k;
}

/* The end of the text of width `w` that starts at `s`, to the first NUL unit or the first unit that is not text, but never past `z`. */
static uint64_t text_end(const uint8_t *b, uint64_t s, uint64_t z, unsigned enc)
{
	const unsigned w = enc_width(enc);
	uint64_t i = s;

	if (w == 1u) {
		while (i < z) {
			const unsigned t = tchar(b, i, z);

			if (!t)
				break;
			i += t;
		}
		return i;
	}
	while (i + w <= z) {
		uint8_t u[4];

		if (kgenome_dk_narrow(enc, b + i, w, u) != 1u || !u[0] || u[0] == '?')
			break;
		i += w;
	}
	return i;
}

/* The first run of text of at least KGENOME_DK_ITEM_MIN characters in [a, z) at or after `from`: its start and end, or 0. */
static int next_run(const uint8_t *b, uint64_t from, uint64_t z, uint64_t *rs, uint64_t *re)
{
	uint64_t i = from;

	while (i < z) {
		uint64_t s = i, e;

		while (s < z && !tchar(b, s, z))
			s++;
		if (s >= z)
			return 0;
		e = text_end(b, s, z, KGENOME_DK_E_BYTES);
		if (e - s >= KGENOME_DK_ITEM_MIN) {
			*rs = s;
			*re = e;
			return 1;
		}
		i = e > s ? e : s + 1u;
	}
	return 0;
}

/* The bytes of [a, z) without the zeros at the end. */
static uint64_t trim_zero(const uint8_t *b, uint64_t a, uint64_t z)
{
	while (z > a && !b[z - 1u])
		z--;
	return z;
}

static uint64_t word_at(const struct kgenome_dk_req *rq, uint64_t at)
{
	uint64_t v = 0;
	unsigned q;

	for (q = 0; q < rq->ptr; q++)
		v |= (uint64_t)rq->b[at + q] << (8u * (rq->be ? rq->ptr - 1u - q : q));
	return v;
}

/* A pointer slot at `at`: the file offset it names (1), NULL (0), or neither (-1). */
static int slot(const struct kgenome_dk_req *rq, uint64_t at, uint64_t *t)
{
	uint64_t v, o;

	if (!rq->off_of_va || at + rq->ptr > rq->n)
		return -1;
	v = word_at(rq, at);
	if (!v)
		return 0;
	if (v < 0x1000u)
		return -1;                          /* a count or a flag, not an address (the same floor as celllysis/strings.c) */
	o = rq->off_of_va(rq->priv, v);
	if (o == BROKEN || o >= rq->n)
		return -1;
	*t = o;
	return 1;
}

/* The pointers of the table at rq->off: how many name data, and where the table ends. */
static unsigned table(const struct kgenome_dk_req *rq, uint64_t lim, uint64_t *end, uint64_t *tg, unsigned cap, enum kgenome_status *st)
{
	unsigned n = 0;
	uint64_t at = rq->off, t;

	if (rq->ptr != 4u && rq->ptr != 8u)
		return 0;
	while (at + rq->ptr <= lim) {
		const int s = slot(rq, at, &t);

		if (s < 0)
			break;
		if (s == 0) {
			at += rq->ptr;                  /* the NULL that ends the table */
			break;
		}
		if (n == cap) {
			*st = KGENOME_TRUNCATED;
			break;
		}
		tg[n++] = t;
		at += rq->ptr;
	}
	*end = at;
	return n;
}

/* Whether a target is text: the encoding of the bytes at it, or -1. A target is judged on the bytes up to the next boundary. */
static int target_end(const struct kgenome_dk_req *rq, uint64_t t, const uint64_t *tg, unsigned n, uint64_t *end, int *enc)
{
	uint64_t z = rq->end_of ? rq->end_of(rq->priv, t) : rq->n, ne = rq->nul_end ? rq->nul_end(rq->priv, t) : 0, e;
	unsigned i;

	if (z > rq->n || z <= t)
		z = rq->n;
	for (i = 0; i < n; i++)
		if (tg[i] > t && tg[i] < z)
			z = tg[i];
	if (ne && ne > t && ne < z)
		z = ne;
	if (z - t > KGENOME_DK_MAX)
		z = t + KGENOME_DK_MAX;
	/* a literal of a string section is any text up to its NUL; elsewhere three characters at least, or wide text */
	e = text_end(rq->b, t, z, KGENOME_DK_E_BYTES);
	if (e > t && (ne || e - t >= KGENOME_DK_ITEM_MIN)) {
		*enc = KGENOME_DK_E_BYTES;
		*end = e;
		return 1;
	}
	*enc = sniff(rq->b, t, z < t + 64u ? z : t + 64u);
	if (*enc <= 0)
		return 0;
	e = text_end(rq->b, t, z, (unsigned)*enc);
	if (e <= t)
		return 0;
	*end = e;
	return 1;
}

enum kgenome_status kgenome_dk_classify(const struct kgenome_dk_req *rq, struct kgenome_dk_res *res)
{
	enum kgenome_use_kind uk = KGENOME_UK_NONE;
	uint64_t lim, tg[KGENOME_DK_PTR_MAX], end;
	int enc;
	unsigned np;

	if (!res)
		return KGENOME_BAD_INPUT;
	memset(res, 0, sizeof *res);
	res->kind = KGENOME_DK_BLOB;
	if (!rq || !rq->b || rq->off >= rq->n || rq->limit <= rq->off)
		return KGENOME_BAD_INPUT;
	lim = rq->limit > rq->n ? rq->n : rq->limit;
	if (lim - rq->off > KGENOME_DK_MAX) {
		lim = rq->off + KGENOME_DK_MAX;
		KOF_TRACE("[cut] %s:%d data kind: the range is %llu bytes, cut at KGENOME_DK_MAX\n", __FILE__, __LINE__, (unsigned long long)(rq->limit > rq->n ? rq->n : rq->limit) - rq->off);
		res->status = KGENOME_TRUNCATED;
	}
	if (rq->use)
		uk = kgenome_use_kind_of(rq->use, rq->ptr);
	/* the code steps a stride: rows, when the first row is text and the rows after it are */
	if (uk == KGENOME_UK_ROWS && rq->use->stride >= 2u && lim - rq->off >= rq->use->stride) {
		const uint32_t s = rq->use->stride;
		uint64_t k, rows = (lim - rq->off) / s, empty = 0, good = 0;

		enc = sniff(rq->b, rq->off, rq->off + (rows > 4u ? 4u : rows) * s);          /* the array's encoding is judged on its first rows together: a row may be three characters */
		if (enc >= 0) {
			for (k = 0; k < rows; k++) {
				const uint64_t a = rq->off + k * s;
				const int blank = trim_zero(rq->b, a, a + s) == a;

				if (!blank && rowtext(rq->b, a, a + s, enc)) {
					good = k + 1u;
					empty = 0;
				} else if (blank) {
					if (++empty > 1u)
						break;                  /* a second empty row: the array is over */
				} else {
					break;                          /* a row that is not text: what follows is another datum */
				}
			}
			if (good) {
				res->kind = KGENOME_DK_ROWS;
				res->enc = (uint8_t)enc;
				res->stride = s;
				res->extent = good * s;
				return res->status;
			}
		}
	}
	/* an array of records: the code reads fields of mixed widths with a row stride, and the rows have text in them (a name, a path): the runs of text are the items */
	if (uk == KGENOME_UK_STRUCT && rq->use->stride >= 2u && lim - rq->off >= rq->use->stride) {
		const uint32_t s = rq->use->stride;
		uint64_t k, rows = (lim - rq->off) / s, good = 0, miss = 0, rs, re;

		for (k = 0; k < rows; k++) {
			const uint64_t a = rq->off + k * s;

			if (next_run(rq->b, a, a + s, &rs, &re)) {
				good = k + 1u;
				miss = 0;
			} else if (++miss >= 2u) {
				break;
			}
		}
		if (good >= 2u) {
			res->kind = KGENOME_DK_ROWS;
			res->records = 1;
			res->enc = KGENOME_DK_E_BYTES;
			res->stride = s;
			res->extent = good * s;
			return res->status;
		}
	}
	/* a table of pointers: by the code's use, or by the bytes (two addresses in a row) */
	if (uk == KGENOME_UK_PTRS || uk == KGENOME_UK_PTRVAR || sniff(rq->b, rq->off, lim) < 0) {
		np = table(rq, lim, &end, tg, KGENOME_DK_PTR_MAX, &res->status);
		if (np >= (uk == KGENOME_UK_PTRS || uk == KGENOME_UK_PTRVAR ? 1u : 2u)) {
			res->kind = KGENOME_DK_PTRS;
			res->n_ptr = np;
			res->extent = end - rq->off;
			return res->status;
		}
	}
	/* a literal of a string section ends at its NUL, whatever the next place is and however short it is */
	{
		const uint64_t ne = rq->nul_end ? rq->nul_end(rq->priv, rq->off) : 0;

		if (ne && ne > rq->off) {
			const uint64_t e = text_end(rq->b, rq->off, ne < rq->n ? ne : rq->n, KGENOME_DK_E_BYTES);

			if (e > rq->off) {
				res->kind = KGENOME_DK_TEXT;
				res->enc = KGENOME_DK_E_BYTES;
				res->extent = e - rq->off;
				return res->status;
			}
		}
	}
	/* text: one string or a pool, and wide text */
	enc = sniff(rq->b, rq->off, lim);
	if (enc >= 0) {
		const unsigned w = enc_width((unsigned)enc);

		res->kind = enc == KGENOME_DK_E_BYTES ? KGENOME_DK_TEXT : KGENOME_DK_WIDE;
		res->enc = (uint8_t)enc;
		{
			uint64_t e = trim_zero(rq->b, rq->off, lim);

			res->extent = (e - rq->off + w - 1u) / w * w;
			if (res->extent > lim - rq->off)
				res->extent = lim - rq->off;
		}
		if (!res->extent)
			res->kind = KGENOME_DK_BLOB;
	}
	return res->status;
}

enum kgenome_status kgenome_dk_items(const struct kgenome_dk_req *rq, const struct kgenome_dk_res *res, kgenome_dk_item_fn fn, void *user)
{
	uint64_t i, e;

	if (!rq || !res || !fn || !rq->b || rq->off + res->extent > rq->n)
		return KGENOME_BAD_INPUT;
	if (res->kind == KGENOME_DK_ROWS) {
		const uint32_t s = res->stride;

		if (res->records) {
			for (i = 0; s && i + s <= res->extent; i += s) {
				uint64_t at = rq->off + i, rs, re;

				while (next_run(rq->b, at, rq->off + i + s, &rs, &re)) {
					if (!fn(user, rs, re - rs, KGENOME_DK_E_BYTES))
						return (KOF_TRACE("[cut] %s:%d data kind: the caller's callback refused a run at %llu: the list is partial\n", __FILE__, __LINE__, (unsigned long long)rs), KGENOME_OVER_BUDGET);
					at = re;
				}
			}
			return KGENOME_OK;
		}

		for (i = 0; s && i + s <= res->extent; i += s) {
			const uint64_t a = rq->off + i, z = trim_zero(rq->b, a, a + s);

			if (z > a && !fn(user, a, z - a, res->enc))
				return (KOF_TRACE("[cut] %s:%d data kind: the caller's callback refused the item at %llu: the list is partial\n", __FILE__, __LINE__, (unsigned long long)a), KGENOME_OVER_BUDGET);
		}
		return KGENOME_OK;
	}
	if (res->kind == KGENOME_DK_WIDE)
		return res->extent && !fn(user, rq->off, res->extent, res->enc) ? KGENOME_OVER_BUDGET : KGENOME_OK;
	if (res->kind == KGENOME_DK_TEXT) {
		const uint64_t z = rq->off + res->extent;

		if (rq->nul_end && rq->nul_end(rq->priv, rq->off) > rq->off)
			return res->extent && !fn(user, rq->off, res->extent, KGENOME_DK_E_BYTES) ? KGENOME_OVER_BUDGET : KGENOME_OK;
		for (i = rq->off; i < z;) {
			uint64_t s = i;

			while (s < z && !tchar(rq->b, s, z))
				s++;
			e = text_end(rq->b, s, z, KGENOME_DK_E_BYTES);
			if (e - s >= KGENOME_DK_ITEM_MIN && !fn(user, s, e - s, KGENOME_DK_E_BYTES))
				return (KOF_TRACE("[cut] %s:%d data kind: the caller's callback refused the text at %llu: the list is partial\n", __FILE__, __LINE__, (unsigned long long)s), KGENOME_OVER_BUDGET);
			i = e > s ? e : s + 1u;
		}
		return KGENOME_OK;
	}
	if (res->kind == KGENOME_DK_PTRS) {
		uint64_t tg[KGENOME_DK_PTR_MAX], end;
		enum kgenome_status st = KGENOME_OK;
		unsigned n = table(rq, rq->off + res->extent, &end, tg, KGENOME_DK_PTR_MAX, &st), k;

		for (k = 0; k < n; k++) {
			int enc;

			if (target_end(rq, tg[k], tg, n, &e, &enc) && !fn(user, tg[k], e - tg[k], (unsigned)enc))
				return (KOF_TRACE("[cut] %s:%d data kind: the caller's callback refused the target at %llu: the list is partial\n", __FILE__, __LINE__, (unsigned long long)tg[k]), KGENOME_OVER_BUDGET);
		}
		return st;
	}
	return KGENOME_OK;
}

void kgenome_use_sum_add(struct kgenome_use_sum *a, const struct kgenome_use_sum *b, int64_t delta)
{
	unsigned w, had;

	if (!a || !b)
		return;
	w = b->load_w | b->store_w;
	had = a->n_load + a->n_store;
	a->n += b->n;
	a->n_addr += b->n_addr;
	a->n_arg += b->n_arg;
	a->n_deref += b->n_deref;
	a->n_load += b->n_load;
	a->n_store += b->n_store;
	a->n_indexed += b->n_indexed;
	a->n_step += b->n_step;
	a->n_disp += b->n_disp + 1u;                    /* the field is at an offset from the datum */
	a->load_w |= b->load_w;
	a->store_w |= b->store_w;
	a->step_w |= b->step_w;
	a->scale_mask |= b->scale_mask;
	if (b->stride > a->stride)
		a->stride = b->stride;
	if (b->bound > a->bound)
		a->bound = b->bound;
	if (b->n_load + b->n_store) {
		const int32_t lo = (int32_t)(b->dmin + delta), hi = (int32_t)(b->dmax + delta);

		if (!had) {
			a->dmin = lo;
			a->dmax = hi;
		} else {
			if (lo < a->dmin)
				a->dmin = lo;
			if (hi > a->dmax)
				a->dmax = hi;
		}
	}
	if (b->misaligned || (w && (delta % (int64_t)((w & 8u) ? 8u : (w & 4u) ? 4u : (w & 2u) ? 2u : 1u))))
		a->misaligned = 1;
}
