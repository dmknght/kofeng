/*
 * kofmeta_text.c - a metadata number as a person reads it and writes it (kof_meta_num_text / kof_meta_num_read: a real attribute's double
 * with the fewest decimals that read back to it, a whole one decimal or 0x hex), and the words of a list that are not the enum's (any,
 * none, invalid). Split from kofmeta.c (the tables, the accessors and the query) by purpose when that file passed its ceiling (metaid).
 */
#include <stdio.h>
#include <string.h>
#include "kofmeta.h"
#include "kofmeta_private.h"

/* ---- a number as a person reads it, and the words of a list that are not the enum's -------------------------------------------- */

/* Powers of ten a real's decimals are read and printed with: exact as doubles up to 10^22. */
static const double p10[] = { 1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18,
			      1e19, 1e20, 1e21, 1e22 };

/* A real as a person reads it: the fewest decimals, at least two, whose digits read back (kof_meta_num_read: m / 10^k) to the same
 * double; written from integers, so no locale decides the '.'. A value too big for 17 decimals in 64 bits keeps the most it can. */
static size_t real_text(double d, char *out, size_t cap)
{
	uint64_t m = 0, pk;
	unsigned k, best = 2, j;
	int n;

	if (!(d >= 0.0) || d >= 1.8e17)
		return 0;
	for (k = 2; k <= 17u; k++) {
		double s = d * p10[k];
		uint64_t c, t;

		if (s >= 1.8e19)
			break;
		c = (uint64_t)(s + 0.5);
		best = k;
		m = c;
		for (j = 0; j < 3u; j++) {
			t = c + j - 1u;
			if ((j || c) && (double)t / p10[k] == d) {
				m = t;
				goto found;
			}
		}
	}
	k = best;
found:
	for (pk = 1, j = 0; j < k; j++)
		pk *= 10u;
	n = snprintf(out, cap, "%llu.%0*llu", (unsigned long long)(m / pk), (int)k, (unsigned long long)(m % pk));
	return n < 0 ? 0u : (size_t)n >= cap ? cap - 1u : (size_t)n;
}

/* digits ['.' digits]: the double nearest m / 10^k (both exact up to 2^53 and 10^22, one division, one rounding). */
static int real_read(const char *p, size_t n, uint64_t *v)
{
	uint64_t m = 0;
	unsigned k = 0, d, dot = 0, digits = 0;
	size_t i;

	for (i = 0; i < n; i++) {
		if (p[i] == '.' && !dot && i) {
			dot = 1;
			continue;
		}
		if (p[i] < '0' || p[i] > '9')
			return 0;
		d = (unsigned)(p[i] - '0');
		if (m > (UINT64_MAX - d) / 10u)
			return 0;
		m = m * 10u + d;
		digits++;
		if (dot && ++k >= sizeof p10 / sizeof p10[0])
			return 0;
	}
	if (!digits || (dot && !k))
		return 0;
	*v = kof_meta_bits_of((double)m / p10[k]);
	return 1;
}

size_t kof_meta_num_text(uint16_t attr, uint64_t v, char *out, size_t cap)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);
	int n;

	if (!cap)
		return 0;
	out[0] = 0;
	if (a && a->real)
		return real_text(kof_meta_real_of(v), out, cap);
	n = snprintf(out, cap, "%llu", (unsigned long long)v);
	return n < 0 ? 0u : (size_t)n;
}

int kof_meta_num_read(uint16_t attr, const char *p, size_t n, uint64_t *v)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);
	unsigned base = 10, d;
	uint64_t x = 0;
	size_t i = 0;

	if (!a || !p || !n || !v)
		return 0;
	if (a->real)
		return real_read(p, n, v);
	if (n > 2u && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
		base = 16;
		i = 2;
	}
	if (i >= n)
		return 0;
	for (; i < n; i++) {
		char c = p[i];

		if (c >= '0' && c <= '9')
			d = (unsigned)(c - '0');
		else if (base == 16 && c >= 'a' && c <= 'f')
			d = (unsigned)(c - 'a') + 10u;
		else if (base == 16 && c >= 'A' && c <= 'F')
			d = (unsigned)(c - 'A') + 10u;
		else
			return 0;
		if (x > (UINT64_MAX - d) / base)
			return 0;
		x = x * base + d;
	}
	*v = x;
	return 1;
}

static const char *const vtag_word[KOF_MV_COUNT] = { NULL, NULL, "any", "none", "invalid" };

int kof_meta_vtag_allowed(const struct kof_meta_attr *a, unsigned tag)
{
	return a && a->type == KOF_MT_ENUM && tag >= KOF_MV_ANY && tag < KOF_MV_COUNT && ((a->vtags >> tag) & 1u);
}

const char *kof_meta_vtag_word(unsigned tag)
{
	return tag < KOF_MV_COUNT ? vtag_word[tag] : NULL;
}

int kof_meta_vtag_of_word(const char *w, size_t n, uint8_t *tag)
{
	unsigned t;

	for (t = KOF_MV_ANY; t < KOF_MV_COUNT; t++)
		if (strlen(vtag_word[t]) == n && !memcmp(vtag_word[t], w, n)) {
			*tag = (uint8_t)t;
			return 1;
		}
	return 0;
}
