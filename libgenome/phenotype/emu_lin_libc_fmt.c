/*
 * emu_lin_libc_fmt.c - the printf family's expansion, for the models of a dynamic ELF's imports (emu_lin_libc_model.c).
 *
 * WHY. sprintf's output is a string the program goes on to use (a path, a command line, a request), so a model that wrote
 * nothing, or the format unexpanded, would hand it a wrong string; the printf family answered the format's length and was
 * PARTIAL. Measured (owner, 2026-12-16, tools/emu_unsupported.py over 141 samples): sprintf in 6 samples, snprintf in 3.
 *
 * HOW. The format is read from guest memory and expanded as glibc does: the text, and each conversion (flags - + space #
 * 0, width and precision as digits or `*`, the length modifiers hh h l ll q j z t L) of d i u o x X c s p n % f F e E g G a A.
 * A numeric conversion is made by the host's snprintf from a specification rebuilt here from the parsed parts only (no byte
 * of the guest's format reaches the host's), with the value already read and cut to its size; %s, %c and %n are done here
 * because they read or write guest memory. An unknown conversion is copied as it stands, as glibc prints it.
 *
 * WHERE THE ARGUMENTS ARE. The call's own (printf, sprintf): x86-64 integers in rdi rsi rdx rcx r8 r9 from the first
 * variadic one, floating values in xmm0-7, then both on the stack above the return address in order; i386 everything on the
 * stack. A va_list (vprintf, vsnprintf): x86-64 the four-field struct (gp_offset, fp_offset, overflow_arg_area,
 * reg_save_area), read and not written back (the caller ends it with va_end); i386 a pointer to the stack words.
 *
 * BOUNDS, each a cost bound on a hostile format, not on evidence a well-formed one carries: width and precision at most
 * KGENOME_EMU_LIN_FMT_FIELD (a wider field is cut there); the text produced at most KGENOME_EMU_LIN_FMT_MAX (what follows is
 * not produced, and the answer counts what was); a %s read at most as far as lin_strlen reads. %Lf (long double) is read
 * as the x87 value's 64-bit mantissa and exponent and printed as a double.
 */
#include <stdio.h>
#include <string.h>

#include "emu_lin_private.h"

#define KGENOME_EMU_LIN_FMT_FIELD 4096u
#define KGENOME_EMU_LIN_FMT_MAX   (1u << 20)
#define FMT_STR_MAX               (1u << 20)

struct fmt_args {
	struct kgenome_emu *e;
	int va;                 /* 1: a va_list */
	unsigned gp, fp;        /* x86-64: the next integer register (call's own: index; va_list: byte offset), the next xmm */
	uint64_t ov;            /* the next stack word */
	uint64_t save;          /* x86-64 va_list: reg_save_area */
};

struct fmt_out {
	struct kgenome_emu *e;
	uint64_t at, cap;       /* the buffer (0: count only) and what it may take, the NUL included */
	uint64_t n;             /* bytes produced */
	uint8_t buf[256];
	unsigned held;          /* bytes in buf not yet written */
	uint64_t held_at;       /* where buf starts in the guest */
};

static void out_flush(struct fmt_out *o)
{
	if (o->held)
		(void)kgenome_emu_mem_wr(o->e, o->held_at, o->buf, o->held);
	o->held = 0;
}

static void out_byte(struct fmt_out *o, uint8_t c)
{
	if (o->n >= KGENOME_EMU_LIN_FMT_MAX)
		return;
	if (o->at && o->n + 1u < o->cap) {
		if (!o->held)
			o->held_at = o->at + o->n;
		o->buf[o->held++] = c;
		if (o->held == sizeof o->buf)
			out_flush(o);
	}
	o->n++;
}

static void out_bytes(struct fmt_out *o, const char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		out_byte(o, (uint8_t)s[i]);
}

static uint64_t arg_word(struct fmt_args *a, unsigned size)
{
	struct kgenome_emu *e = a->e;
	uint64_t v = 0;

	if (e->bits != 64) {            /* i386: stack words, a 64-bit value in two */
		(void)kgenome_emu_mem_rd(e, a->ov & 0xffffffffu, &v, size > 4u ? 8u : 4u);
		a->ov += size > 4u ? 8u : 4u;
		return v;
	}
	if (a->va) {
		if (a->gp < 48u) {
			(void)kgenome_emu_mem_rd(e, a->save + a->gp, &v, 8u);
			a->gp += 8u;
			return v;
		}
	} else if (a->gp < 6u) {
		return kgenome_emu_lin_arg(e, a->gp++);
	}
	(void)kgenome_emu_mem_rd(e, a->ov, &v, 8u);
	a->ov += 8u;
	return v;
}

static double arg_double(struct fmt_args *a, int ld)
{
	struct kgenome_emu *e = a->e;
	double d = 0;

	if (ld) {                       /* long double: 16 bytes on the stack or in the overflow area, never in a register */
		uint64_t m = 0;
		uint16_t x = 0;
		const unsigned step = e->bits == 64 ? 16u : 12u;

		if (e->bits == 64)
			a->ov = (a->ov + 15u) & ~(uint64_t)15u;     /* the ABI aligns a long double's slot to 16 */
		(void)kgenome_emu_mem_rd(e, a->ov, &m, 8u);
		(void)kgenome_emu_mem_rd(e, a->ov + 8u, &x, 2u);
		a->ov += step;
		if (!m)
			return (x & 0x8000u) ? -0.0 : 0.0;
		{
			const int ex = (int)(x & 0x7fffu) - 16383 - 63;
			double r = (double)m;
			int k;

			for (k = 0; k < ex && k < 2048; k++)
				r *= 2.0;
			for (k = 0; k > ex && k > -2048; k--)
				r /= 2.0;
			return (x & 0x8000u) ? -r : r;
		}
	}
	if (e->bits == 64) {
		if (a->va) {
			if (a->fp < 176u) {
				(void)kgenome_emu_mem_rd(e, a->save + a->fp, &d, 8u);
				a->fp += 16u;
				return d;
			}
		} else if (a->fp < 8u) {
			memcpy(&d, e->x86.xmm[a->fp++], 8u);
			return d;
		}
	}
	(void)kgenome_emu_mem_rd(e, e->bits == 64 ? a->ov : a->ov & 0xffffffffu, &d, 8u);
	a->ov += 8u;
	return d;
}

static void args_init(struct fmt_args *a, struct kgenome_emu *e, const struct kgenome_emu_lin_fmt_req *q)
{
	memset(a, 0, sizeof *a);
	a->e = e;
	if (q->va_arg) {
		const uint64_t va = kgenome_emu_lin_arg(e, q->fmt_arg + 1u);

		a->va = 1;
		if (e->bits == 64) {
			uint32_t off[2] = { 0, 0 };

			(void)kgenome_emu_mem_rd(e, va, off, 8u);
			(void)kgenome_emu_mem_rd(e, va + 8u, &a->ov, 8u);
			(void)kgenome_emu_mem_rd(e, va + 16u, &a->save, 8u);
			a->gp = off[0];
			a->fp = off[1];
		} else {
			a->ov = va;
		}
		return;
	}
	if (e->bits == 64) {
		a->gp = q->fmt_arg + 1u;
		a->ov = e->gpr[KGENOME_EMU_RSP] + 8u + 8u * (a->gp > 6u ? a->gp - 6u : 0u);
	} else {
		a->ov = e->gpr[KGENOME_EMU_RSP] + 4u + 4u * (q->fmt_arg + 1u);
	}
}

/* An integer's size in bytes from its length modifier ('H' hh, 'h', 'l', 'L' ll/q/L, 'j', 'z', 't', 0 none). */
static unsigned int_size(const struct kgenome_emu *e, char len)
{
	switch (len) {
	case 'H': return 1;
	case 'h': return 2;
	case 'L': case 'j': return 8;
	case 'l': case 'z': case 't': return e->bits == 64 ? 8u : 4u;
	default:  return 4;
	}
}

static void put_padded(struct fmt_out *o, const char *s, size_t n, unsigned width, int left)
{
	size_t k;

	for (k = n; !left && k < width; k++)
		out_byte(o, ' ');
	out_bytes(o, s, n);
	for (k = n; left && k < width; k++)
		out_byte(o, ' ');
}

/* %s: the string at `p` up to `prec` bytes (or its NUL), "(null)" for a null pointer, as glibc */
static void put_str(struct fmt_out *o, uint64_t p, int prec, unsigned width, int left)
{
	struct kgenome_emu *e = o->e;
	uint64_t n = 0, k;
	uint8_t c = 1;

	if (!p) {
		put_padded(o, "(null)", prec >= 0 && prec < 6 ? 0u : 6u, width, left);
		return;
	}
	while (n < FMT_STR_MAX && (prec < 0 || n < (uint64_t)prec) && kgenome_emu_mem_rd(e, p + n, &c, 1u) && c)
		n++;
	for (k = n; !left && k < width; k++)
		out_byte(o, ' ');
	for (k = 0; k < n; k++) {
		(void)kgenome_emu_mem_rd(e, p + k, &c, 1u);
		out_byte(o, c);
	}
	for (k = n; left && k < width; k++)
		out_byte(o, ' ');
}

uint64_t kgenome_emu_lin_format(struct kgenome_emu *e, const struct kgenome_emu_lin_fmt_req *q)
{
	const uint64_t fmt = kgenome_emu_lin_arg(e, q->fmt_arg);
	struct fmt_out o;
	struct fmt_args a;
	uint64_t i = 0;
	uint8_t c = 0;

	memset(&o, 0, sizeof o);
	o.e = e;
	o.at = q->out;
	o.cap = q->cap;
	args_init(&a, e, q);
	while (i < FMT_STR_MAX && kgenome_emu_mem_rd(e, fmt + i, &c, 1u) && c && o.n < KGENOME_EMU_LIN_FMT_MAX) {
		const uint64_t start = i;
		char flags[8], spec[48], tmp[KGENOME_EMU_LIN_FMT_FIELD + 64];
		unsigned nf = 0, width = 0, k;
		int prec = -1, left = 0;
		char len = 0;

		i++;
		if (c != '%') {
			out_byte(&o, c);
			continue;
		}
		/* flags */
		while (kgenome_emu_mem_rd(e, fmt + i, &c, 1u) && strchr("-+ #0", c) && c) {
			if (nf < sizeof flags - 1u && !memchr(flags, c, nf))
				flags[nf++] = (char)c;
			left |= c == '-';
			i++;
		}
		flags[nf] = 0;
		/* width */
		if (c == '*') {
			const int32_t w = (int32_t)arg_word(&a, 4u);

			if (w < 0) {
				left = 1;
				if (!strchr(flags, '-') && nf < sizeof flags - 1u)
					flags[nf++] = '-', flags[nf] = 0;
			}
			width = w < 0 ? (unsigned)-(int64_t)w : (unsigned)w;
			i++;
			(void)kgenome_emu_mem_rd(e, fmt + i, &c, 1u);
		} else {
			while (c >= '0' && c <= '9') {
				width = width < KGENOME_EMU_LIN_FMT_FIELD ? width * 10u + (unsigned)(c - '0') : width;
				i++;
				if (!kgenome_emu_mem_rd(e, fmt + i, &c, 1u))
					c = 0;
			}
		}
		/* precision */
		if (c == '.') {
			i++;
			prec = 0;
			(void)kgenome_emu_mem_rd(e, fmt + i, &c, 1u);
			if (c == '*') {
				const int32_t p = (int32_t)arg_word(&a, 4u);

				prec = p < 0 ? -1 : p;
				i++;
				(void)kgenome_emu_mem_rd(e, fmt + i, &c, 1u);
			} else {
				while (c >= '0' && c <= '9') {
					prec = prec < (int)KGENOME_EMU_LIN_FMT_FIELD ? prec * 10 + (c - '0') : prec;
					i++;
					if (!kgenome_emu_mem_rd(e, fmt + i, &c, 1u))
						c = 0;
				}
			}
		}
		if (width > KGENOME_EMU_LIN_FMT_FIELD)
			width = KGENOME_EMU_LIN_FMT_FIELD;
		if (prec > (int)KGENOME_EMU_LIN_FMT_FIELD)
			prec = (int)KGENOME_EMU_LIN_FMT_FIELD;
		/* length */
		while (strchr("hlLqjzt", c) && c) {
			uint8_t d = 0;

			(void)kgenome_emu_mem_rd(e, fmt + i + 1u, &d, 1u);
			if ((c == 'h' && d == 'h') || (c == 'l' && d == 'l')) {
				len = c == 'h' ? 'H' : 'L';
				i++;
			} else {
				len = c == 'q' ? 'L' : (char)c;
			}
			i++;
			if (!kgenome_emu_mem_rd(e, fmt + i, &c, 1u))
				c = 0;
		}
		if (!c)
			break;
		i++;
		switch (c) {
		case '%':
			out_byte(&o, '%');
			break;
		case 'd': case 'i': case 'u': case 'o': case 'x': case 'X': {
			const unsigned sz = int_size(e, len);
			uint64_t v = arg_word(&a, sz);
			int n;

			if (sz < 8u)
				v &= (1ull << (8u * sz)) - 1u;
			if ((c == 'd' || c == 'i') && sz < 8u && (v >> (8u * sz - 1u)))
				v |= ~0ull << (8u * sz);       /* sign-extend */
			if (prec >= 0)
				snprintf(spec, sizeof spec, "%%%s%u.%dll%c", flags, width, prec, c);
			else
				snprintf(spec, sizeof spec, "%%%s%ull%c", flags, width, c);
			n = c == 'd' || c == 'i' ? snprintf(tmp, sizeof tmp, spec, (long long)v) : snprintf(tmp, sizeof tmp, spec, (unsigned long long)v);
			out_bytes(&o, tmp, n > 0 ? (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1u : 0u);
			break;
		}
		case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
			const double d = arg_double(&a, len == 'L');
			int n;

			if (prec >= 0)
				snprintf(spec, sizeof spec, "%%%s%u.%d%c", flags, width, prec, c);
			else
				snprintf(spec, sizeof spec, "%%%s%u%c", flags, width, c);
			n = snprintf(tmp, sizeof tmp, spec, d);
			out_bytes(&o, tmp, n > 0 ? (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1u : 0u);
			break;
		}
		case 'c': {
			const char ch = (char)arg_word(&a, 4u);

			put_padded(&o, &ch, 1u, width, left);
			break;
		}
		case 's':
			put_str(&o, arg_word(&a, e->bits == 64 ? 8u : 4u), prec, width, left);
			break;
		case 'p': {
			const uint64_t v = arg_word(&a, e->bits == 64 ? 8u : 4u);
			int n = v ? snprintf(tmp, sizeof tmp, "0x%llx", (unsigned long long)v) : snprintf(tmp, sizeof tmp, "(nil)");

			put_padded(&o, tmp, n > 0 ? (size_t)n : 0u, width, left);
			break;
		}
		case 'n': {
			const uint64_t p = arg_word(&a, e->bits == 64 ? 8u : 4u);
			const uint64_t v = o.n;
			const unsigned sz = int_size(e, len);

			out_flush(&o);
			if (p)
				(void)kgenome_emu_mem_wr(e, p, &v, sz);
			break;
		}
		default:                        /* not a conversion: the text as it stands */
			for (k = 0; start + k < i; k++) {
				uint8_t b = 0;

				(void)kgenome_emu_mem_rd(e, fmt + start + k, &b, 1u);
				out_byte(&o, b);
			}
			break;
		}
	}
	out_flush(&o);
	if (o.at && o.cap) {
		const uint8_t nul = 0;

		(void)kgenome_emu_mem_wr(e, o.at + (o.n < o.cap ? o.n : o.cap - 1u), &nul, 1u);
	}
	return o.n;
}
