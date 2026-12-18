/*
 * emu_lin_libc_fmt.c - the printf family's expansion and the output calls (puts, fputs, fwrite, fputc, putchar, perror), for
 * the models of a dynamic ELF's imports (emu_lin_libc_model.c).
 *
 * WHY. sprintf's output is a string the program goes on to use (a path, a command line, a request), so a model that wrote
 * nothing, or the format unexpanded, would hand it a wrong string; the printf family answered the format's length and was
 * PARTIAL. Measured (owner, 2026-12-16, tools/emu_unsupported.py over 141 samples): sprintf in 6 samples, snprintf in 3.
 *
 * HOW. The format is read from guest memory and expanded as glibc does: the text, and each conversion (flags - + space #
 * 0, width and precision as digits, `*` or `*m$`, the length modifiers hh h l ll q j z t L) of d i u o x X c s p n % f F e E g
 * G a A, and (2026-12-16, owner "format text ... lấy được chính xác") the wide %lc %ls %C %S (wchar_t is 32 bits on Linux;
 * written as UTF-8, as a UTF-8 locale prints it), glibc's %m (errno's text: the one strerror answers here,
 * KGENOME_EMU_LIN_STRERROR) and POSITIONAL arguments, "%2$s %1$d": the format is read once first for each position's type
 * (its class: an integer of its size, a double, a long double), because where argument n is depends on the classes of 1..n-1
 * (x86-64 passes integers and doubles in different registers). A numeric conversion is made by the host's snprintf from a
 * specification rebuilt here from the parsed parts only (no byte of the guest's format reaches the host's), with the value
 * already read and cut to its size; %s, %c and %n are done here because they read or write guest memory. An unknown conversion
 * is copied as it stands, as glibc prints it.
 *
 * WHAT WAS MADE IS KEPT (q->keep, a KGENOME_EMU_OBS_D_* kind): every byte produced also goes to the observer's record of the call
 * (kgenome_emu_obs_said), the whole text even where snprintf's size cut what it stored: the expansion is made here once.
 *
 * WHERE THE ARGUMENTS ARE. The call's own (printf, sprintf): x86-64 integers in rdi rsi rdx rcx r8 r9 from the first
 * variadic one, floating values in xmm0-7, then both on the stack above the return address in order; i386 everything on the
 * stack. A va_list (vprintf, vsnprintf): x86-64 the four-field struct (gp_offset, fp_offset, overflow_arg_area,
 * reg_save_area), read and not written back (the caller ends it with va_end); i386 a pointer to the stack words.
 *
 * BOUNDS, each a cost bound on a hostile format, not on evidence a well-formed one carries: width and precision at most
 * KGENOME_EMU_LIN_FMT_FIELD (a wider field is cut there); the text produced at most KGENOME_EMU_LIN_FMT_MAX (what follows is
 * not produced, and the answer counts what was); a %s read at most as far as lin_strlen reads; positions at most
 * FMT_POS_MAX (a higher one is printed as written). %Lf (long double) is read as the x87 value's 64-bit mantissa and exponent
 * and printed as a double.
 *
 * THE WINDOWS CALLS (q->win: wsprintf, wvsprintf, user32) run through the same expansion, which differs in three facts and
 * nothing else: the arguments (x86-64: rcx rdx r8 r9 then the stack above the 32-byte home area, a floating value in the
 * integer slot; a va_list is a pointer to the slots on both widths), wchar_t is two bytes (UTF-16), and long double is a
 * double. q->wide (wsprintfW) reads the format and writes the text in UTF-16 units, and there %s and %c are the wide forms
 * (%hs %hc narrow, %S %C the other width), as Windows defines them.
 */
#include <stdio.h>
#include <string.h>

#include "emu_lin_private.h"
#include "emu_win_private.h"    /* kgenome_emu_win_arg: where a Windows call's arguments are */

#define KGENOME_EMU_LIN_FMT_FIELD 4096u
#define KGENOME_EMU_LIN_FMT_MAX   (1u << 20)
#define FMT_STR_MAX               (1u << 20)
#define FMT_POS_MAX               64u

struct fmt_args {
	struct kgenome_emu *e;
	int va;                 /* 1: a va_list */
	unsigned gp, fp;        /* x86-64: the next integer register (call's own: index; va_list: byte offset), the next xmm */
	uint64_t ov;            /* the next stack word */
	uint64_t save;          /* x86-64 va_list: reg_save_area */
	int win;                /* the Windows convention (kgenome_emu_lin_fmt_req.win) */
};

struct fmt_out {
	struct kgenome_emu *e;
	uint64_t at, cap;       /* the buffer (0: count only) and what it may take, the NUL included */
	uint64_t n;             /* bytes produced */
	uint8_t buf[256];
	unsigned held;          /* bytes in buf not yet written */
	uint64_t held_at;       /* where buf starts in the guest */
	uint32_t keep;          /* KGENOME_EMU_OBS_D_*: the bytes also go to the observer's record (0: not kept) */
	uint8_t kb[256];
	unsigned kn;
	unsigned u;             /* the unit written: 1 byte, 2 for UTF-16 (q->wide); n and cap count units */
	int win;                /* wchar_t is UTF-16 and a wide character in narrow text is one byte (q->win) */
};

static void out_flush(struct fmt_out *o)
{
	if (o->held)
		(void)kgenome_emu_mem_wr(o->e, o->held_at, o->buf, o->held);
	o->held = 0;
	if (o->kn)
		kgenome_emu_obs_said(o->e, o->keep, o->kb, o->kn);
	o->kn = 0;
}

/* One unit of the text: a byte, or a UTF-16 unit when o->u is 2. */
static void out_byte(struct fmt_out *o, uint32_t c)
{
	if (o->n >= KGENOME_EMU_LIN_FMT_MAX)
		return;
	if (o->keep) {
		o->kb[o->kn++] = (uint8_t)c;
		if (o->kn == sizeof o->kb) {
			kgenome_emu_obs_said(o->e, o->keep, o->kb, o->kn);
			o->kn = 0;
		}
	}
	if (o->at && o->n + 1u < o->cap) {
		if (!o->held)
			o->held_at = o->at + o->n * o->u;
		o->buf[o->held++] = (uint8_t)c;
		if (o->u == 2u)
			o->buf[o->held++] = (uint8_t)(c >> 8);
		if (o->held + 2u > sizeof o->buf)
			out_flush(o);
	}
	o->n++;
}

static void out_bytes(struct fmt_out *o, const char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		out_byte(o, (uint8_t)s[i]);   /* a narrow character is the same UTF-16 unit (ASCII, the digits and signs here) */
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
	if (a->win) {                   /* Windows x64: one 8-byte slot per argument, the first four in registers */
		if (!a->va)
			return kgenome_emu_win_arg(e, a->gp++);
	} else if (a->va) {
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

	if (a->win) {                   /* long double is a double; on x86-64 a variadic double is in its integer slot */
		ld = 0;
		if (e->bits == 64) {
			const uint64_t bits = arg_word(a, 8u);

			memcpy(&d, &bits, 8u);
			return d;
		}
	}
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
	a->win = q->win;
	if (q->va_arg) {
		const uint64_t va = q->win ? kgenome_emu_win_arg(e, q->fmt_arg + 1u) : kgenome_emu_lin_arg(e, q->fmt_arg + 1u);

		a->va = 1;
		if (e->bits == 64 && !q->win) {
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
		if (!q->win)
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

/* One wide character as UTF-8 (a value past U+10FFFF or a surrogate is written as U+FFFD, as a UTF-8 locale cannot say it). */
static unsigned utf8_of(uint32_t c, char out[4])
{
	if (c >= 0xd800u && c <= 0xdfffu)
		c = 0xfffdu;
	if (c < 0x80u) {
		out[0] = (char)c;
		return 1;
	}
	if (c < 0x800u) {
		out[0] = (char)(0xc0u | c >> 6);
		out[1] = (char)(0x80u | (c & 0x3fu));
		return 2;
	}
	if (c < 0x10000u) {
		out[0] = (char)(0xe0u | c >> 12);
		out[1] = (char)(0x80u | (c >> 6 & 0x3fu));
		out[2] = (char)(0x80u | (c & 0x3fu));
		return 3;
	}
	if (c > 0x10ffffu)
		return utf8_of(0xfffdu, out);
	out[0] = (char)(0xf0u | c >> 18);
	out[1] = (char)(0x80u | (c >> 12 & 0x3fu));
	out[2] = (char)(0x80u | (c >> 6 & 0x3fu));
	out[3] = (char)(0x80u | (c & 0x3fu));
	return 4;
}

/* One wide character in the text: a UTF-16 unit as it is (o->u 2); in narrow text, a Windows call's byte (a character
 * past 0xff is '?', as the ANSI conversion writes it) or glibc's UTF-8. Answers the units written (with `put` 0: counts). */
static unsigned out_wchar(struct fmt_out *o, uint32_t c, int put)
{
	char u[4];
	unsigned m, k;

	if (o->u == 2u || o->win) {
		if (put)
			out_byte(o, o->u == 2u || c < 0x100u ? c : (uint32_t)'?');
		return 1;
	}
	m = utf8_of(c, u);
	for (k = 0; put && k < m; k++)
		out_byte(o, (uint8_t)u[k]);
	return m;
}

/* %ls: the wchar_t string at `p` (4 bytes a character, 2 for a Windows call) at most `prec` units of the text (a character
 * that would pass the precision is not written, as glibc), "(null)" for a null pointer. */
static void put_wstr(struct fmt_out *o, uint64_t p, int prec, unsigned width, int left)
{
	struct kgenome_emu *e = o->e;
	const unsigned w = o->win ? 2u : 4u;
	uint64_t n = 0, units = 0, k;
	uint32_t c = 1;

	if (!p) {
		put_padded(o, "(null)", prec >= 0 && prec < 6 ? 0u : 6u, width, left);
		return;
	}
	while (n < FMT_STR_MAX && (c = 0, kgenome_emu_mem_rd(e, p + w * n, &c, w)) && c) {
		const unsigned m = out_wchar(o, c, 0);

		if (prec >= 0 && units + m > (uint64_t)prec)
			break;
		units += m;
		n++;
	}
	for (k = units; !left && k < width; k++)
		out_byte(o, ' ');
	for (k = 0; k < n; k++) {
		c = 0;
		(void)kgenome_emu_mem_rd(e, p + w * k, &c, w);
		(void)out_wchar(o, c, 1);
	}
	for (k = units; left && k < width; k++)
		out_byte(o, ' ');
}

/* WHAT AN ARGUMENT TAKES TO STEP OVER, for positions: an integer of 4 or 8 bytes (on x86-64 both are one slot; on i386 a long
 * long is two words), a double, a long double. FC_NONE: a position no conversion names, stepped as an integer word. */
enum { FC_NONE, FC_I4, FC_I8, FC_DBL, FC_LDBL };

/* One conversion specification, parsed from the format (nothing read from the arguments yet). */
struct fmt_spec {
	unsigned pos;           /* n of "%n$", 0 sequential */
	char flags[8];
	unsigned nf;
	unsigned width;
	int wstar;              /* 1: the width is an argument; wpos its position (0: the next) */
	unsigned wpos;
	int prec;               /* -1 none */
	int pstar;
	unsigned ppos;
	char len;
	uint8_t conv;           /* 0: the format ended inside the specification */
	uint64_t end;           /* the format index after it */
};

/* The format: where it is and the width of its units (1, or 2 for a UTF-16 format). */
struct fmt_src { struct kgenome_emu *e; uint64_t at; unsigned u; };

/* Unit `i` of the format as it stands (0 when unreadable, which ends the format). */
static uint32_t fmt_raw(const struct fmt_src *f, uint64_t i)
{
	uint32_t c = 0;

	return kgenome_emu_mem_rd(f->e, f->at + i * f->u, &c, f->u) ? c : 0u;
}

/* Unit `i` as the parser reads it: a unit past ASCII is 0x80, which is no flag, digit, length or conversion. 0: the end. */
static int fmt_ch(const struct fmt_src *f, uint64_t i, uint8_t *c)
{
	const uint32_t v = fmt_raw(f, i);

	*c = v > 0x7fu ? 0x80u : (uint8_t)v;
	return v != 0;
}

/* "n$" at unit *i: its n (1 .. FMT_POS_MAX) and *i past it; 0 and *i unmoved when it is not one (or out of range: then the
 * specification is printed as it stands, by the caller's default). */
static unsigned spec_pos(const struct fmt_src *f, uint64_t *i)
{
	uint64_t k = *i;
	unsigned v = 0;
	uint8_t c = 0;

	while (fmt_ch(f, k, &c) && c >= '0' && c <= '9' && k - *i < 4u) {
		v = v * 10u + (unsigned)(c - '0');
		k++;
	}
	if (k == *i || c != '$' || !v || v > FMT_POS_MAX)
		return 0;
	*i = k + 1u;
	return v;
}

static void spec_parse(const struct fmt_src *f, uint64_t i, struct fmt_spec *sp)
{
	uint8_t c = 0;

	memset(sp, 0, sizeof *sp);
	sp->prec = -1;
	sp->pos = spec_pos(f, &i);
	(void)fmt_ch(f, i, &c);
	while (c && strchr("-+ #0", c)) {
		if (sp->nf < sizeof sp->flags - 1u && !memchr(sp->flags, c, sp->nf))
			sp->flags[sp->nf++] = (char)c;
		i++;
		if (!fmt_ch(f, i, &c))
			c = 0;
	}
	if (c == '*') {
		i++;
		sp->wstar = 1;
		sp->wpos = spec_pos(f, &i);
		if (!fmt_ch(f, i, &c))
			c = 0;
	} else {
		while (c >= '0' && c <= '9') {
			sp->width = sp->width < KGENOME_EMU_LIN_FMT_FIELD ? sp->width * 10u + (unsigned)(c - '0') : sp->width;
			i++;
			if (!fmt_ch(f, i, &c))
				c = 0;
		}
	}
	if (c == '.') {
		i++;
		sp->prec = 0;
		if (!fmt_ch(f, i, &c))
			c = 0;
		if (c == '*') {
			i++;
			sp->pstar = 1;
			sp->ppos = spec_pos(f, &i);
			if (!fmt_ch(f, i, &c))
				c = 0;
		} else {
			while (c >= '0' && c <= '9') {
				sp->prec = sp->prec < (int)KGENOME_EMU_LIN_FMT_FIELD ? sp->prec * 10 + (c - '0') : sp->prec;
				i++;
				if (!fmt_ch(f, i, &c))
					c = 0;
			}
		}
	}
	while (c && strchr("hlLqjzt", c)) {
		uint8_t d = 0;

		(void)fmt_ch(f, i + 1u, &d);
		if ((c == 'h' && d == 'h') || (c == 'l' && d == 'l')) {
			sp->len = c == 'h' ? 'H' : 'L';
			i++;
		} else {
			sp->len = c == 'q' ? 'L' : (char)c;
		}
		i++;
		if (!fmt_ch(f, i, &c))
			c = 0;
	}
	sp->conv = c;
	sp->end = c ? i + 1u : i;
}

/* The class of the value a conversion reads. */
static uint8_t spec_class(const struct kgenome_emu *e, const struct fmt_spec *sp)
{
	switch (sp->conv) {
	case 'd': case 'i': case 'u': case 'o': case 'x': case 'X':
		return int_size(e, sp->len) > 4u ? FC_I8 : FC_I4;
	case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A':
		return sp->len == 'L' ? FC_LDBL : FC_DBL;
	case 'c': case 'C':
		return FC_I4;
	case 's': case 'S': case 'p': case 'n':
		return e->bits == 64 ? FC_I8 : FC_I4;
	default:
		return FC_NONE;
	}
}

struct fmt_ctx {
	struct fmt_args a;                      /* the next sequential argument */
	struct fmt_args a0;                     /* the first, for positions */
	uint8_t cls[FMT_POS_MAX + 1u];          /* each position's class (FC_*), read from the whole format first */
};

static void cls_set(struct fmt_ctx *x, unsigned pos, uint8_t c)
{
	if (pos && pos <= FMT_POS_MAX && c != FC_NONE)
		x->cls[pos] = c;
}

/* THE POSITIONS' CLASSES, read from the whole format before anything is printed (glibc does the same). */
static void fmt_prescan(struct kgenome_emu *e, const struct fmt_src *f, struct fmt_ctx *x)
{
	uint64_t i = 0;
	uint8_t c = 0;

	while (i < FMT_STR_MAX && fmt_ch(f, i, &c)) {
		struct fmt_spec sp;

		i++;
		if (c != '%')
			continue;
		spec_parse(f, i, &sp);
		if (!sp.conv)
			return;
		cls_set(x, sp.pos, spec_class(e, &sp));
		cls_set(x, sp.wpos, FC_I4);
		cls_set(x, sp.ppos, FC_I4);
		i = sp.end;
	}
}

static void arg_step(struct fmt_args *t, uint8_t c)
{
	if (c == FC_DBL || c == FC_LDBL)
		(void)arg_double(t, c == FC_LDBL);
	else
		(void)arg_word(t, c == FC_I8 ? 8u : 4u);
}

/* Argument `pos` (0: the next sequential) as an integer of `size` bytes, or as a double. */
static uint64_t fetch_int(struct fmt_ctx *x, unsigned pos, unsigned size)
{
	struct fmt_args t;
	unsigned j;

	if (!pos)
		return arg_word(&x->a, size);
	t = x->a0;
	for (j = 1; j < pos; j++)
		arg_step(&t, x->cls[j]);
	return arg_word(&t, size);
}

static double fetch_double(struct fmt_ctx *x, unsigned pos, int ld)
{
	struct fmt_args t;
	unsigned j;

	if (!pos)
		return arg_double(&x->a, ld);
	t = x->a0;
	for (j = 1; j < pos; j++)
		arg_step(&t, x->cls[j]);
	return arg_double(&t, ld);
}

/* Whether %c / %s (and %C / %S) name the wide form: l always, h never; otherwise the capital is the other width than the
 * text's own (glibc: %C %S wide; a UTF-16 Windows text: %c %s wide, %C %S narrow). */
static int fmt_is_wide(const struct fmt_out *o, const struct fmt_spec *sp)
{
	if (sp->len == 'l')
		return 1;
	if (sp->len == 'h')
		return 0;
	return (sp->conv == 'C' || sp->conv == 'S') != (o->u == 2u);
}

/* One conversion, its arguments read and its text produced. */
static void fmt_conv(struct fmt_out *o, struct fmt_ctx *x, struct fmt_spec *sp)
{
	struct kgenome_emu *e = o->e;
	char spec[48], tmp[KGENOME_EMU_LIN_FMT_FIELD + 64];
	const char c = (char)sp->conv;
	unsigned width = sp->width;
	int prec = sp->prec, left = strchr(sp->flags, '-') != NULL, n;

	if (sp->wstar) {
		const int32_t w = (int32_t)fetch_int(x, sp->wpos, 4u);

		if (w < 0) {
			left = 1;
			if (!strchr(sp->flags, '-') && sp->nf < sizeof sp->flags - 1u)
				sp->flags[sp->nf++] = '-', sp->flags[sp->nf] = 0;
		}
		width = w < 0 ? (unsigned)-(int64_t)w : (unsigned)w;
	}
	if (sp->pstar) {
		const int32_t p = (int32_t)fetch_int(x, sp->ppos, 4u);

		prec = p < 0 ? -1 : p;
	}
	if (width > KGENOME_EMU_LIN_FMT_FIELD)
		width = KGENOME_EMU_LIN_FMT_FIELD;
	if (prec > (int)KGENOME_EMU_LIN_FMT_FIELD)
		prec = (int)KGENOME_EMU_LIN_FMT_FIELD;
	switch (c) {
	case 'd': case 'i': case 'u': case 'o': case 'x': case 'X': {
		const unsigned sz = int_size(e, sp->len);
		uint64_t v = fetch_int(x, sp->pos, sz);

		if (sz < 8u)
			v &= (1ull << (8u * sz)) - 1u;
		if ((c == 'd' || c == 'i') && sz < 8u && (v >> (8u * sz - 1u)))
			v |= ~0ull << (8u * sz);       /* sign-extend */
		if (prec >= 0)
			snprintf(spec, sizeof spec, "%%%s%u.%dll%c", sp->flags, width, prec, c);
		else
			snprintf(spec, sizeof spec, "%%%s%ull%c", sp->flags, width, c);
		n = c == 'd' || c == 'i' ? snprintf(tmp, sizeof tmp, spec, (long long)v) : snprintf(tmp, sizeof tmp, spec, (unsigned long long)v);
		out_bytes(o, tmp, n > 0 ? (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1u : 0u);
		break;
	}
	case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
		const double d = fetch_double(x, sp->pos, sp->len == 'L');

		if (prec >= 0)
			snprintf(spec, sizeof spec, "%%%s%u.%d%c", sp->flags, width, prec, c);
		else
			snprintf(spec, sizeof spec, "%%%s%u%c", sp->flags, width, c);
		n = snprintf(tmp, sizeof tmp, spec, d);
		out_bytes(o, tmp, n > 0 ? (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1u : 0u);
		break;
	}
	case 'c':
	case 'C': {
		const uint32_t ch = (uint32_t)fetch_int(x, sp->pos, 4u);
		unsigned k, m;

		if (fmt_is_wide(o, sp)) {
			m = out_wchar(o, o->win ? ch & 0xffffu : ch, 0);
			for (k = m; !left && k < width; k++)
				out_byte(o, ' ');
			(void)out_wchar(o, o->win ? ch & 0xffffu : ch, 1);
			for (k = m; left && k < width; k++)
				out_byte(o, ' ');
		} else {
			const char b = (char)ch;

			put_padded(o, &b, 1u, width, left);
		}
		break;
	}
	case 's':
	case 'S': {
		const uint64_t p = fetch_int(x, sp->pos, e->bits == 64 ? 8u : 4u);

		if (fmt_is_wide(o, sp))
			put_wstr(o, p, prec, width, left);
		else
			put_str(o, p, prec, width, left);
		break;
	}
	case 'p': {
		const uint64_t v = fetch_int(x, sp->pos, e->bits == 64 ? 8u : 4u);

		n = v ? snprintf(tmp, sizeof tmp, "0x%llx", (unsigned long long)v) : snprintf(tmp, sizeof tmp, "(nil)");
		put_padded(o, tmp, n > 0 ? (size_t)n : 0u, width, left);
		break;
	}
	case 'm':                               /* glibc: errno's text, no argument */
		put_padded(o, KGENOME_EMU_LIN_STRERROR, sizeof KGENOME_EMU_LIN_STRERROR - 1u, width, left);
		break;
	case 'n': {
		const uint64_t p = fetch_int(x, sp->pos, e->bits == 64 ? 8u : 4u);
		const uint64_t v = o->n;

		out_flush(o);
		if (p)
			(void)kgenome_emu_mem_wr(e, p, &v, int_size(e, sp->len));
		break;
	}
	default:
		break;
	}
}

uint64_t kgenome_emu_lin_format(struct kgenome_emu *e, const struct kgenome_emu_lin_fmt_req *q)
{
	const struct fmt_src f = { e, q->win ? kgenome_emu_win_arg(e, q->fmt_arg) : kgenome_emu_lin_arg(e, q->fmt_arg),
				   q->wide ? 2u : 1u };
	struct fmt_out o;
	struct fmt_ctx x;
	uint64_t i = 0, k;
	uint32_t c;

	memset(&o, 0, sizeof o);
	o.e = e;
	o.at = q->out;
	o.cap = q->cap;
	o.keep = q->keep;
	o.u = f.u;
	o.win = q->win;
	memset(&x, 0, sizeof x);
	args_init(&x.a, e, q);
	x.a0 = x.a;
	fmt_prescan(e, &f, &x);
	while (i < FMT_STR_MAX && (c = fmt_raw(&f, i)) != 0 && o.n < KGENOME_EMU_LIN_FMT_MAX) {
		const uint64_t start = i;
		struct fmt_spec sp;

		i++;
		if (c != '%') {
			out_byte(&o, c);
			continue;
		}
		spec_parse(&f, i, &sp);
		if (!sp.conv)
			break;
		i = sp.end;
		if (sp.conv == '%') {
			out_byte(&o, '%');
			continue;
		}
		if (strchr("diuoxXfFeEgGaAcCsSpmn", sp.conv)) {
			fmt_conv(&o, &x, &sp);
			continue;
		}
		for (k = 0; start + k < i; k++)         /* not a conversion: the text as it stands */
			out_byte(&o, fmt_raw(&f, start + k));
	}
	out_flush(&o);
	if (o.at && o.cap) {
		const uint16_t nul = 0;

		(void)kgenome_emu_mem_wr(e, o.at + (o.n < o.cap ? o.n : o.cap - 1u) * o.u, &nul, o.u);
	}
	return o.n;
}

/* ---- the output calls (emu_lin_private.h: kgenome_emu_lin_out) ---- */

/* `n` bytes of guest memory at `p`, handed to the observer as printed (in steps; an unmapped byte ends it). */
static void out_said(struct kgenome_emu *e, uint64_t p, uint64_t n)
{
	uint8_t b[256];
	uint64_t at;

	for (at = 0; at < n && at < KGENOME_EMU_OBS_DATA_MAX; at += sizeof b) {
		const unsigned k = n - at < sizeof b ? (unsigned)(n - at) : (unsigned)sizeof b;

		if (!kgenome_emu_mem_rd(e, p + at, b, k))
			return;
		kgenome_emu_obs_said(e, KGENOME_EMU_OBS_D_PRINTED, b, k);
	}
}

static uint64_t out_strlen(struct kgenome_emu *e, uint64_t s)
{
	uint64_t n = 0;
	uint8_t c = 1;

	while (n < FMT_STR_MAX && kgenome_emu_mem_rd(e, s + n, &c, 1u) && c)
		n++;
	return n;
}

/*
 * WHAT AN OUTPUT CALL PRINTS (owner, 2026-12-16: "put đang implement cực sơ sài"; it answered a length and the text was lost):
 * nothing is written anywhere, and the bytes go to the observer's record of the call whole, up to KGENOME_EMU_OBS_DATA_MAX
 * (data_total says when more). The printf family is expanded once, here, and kept as it is made.
 */
uint64_t kgenome_emu_lin_out(struct kgenome_emu *e, const struct kgenome_emu_lin_out_req *q)
{
	const uint64_t a0 = kgenome_emu_lin_arg(e, 0);
	uint64_t n;

	switch (q->kind) {
	case KGENOME_EMU_LIN_OUT_STR:
		n = out_strlen(e, a0);
		out_said(e, a0, n);
		if (q->newline)
			kgenome_emu_obs_said(e, KGENOME_EMU_OBS_D_PRINTED, "\n", 1u);
		return n + 1u;
	case KGENOME_EMU_LIN_OUT_BYTES: {
		const uint64_t sz = kgenome_emu_lin_arg(e, 1), nm = kgenome_emu_lin_arg(e, 2);

		out_said(e, a0, sz && nm <= UINT64_MAX / sz ? sz * nm : 0u);
		return nm;
	}
	case KGENOME_EMU_LIN_OUT_CHAR: {
		const uint8_t c = (uint8_t)a0;

		kgenome_emu_obs_said(e, KGENOME_EMU_OBS_D_PRINTED, &c, 1u);
		return c;
	}
	case KGENOME_EMU_LIN_OUT_PERROR:
		if (a0 && (n = out_strlen(e, a0)) != 0) {
			out_said(e, a0, n);
			kgenome_emu_obs_said(e, KGENOME_EMU_OBS_D_PRINTED, ": ", 2u);
		}
		kgenome_emu_obs_said(e, KGENOME_EMU_OBS_D_PRINTED, KGENOME_EMU_LIN_STRERROR "\n", sizeof KGENOME_EMU_LIN_STRERROR);
		return 0;
	default: {
		const struct kgenome_emu_lin_fmt_req f = { 0, 0, q->fmt_arg, q->va_arg, KGENOME_EMU_OBS_D_PRINTED, 0, 0 };

		return kgenome_emu_lin_format(e, &f);
	}
	}
}
