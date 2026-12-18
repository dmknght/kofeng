/*
 * Live events in kofexaminer and grouped observations in kofviewer share
 * the same fields. put() sanitizes guest text and records colour spans.
 * A live row uses fixed minimum widths so it can be emitted immediately.
 */
#define _GNU_SOURCE
#include "kofinspect.h"
#include <celllysis/nucleo.h>
#include <phenotype/emu.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A LINE IS WHOLE (owner, 2026-12-16: "string bị cut nặng", "ghi log phải ghi full text"): it was cut at 175 characters here,
 * and a guest string at 39 before it. The text grows as it is built; where a line is shown is where it is cut to fit
 * (kofexaminer's screen width, the viewer's row), and the log takes it whole. */
struct txt {
	char *t;                        /* NUL-terminated, NULL until something is put */
	size_t n, cap;
	struct kof_inspect_span sp[KOF_INSPECT_SPANS];
	unsigned ns;
	int cut;                        /* something upstream was cut, or the text could not grow */
};

struct rep {
	kof_inspect_line_fn line;
	void *u;
	int stop;                       /* the caller took no more */
};

static void txt_free(struct txt *x)
{
	free(x->t);
	x->t = NULL;
	x->n = x->cap = 0;
}

/* Room for `k` more bytes and the NUL; 0 (and cut) when it could not be had. */
static int txt_room(struct txt *x, size_t k)
{
	if (x->n + k + 1u > x->cap) {
		size_t nc = x->cap ? x->cap : 128u;
		char *nt;

		while (nc < x->n + k + 1u)
			nc *= 2u;
		if (!(nt = realloc(x->t, nc))) {
			x->cut = 1;
			return 0;
		}
		x->t = nt;
		x->cap = nc;
	}
	return 1;
}

static void txt_mark(struct txt *x, unsigned field, size_t at)
{
	if (field && x->n > at && x->ns < KOF_INSPECT_SPANS)
		x->sp[x->ns++] = (struct kof_inspect_span){ (uint32_t)at, (uint32_t)(x->n - at), (uint8_t)field };
}

/* Append `k` bytes, each outside the printable range written '?'. */
static void txt_add(struct txt *x, unsigned field, const char *s, size_t k)
{
	const size_t at = x->n;
	size_t i;

	if (!txt_room(x, k))
		return;
	for (i = 0; i < k; i++) {
		const unsigned char c = (unsigned char)s[i];

		x->t[x->n++] = c < 32u || c > 126u ? '?' : (char)c;
	}
	x->t[x->n] = 0;
	txt_mark(x, field, at);
}

/* Append, cleaned to printable; `field` (0: none) marks what was appended. */
static void put(struct txt *x, unsigned field, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void put(struct txt *x, unsigned field, const char *fmt, ...)
{
	char small[256], *s = small;
	va_list ap;
	int k;

	va_start(ap, fmt);
	k = vsnprintf(small, sizeof small, fmt, ap);
	va_end(ap);
	if (k < 0)
		return;
	if ((size_t)k >= sizeof small) {
		if (!(s = malloc((size_t)k + 1u))) {
			x->cut = 1;
			return;
		}
		va_start(ap, fmt);
		vsnprintf(s, (size_t)k + 1u, fmt, ap);
		va_end(ap);
	}
	txt_add(x, field, s, (size_t)k);
	if (s != small)
		free(s);
}

/* GUEST BYTES, EXACTLY: in double quotes, every byte said - a printable one as itself, a quote and a backslash escaped, tab,
 * newline and carriage return as \t \n \r, any other as \xNN - so a line stays one line and nothing is turned into '?'. */
static void put_esc(struct txt *x, unsigned field, const void *p, size_t n)
{
	static const char hex[] = "0123456789abcdef";
	const unsigned char *b = p;
	const size_t at = x->n;
	size_t i;

	if (!txt_room(x, 2u + 4u * n))
		return;
	x->t[x->n++] = '"';
	for (i = 0; i < n; i++) {
		const unsigned char c = b[i];

		if (c == '"' || c == '\\') {
			x->t[x->n++] = '\\';
			x->t[x->n++] = (char)c;
		} else if (c == '\n' || c == '\t' || c == '\r') {
			x->t[x->n++] = '\\';
			x->t[x->n++] = c == '\n' ? 'n' : c == '\t' ? 't' : 'r';
		} else if (c < 32u || c > 126u) {
			x->t[x->n++] = '\\';
			x->t[x->n++] = 'x';
			x->t[x->n++] = hex[c >> 4];
			x->t[x->n++] = hex[c & 15u];
		} else {
			x->t[x->n++] = (char)c;
		}
	}
	x->t[x->n++] = '"';
	x->t[x->n] = 0;
	txt_mark(x, field, at);
}

/* A group's string, escaped: the part the group keeps (KOF_EMU_PROF_TEXT - 1 bytes) and "..." when it was cut. */
static void put_gtext(struct txt *x, const struct kof_emu_obs_group *g)
{
	put_esc(x, KOF_INSPECT_F_STRING, g->text, strlen(g->text));
	if (g->text_cut || (g->flags & KOF_EMU_C_CUT))
		put(x, KOF_INSPECT_F_MINOR, "...");
}

/* ", " before a part that is not the first. */
static void part(struct txt *x)
{
	if (x->n)
		put(x, 0, ", ");
}

/* Append a whole txt (its spans moved along). */
static void put_txt(struct txt *x, const struct txt *y)
{
	const size_t at = x->n;
	unsigned i;

	if (y->n && txt_room(x, y->n)) {
		memcpy(x->t + x->n, y->t, y->n + 1u);
		x->n += y->n;
	}
	for (i = 0; i < y->ns && x->ns < KOF_INSPECT_SPANS; i++)
		if (at + y->sp[i].off + y->sp[i].len <= x->n)
			x->sp[x->ns++] = (struct kof_inspect_span){ (uint32_t)(at + y->sp[i].off), y->sp[i].len, y->sp[i].field };
	x->cut |= y->cut;
}

/* Handed out whole, and let go. */
static void emit(struct rep *r, enum kof_inspect_emu_role role, struct txt *x)
{
	struct kof_inspect_line ln;

	if (!r->stop) {
		ln.text = x->t ? x->t : "";
		ln.cut = x->cut;
		ln.role = role;
		ln.span = x->sp;
		ln.n_span = x->ns;
		if (!r->line(r->u, &ln))
			r->stop = 1;
	}
	txt_free(x);
}

/* A line of free text (the summary, the leads). */
static void say(struct rep *r, enum kof_inspect_emu_role role, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void say(struct rep *r, enum kof_inspect_emu_role role, const char *fmt, ...)
{
	struct txt x;
	char s[512];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(s, sizeof s, fmt, ap);
	va_end(ap);
	memset(&x, 0, sizeof x);
	put(&x, 0, "%s", s);
	emit(r, role, &x);
}

/* ---- the words of the sentences ---- */

static void put_prot(struct txt *x, uint32_t prot)
{
	put(x, !(prot & KGENOME_EMU_X) ? KOF_INSPECT_F_PROT : prot & KGENOME_EMU_W ? KOF_INSPECT_F_PROT_WX : KOF_INSPECT_F_PROT_X,
	    "%c%c%c", prot & KGENOME_EMU_R ? 'R' : '-', prot & KGENOME_EMU_W ? 'W' : '-', prot & KGENOME_EMU_X ? 'X' : '-');
}

static void put_addr(struct txt *x, uint64_t va)
{
	put(x, KOF_INSPECT_F_ADDR, "%#llx", (unsigned long long)va);
}

static void put_outcome(struct txt *x, const struct kof_emu_obs_group *g)
{
	const uint32_t v[4] = { g->n_success, g->n_failed, g->n_unknown, g->n_noret };
	static const char *const w[4] = { "succeeded", "failed", "outcome unknown", "did not return" };
	static const unsigned f[4] = { 0, KOF_INSPECT_F_BAD, 0, KOF_INSPECT_F_BAD };
	unsigned i, kinds = 0;

	for (i = 0; i < 4; i++)
		kinds += v[i] != 0;
	for (i = 0; i < 4; i++) {
		if (!v[i])
			continue;
		part(x);
		if (kinds == 1)
			put(x, f[i], "%s", w[i]);
		else
			put(x, f[i], "%u %s", v[i], w[i]);
	}
}

/* ---- one row per kind ---- */

struct row {
	struct txt c[4];                /* sequence, address, capability, description (each grows: row_free) */
	enum kof_inspect_emu_role role;
};

static void put_result(struct txt *d, const struct kof_emu_obs_group *g)
{
	uint64_t ret = g->ret_first;

	if (g->n_noret)
		return;
	put(d, 0, " = ");
	if (g->abi == KOF_EMU_ABI_LINUX && (g->bits == 32 || g->bits == 64)) {
		const uint64_t mask = g->bits == 32 ? UINT32_MAX : UINT64_MAX;
		const uint64_t err = (0u - ret) & mask;

		ret &= mask;
		if (err && err <= 4095u) {
			if (err == 38)
				put(d, KOF_INSPECT_F_BAD, "-ENOSYS");
			else
				put(d, KOF_INSPECT_F_BAD, "-%u", (unsigned)err);
			return;
		}
	}
	put(d, g->n_failed ? KOF_INSPECT_F_BAD : 0, "%#llx", (unsigned long long)ret);
}

static void put_call_name(struct txt *d, const struct kof_emu_obs_group *g, int profile)
{
	if (g->abi == KOF_EMU_ABI_NT_DIRECT || g->abi == KOF_EMU_ABI_LINUX) {
		if (profile && g->name) {
			put(d, KOF_INSPECT_F_NAME, "%s [%02u]", g->name, g->id);
			return;
		}
		/* the number at least two digits (owner, 2026-12-15): syscall[03], not syscall[3] */
		put(d, KOF_INSPECT_F_MINOR, "%s[%02u]", g->abi == KOF_EMU_ABI_NT_DIRECT ? "nt-syscall" : "syscall", g->id);
		if (!g->name)
			return;
		put(d, 0, " ");
	}
	if (!g->name && (g->flags & KOF_EMU_C_CALLEE))    /* an import with no model: its name is the record's text */
		put(d, KOF_INSPECT_F_NAME, "%s%s", g->text, g->text_cut ? "..." : "");
	else
		put(d, KOF_INSPECT_F_NAME, "%s", g->name ? g->name : "?");
}

/* The peer a socket call was given, as the engine read it (net_*): 192.0.2.7:4444, or [2001:db8::1]:443 with the longest run of
 * zero groups (two or more) written "::" (RFC 5952). */
static void put_peer(struct txt *d, const struct kof_emu_obs_group *g)
{
	if (g->net_family == KOF_EMU_NET_IPV4) {
		put(d, KOF_INSPECT_F_STRING, "%u.%u.%u.%u:%u", g->net_addr[0], g->net_addr[1], g->net_addr[2], g->net_addr[3],
		    (unsigned)g->net_port);
	} else if (g->net_family == KOF_EMU_NET_IPV6) {
		char b[48];
		size_t o = 0;
		unsigned w[8], i, run = 0, at = 8, cur = 0;

		for (i = 0; i < 8u; i++) {
			w[i] = (unsigned)g->net_addr[2u * i] << 8 | g->net_addr[2u * i + 1u];
			cur = w[i] ? 0 : cur + 1u;
			if (cur > run && cur >= 2u) {
				run = cur;
				at = i + 1u - cur;
			}
		}
		for (i = 0; i < 8u; i++) {
			if (i == at) {
				o += (size_t)snprintf(b + o, sizeof b - o, "::");
				i += run - 1u;
				continue;
			}
			o += (size_t)snprintf(b + o, sizeof b - o, "%s%x", o && b[o - 1] != ':' ? ":" : "", w[i]);
		}
		put(d, KOF_INSPECT_F_STRING, "[%s]:%u", b, (unsigned)g->net_port);
	}
}

/* The peer as the call gave it: the name the program asked for when the address is the resolver's answer, else the address. */
static void put_net(struct txt *d, const struct kof_emu_obs_group *g)
{
	if (g->flags & KOF_EMU_C_RESOLVED)
		put(d, KOF_INSPECT_F_STRING, "%s%s:%u", g->text, g->text_cut ? "..." : "",
		    (unsigned)g->net_port);
	else
		put_peer(d, g);
}

/* A write's buffer in its argument's place, as a string argument is: its first KOF_EMU_PROF_TEXT - 1 bytes, "..." when there were more. */
static void put_data(struct txt *d, const struct kof_emu_obs_group *g)
{
	const size_t n = g->data ? (size_t)g->data_len : 0u, most = KOF_EMU_PROF_TEXT - 1u;

	put_esc(d, KOF_INSPECT_F_STRING, g->data ? g->data : (const uint8_t *)"", n < most ? n : most);
	if (n > most || g->data_total > n)
		put(d, KOF_INSPECT_F_MINOR, "...");
}

/* Whether the peer is written in the place of the argument that is its address (net_arg). */
static int net_in_place(const struct kof_emu_obs_group *g)
{
	return g->net_family && g->net_arg && g->net_arg <= sizeof g->arg / sizeof g->arg[0];
}

/* Whether argument `i` is known to be the call's: the record's mask, and every one below a count that is the interface's. */
static int arg_known(const struct kof_emu_obs_group *g, unsigned i)
{
	return (g->arg_count_known && i < g->n_arg) || (i < 8u && (g->arg_known >> i & 1u)) || (net_in_place(g) && i + 1u == g->net_arg);
}

/* Whether the record's text is argument `code` as the call was given it, written in its place in the parentheses: not a name the
 * engine put there (resolver answer, DNS query, the import's own name) and not what the call wrote (C_OUT). */
static int text_is_input(const struct kof_emu_obs_group *g)
{
	return g->text[0] && !(g->flags & (KOF_EMU_C_RESOLVED | KOF_EMU_C_DNS_QUERY | KOF_EMU_C_CALLEE | KOF_EMU_C_OUT)) &&
	       arg_known(g, g->code);
}

/* A call as every row that names one writes it: "syscall[09] mmap(...)". Each argument the engine knows is the call's
 * (arg_known) is written in its place, its string when it has one; a position not known before a known one is "...", and
 * nothing is written past the last known one: read(0x3, 0x7ffd0000, 0x400). "(...)" when none is known. A call row and a row
 * of what happened inside a call (in_call) both start with it. */
static void put_call_head(struct txt *d, const struct kof_emu_obs_group *g, const uint8_t *caps)
{
	const unsigned max = sizeof g->arg / sizeof g->arg[0];
	unsigned i, last = 0;

	put_call_name(d, g, caps != NULL);
	put(d, 0, "(");
	/* Registers beyond the actual arguments may contain unrelated values: only the known positions are written. */
	for (i = 0; i < max; i++)
		if (arg_known(g, i))
			last = i + 1u;
	for (i = 0; i < last; i++) {
		if (i)
			put(d, 0, ", ");
		if (!arg_known(g, i))
			put(d, 0, "...");
		else if (net_in_place(g) && i + 1u == g->net_arg)
			put_net(d, g);          /* the socket address the argument points at, read by the engine: 127.0.0.1:4444 */
		else if (i == 1u && g->data_kind == KOF_EMU_D_WRITTEN && g->data_total)
			put_data(d, g);         /* the buffer a write was given, what a copy copied */
		else if (i == g->code && text_is_input(g))
			put_gtext(d, g);
		else
			put(d, 0, "%#llx", (unsigned long long)g->arg[i]);
	}
	if (!last && !g->arg_count_known)
		put(d, 0, "...");       /* nothing known; past the last known argument nothing is written (owner, 2026-12-15) */
	put(d, 0, ")");
}

/* Where memory is, as the engine said it (KOF_EMU_M_IN_ALLOC, _IN_IMAGE, _STACK), and a blank; nothing when it said none. */
static void put_place(struct txt *d, uint32_t place)
{
	if (place & KOF_EMU_M_IN_ALLOC)
		put(d, KOF_INSPECT_F_ADDR_ALLOC, "Allocation ");
	else if (place & KOF_EMU_M_IN_IMAGE)
		put(d, KOF_INSPECT_F_ADDR_IMAGE, "Image ");
	else if (place & KOF_EMU_M_STACK)
		put(d, KOF_INSPECT_F_ADDR_STACK, "Stack ");
}

static void row_call(struct row *w, const struct kof_emu_obs_group *g, const uint8_t *caps)
{
	struct txt *d = &w->c[3];

	/* the word of what the called function does (the engine lists a call with a word, or one no model answered: "-") */
	if (g->cap)
		put(&w->c[2], KOF_INSPECT_F_CAP, "%s", kgenome_nucleo_cap_name(g->cap));
	else
		put(&w->c[2], KOF_INSPECT_F_MINOR, "-");
	put_call_head(d, g, caps);
	if (g->count > 1) {
		put_outcome(d, g);
		if (g->n_success || g->n_failed || g->n_unknown)
			put(d, 0, " (first %#llx, last %#llx)", (unsigned long long)g->ret_first, (unsigned long long)g->ret_last);
	} else {
		put_result(d, g);
	}
	if (g->model == KOF_EMU_STUB || g->model == KOF_EMU_UNMODELLED)
		put(d, KOF_INSPECT_F_BAD, " [%s]", g->model == KOF_EMU_STUB ? "stub" : "unmodelled");
	else if (g->model == KOF_EMU_PARTIAL)
		put(d, KOF_INSPECT_F_MINOR, " [partial]");
	if (g->prot) {                  /* the memory the call mapped, protected or copied into: where, what it allows, what it held */
		put(d, 0, " ");
		put_place(d, g->place);
		put_prot(d, g->prot);
		if (g->place & KOF_EMU_M_WRITTEN_BEFORE)
			put(d, KOF_INSPECT_F_FLAG, " [written page]");
		if (g->place & KOF_EMU_M_IMAGE_HEAD)
			put(d, KOF_INSPECT_F_FLAG, " [MZ/ELF magic]");
		if (g->place & KOF_EMU_M_FILE)
			put(d, KOF_INSPECT_F_MINOR, " [file]");
		if (g->place & KOF_EMU_M_HOST)
			put(d, KOF_INSPECT_F_MINOR, " [host]");
	}
	switch (g->mech) {              /* what the module or address the call answered is */
	case KOF_EMU_I_RESIDENT: put(d, KOF_INSPECT_F_MINOR, " [resident]"); break;
	case KOF_EMU_I_NO_IMAGE: put(d, KOF_INSPECT_F_MINOR, " [handle only]"); break;
	case KOF_EMU_I_SELF:     put(d, KOF_INSPECT_F_MINOR, " [self]"); break;
	case KOF_EMU_I_MISS:     put(d, KOF_INSPECT_F_BAD, " [missing import]"); break;
	case KOF_EMU_I_ABSENT:   put(d, KOF_INSPECT_F_BAD, " [absent]"); break;
	}
	if (g->net_family) {
		if (!net_in_place(g)) {                 /* no argument is the address (i386 socketcall's array): said beside the call */
			put(d, 0, " peer=");
			put_net(d, g);
		}
		if ((g->flags & KOF_EMU_C_RESOLVED))
			put(d, KOF_INSPECT_F_MINOR, " [resolved]");
		if (g->flags & KOF_EMU_C_DNS_QUERY) {
			put(d, 0, " query=");
			put_gtext(d, g);
		}
	}
	if (g->text[0] && (g->flags & KOF_EMU_C_OUT)) {   /* what the call wrote at the argument */
		put(d, 0, " -> arg[%u]=", g->code);
		put_gtext(d, g);
	}
	if (g->text[0] && (text_is_input(g) || (g->flags & KOF_EMU_C_OUT))) {
		if (g->flags & KOF_EMU_C_WIDE)
			put(d, 0, " [UTF-16]");
		if (g->flags & KOF_EMU_C_WRITTEN)
			put(d, KOF_INSPECT_F_FLAG, " [written page]");
	}
	if (caps && g->cap && caps[g->cap >> 3] & (1u << (g->cap & 7u)))
		put(d, KOF_INSPECT_F_MINOR, " [static]");
}

/* An exec row leads with the branch that brought control here, as the run decoded it (kof_emu_via_text formats the engine's
 * record), then the region it landed in, then where it came from: "JMP rsi Allocation+0x0 RWX from 0x4001b5". */
static void row_exec(struct row *w, const struct kof_emu_obs_group *g)
{
	struct txt *d = &w->c[3];
	char via[96];
	const int has_via = g->via_len && kof_emu_via_text(g, via, sizeof via);
	int from_said = 0;

	put(&w->c[2], KOF_INSPECT_F_BAD, "%s", kgenome_nucleo_cap_name(g->cap));   /* exec-memory: the engine lists no other exec */
	if (has_via) {
		put(d, KOF_INSPECT_F_NAME, "%s", via);
		put(d, 0, " ");
	}
	if (g->flags & KOF_EMU_X_IMAGE)
		put(d, KOF_INSPECT_F_ADDR_IMAGE, "Image");
	else if (g->flags & KOF_EMU_X_DYNAMIC)
		put(d, KOF_INSPECT_F_ADDR_ALLOC, "Allocation");
	else if (g->flags & KOF_EMU_X_STACK)
		put(d, KOF_INSPECT_F_ADDR_STACK, "Stack");
	else
		put(d, 0, "Unknown region");
	/* The address column is the exact fetch PC. Show its offset only if
	 * the event also provided a containing range. */
	if (g->pc >= g->va && g->pc - g->va < g->span)
		put(d, KOF_INSPECT_F_ADDR, "+0x%llx", (unsigned long long)(g->pc - g->va));
	if (g->prot) {
		put(d, 0, " ");
		put_prot(d, g->prot);
	} else {
		put(d, KOF_INSPECT_F_MINOR, " prot=?");
	}
	/* LAYER alone identifies neither a transform nor the writer of this byte. */
	if (g->flags & KOF_EMU_X_SELF_MODIFIED)
		put(d, KOF_INSPECT_F_FLAG, " [self-modified]");
	else if (g->flags & KOF_EMU_X_WRITTEN)
		put(d, KOF_INSPECT_F_FLAG, " [written]");
	else if (g->flags & KOF_EMU_X_WRITTEN_PAGE)
		put(d, KOF_INSPECT_F_FLAG, " [written page]");
	if (g->flags & KOF_EMU_X_IMAGE_HEAD)
		put(d, KOF_INSPECT_F_FLAG, " [MZ/ELF magic]");
	switch (g->subkind) {
	case KOF_EMU_OBS_EXEC_ENTER:
		/* with the branch named, "from" is where it ran; without it, the branch site the event gave */
		if (has_via) {
			put(d, 0, " from ");
			put_addr(d, g->via_at);
			from_said = 1;
		} else {
			put(d, 0, " enter");
			if (g->src) {
				put(d, 0, ", branch from ");
				put_addr(d, g->src);
			}
		}
		break;
	case KOF_EMU_OBS_EXEC_HANDOFF:
		put(d, 0, " handoff");
		if (g->src) {
			put(d, 0, " from ");
			put_addr(d, g->src);
			from_said = g->src == g->via_at;
		}
		break;
	case KOF_EMU_OBS_EXEC_LAYER:
	case KOF_EMU_OBS_EXEC_REWRITTEN:
		put(d, 0, "%s", g->subkind == KOF_EMU_OBS_EXEC_LAYER ? " same region" : " re-entry");
		if (g->src) {
			put(d, 0, ", page writer=");
			put_addr(d, g->src);
		}
		break;
	}
	if (has_via && !from_said) {
		put(d, 0, " from ");
		put_addr(d, g->via_at);
	}
}

static void put_range(struct txt *d, uint64_t va, uint64_t n)
{
	put_addr(d, va);
	put(d, 0, " (%llu byte%s)", (unsigned long long)n, n == 1 ? "" : "s");
}

static void row_other(struct row *w, const struct kof_emu_obs_group *g)
{
	struct txt *ev = &w->c[2], *d = &w->c[3];

	switch (g->kind) {
	case KOF_EMU_OBS_RUN_END:
		w->role = KOF_INSPECT_EMU_RUN;
		put(ev, KOF_INSPECT_F_KIND, "run-end");
		put(d, 0, "%s (%llu instructions)", kgenome_emu_stop_name((enum kgenome_emu_stop)g->stop),
		    (unsigned long long)g->first_insn);
		if (g->text[0] || g->va) {      /* the fault it ended at, as the run said it */
			put(d, 0, ":");
			if (g->text[0])
				put(d, 0, " %s", g->text);
			put(d, 0, " at ");
			put_addr(d, g->va);
		}
		break;
	case KOF_EMU_OBS_IO:
		if (g->subkind == KOF_EMU_OBS_IO_EXPORT) {
			put(ev, KOF_INSPECT_F_KIND, "io-export");
			put_range(d, g->buf, g->len);
		} else {
			put(ev, KOF_INSPECT_F_KIND, "io-port");
			put(d, 0, "%s port %#x (%llu byte%s)", g->subkind == KOF_EMU_OBS_IO_PORT_IN ? "IN" : "OUT", g->code,
			    (unsigned long long)g->span, g->span == 1 ? "" : "s");
			put(d, KOF_INSPECT_F_BAD, " [fault]");
		}
		break;
	case KOF_EMU_OBS_EXCEPTION:
		put(ev, KOF_INSPECT_F_BAD, "exception");
		put(d, 0, "#%u raised ", g->exc_id);   /* the engine lists an exception once, where it was raised */
		if (g->text[0])
			put(d, 0, "%s ", g->text);
		put(d, 0, "at ");
		put_addr(d, g->va);
		if (g->code)
			put(d, 0, ", code %#x", g->code);
		break;
	default:
		put(ev, KOF_INSPECT_F_KIND, "event");
		break;
	}
}

static void row_of(struct row *w, const struct kof_emu_obs_group *g, const uint8_t *caps)
{
	struct txt *d = &w->c[3];

	memset(w, 0, sizeof *w);
	w->role = g->kind == KOF_EMU_OBS_CALL ? KOF_INSPECT_EMU_CALL : g->kind == KOF_EMU_OBS_EXEC ? KOF_INSPECT_EMU_EXEC :
		  g->kind == KOF_EMU_OBS_IO ? KOF_INSPECT_EMU_IO : g->kind == KOF_EMU_OBS_EXCEPTION ? KOF_INSPECT_EMU_EXCEPTION :
		  KOF_INSPECT_EMU_RUN;
	if (g->row)                     /* the engine's number of the line (kofemuprof.h `row`), not the emulator's event seq */
		put(&w->c[0], KOF_INSPECT_F_SEQ, "#%llu", (unsigned long long)g->row);
	else
		put(&w->c[0], KOF_INSPECT_F_MINOR, "-");
	if (g->repeat) {                /* the engine's record of a repeat (kof_on_emu): said, not printed again */
		put(&w->c[1], KOF_INSPECT_F_MINOR, "-");
		if (g->repeat_len > 1)
			put(d, KOF_INSPECT_F_MINOR, "Last %u events repeated %u times", g->repeat_len, g->repeat);
		else
			put(d, KOF_INSPECT_F_MINOR, "Event repeated %u times", g->repeat);
		return;
	}
	if (g->pc)
		put_addr(&w->c[1], g->pc);
	else
		put(&w->c[1], KOF_INSPECT_F_MINOR, "-");
	if (g->kind == KOF_EMU_OBS_CALL)
		row_call(w, g, caps);
	else if (g->kind == KOF_EMU_OBS_EXEC)
		row_exec(w, g);
	else
		row_other(w, g);
	if (g->in_call && g->abi && g->kind != KOF_EMU_OBS_CALL) {
		put(d, 0, " via ");
		put_call_name(d, g, caps != NULL);
	}
	if (caps && g->stopped)
		put(d, KOF_INSPECT_F_MINOR, " [stop=%s]", kgenome_emu_stop_name((enum kgenome_emu_stop)g->stop));
	if (g->count > 1 || g->saturated)
		put(d, KOF_INSPECT_F_MINOR, " (%u%s times)", g->count, g->saturated ? "+" : "");
}

static void row_free(struct row *w)
{
	unsigned col;

	for (col = 0; col < 4; col++)
		txt_free(&w->c[col]);
}

static void emit_row(struct rep *r, const struct row *w, const size_t width[3])
{
	struct txt x = { 0 };
	unsigned col;

	for (col = 0; col < 4; col++) {
		const size_t n = w->c[col].n;

		put_txt(&x, &w->c[col]);
		if (col < 3 && (col < 2 || w->c[3].n))
			put(&x, 0, "%*s", (int)(width[col] > n ? width[col] - n : 0) + 2, "");
	}
	emit(r, w->role, &x);
}

void kof_inspect_emu_event(const struct kof_emu_obs_group *event, kof_inspect_line_fn line, void *u)
{
	/* "#1234", "0x7f0000000000" (an address the emulator maps for a 64-bit guest; a wider one pushes only its own row),
	 * "mem-alloc-exec" */
	static const size_t width[3] = { 5, 14, 14 };
	struct rep r = { line, u, 0 };
	struct row w;

	if (!line)
		return;
	if (event) {
		row_of(&w, event, NULL);
	} else {
		memset(&w, 0, sizeof w);
		w.role = KOF_INSPECT_EMU_RUN;
		put(&w.c[0], 0, "#");
		put(&w.c[1], 0, "Address (PC)");
		put(&w.c[2], 0, "Capability");
		put(&w.c[3], 0, "Description");
	}
	emit_row(&r, &w, width);
	row_free(&w);
}

/* The viewer has the whole profile and can fit columns to its panel. */
static void table(struct rep *r, const struct row *w, uint32_t n)
{
	size_t width[3] = { 0, 0, 0 }, i, col;

	for (i = 0; i < n; i++)
		for (col = 0; col < 3; col++)
			if (w[i].c[col].n > width[col])
				width[col] = w[i].c[col].n;
	for (i = 0; i < n && !r->stop; i++)
		emit_row(r, &w[i], width);
}

/* ---- where the bytes a use read came from ---- */

/* The row a trace record belongs to, as the engine listed it: its own group, or the row of the call it happened inside; NULL when
 * it is none (a store or a call of a function with no word: the program's mechanics, said by their address). */
static const struct kof_emu_obs_group *row_at(const struct kof_emu_profile *p, const struct kof_emu_trace *t)
{
	uint32_t i;

	if (t->group && t->group <= p->n_group)
		return &p->group[t->group - 1u];
	if (!t->call_id || t->kind == KOF_EMU_OBS_CALL)
		return NULL;
	for (i = (uint32_t)(t - p->trace); i < p->n_trace; i++)
		if (p->trace[i].kind == KOF_EMU_OBS_CALL && p->trace[i].call_id == t->call_id && p->trace[i].phase == KOF_EMU_CALL_LEAVE)
			return p->trace[i].group && p->trace[i].group <= p->n_group ? &p->group[p->trace[i].group - 1u] : NULL;
	return NULL;
}

/* "#123" of the row a record belongs to, else "at <address>" of the instruction or call site that made it. */
static void put_row_ref(struct txt *x, const struct kof_emu_profile *p, const struct kof_emu_trace *t)
{
	const struct kof_emu_obs_group *g = row_at(p, t);

	if (g && g->row) {
		put(x, KOF_INSPECT_F_SEQ, "#%llu", (unsigned long long)g->row);
		return;
	}
	put(x, 0, "the instruction at ");
	put_addr(x, t->pc);
}

/* One use can cross several revisions. Stop at the display budget even for
 * fragmented ranges. Never look beyond the first missing observation. */
static void uses(struct rep *r, const struct kof_emu_profile *p)
{
	unsigned i, lines = 0;

	for (i = 0; i < p->n_trace; i++) {
		const struct kof_emu_trace *t = &p->trace[i];
		uint64_t va = t->buf, len = t->len, before = t->seq;

		if (t->kind == KOF_EMU_OBS_EXEC) {
			va = t->pc;
			len = 1;
		} else if (t->kind == KOF_EMU_OBS_MEMORY && (t->subkind == KOF_EMU_OBS_MEM_DECOMP || t->subkind == KOF_EMU_OBS_MEM_COPY)) {
			/* The model may already have overwritten its input at completion. */
			unsigned j = i;

			while (j && t->call_id) {
				const struct kof_emu_trace *c = &p->trace[--j];

				if (c->kind == KOF_EMU_OBS_CALL && c->phase == KOF_EMU_CALL_ENTER && c->call_id == t->call_id) {
					before = c->seq;
					break;
				}
			}
			if (before == t->seq)
				continue;
		} else if (t->kind != KOF_EMU_OBS_IO || t->subkind != KOF_EMU_OBS_IO_EXPORT) {
			continue;
		}
		while (len) {
			uint64_t n = len;
			const struct kof_emu_trace *a = kof_emu_source_before(p, before, va, &n);
			struct txt x;

			if (!a && t->kind == KOF_EMU_OBS_EXEC)
				break;          /* code nobody wrote is the file's: nothing to say */
			if (lines++ >= 16u) {
				say(r, KOF_INSPECT_EMU_WARN, "More data uses in the run trace");
				return;
			}
			if (lines == 1u)
				say(r, KOF_INSPECT_EMU_RUN, "Where the bytes came from");
			memset(&x, 0, sizeof x);
			put_row_ref(&x, p, t);
			if (t->kind == KOF_EMU_OBS_EXEC) {
				put(&x, 0, " instruction byte at ");
				put_addr(&x, va);
			} else {
				put(&x, 0, " %s ", t->kind == KOF_EMU_OBS_IO ? "output buffer" : "input buffer");
				put_range(&x, va, n);
			}
			put(&x, 0, " ");
			if (!a) {
				put(&x, KOF_INSPECT_F_MINOR, "origin unknown");
			} else {
				put(&x, 0, "%s ", a->subkind == KOF_EMU_OBS_MEM_ALLOC ? "mapped, not written since, by" :
				    a->subkind == KOF_EMU_OBS_MEM_DECOMP ? "decompressed by" :
				    a->subkind == KOF_EMU_OBS_MEM_COPY ? "copied by" : "written by");
				put_row_ref(&x, p, a);
			}
			emit(r, KOF_INSPECT_EMU_DETAIL, &x);
			len -= n;
			va += n;
		}
	}
}

/* ---- the run ---- */

static void summary(struct rep *r, const struct kof_emu_profile *p)
{
	static const char *const kind[KOF_EMU_OBS_KINDS] = { "?", "call", "memory", "exec", "image", "io", "segment", "exception",
							     "end" };
	struct txt x;
	uint32_t i;
	int any = 0;

	say(r, KOF_INSPECT_EMU_RUN, "Run %u: %s, %llu instructions, %llu events (%llu repeats)", p->run,
	    p->ended ? kgenome_emu_stop_name((enum kgenome_emu_stop)p->stop) : "incomplete", (unsigned long long)p->insn,
	    (unsigned long long)p->events_seen, (unsigned long long)p->repeats);
	memset(&x, 0, sizeof x);
	put(&x, 0, "Calls: %llu of %llu completed", (unsigned long long)p->calls_completed, (unsigned long long)p->calls_started);
	if (p->calls_incomplete) {
		part(&x);
		put(&x, KOF_INSPECT_F_BAD, "%llu incomplete", (unsigned long long)p->calls_incomplete);
	}
	if (p->unmodelled) {
		part(&x);
		put(&x, KOF_INSPECT_F_BAD, "%llu answered by a stub or not modelled", (unsigned long long)p->unmodelled);
	}
	emit(r, KOF_INSPECT_EMU_RUN, &x);
	if (p->first_missing_seq)
		say(r, KOF_INSPECT_EMU_WARN, "Trace incomplete from emulator event %llu", (unsigned long long)p->first_missing_seq);
	if (p->overflow) {
		memset(&x, 0, sizeof x);
		put(&x, 0, "Events dropped:");
		for (i = 1; i < KOF_EMU_OBS_KINDS; i++)
			if (p->dropped[i]) {
				put(&x, 0, "%s %s %llu", any ? "," : "", kind[i], (unsigned long long)p->dropped[i]);
				any = 1;
			}
		emit(r, KOF_INSPECT_EMU_WARN, &x);
	}
	/* Leads for a human reader, never a diagnosis. A forced run alone has
	 * no evidence that static unpackers tried and failed. */
	for (i = 0; i < p->n_group; i++) {
		const struct kof_emu_obs_group *g = &p->group[i];

		if (g->kind == KOF_EMU_OBS_EXEC && (g->flags & KOF_EMU_X_WRITTEN) && g->row) {
			say(r, KOF_INSPECT_EMU_LEAD, "Execution at a written byte (#%llu)", (unsigned long long)g->row);
			break;
		}
		if (g->kind == KOF_EMU_OBS_EXEC && (g->flags & KOF_EMU_X_WRITTEN)) {
			say(r, KOF_INSPECT_EMU_LEAD, "Execution at a written byte");
			break;
		}
	}
	for (i = 0; i < p->n_group; i++)
		if (p->group[i].cap == KGENOME_NUCLEO_ANTI_DEBUG && p->group[i].row) {
			say(r, KOF_INSPECT_EMU_LEAD, "Lead: debugger query at #%llu", (unsigned long long)p->group[i].row);
			break;
		} else if (p->group[i].cap == KGENOME_NUCLEO_ANTI_DEBUG) {
			say(r, KOF_INSPECT_EMU_LEAD, "Lead: debugger query");
			break;
		}
}


void kof_inspect_emu_report(const struct kof_result *res, const uint8_t *caps, kof_inspect_line_fn line, void *u)
{
	static const uint8_t none[8192];
	struct rep rr, *r = &rr;
	uint32_t i, k;

	if (!res || !res->n_emu_profile || !res->emu_profile || !line)
		return;
	rr.line = line;
	rr.u = u;
	rr.stop = 0;
	if (!caps)
		caps = none;
	for (k = 0; k < res->n_emu_profile && !r->stop; k++) {
		const struct kof_emu_profile *p = &res->emu_profile[k];
		struct row *w;
		uint32_t n = 0;

		summary(r, p);
		if (!p->n_group)
			continue;
		/* KNOWN DEFECT EMU-REPORT-ROWS (2026-12-15, R) [sev L]: kof_inspect_emu_report allocates the table after a callback that already stopped.
		 * Trigger: a line callback that sets stop during summary(). The table is allocated and filled for no output.
		 * Fix: Honor r->stop immediately after summary(). Preserve uses() when no rows are visible. */
		w = calloc(p->n_group, sizeof *w);
		if (!w) {
			say(r, KOF_INSPECT_EMU_WARN, "Events not shown: no memory for the table");
			continue;
		}
		for (i = 0; i < p->n_group; i++)
			row_of(&w[n++], &p->group[i], caps);
		table(r, w, n);
		for (i = 0; i < n; i++)
			row_free(&w[i]);
		free(w);
		uses(r, p);
	}
}
