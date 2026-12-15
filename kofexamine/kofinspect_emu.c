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

#define REP_WIDTH 176u                  /* a line as handed out, the NUL included */
#define TXT_CAP   512u                  /* a line or a cell while it is built */

struct txt {
	char t[TXT_CAP];
	size_t n;
	struct kof_inspect_span sp[KOF_INSPECT_SPANS];
	unsigned ns;
	int cut;                        /* something did not fit */
};

struct rep {
	kof_inspect_line_fn line;
	void *u;
	int stop;                       /* the caller took no more */
};

/* Append, cleaned to printable; `field` (0: none) marks what was appended. */
static void put(struct txt *x, unsigned field, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void put(struct txt *x, unsigned field, const char *fmt, ...)
{
	char s[TXT_CAP];
	va_list ap;
	size_t i, at = x->n;
	int k;

	va_start(ap, fmt);
	k = vsnprintf(s, sizeof s, fmt, ap);
	va_end(ap);
	if (k < 0)
		return;
	for (i = 0; s[i]; i++) {
		const unsigned char c = (unsigned char)s[i];

		if (x->n + 1u >= TXT_CAP) {
			x->cut = 1;
			break;
		}
		x->t[x->n++] = c < 32u || c > 126u ? '?' : (char)c;
	}
	x->t[x->n] = 0;
	if (field && x->n > at && x->ns < KOF_INSPECT_SPANS)
		x->sp[x->ns++] = (struct kof_inspect_span){ (uint16_t)at, (uint16_t)(x->n - at), (uint8_t)field };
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

	put(x, 0, "%s", y->t);
	for (i = 0; i < y->ns && x->ns < KOF_INSPECT_SPANS; i++)
		if (at + y->sp[i].off + y->sp[i].len <= x->n)
			x->sp[x->ns++] = (struct kof_inspect_span){ (uint16_t)(at + y->sp[i].off), y->sp[i].len, y->sp[i].field };
	x->cut |= y->cut;
}

static void emit(struct rep *r, enum kof_inspect_emu_role role, const struct txt *x)
{
	struct kof_inspect_line ln;
	struct kof_inspect_span sp[KOF_INSPECT_SPANS];
	char s[REP_WIDTH];
	const size_t n = x->n < REP_WIDTH - 1u ? x->n : REP_WIDTH - 1u;
	unsigned i, ns = 0;

	if (r->stop)
		return;
	memcpy(s, x->t, n);
	s[n] = 0;
	for (i = 0; i < x->ns; i++) {
		if (x->sp[i].off >= n)
			break;
		sp[ns] = x->sp[i];
		if (sp[ns].off + sp[ns].len > n)
			sp[ns].len = (uint16_t)(n - sp[ns].off);
		ns++;
	}
	ln.text = s;
	ln.cut = x->cut || x->n > n;
	ln.role = role;
	ln.span = sp;
	ln.n_span = ns;
	if (!r->line(r->u, &ln))
		r->stop = 1;
}

/* A line of free text (the summary, the leads). */
static void say(struct rep *r, enum kof_inspect_emu_role role, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void say(struct rep *r, enum kof_inspect_emu_role role, const char *fmt, ...)
{
	struct txt x;
	char s[TXT_CAP];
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

static const char *seg_name(uint32_t code)
{
	static const char *const seg[6] = { "es", "cs", "ss", "ds", "fs", "gs" };

	return code < 6u ? seg[code] : "segment?";
}

/* What the calls of a group were told: "succeeded", "failed", "3 succeeded, 1 failed". */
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
	struct txt c[4];                /* sequence, address, capability, description */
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
		put(d, KOF_INSPECT_F_STRING, "%s%s:%u", g->text, g->text_cut ? "..." : "", (unsigned)g->net_port);
	else
		put_peer(d, g);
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
		else if (i == g->code && text_is_input(g))
			put(d, KOF_INSPECT_F_STRING, "\"%s%s\"", g->text, g->text_cut ? "..." : "");
		else
			put(d, 0, "%#llx", (unsigned long long)g->arg[i]);
	}
	if (!last && !g->arg_count_known)
		put(d, 0, "...");       /* nothing known; past the last known argument nothing is written (owner, 2026-12-15) */
	put(d, 0, ")");
}

static void row_call(struct row *w, const struct kof_emu_obs_group *g, const uint8_t *caps)
{
	struct txt *d = &w->c[3];

	/* a capability nucleo names is coloured as one; the plain word "call" (or an id with no name) as the event's own */
	if (g->cap && kgenome_nucleo_cap_named(g->cap))
		put(&w->c[2], KOF_INSPECT_F_CAP, "%s", kgenome_nucleo_cap_name(g->cap));
	else
		put(&w->c[2], KOF_INSPECT_F_KIND, "%s", g->cap ? kgenome_nucleo_cap_name(g->cap) : "call");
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
	if (g->prot) {
		put(d, 0, " ");
		put_prot(d, g->prot);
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
			put(d, KOF_INSPECT_F_STRING, "\"%s%s\"", g->text, g->text_cut ? "..." : "");
		}
	}
	if (g->text[0] && (g->flags & KOF_EMU_C_OUT)) {        /* what the call wrote at the argument (read's buffer) */
		put(d, 0, " -> arg[%u]=", g->code);
		put(d, KOF_INSPECT_F_STRING, "\"%s%s\"", g->text, g->text_cut ? "..." : "");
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
	const int outside = !(g->flags & KOF_EMU_X_IMAGE);
	char via[96];
	const int has_via = g->via_len && kof_emu_via_text(g, via, sizeof via);
	int from_said = 0;

	put(&w->c[2], outside ? KOF_INSPECT_F_BAD : KOF_INSPECT_F_KIND, "%s", outside ? "in-memory-exec" : "exec");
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

/* A memory event made inside a call starts with that call (put_call_head), as the call's own row does. An allocation is then
 * written the call row's way, "syscall[09] mmap(...) = 0x7f0000000000 RWX" (owner's format); the address is the range the
 * event holds (for NtAllocateVirtualMemory the call's own answer is a status, see its call row). Another kind is "->" and
 * what it did to memory. */
static void row_memory(struct row *w, const struct kof_emu_obs_group *g, const uint8_t *caps)
{
	struct txt *d = &w->c[3];
	static const char *const word[] = { "mem", "mem-alloc", "mem-protect", "mem-free", "mem-write", "mem-decompress", "mem-copy" };

	put(&w->c[2], KOF_INSPECT_F_KIND, "%s", g->subkind < sizeof word / sizeof word[0] ? word[g->subkind] : "mem");
	if (g->in_call && g->abi) {
		put_call_head(d, g, caps);
		if (g->subkind == KOF_EMU_OBS_MEM_ALLOC) {
			put(d, 0, " = ");
			put_addr(d, g->va);
			put(d, 0, " ");
			put_prot(d, g->prot);
			goto flags;
		}
		put(d, 0, " -> ");
	}
	if (g->subkind == KOF_EMU_OBS_MEM_WRITE) {
		/* The PC is the writer or call site. Only a modelled copy gives
		 * the input address. buf is the destination mapping base. */
		if (!g->span) {
			put(d, KOF_INSPECT_F_BAD, "[write trace truncated]");
			return;
		}
		if (g->flags & KOF_EMU_M_COPY_SRC) {
			put(d, 0, "src=");
			put_addr(d, g->src);
			put(d, 0, " -> ");
		}
		put(d, 0, "dst=");
		if (g->flags & KOF_EMU_M_IN_ALLOC)
			put(d, KOF_INSPECT_F_ADDR_ALLOC, "Allocation");
		else if (g->flags & KOF_EMU_M_IN_IMAGE)
			put(d, KOF_INSPECT_F_ADDR_IMAGE, "Image");
		else if (g->flags & KOF_EMU_M_STACK)
			put(d, KOF_INSPECT_F_ADDR_STACK, "Stack");
		else
			put(d, 0, "Memory");
		put(d, 0, "[");
		put_addr(d, g->va);
		if (g->span > 1 && g->span - 1u <= UINT64_MAX - g->va) {
			put(d, 0, "..");
			put_addr(d, g->va + (g->span - 1u));
		}
		put(d, 0, "] ");
		put_prot(d, g->prot);
		put(d, 0, " (%llu byte%s)", (unsigned long long)g->span, g->span == 1 ? "" : "s");
		return;
	}
	if (g->subkind == KOF_EMU_OBS_MEM_COPY || g->subkind == KOF_EMU_OBS_MEM_DECOMP) {
		put_range(d, g->buf, g->len);
		put(d, 0, " -> ");
	}
	put_range(d, g->va, g->span);
	if (g->subkind == KOF_EMU_OBS_MEM_ALLOC || g->subkind == KOF_EMU_OBS_MEM_PROTECT) {
		put(d, 0, " ");
		put_prot(d, g->prot);
	}
flags:
	if (g->flags & KOF_EMU_M_WRITTEN_BEFORE)
		put(d, KOF_INSPECT_F_FLAG, " [written page]");
	if (g->flags & KOF_EMU_M_IMAGE_HEAD)
		put(d, KOF_INSPECT_F_FLAG, " [MZ/ELF magic]");
	if (g->flags & KOF_EMU_M_FILE)
		put(d, KOF_INSPECT_F_MINOR, " [file]");
	if (g->flags & KOF_EMU_M_HOST)
		put(d, KOF_INSPECT_F_MINOR, " [host]");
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
	case KOF_EMU_OBS_IMAGE:
		put(ev, KOF_INSPECT_F_KIND, "%s", g->subkind == KOF_EMU_OBS_IMG_LOAD ? "image-load" :
		    g->subkind == KOF_EMU_OBS_IMG_QUERY ? "image-query" : "image-resolve");
		put(d, KOF_INSPECT_F_STRING, "\"%s%s\"", g->text, g->text_cut ? "..." : "");
		put(d, 0, " -> ");
		put_addr(d, g->target);
		switch (g->mech) {
		case KOF_EMU_I_RESIDENT: put(d, KOF_INSPECT_F_MINOR, " [resident]"); break;
		case KOF_EMU_I_NO_IMAGE: put(d, KOF_INSPECT_F_MINOR, " [handle only]"); break;
		case KOF_EMU_I_SELF:     put(d, KOF_INSPECT_F_MINOR, " [self]"); break;
		case KOF_EMU_I_MISS:     put(d, KOF_INSPECT_F_BAD, " [missing import]"); break;
		case KOF_EMU_I_ABSENT:   put(d, KOF_INSPECT_F_BAD, " [absent]"); break;
		}
		break;
	case KOF_EMU_OBS_EXCEPTION:
		put(ev, KOF_INSPECT_F_BAD, "exception");
		switch (g->subkind) {
		case KOF_EMU_OBS_EXC_RAISED:
			put(d, 0, "#%u raised ", g->exc_id);
			if (g->text[0])
				put(d, 0, "%s ", g->text);
			put(d, 0, "at ");
			put_addr(d, g->va);
			if (g->code)
				put(d, 0, ", code %#x", g->code);
			break;
		case KOF_EMU_OBS_EXC_HANDLER:
			put(d, 0, "#%u handler ", g->exc_id);
			put_addr(d, g->target);
			break;
		case KOF_EMU_OBS_EXC_RESUMED:
			put(d, 0, "#%u resumed", g->exc_id);
			break;
		case KOF_EMU_OBS_EXC_DECLINED:
			put(d, 0, "#%u declined", g->exc_id);
			break;
		case KOF_EMU_OBS_EXC_FAULT_END:
			put(d, KOF_INSPECT_F_BAD, "#%u unhandled", g->exc_id);
			break;
		}
		break;
	case KOF_EMU_OBS_SEGMENT:
		put(ev, KOF_INSPECT_F_KIND, "segment");
		if (g->subkind == KOF_EMU_OBS_SEG_BASE)
			put(d, 0, "%s.base = %#llx", seg_name(g->code), (unsigned long long)g->va);
		else if (g->subkind == KOF_EMU_OBS_SEG_SELECTOR)
			put(d, 0, "%s selector = %#llx", seg_name(g->code), (unsigned long long)g->va);
		else
			put(d, 0, "%s:[%#llx]", seg_name(g->code), (unsigned long long)g->va);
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
		  g->kind == KOF_EMU_OBS_MEMORY ? KOF_INSPECT_EMU_MEMORY : g->kind == KOF_EMU_OBS_IO ? KOF_INSPECT_EMU_IO :
		  g->kind == KOF_EMU_OBS_IMAGE ? KOF_INSPECT_EMU_IMAGE : g->kind == KOF_EMU_OBS_EXCEPTION ?
		  KOF_INSPECT_EMU_EXCEPTION : KOF_INSPECT_EMU_SEGMENT;
	put(&w->c[0], KOF_INSPECT_F_SEQ, "#%llu", (unsigned long long)g->first_seq);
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
	else if (g->kind == KOF_EMU_OBS_MEMORY)
		row_memory(w, g, caps);
	else
		row_other(w, g);
	if (g->in_call && g->abi && g->kind != KOF_EMU_OBS_CALL && g->kind != KOF_EMU_OBS_MEMORY) {
		put(d, 0, " via ");
		put_call_name(d, g, caps != NULL);
	}
	if (caps && g->stopped)
		put(d, KOF_INSPECT_F_MINOR, " [stop=%s]", kgenome_emu_stop_name((enum kgenome_emu_stop)g->stop));
	if (g->count > 1 || g->saturated)
		put(d, KOF_INSPECT_F_MINOR, " (%u%s times)", g->count, g->saturated ? "+" : "");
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
			put(&x, KOF_INSPECT_F_SEQ, "#%llu", (unsigned long long)t->seq);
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
				put(&x, KOF_INSPECT_F_SEQ, "#%llu", (unsigned long long)a->seq);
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
		say(r, KOF_INSPECT_EMU_WARN, "Trace incomplete from #%llu", (unsigned long long)p->first_missing_seq);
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

		if (g->kind == KOF_EMU_OBS_EXEC && (g->flags & KOF_EMU_X_WRITTEN)) {
			say(r, KOF_INSPECT_EMU_LEAD, "Execution at a written byte (#%llu)", (unsigned long long)g->first_seq);
			break;
		}
	}
	for (i = 0; i < p->n_group; i++)
		if (p->group[i].cap == KGENOME_NUCLEO_ANTI_DEBUG) {
			say(r, KOF_INSPECT_EMU_LEAD, "Lead: debugger query at #%llu", (unsigned long long)p->group[i].first_seq);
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
		uint64_t stack_groups = 0, stack_events = 0;
		struct row *w;
		uint32_t n = 0;

		summary(r, p);
		for (i = 0; i < p->n_group; i++)
			if (kof_emu_obs_stack_write(&p->group[i])) {
				stack_groups++;
				stack_events += p->group[i].count;
			}
		if (stack_groups)
			say(r, KOF_INSPECT_EMU_DETAIL, "Stack writes not listed: %llu in %llu places", (unsigned long long)stack_events,
			    (unsigned long long)stack_groups);
		if (!p->n_group)
			continue;
		/* KNOWN DEFECT EMU-REPORT-ROWS (2026-12-15, R) [sev L]: kof_inspect_emu_report allocates four text cells per group including hidden stack writes.
		 * Trigger: a profile dominated by stack writes, or a callback that already stopped during summary. The table can be allocated for no output.
		 * Fix: Honor r->stop immediately and size the table to n_group minus stack_groups. Preserve uses() when no rows are visible. */
		w = calloc(p->n_group, sizeof *w);
		if (!w) {
			say(r, KOF_INSPECT_EMU_WARN, "Events not shown: no memory for the table");
			continue;
		}
		for (i = 0; i < p->n_group; i++)
			if (!kof_emu_obs_stack_write(&p->group[i]))
				row_of(&w[n++], &p->group[i], caps);
		table(r, w, n);
		free(w);
		uses(r, p);
	}
}
