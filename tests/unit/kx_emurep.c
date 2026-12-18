/* Check live callback order against the CLI, including the final event.
 * The fixture is a small ELF that calls mmap then exit. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../kofexamine/kofinspect.h"
#include <celllysis/nucleo.h>

static int failures;
#define CK(cond, ...) do { if (!(cond)) { printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

#define MAXL 256
static char want[MAXL][200];
static unsigned n_want, objects, ended;
static uint64_t seq, rows;
static uint64_t row_seq[MAXL];     /* first_seq of live line n (1-based), to check a profile group's `row` against */

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

static void elf_code(uint8_t *f, uint32_t n, const uint8_t *code, uint32_t cn);

static void elf(uint8_t *f, uint32_t n)
{
	static const uint8_t code[] = {
		0x31, 0xff, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x07, 0x00, 0x00, 0x00, 0x41, 0xba, 0x22, 0x00, 0x00, 0x00,
		0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0xb8, 0x09, 0x00, 0x00, 0x00, 0x0f, 0x05,   /* mmap(0, 4K, RWX) */
		0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05                                                    /* exit(0) */
	};

	elf_code(f, n, code, sizeof code);
}

static void elf_code(uint8_t *f, uint32_t n, const uint8_t *code, uint32_t cn)
{
	memset(f, 0, n);
	memcpy(f, "\x7f" "ELF", 4);
	f[4] = 2; f[5] = 1; f[6] = 1;
	put16(f + 16, 2);
	put16(f + 18, 62);
	put32(f + 20, 1);
	put64(f + 24, 0x400000u + 0x100u);
	put64(f + 32, 64);
	put16(f + 52, 64);
	put16(f + 54, 56);
	put16(f + 56, 1);
	put32(f + 64, 1);
	put32(f + 68, 5);
	put64(f + 80, 0x400000u);
	put64(f + 88, 0x400000u);
	put64(f + 96, n);
	put64(f + 104, n);
	put64(f + 112, 0x1000);
	memcpy(f + 0x100, code, cn);
}

static int keep(void *u, const struct kof_inspect_line *ln)
{
	const char *text = ln->text;
	const int cut = ln->cut;

	(void)u;
	if (n_want < MAXL)
		snprintf(want[n_want++], sizeof want[0], "%s%s", text, cut ? "..." : "");
	return 1;
}

/* The first line of an event, whole (line_of keeps it until its next call) */
static int keep_all(void *u, const struct kof_inspect_line *ln)
{
	char **all = u;

	if (!*all)
		*all = strdup(ln->text);
	return 1;
}

static void on_live(const char *object, uint32_t run, const struct kof_emu_obs_group *g, void *u)
{
	CK(object && u && strcmp(object, u) == 0, "wrong object path");
	CK(run == 1 && !objects && !ended, "event outside the live run");
	CK(g->repeat ? g->count == g->repeat && g->first_seq < g->last_seq && g->first_seq > seq :
	   g->count == 1 && g->first_seq == g->last_seq && g->first_seq > seq, "event folded or out of order");
	seq = g->last_seq;
	CK(g->row == ++rows, "line %llu is numbered %llu: `row` counts the records delivered, not the emulator's events",
	   (unsigned long long)rows, (unsigned long long)g->row);
	if (rows < MAXL)
		row_seq[rows] = g->first_seq;
	if (g->kind == KOF_EMU_OBS_RUN_END)
		ended++;
	/* a row is an event (oc_emu_row): never a memory, image or segment record, never an exception after it was raised */
	CK(g->kind != KOF_EMU_OBS_MEMORY && g->kind != KOF_EMU_OBS_IMAGE && g->kind != KOF_EMU_OBS_SEGMENT &&
	   (g->kind != KOF_EMU_OBS_EXCEPTION || g->subkind == KOF_EMU_OBS_EXC_RAISED), "a record that is not a row was delivered");
	kof_inspect_emu_event(g, keep, NULL);
}

static int on_obj(const char *name, const void *b, uint64_t n, const struct kof_result *r, void *u)
{
	(void)b;
	(void)n;
	(void)u;
	if (!strstr(name, KOF_OBJ_SEP)) {
		objects++;
		CK(ended == 1, "object delivered before RUN_END");
		CK(r->n_emu_profile == 1 && r->emu_profile[0].events_seen == seq, "profile and live sequence disagree");
		/* a group's `row` is the live line that delivered its first event: groups are made in the order of their first lines */
		for (uint32_t i = 0; r->n_emu_profile == 1 && i < r->emu_profile[0].n_group; i++) {
			const struct kof_emu_obs_group *pg = &r->emu_profile[0].group[i];

			CK(pg->row >= 1 && pg->row <= rows && pg->row < MAXL && row_seq[pg->row] == pg->first_seq &&
			   (!i || pg->row > r->emu_profile[0].group[i - 1].row),
			   "group %u (seq %llu) has row %llu, not its first line", i, (unsigned long long)pg->first_seq,
			   (unsigned long long)pg->row);
		}
	}
	return 0;
}

static void check_description(void)
{
	struct kof_emu_obs_group g = { 0 };

	g.kind = KOF_EMU_OBS_EXEC;
	g.subkind = KOF_EMU_OBS_EXEC_LAYER;
	g.cap = KGENOME_NUCLEO_EXEC_REG;
	g.pc = 0x400091;
	g.va = 0x400000;
	g.span = 0x1000;
	g.src = 0x400088;
	g.prot = 7;
	g.flags = KOF_EMU_X_IMAGE | KOF_EMU_X_WRITTEN_PAGE;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[0], "Image+0x91 RWX [written page]") && !strstr(want[0], "decoded"), "page evidence: %s", want[0]);
	g.flags = KOF_EMU_X_IMAGE | KOF_EMU_X_BYTES_KNOWN | KOF_EMU_X_WRITTEN;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[1], "Image+0x91 RWX [written] same region, page writer=0x400088") && !strstr(want[1], "decoded"), "byte evidence: %s", want[1]);
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_CALL;
	g.id = 41;
	g.abi = KOF_EMU_ABI_LINUX;
	g.model = KOF_EMU_UNMODELLED;
	g.name = "socket";
	g.bits = 32;
	g.ret_first = 0xffffffda;
	g.n_failed = 1;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[2], "syscall[41] socket(...) = -ENOSYS [unmodelled]"), "32-bit errno: %s", want[2]);
	g.bits = 64;
	g.ret_first = (uint64_t)-38;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[3], "syscall[41] socket(...) = -ENOSYS [unmodelled]"), "64-bit errno: %s", want[3]);
	g.ret_first = 0xffffffda;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[4], " = 0xffffffda"), "64-bit pointer truncated: %s", want[4]);
	/* A ROW CARRIES WHAT HAPPENED INSIDE IT (owner, 2026-12-16: one row per event, its word what the called function does): the
	 * copy's destination is the memcpy row's place and permission, no row of its own; a write, a segment read, a store quota
	 * marker are no rows (objctx_emu_obs.c, oc_emu_row) and the viewer has no words for them. */
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_CALL;
	g.abi = KOF_EMU_ABI_LIBC;
	g.name = "memcpy";
	g.model = KOF_EMU_MODELLED;
	g.cap = KGENOME_NUCLEO_MEM_COPY;
	g.bits = 64;
	g.n_success = 1;
	g.ret_first = 0x40008f;
	g.prot = 7;
	g.place = KOF_EMU_M_IN_IMAGE;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[5], "  mem-copy  ") && strstr(want[5], "memcpy(...) = 0x40008f Image RWX") && !strstr(want[5], "dst="),
	   "copy in its call: %s", want[5]);
	g.name = "malloc";
	g.cap = KGENOME_NUCLEO_HEAP;
	g.ret_first = 0x30000000;
	g.prot = 6;
	g.place = KOF_EMU_M_IN_ALLOC | KOF_EMU_M_IMAGE_HEAD;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[6], "  mem-alloc-heap  malloc(...) = 0x30000000 Allocation RW- [MZ/ELF magic]"), "heap in its call: %s", want[6]);
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_CALL;
	g.abi = KOF_EMU_ABI_WINAPI;
	g.name = "GetProcAddress";
	g.model = KOF_EMU_MODELLED;
	g.bits = 32;
	g.n_success = 1;
	g.ret_first = 0x30;
	g.mech = KOF_EMU_I_MISS;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[7], "  -  ") && strstr(want[7], "GetProcAddress(...) = 0x30 [missing import]"), "image answer in its call: %s", want[7]);
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_RUN_END;
	g.first_insn = 7932;
	g.va = 0x284b50;
	snprintf(g.text, sizeof g.text, "fetch");
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[8], "  run-end  ") && strstr(want[8], " (7932 instructions): fetch at 0x284b50"), "fault in the end: %s", want[8]);
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_EXEC;
	g.subkind = KOF_EMU_OBS_EXEC_ENTER;
	g.prot = 5;
	g.flags = KOF_EMU_X_STACK;
	g.cap = KGENOME_NUCLEO_EXEC_REG;
	g.src = 0x2030;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[9], "Stack R-X enter, branch from 0x2030") && !strstr(want[9], "writer"), "branch: %s", want[9]);
	/* the peer a socket call was given, as the engine read it (net_*): IPv4, and IPv6 with its longest zero run as "::" */
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_CALL;
	g.abi = KOF_EMU_ABI_LINUX;
	g.id = 42;
	g.name = "connect";
	g.model = KOF_EMU_MODELLED;
	g.bits = 64;
	g.n_success = 1;
	g.net_family = KOF_EMU_NET_IPV4;
	g.net_port = 4444;
	memcpy(g.net_addr, "\xc0\xa8\x32\xc0", 4);
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[10], " peer=192.168.50.192:4444"), "IPv4 peer: %s", want[10]);
	{
		static const struct { uint8_t a[16]; const char *txt; } v6[] = {
			{ { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 }, " peer=[2001:db8::1]:443" },
			{ { 0 }, " peer=[::]:443" },
			{ { [15] = 1 }, " peer=[::1]:443" },
			{ { 0, 1, [15] = 0 }, " peer=[1::]:443" },
			{ { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1 }, " peer=[2001:db8:0:1:1:1:1:1]:443" },
			{ { 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3 }, " peer=[1:0:0:2::3]:443" },
		};
		unsigned k;

		g.net_family = KOF_EMU_NET_IPV6;
		g.net_port = 443;
		for (k = 0; k < sizeof v6 / sizeof v6[0]; k++) {
			memcpy(g.net_addr, v6[k].a, 16);
			kof_inspect_emu_event(&g, keep, NULL);
			CK(strstr(want[11 + k], v6[k].txt), "IPv6 peer %u: %s", k, want[11 + k]);
		}
	}
	g.net_family = 0;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(!strstr(want[17], "peer="), "no peer read: %s", want[17]);
	/* a name the program asked for: a connect to the resolver's answer, and a DNS query */
	g.net_family = KOF_EMU_NET_IPV4;
	g.net_port = 8080;
	memcpy(g.net_addr, "\xc6\x12\x00\x01", 4);
	snprintf(g.text, sizeof g.text, "evil.example.org");
	g.flags = KOF_EMU_C_RESOLVED;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[18], " peer=evil.example.org:8080 [resolved]") && !strstr(want[18], "198.18") &&
	   !strstr(want[18], "slot["), "resolved name: %s", want[18]);
	g.net_port = 53;
	memcpy(g.net_addr, "\x7f\x00\x00\x01", 4);
	snprintf(g.text, sizeof g.text, "c2.example.net");
	g.flags = KOF_EMU_C_DNS_QUERY;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[19], " peer=127.0.0.1:53 query=\"c2.example.net\"") && !strstr(want[19], "slot["),
	   "dns query: %s", want[19]);
	/* an entry whose branch was decoded: the branch first, then the region, then where it ran ("enter, branch" is not said) */
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_EXEC;
	g.subkind = KOF_EMU_OBS_EXEC_ENTER;
	g.pc = g.va = 0x7f0000000000ull;
	g.span = 0x1000;
	g.prot = 7;
	g.flags = KOF_EMU_X_DYNAMIC;
	g.cap = KGENOME_NUCLEO_EXEC_REG;
	g.src = g.via_at = 0x4001b5;
	g.via_len = 2;
	g.via_mode = 64;
	memcpy(g.via_code, "\xff\xe6", 2);
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[20], "  JMP rsi Allocation+0x0 RWX from 0x4001b5") && !strstr(want[20], "enter"), "branch first: %s", want[20]);
	/* the address column fits a 64-bit mapping: its capability starts where it does on a row with no address ("-") */
	CK(strstr(want[9], "exec-memory") && strstr(want[20], "exec-memory") &&
	   strstr(want[20], "exec-memory") - want[20] == strstr(want[9], "exec-memory") - want[9],
	   "column moved: [%s] [%s]", want[9], want[20]);
	/* an allocation made inside a call is the call's row: its answer and the permission of what it mapped, no "<range> via <call>" */
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_CALL;
	g.pc = 0x40014a;
	g.cap = KGENOME_NUCLEO_ALLOC;
	g.model = KOF_EMU_MODELLED;
	g.n_success = 1;
	g.ret_first = 0x7f0000000000ull;
	g.prot = 7;
	g.place = 0;
	g.abi = KOF_EMU_ABI_LINUX;
	g.id = 9;
	g.name = "mmap";
	g.bits = 64;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[21], "  syscall[09] mmap(...) = 0x7f0000000000 RWX") && !strstr(want[21], " via ") &&
	   !strstr(want[21], "bytes"), "allocation in a call: %s", want[21]);
	n_want = 0;
}

/*
 * A STRING IN AN ARGUMENT'S PLACE (owner, 2026-12-16: "cho vào trong parameter mà string cũng giới hạn 40 character như cũ"; the
 * "-> printed" annotation was not asked for and is gone): the group's text, at most KOF_EMU_PROF_TEXT - 1 bytes and "..." when
 * cut, its bytes escaped so a line stays one line; a write's buffer in the buffer's place under the same bound. Nothing is said
 * after the answer about what a call printed or built.
 */
static char *line_of(const struct kof_emu_obs_group *g)
{
	static char *all;

	free(all);
	all = NULL;
	kof_inspect_emu_event(g, keep_all, &all);
	static char none[1];

	return all ? all : none;
}

static void check_said(void)
{
	static char long_text[300];
	static const uint8_t bin[] = { 'o', 'k', '\n', 0x01, '"', '\\', 0xff };
	struct kof_emu_obs_group g;
	char *l;

	memset(long_text, 'z', 299);
	long_text[10] = '\n';
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_CALL;
	g.abi = KOF_EMU_ABI_LIBC;
	g.model = KOF_EMU_MODELLED;
	g.bits = 64;
	g.n_arg = 1;
	g.arg_count_known = 1;
	g.count = 1;
	g.n_success = 1;
	g.name = "puts";
	g.ret_first = 301;
	memcpy(g.text, long_text, sizeof g.text - 1u);      /* the engine's key: the first 39 bytes, the rest cut */
	g.text_cut = 1;
	g.text_full = long_text;                            /* the stream's whole text: not what an argument shows */
	g.text_full_len = 299;
	g.data_kind = KOF_EMU_D_PRINTED;
	g.data = (const uint8_t *)long_text;
	g.data_len = g.data_total = 299;
	l = line_of(&g);
	CK(strstr(l, "puts(\"zzzzzzzzzz\\nzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"...) = 0x12d") && !strchr(l, '\n'),
	   "argument: 39 bytes, escaped, cut: %s", l);
	CK(!strstr(l, "printed") && !strstr(l, " -> "), "said after the answer: %s", l);
	g.name = "sprintf";
	g.text[0] = 0;
	g.text_cut = 0;
	g.data_kind = KOF_EMU_D_BUILT;
	g.data = bin;
	g.data_len = sizeof bin;
	g.data_total = 5000;
	l = line_of(&g);
	CK(!strstr(l, "built") && !strstr(l, " -> ") && !strstr(l, "ok"), "what was built is said: %s", l);
	memset(&g, 0, sizeof g);              /* write: its buffer in its place */
	g.kind = KOF_EMU_OBS_CALL;
	g.abi = KOF_EMU_ABI_LINUX;
	g.model = KOF_EMU_MODELLED;
	g.bits = 64;
	g.id = 1;
	g.name = "write";
	g.n_arg = 3;
	g.arg_count_known = 1;
	g.arg[0] = 1;
	g.arg[1] = 0x600000;
	g.arg[2] = 7;
	g.count = 1;
	g.n_success = 1;
	g.ret_first = 7;
	g.data_kind = KOF_EMU_D_WRITTEN;
	g.data = bin;
	g.data_len = g.data_total = sizeof bin;
	l = line_of(&g);
	CK(strstr(l, "write(0x1, \"ok\\n\\x01\\\"\\\\\\xff\", 0x7) = 0x7") && !strstr(l, "0x600000") && !strstr(l, "-> "),
	   "write's buffer in place: %s", l);
	g.data = (const uint8_t *)long_text + 11;           /* 60 bytes: the first 39 and "..." */
	g.data_len = g.data_total = 60;
	l = line_of(&g);
	CK(strstr(l, "write(0x1, \"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"..., 0x7)") != NULL, "write's buffer: 39 bytes: %s", l);
	g.data_len = 7;                                     /* kept 7 of 60: cut */
	l = line_of(&g);
	CK(strstr(l, "write(0x1, \"zzzzzzz\"..., 0x7)") != NULL, "write's buffer kept short: %s", l);
}

/*
 * THE ARGUMENTS IN THEIR PLACES (owner, 2026-12-15): "read(...) = 0x400 slot[1]="vertical-tab"" was the old contents of read's
 * buffer under a slot word. A known argument is written in its place, its string there when it is the call's input; one not
 * known is "...", and so is the rest when the count is not the interface's; what the call wrote is said after its answer.
 */
static void check_args(void)
{
	struct kof_emu_obs_group g = { 0 };

	n_want = 0;
	g.kind = KOF_EMU_OBS_CALL;
	g.abi = KOF_EMU_ABI_LINUX;
	g.model = KOF_EMU_MODELLED;
	g.bits = 64;
	g.n_arg = 6;
	g.arg[0] = 3;
	g.arg[1] = 0x600000;
	g.arg[2] = 0x400;
	g.arg[3] = 0x4141;                      /* a register past the arguments: never written */
	g.name = "read";
	g.ret_first = 0x400;
	g.n_success = 1;
	g.count = 1;
	g.arg_known = 3;
	snprintf(g.text, sizeof g.text, "unable to bind socket");
	g.code = 1;
	g.flags = KOF_EMU_C_OUT;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[0], "syscall[00] read(0x3, 0x600000) = 0x400 -> arg[1]=\"unable to bind socket\"") &&
	   !strstr(want[0], "slot") && !strstr(want[0], "0x4141"), "read's buffer: %s", want[0]);
	g.name = "write";
	g.id = 1;
	snprintf(g.text, sizeof g.text, "out-text");
	g.flags = KOF_EMU_C_WRITTEN;
	g.ret_first = 8;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[1], "syscall[01] write(0x3, \"out-text\") = 0x8 [written page]") && !strstr(want[1], "->"),
	   "input in place: %s", want[1]);
	g.arg_known = 6;                        /* the first not known, the second and third known */
	g.text[0] = 0;
	g.flags = 0;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[2], "syscall[01] write(..., 0x600000, 0x400) = 0x8"), "unknown first: %s", want[2]);
	g.arg_known = 0;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[3], "syscall[01] write(...) = 0x8"), "nothing known: %s", want[3]);
	g.abi = KOF_EMU_ABI_LIBC;               /* an import with its count: every argument, no trailing "...", no syscall word */
	g.arg_count_known = 1;
	g.n_arg = 3;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[4], " write(0x3, 0x600000, 0x400) = 0x8") && !strstr(want[4], "syscall") && !strstr(want[4], "..."),
	   "count known: %s", want[4]);
	/* the peer in the place of the argument that is its address; beside the call only when no argument is (socketcall) */
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_CALL;
	g.abi = KOF_EMU_ABI_LINUX;
	g.model = KOF_EMU_MODELLED;
	g.bits = 64;
	g.id = 42;
	g.name = "connect";
	g.n_arg = 6;
	g.arg[0] = 3;
	g.arg[1] = 0x7ffffff7ee40ull;
	g.arg_known = 1;
	g.count = 1;
	g.n_success = 1;
	g.net_family = KOF_EMU_NET_IPV4;
	g.net_port = 4444;
	memcpy(g.net_addr, "\x7f\x00\x00\x01", 4);
	g.net_arg = 2;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[5], "syscall[42] connect(0x3, 127.0.0.1:4444) = 0") && !strstr(want[5], "peer=") &&
	   !strstr(want[5], "0x7ffffff7ee40"), "peer in place: %s", want[5]);
	snprintf(g.text, sizeof g.text, "evil.example.org");
	g.flags = KOF_EMU_C_RESOLVED;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[6], "connect(0x3, evil.example.org:4444) = 0 [resolved]") && !strstr(want[6], "peer="),
	   "resolved in place: %s", want[6]);
	g.net_arg = 0;
	g.text[0] = 0;
	g.flags = 0;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[7], "connect(0x3) = 0 peer=127.0.0.1:4444"), "no argument is the address: %s", want[7]);
	check_said();
	n_want = 0;
}

/*
 * A REPEAT IS ONE RECORD (owner, 2026-12-15): the same call at the same site with the same answer, five times in a loop, is
 * delivered once and then said by one record, `repeat` 4, printed "Event repeated 4 times"; the run's end after it is its own
 * event. The call is write(1, buf, 0): a call with a word (mem-write). getpid and exit have none and are no rows (oc_emu_row,
 * 2026-12-16), so they could not be the subject.
 */
struct rep_seen { unsigned n_w1, n_w2, n_rep, rep_n, rep_len, order_ok, n_end; uint64_t seq; char text[200]; };

static int keep_rep(void *u, const struct kof_inspect_line *ln)
{
	struct rep_seen *r = u;

	snprintf(r->text, sizeof r->text, "%s", ln->text);
	return 1;
}

static void on_rep(const char *object, uint32_t run, const struct kof_emu_obs_group *g, void *u)
{
	struct rep_seen *r = u;

	(void)object;
	(void)run;
	CK(g->first_seq > r->seq, "repeat stream out of order");
	r->seq = g->last_seq;
	if (g->kind == KOF_EMU_OBS_RUN_END)
		r->n_end++;
	if (g->kind != KOF_EMU_OBS_CALL)
		return;
	if (g->repeat) {
		r->n_rep++;
		r->rep_n = g->repeat;
		r->rep_len = g->repeat_len;
		r->order_ok = r->n_w1 == 1 && !r->n_end && g->id == 1u && g->arg[0] == 1u;   /* the record carries the cycle's first event */
		kof_inspect_emu_event(g, keep_rep, r);
	} else if (g->id == 1u && g->arg[0] == 1u) {
		r->n_w1++;
	} else if (g->id == 1u && g->arg[0] == 2u) {
		r->n_w2++;
	}
}

static void check_repeat(kof_engine *eng)
{
	static const uint8_t code[] = {
		0xbb, 0x05, 0x00, 0x00, 0x00,                   /* mov ebx, 5 */
		0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00,     /* L: write(1, */
		0x31, 0xd2, 0x48, 0x8d, 0x74, 0x24, 0xf0, 0x0f, 0x05,           /* rsp-16, 0) */
		0xff, 0xcb, 0x75, 0xe9,                         /* dec ebx; jnz L */
		0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05    /* exit(0) */
	};
	static uint8_t f[0x200];
	struct rep_seen r;
	struct kof_scan_option o;
	kof_scanner *sc = kscan_new(eng);

	if (!sc)
		return;
	memset(&r, 0, sizeof r);
	elf_code(f, sizeof f, code, sizeof code);
	memset(&o, 0, sizeof o);
	o.heur_level = KOF_HEUR_LEVEL_MAX;
	o.emu_use = KOF_EMU_ONLY;
	kscan_on_emu(sc, on_rep, &r);
	(void)kscan_bytes(sc, f, sizeof f, "rep", &o, NULL, NULL);
	kscan_free(sc);
	printf("  repeat: write=%u repeat-records=%u repeat=%u end=%u row=\"%s\"\n", r.n_w1, r.n_rep, r.rep_n, r.n_end, r.text);
	CK(r.n_w1 == 1 && r.n_rep == 1 && r.rep_n == 4u && r.order_ok && r.n_end == 1, "five equal calls are not one event and one repeat of 4");
	CK(r.rep_len == 1u && strstr(r.text, "Event repeated 4 times") != NULL, "repeat row: %s", r.text);
}

/*
 * A REGISTER PAST THE CALL'S ARGUMENTS IS NOT PART OF IT (owner, 2026-12-16, sample 3ff6b428...: ~5000 readv(3, iov, 2) at one
 * site printed as runs of equal rows broken by "Event repeated n" and "Last 2 events repeated 1 times", because r10, r8, r9 -
 * arg[3..5], which no report writes - differed from call to call). write(1, rsp-16, 0) five times with r10 = the loop counter
 * is one event and a repeat of 4, as with r10 unchanged.
 */
static void check_repeat_stale(kof_engine *eng)
{
	static const uint8_t code[] = {
		0xbb, 0x05, 0x00, 0x00, 0x00,                   /* mov ebx, 5 */
		0x49, 0x89, 0xda,                               /* L: mov r10, rbx (not an argument of write) */
		0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00,     /* write(1, */
		0x31, 0xd2, 0x48, 0x8d, 0x74, 0x24, 0xf0, 0x0f, 0x05,           /* rsp-16, 0) */
		0xff, 0xcb, 0x75, 0xe6,                         /* dec ebx; jnz L */
		0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05    /* exit(0) */
	};
	static uint8_t f[0x200];
	struct rep_seen r;
	struct kof_scan_option o;
	kof_scanner *sc = kscan_new(eng);

	if (!sc)
		return;
	memset(&r, 0, sizeof r);
	elf_code(f, sizeof f, code, sizeof code);
	memset(&o, 0, sizeof o);
	o.heur_level = KOF_HEUR_LEVEL_MAX;
	o.emu_use = KOF_EMU_ONLY;
	kscan_on_emu(sc, on_rep, &r);
	(void)kscan_bytes(sc, f, sizeof f, "rep-stale", &o, NULL, NULL);
	kscan_free(sc);
	printf("  repeat, r10 moving: write=%u repeat-records=%u repeat=%u end=%u row=\"%s\"\n", r.n_w1, r.n_rep, r.rep_n, r.n_end, r.text);
	CK(r.n_w1 == 1 && r.n_rep == 1 && r.rep_n == 4u && r.rep_len == 1u && r.order_ok && r.n_end == 1,
	   "five calls equal in their arguments, r10 moving, are not one event and one repeat of 4");
}

/* A CYCLE IS FOLDED AS ONE (owner, 2026-12-15, sample 458e3e66...: stub entry, pthread_cond_wait, return - three records
 * a turn): write(1) then write(2), five turns, is the two delivered once, then "Last 2 events repeated 4 times", then the end. */
static void check_cycle(kof_engine *eng)
{
	static const uint8_t code[] = {
		0xbb, 0x05, 0x00, 0x00, 0x00,                   /* mov ebx, 5 */
		0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00,     /* L: write(1, */
		0x31, 0xd2, 0x48, 0x8d, 0x74, 0x24, 0xf0, 0x0f, 0x05,           /* rsp-16, 0) */
		0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x02, 0x00, 0x00, 0x00,     /* write(2, */
		0x31, 0xd2, 0x48, 0x8d, 0x74, 0x24, 0xf0, 0x0f, 0x05,           /* rsp-16, 0) */
		0xff, 0xcb, 0x75, 0xd6,                         /* dec ebx; jnz L */
		0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05    /* exit(0) */
	};
	static uint8_t f[0x200];
	struct rep_seen r;
	struct kof_scan_option o;
	kof_scanner *sc = kscan_new(eng);

	if (!sc)
		return;
	memset(&r, 0, sizeof r);
	elf_code(f, sizeof f, code, sizeof code);
	memset(&o, 0, sizeof o);
	o.heur_level = KOF_HEUR_LEVEL_MAX;
	o.emu_use = KOF_EMU_ONLY;
	kscan_on_emu(sc, on_rep, &r);
	(void)kscan_bytes(sc, f, sizeof f, "cycle", &o, NULL, NULL);
	kscan_free(sc);
	printf("  cycle: write1=%u write2=%u repeat-records=%u repeat=%u len=%u end=%u row=\"%s\"\n", r.n_w1, r.n_w2, r.n_rep,
	       r.rep_n, r.rep_len, r.n_end, r.text);
	CK(r.n_w1 == 1 && r.n_w2 == 1 && r.n_rep == 1 && r.rep_n == 4u && r.rep_len == 2u && r.order_ok && r.n_end == 1,
	   "five turns of two calls are not two events and one repeat of 4");
	CK(strstr(r.text, "Last 2 events repeated 4 times") != NULL, "cycle row: %s", r.text);
}

/*
 * A REPEAT HOLDS THE SAME BYTES (owner, 2026-12-16 "lấy được đầy đủ"): write(1, buf, 2) at one site with one answer, four
 * turns, the buffer "ab" three times and "cd" the fourth. The fold compares what the call wrote: "ab" once, a repeat of 2,
 * then "cd" as an event of its own; folded by site and answer alone, "cd" was hidden inside a repeat of 3.
 */
struct said_seen { unsigned n_write, n_rep, rep_n, n_exit; char data[4][8]; uint64_t seq; };

static void on_said(const char *object, uint32_t run, const struct kof_emu_obs_group *g, void *u)
{
	struct said_seen *r = u;

	(void)object;
	(void)run;
	CK(g->kind != KOF_EMU_OBS_MEMORY, "a memory record was delivered (it is a row's, oc_emu_row)");
	CK(g->first_seq > r->seq, "said stream out of order");
	r->seq = g->last_seq;
	if (g->kind == KOF_EMU_OBS_RUN_END)
		r->n_exit++;            /* exit has no word: the run's end says it */
	if (g->kind != KOF_EMU_OBS_CALL)
		return;
	if (g->repeat) {
		r->n_rep++;
		r->rep_n = g->repeat;
	} else if (g->id == 1u) {
		if (r->n_write < 4u && g->data_kind == KOF_EMU_D_WRITTEN && g->data && g->data_len < sizeof r->data[0])
			memcpy(r->data[r->n_write], g->data, (size_t)g->data_len);
		r->n_write++;
	}
}

static void check_said_fold(kof_engine *eng)
{
	static const uint8_t code[] = {
		0xbb, 0x04, 0x00, 0x00, 0x00,                           /* mov ebx, 4 */
		0x66, 0xc7, 0x44, 0x24, 0xf0, 0x61, 0x62,               /* mov word [rsp-16], "ab" */
		0x83, 0xfb, 0x01, 0x75, 0x07,                           /* L: cmp ebx, 1; jne S */
		0x66, 0xc7, 0x44, 0x24, 0xf0, 0x63, 0x64,               /* mov word [rsp-16], "cd" */
		0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00,     /* S: write(1, */
		0x48, 0x8d, 0x74, 0x24, 0xf0, 0xba, 0x02, 0x00, 0x00, 0x00,     /* rsp-16, 2) */
		0x0f, 0x05, 0xff, 0xcb, 0x75, 0xda,                     /* syscall; dec ebx; jnz L */
		0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05    /* exit(0) */
	};
	static uint8_t f[0x200];
	struct said_seen r;
	struct kof_scan_option o;
	kof_scanner *sc = kscan_new(eng);

	if (!sc)
		return;
	memset(&r, 0, sizeof r);
	elf_code(f, sizeof f, code, sizeof code);
	memset(&o, 0, sizeof o);
	o.heur_level = KOF_HEUR_LEVEL_MAX;
	o.emu_use = KOF_EMU_ONLY;
	kscan_on_emu(sc, on_said, &r);
	(void)kscan_bytes(sc, f, sizeof f, "said", &o, NULL, NULL);
	kscan_free(sc);
	printf("  said: write=%u [%s] [%s] repeat-records=%u repeat=%u exit=%u\n", r.n_write, r.data[0], r.data[1], r.n_rep, r.rep_n,
	       r.n_exit);
	CK(r.n_write == 2u && !strcmp(r.data[0], "ab") && !strcmp(r.data[1], "cd") && r.n_rep == 1u && r.rep_n == 2u && r.n_exit == 1u,
	   "a write of other bytes was folded into a repeat");
}

/*
 * THE END CARRIES THE FAULT (owner, 2026-12-16: the phases of an exception are not rows; the end is the event): a read of an
 * unmapped address ends the run, and the RUN_END row says what the fault was and where (oc_emu_collect), with nothing after it.
 */
struct end_seen { unsigned n_end, n_exc_late; uint64_t va; char text[KOF_EMU_PROF_TEXT]; };

static void on_end(const char *object, uint32_t run, const struct kof_emu_obs_group *g, void *u)
{
	struct end_seen *r = u;

	(void)object;
	(void)run;
	if (g->kind == KOF_EMU_OBS_EXCEPTION && g->subkind != KOF_EMU_OBS_EXC_RAISED)
		r->n_exc_late++;
	if (g->kind != KOF_EMU_OBS_RUN_END)
		return;
	r->n_end++;
	r->va = g->va;
	memcpy(r->text, g->text, sizeof r->text);
}

static void check_fault_end(kof_engine *eng)
{
	static const uint8_t code[] = { 0x48, 0x8b, 0x04, 0x25, 0x34, 0x12, 0x00, 0x00 };   /* mov rax, [0x1234] */
	static uint8_t f[0x200];
	struct end_seen r;
	struct kof_scan_option o;
	kof_scanner *sc = kscan_new(eng);

	if (!sc)
		return;
	memset(&r, 0, sizeof r);
	elf_code(f, sizeof f, code, sizeof code);
	memset(&o, 0, sizeof o);
	o.heur_level = KOF_HEUR_LEVEL_MAX;
	o.emu_use = KOF_EMU_ONLY;
	kscan_on_emu(sc, on_end, &r);
	(void)kscan_bytes(sc, f, sizeof f, "fault", &o, NULL, NULL);
	kscan_free(sc);
	printf("  fault end: ends=%u va=%#llx text=\"%s\" late-exception-rows=%u\n", r.n_end, (unsigned long long)r.va, r.text,
	       r.n_exc_late);
	CK(r.n_end == 1 && r.va == 0x1234 && r.text[0] && !r.n_exc_late, "the end does not carry the fault it ended at");
}

/* A file's whole text (NULL when it cannot be read). */
static char *slurp(const char *p)
{
	FILE *lf = fopen(p, "rb");
	char *lb = lf ? calloc(1, 1u << 20) : NULL;

	if (lb)
		(void)fread(lb, 1, (1u << 20) - 1u, lf);
	if (lf)
		fclose(lf);
	return lb;
}

static char *run(const char *cmd)
{
	char full[1024];
	size_t cap = 1u << 16, n = 0, r;
	char *buf = malloc(cap);
	FILE *p;

	snprintf(full, sizeof full, "ulimit -v 4194304; timeout -s KILL 120 %s 2>&1", cmd);
	p = popen(full, "r");
	if (!p || !buf) {
		free(buf);
		return NULL;
	}
	while ((r = fread(buf + n, 1, cap - n - 1u, p)) > 0)
		n += r;
	pclose(p);
	buf[n] = 0;
	return buf;
}

int main(void)
{
	static uint8_t f[0x200];
	char dir[64], path[128], cmd[1024];
	const char *db = "build/release/databases";
	struct kof_scan_option o;
	kof_engine *eng;
	kof_scanner *sc;
	FILE *w;
	char *out, *at;
	unsigned i, mmap_seen = 0;

	if (access("build/release/bin/kofexaminer", X_OK) || !(eng = keng_open(db))) {
		printf("kx_emurep: kofexaminer or %s not built\n", db);
		return 2;
	}
	check_description();
	check_args();
	check_repeat(eng);
	check_repeat_stale(eng);
	check_cycle(eng);
	check_said_fold(eng);
	check_fault_end(eng);
	elf(f, sizeof f);
	snprintf(dir, sizeof dir, "build/kof_kxemu_XXXXXX");
	if (!mkdtemp(dir)) {
		printf("kx_emurep: no scratch directory\n");
		return 2;
	}
	snprintf(path, sizeof path, "%s/obj.elf", dir);
	w = fopen(path, "wb");
	if (!w || fwrite(f, 1, sizeof f, w) != sizeof f) {
		printf("kx_emurep: cannot write %s\n", path);
		return 2;
	}
	fclose(w);
	/* the engine, as the examiner asks it (kex_unpack_pass with --emu) */
	sc = kscan_new(eng);
	memset(&o, 0, sizeof o);
	o.heur_level = KOF_HEUR_LEVEL_MAX;
	o.emu_use = KOF_EMU_ONLY;
	kof_inspect_emu_event(NULL, keep, NULL);
	kscan_on_emu(sc, on_live, path);
	(void)kscan_bytes(sc, f, sizeof f, path, &o, on_obj, NULL);
	CK(objects == 1 && ended == 1, "missing live observations or root object");
	kscan_on_emu(sc, NULL, NULL);
	(void)kscan_bytes(sc, f, sizeof f, path, &o, NULL, NULL);
	kscan_free(sc);
	keng_close(eng);
	for (i = 0; i < n_want; i++)
		mmap_seen += strstr(want[i], "mmap") != NULL;
	CK(n_want >= 3 && mmap_seen >= 1, "the engine's report is not the run's (%u lines, mmap %u)", n_want, mmap_seen);

	snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --no-color --emu --db %s %s", db, path);
	out = run(cmd);
	CK(out != NULL, "cannot run kofexaminer");
	if (out) {
		at = strstr(out, "\n  emulator  (the file)\n");
		CK(at != NULL, "no emulator block for the file:\n%s", out);
		CK(!strstr(out, "via syscall[09] mmap") && strstr(out, "mem-alloc-exec  syscall[09] mmap(0, 0x1000, 0x7, ") && strstr(out, ") = 0x7f0000000000 RWX\n") &&
		   !strstr(out, "exit(") && strstr(out, "run-end"),
		   "missing call, pointer result, permission or run end; or exit (no word) listed:\n%s", at ? at : out);
		CK(!strstr(out, "Where the bytes came from") && !strstr(out, "Lead:") && !strstr(out, "completed"),
		   "profile summary leaked into --emu");
		/* the "#" of a row is the row's number (the engine's `row`): 1, 2, 3.. in the order printed, not the emulator's event seq */
		{
			const char *l = at;
			unsigned long next = 1, nrow = 0;

			while (l && (l = strstr(l, "\n      #")) != NULL) {
				char *e;
				const unsigned long v = strtoul(l + 8, &e, 10);

				l += 8;
				if (e == l)
					continue;       /* the column header */
				CK(v == next, "row %lu is numbered #%lu:\n%s", next, v, at);
				next = v + 1u;
				nrow++;
			}
			CK(nrow >= 2, "fewer than two numbered rows (%lu)", nrow);
		}
		for (i = 0; at && i < n_want; i++) {
			char line[220];

			snprintf(line, sizeof line, "\n      %s\n", want[i]);
			if (!i)
				at = strchr(at + 1, '\n');
			if (!at || strncmp(at, line, strlen(line)))
				at = NULL;
			CK(at != NULL, "line %u of the engine's report is not printed in order: %s", i, want[i]);
			if (at)
				at += strlen(line) - 1;
		}
		free(out);
	}
	snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --no-color --db %s %s", db, path);
	out = run(cmd);
	if (out) {
		CK(!strstr(out, "\n  emulator  "), "without --emu the examiner printed a run");
		free(out);
	}
	snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --emu %s", path);
	out = run(cmd);
	if (out) {
		CK(strstr(out, "--emu needs --db") != NULL, "--emu without --db is not refused");
		free(out);
	}
	/* --log <file> (owner, 2026-12-16 "lưu log file", then "chức năng ghi log phải ghi full text vào log file"): the screen as
	 * before and the same run in the file, whole and uncoloured. --slog <file> ("silent nhưng có log ... chỉ áp dụng cho đoạn
	 * emu"): the file the same, the emulator's lines kept off the screen and nothing else. --width <n> cuts an emulator line on
	 * the screen ("..."), never another line and never the file; 0 cuts none. A --log or --slog with no file, both, or a --width
	 * that is not a number is refused. */
	{
		char logp[160], *plain, *lb;

		snprintf(logp, sizeof logp, "%s/run.log", dir);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --no-color --emu --db %s %s", db, path);
		plain = run(cmd);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --no-color --emu --db %s %s --log %s", db, path, logp);
		out = run(cmd);
		lb = slurp(logp);
		CK(plain && out && !strcmp(out, plain), "--log: the screen is not what it is without --log");
		CK(lb && plain && !strcmp(lb, plain), "--log: the file is not the screen's text");
		free(out);
		free(lb);
		unlink(logp);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --color --emu --db %s %s --log %s", db, path, logp);
		out = run(cmd);
		lb = slurp(logp);
		CK(out && strstr(out, "\033[") && lb && plain && !strcmp(lb, plain),
		   "--log: a coloured screen's file is not the plain run's text");
		free(out);
		free(lb);
		unlink(logp);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --no-color --emu --db %s %s --slog %s", db, path, logp);
		out = run(cmd);
		lb = slurp(logp);
		CK(out && !strstr(out, "emulator  (the file)") && !strstr(out, "syscall[") && strstr(out, "\n  unpacked  ") &&
		   strstr(out, "\n  anomalies "), "--slog: an emulator line on the screen, or another line missing:\n%s", out ? out : "");
		CK(lb && plain && !strcmp(lb, plain), "--slog: the file is not the whole run");
		free(out);
		free(lb);
		unlink(logp);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --no-color --emu --width 40 --db %s %s --log %s", db, path, logp);
		out = run(cmd);
		lb = slurp(logp);
		CK(out && !strstr(out, "mmap(0, 0x1000") && strstr(out, "\n      #1     0x400121        mem-allo...\n") &&
		   strstr(out, "UNCLAIMED=0 SLIB_CODE=0"), "--width 40: an emulator line not cut, or another line cut:\n%s", out ? out : "");
		CK(lb && plain && !strcmp(lb, plain), "--width: the file was cut");
		free(out);
		free(lb);
		unlink(logp);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --no-color --emu --width 0 --db %s %s", db, path);
		out = run(cmd);
		CK(out && plain && !strcmp(out, plain), "--width 0 cut a line");
		free(out);
		free(plain);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --emu --db %s %s --log", db, path);
		out = run(cmd);
		CK(out && strstr(out, "--log needs a file"), "--log with no file is not refused");
		free(out);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --emu --db %s %s --slog", db, path);
		out = run(cmd);
		CK(out && strstr(out, "--slog needs a file"), "--slog with no file is not refused");
		free(out);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --emu --db %s %s --log %s --slog %s", db, path, logp, logp);
		out = run(cmd);
		CK(out && strstr(out, "one of --log and --slog, once") && access(logp, F_OK), "--log with --slog is not refused");
		free(out);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --emu --db %s %s --width 4x", db, path);
		out = run(cmd);
		CK(out && strstr(out, "--width needs a number of columns"), "--width 4x is not refused");
		free(out);
	}
	unlink(path);
	rmdir(dir);
	printf("kx_emurep: %u live lines; %s\n", n_want, failures ? "FAIL" : "ok");
	return failures != 0;
}
