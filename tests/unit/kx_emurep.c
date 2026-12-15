/* Check live callback order against the CLI, including the final event.
 * The fixture is a small ELF that calls mmap then exit. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../kofexamine/kofinspect.h"

static int failures;
#define CK(cond, ...) do { if (!(cond)) { printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

#define MAXL 256
static char want[MAXL][200];
static unsigned n_want, objects, ended;
static uint64_t seq;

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

static void on_live(const char *object, uint32_t run, const struct kof_emu_obs_group *g, void *u)
{
	CK(object && u && strcmp(object, u) == 0, "wrong object path");
	CK(run == 1 && !objects && !ended, "event outside the live run");
	CK(g->repeat ? g->count == g->repeat && g->first_seq < g->last_seq && g->first_seq > seq :
	   g->count == 1 && g->first_seq == g->last_seq && g->first_seq > seq, "event folded or out of order");
	seq = g->last_seq;
	if (g->kind == KOF_EMU_OBS_RUN_END)
		ended++;
	if (kof_emu_obs_stack_write(g))
		return;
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
	}
	return 0;
}

static void check_description(void)
{
	struct kof_emu_obs_group g = { 0 };

	g.kind = KOF_EMU_OBS_EXEC;
	g.subkind = KOF_EMU_OBS_EXEC_LAYER;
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
	g.kind = KOF_EMU_OBS_SEGMENT;
	g.subkind = KOF_EMU_OBS_SEG_ACCESS;
	g.code = 5;
	g.va = 0x60;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[5], "gs:[0x60]") && !strstr(want[5], "read"), "segment access: %s", want[5]);
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_MEMORY;
	g.subkind = KOF_EMU_OBS_MEM_WRITE;
	g.pc = 0x400088;
	g.buf = 0x400000;
	g.va = 0x40008f;
	g.span = 4;
	g.prot = 7;
	g.flags = KOF_EMU_M_IN_IMAGE;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[6], "0x400088") && strstr(want[6], "dst=Image[0x40008f..0x400092] RWX (4 bytes)") &&
	   !strstr(want[6], "src="), "writer and write range: %s", want[6]);
	g.flags |= KOF_EMU_M_COPY_SRC;
	g.src = 0x501234;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[7], "src=0x501234 -> dst=Image["), "copy source: %s", want[7]);
	g.span = 0;
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[8], "trace truncated") && !strstr(want[8], "0 bytes"), "write limit: %s", want[8]);
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_EXEC;
	g.subkind = KOF_EMU_OBS_EXEC_ENTER;
	g.prot = 5;
	g.flags = KOF_EMU_X_STACK;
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
	g.src = g.via_at = 0x4001b5;
	g.via_len = 2;
	g.via_mode = 64;
	memcpy(g.via_code, "\xff\xe6", 2);
	kof_inspect_emu_event(&g, keep, NULL);
	CK(strstr(want[20], "  JMP rsi Allocation+0x0 RWX from 0x4001b5") && !strstr(want[20], "enter"), "branch first: %s", want[20]);
	/* the address column fits a 64-bit mapping: its capability starts where it does on a row with no address ("-") */
	CK(strstr(want[9], "in-memory-exec") && strstr(want[20], "in-memory-exec") &&
	   strstr(want[20], "in-memory-exec") - want[20] == strstr(want[9], "in-memory-exec") - want[9],
	   "column moved: [%s] [%s]", want[9], want[20]);
	/* an allocation made inside a call is written as the call's row writes it, not "<range> via <call>" */
	memset(&g, 0, sizeof g);
	g.kind = KOF_EMU_OBS_MEMORY;
	g.subkind = KOF_EMU_OBS_MEM_ALLOC;
	g.pc = 0x40014a;
	g.va = 0x7f0000000000ull;
	g.span = 4096;
	g.prot = 7;
	g.in_call = 3;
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
	n_want = 0;
}

/*
 * A REPEAT IS ONE RECORD (owner, 2026-12-15): the same call at the same site with the same answer, five times in a loop, is
 * delivered once and then said by one record, `repeat` 4, printed "Event repeated 4 times"; the exit after it is its own event.
 */
struct rep_seen { unsigned n_getpid, n_getppid, n_rep, rep_n, rep_len, order_ok, n_exit; uint64_t seq; char text[200]; };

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
	if (g->kind != KOF_EMU_OBS_CALL)
		return;
	if (g->repeat) {
		r->n_rep++;
		r->rep_n = g->repeat;
		r->rep_len = g->repeat_len;
		r->order_ok = r->n_getpid == 1 && !r->n_exit && g->id == 39u;     /* the record carries the cycle's first event */
		kof_inspect_emu_event(g, keep_rep, r);
	} else if (g->id == 39u) {
		r->n_getpid++;
	} else if (g->id == 110u) {
		r->n_getppid++;
	} else if (g->id == 60u) {
		r->n_exit++;
	}
}

static void check_repeat(kof_engine *eng)
{
	static const uint8_t code[] = {
		0xbb, 0x05, 0x00, 0x00, 0x00,                   /* mov ebx, 5 */
		0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05,       /* L: getpid() */
		0xff, 0xcb, 0x75, 0xf5,                         /* dec ebx; jnz L */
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
	printf("  repeat: getpid=%u repeat-records=%u repeat=%u exit=%u row=\"%s\"\n", r.n_getpid, r.n_rep, r.rep_n, r.n_exit, r.text);
	CK(r.n_getpid == 1 && r.n_rep == 1 && r.rep_n == 4u && r.order_ok && r.n_exit == 1, "five equal calls are not one event and one repeat of 4");
	CK(r.rep_len == 1u && strstr(r.text, "Event repeated 4 times") != NULL, "repeat row: %s", r.text);
}

/* A CYCLE IS FOLDED AS ONE (owner, 2026-12-15, sample 458e3e66...: stub entry, pthread_cond_wait, return - three records
 * a turn): getpid then getppid, five turns, is the two delivered once, then "Last 2 events repeated 4 times", then exit. */
static void check_cycle(kof_engine *eng)
{
	static const uint8_t code[] = {
		0xbb, 0x05, 0x00, 0x00, 0x00,                   /* mov ebx, 5 */
		0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05,       /* L: getpid() */
		0xb8, 0x6e, 0x00, 0x00, 0x00, 0x0f, 0x05,       /* getppid() */
		0xff, 0xcb, 0x75, 0xee,                         /* dec ebx; jnz L */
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
	printf("  cycle: getpid=%u getppid=%u repeat-records=%u repeat=%u len=%u exit=%u row=\"%s\"\n", r.n_getpid, r.n_getppid, r.n_rep,
	       r.rep_n, r.rep_len, r.n_exit, r.text);
	CK(r.n_getpid == 1 && r.n_getppid == 1 && r.n_rep == 1 && r.rep_n == 4u && r.rep_len == 2u && r.order_ok && r.n_exit == 1,
	   "five turns of two calls are not two events and one repeat of 4");
	CK(strstr(r.text, "Last 2 events repeated 4 times") != NULL, "cycle row: %s", r.text);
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
	char dir[64], path[128], cmd[512];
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
	check_cycle(eng);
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
		CK(!strstr(out, "via syscall[09] mmap") && strstr(out, "mem-alloc       syscall[09] mmap(...) = 0x") &&
		   strstr(out, "syscall[60] exit(...)") && !strstr(out, "exit(...) ="),
		   "missing call, pointer result or unexpected exit result");
		CK(!strstr(out, "Where the bytes came from") && !strstr(out, "Lead:") && !strstr(out, "completed"),
		   "profile summary leaked into --emu");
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
	/* --log <file> (owner, 2026-12-16 "lưu log file"): what --emu prints goes to the file, not to stdout, uncoloured; a
	 * --log with no file is refused */
	{
		char logp[160];
		FILE *lf;

		snprintf(logp, sizeof logp, "%s/run.log", dir);
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --emu --db %s %s --log %s", db, path, logp);
		out = run(cmd);
		CK(out != NULL && !strstr(out, "emulator  (the file)"), "--log: the run was printed to stdout");
		free(out);
		lf = fopen(logp, "rb");
		CK(lf != NULL, "--log: no file %s", logp);
		if (lf) {
			char *lb = calloc(1, 1u << 20);
			size_t ln = lb ? fread(lb, 1, (1u << 20) - 1u, lf) : 0;

			CK(lb && ln && strstr(lb, "\n  emulator  (the file)\n") && strstr(lb, "syscall[60] exit(...)") && !strchr(lb, '\033'),
			   "--log: the file does not hold the run, or is coloured");
			free(lb);
			fclose(lf);
			unlink(logp);
		}
		snprintf(cmd, sizeof cmd, "build/release/bin/kofexaminer --emu --db %s %s --log", db, path);
		out = run(cmd);
		CK(out && strstr(out, "--log needs a file"), "--log with no file is not refused");
		free(out);
	}
	unlink(path);
	rmdir(dir);
	printf("kx_emurep: %u live lines; %s\n", n_want, failures ? "FAIL" : "ok");
	return failures != 0;
}
