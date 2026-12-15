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

static void elf(uint8_t *f, uint32_t n)
{
	static const uint8_t code[] = {
		0x31, 0xff, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x07, 0x00, 0x00, 0x00, 0x41, 0xba, 0x22, 0x00, 0x00, 0x00,
		0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0xb8, 0x09, 0x00, 0x00, 0x00, 0x0f, 0x05,   /* mmap(0, 4K, RWX) */
		0xb8, 0x3c, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05                                                    /* exit(0) */
	};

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
	memcpy(f + 0x100, code, sizeof code);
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
	CK(g->count == 1 && g->first_seq == g->last_seq && g->first_seq > seq, "event folded or out of order");
	seq = g->first_seq;
	if (g->kind == KOF_EMU_OBS_RUN_END)
		ended++;
	if (g->kind == KOF_EMU_OBS_MEMORY && g->subkind == KOF_EMU_OBS_MEM_WRITE && (g->flags & KOF_EMU_M_STACK))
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
	CK(strstr(want[21], "  syscall[9] mmap(...) = 0x7f0000000000 RWX") && !strstr(want[21], " via ") &&
	   !strstr(want[21], "bytes"), "allocation in a call: %s", want[21]);
	n_want = 0;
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
		CK(!strstr(out, "via syscall[9] mmap") && strstr(out, "mem-alloc       syscall[9] mmap(...) = 0x") &&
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
	unlink(path);
	rmdir(dir);
	printf("kx_emurep: %u live lines; %s\n", n_want, failures ? "FAIL" : "ok");
	return failures != 0;
}
