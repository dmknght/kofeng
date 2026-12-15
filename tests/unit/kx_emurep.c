/*
 * kx_emurep.c - `kofexaminer --emu` prints the forced run's report the engine's result makes (kof_inspect_emu_report over
 * kof_result.emu_profile), every line and in order, and without --emu prints none of it (owner 2026-12-15: the examiner runs
 * the object in the emulator and shows the report). The expected lines are not written here: the engine is asked in this
 * process (kscan_bytes, KOF_EMU_ONLY, the options the examiner uses) and the tool's output must carry exactly them.
 * The object is a 0x200-byte ELF built here: mmap(0, 4096, RWX, PRIVATE|ANON) then exit(0).
 */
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
static unsigned n_want;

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

static int on_obj(const char *name, const void *b, uint64_t n, const struct kof_result *r, void *u)
{
	(void)b;
	(void)n;
	(void)u;
	if (!strstr(name, KOF_OBJ_SEP))
		kof_inspect_emu_report(r, NULL, keep, NULL);
	return 0;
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
	(void)kscan_bytes(sc, f, sizeof f, path, &o, on_obj, NULL);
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
		for (i = 0; at && i < n_want; i++) {
			char line[220];

			snprintf(line, sizeof line, "\n      %s\n", want[i]);
			at = strstr(at, line);
			CK(at != NULL, "line %u of the engine's report is not printed in order: %s", i, want[i]);
			if (at)
				at++;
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
	printf("kx_emurep: %u report lines; %s\n", n_want, failures ? "FAIL" : "ok");
	return failures != 0;
}
