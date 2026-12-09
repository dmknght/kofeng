/*
 * string_declare - A STRING THE CODE NAMES IS DECLARED ONCE AND NOT KEPT (E40, 2026-12-09; owner: "Với việc xác định string và decode/norm
 * xong thì gọi api engine khai báo string. String này sẽ có 2 việc 1. pattern searching 2. nếu length đủ thì tạo minhash rồi so với db
 * tính xong không giữ string ... không giữ lại memory").
 *
 * The fixture is bytes built here (no sample): an ELF64 x86-64 whose entry calls N functions, each of which builds one 8-character string
 * on its stack ("s0000000", "s0000001", ...: two `mov dword [rsp-k], imm32` and the NUL) and returns. The walk reads them (made by its first
 * reader: the test pack holds no STRING reader, so not by the EMBED row, scan_pipeline.c st_embed), the strings
 * observer of the walk identifies each one, and the engine's one declare API (sx_string_declare, wrapped at link time: UNIT_LIBS_string_declare
 * in mk/tests.mk) is called with it. HELD TO, for N = 200 and N = 800:
 *   COUNT  every built string is declared exactly once, with its bytes (N calls, each index once).
 *   HELD   after each call returns, the scanner's ledger holds what it held before the call: 0 bytes of the string are kept by the engine.
 *   GROWTH the bytes the declare calls left held, summed over the object, are 0 for N = 200 and for N = 800 (they do not grow with N).
 *
 * RED ON THE OLD CODE: the engine had no declare API and no reader of the strings observer (celllysis/strings.c had no engine caller), so no
 * string was declared (COUNT 0) - this file does not link against it (no sx_string_declare). WHY THE OLD TESTS MISSED IT: (a) no test ran the
 * observer inside a scan; tests/lib/genome/strings_arch.c drives the lib alone.
 * A mutant that keeps a copy of the string (allocated and charged in sx_string_declare) turns HELD and GROWTH red.
 */
#define _GNU_SOURCE

#include "caps_fix.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/scan_int.h"
#include "../../libkofeng/scanners/objctx_int.h"

#define VB        0x400000u
#define TEXT_OFF  0x1000u
#define FN_LEN    22u
#define NMAX      800u

static uint8_t img[1u << 16];
static unsigned seen[NMAX];
static unsigned n_calls, n_bad, n_held_calls;
static int64_t held_sum;

void __real_sx_string_declare(struct kof_scanner *sc, struct kof_obj_ctx *ctx, const uint8_t *p, uint64_t n);
void __wrap_sx_string_declare(struct kof_scanner *sc, struct kof_obj_ctx *ctx, const uint8_t *p, uint64_t n);
void __wrap_sx_string_declare(struct kof_scanner *sc, struct kof_obj_ctx *ctx, const uint8_t *p, uint64_t n)
{
	uint64_t before = sc->ledger.resident;
	unsigned i = 0, k;

	__real_sx_string_declare(sc, ctx, p, n);
	n_calls++;
	if (sc->ledger.resident != before) {
		n_held_calls++;
		held_sum += (int64_t)(sc->ledger.resident - before);
	}
	if (n != 8u || p[0] != 's') {
		n_bad++;
		return;
	}
	for (k = 1; k < 8u; k++) {
		if (p[k] < '0' || p[k] > '9') {
			n_bad++;
			return;
		}
		i = i * 10u + (unsigned)(p[k] - '0');
	}
	if (i >= NMAX)
		n_bad++;
	else
		seen[i]++;
}

static void shdr(uint8_t *p, uint32_t name, uint32_t type, uint64_t flags, uint64_t addr, uint64_t off, uint64_t size)
{
	put32(p, 0, name); put32(p, 4, type);
	put64(p, 8, flags); put64(p, 16, addr); put64(p, 24, off);
	put64(p, 32, size); put32(p, 40, 0); put32(p, 44, 0);
	put64(p, 48, 1); put64(p, 56, 0);
}

/* The entry: N calls and a ret; then N functions of FN_LEN bytes, each building "s%07u" at [rsp-0x10]. */
static uint64_t build(unsigned n)
{
	static const char shstr[] = "\0.text\0.shstrtab\0";
	uint64_t entry_len = (uint64_t)n * 5u + 1u, fn0 = TEXT_OFF + entry_len, text_len = entry_len + (uint64_t)n * FN_LEN;
	uint64_t shs_off = TEXT_OFF + text_len, sh_off = (shs_off + sizeof shstr + 7u) & ~7ull, len = sh_off + 3u * 64u;
	unsigned i;
	uint8_t *p;

	if (len > sizeof img)
		return 0;
	memset(img, 0, (size_t)len);
	memcpy(img, "\177ELF\2\1\1", 7);
	put16(img, 16, 2); put16(img, 18, 62); put32(img, 20, 1);
	put64(img, 24, VB + TEXT_OFF); put64(img, 32, 64); put64(img, 40, sh_off);
	put16(img, 52, 64); put16(img, 54, 56); put16(img, 56, 1);
	put16(img, 58, 64); put16(img, 60, 3); put16(img, 62, 2);
	p = img + 64;
	put32(p, 0, 1); put32(p, 4, 5);
	put64(p, 8, 0); put64(p, 16, VB); put64(p, 24, VB);
	put64(p, 32, len); put64(p, 40, len); put64(p, 48, 0x1000);
	for (i = 0; i < n; i++) {
		uint64_t at = TEXT_OFF + (uint64_t)i * 5u, to = fn0 + (uint64_t)i * FN_LEN;
		uint8_t *f = img + to;
		char s[9];

		img[at] = 0xe8;
		put32(img, (unsigned)at + 1u, (uint32_t)(to - (at + 5u)));
		snprintf(s, sizeof s, "s%07u", i);
		f[0] = 0xc7; f[1] = 0x44; f[2] = 0x24; f[3] = 0xf0; memcpy(f + 4, s, 4);         /* mov dword [rsp-0x10], "s000" */
		f[8] = 0xc7; f[9] = 0x44; f[10] = 0x24; f[11] = 0xf4; memcpy(f + 12, s + 4, 4);   /* mov dword [rsp-0xc],  "0000" */
		f[16] = 0xc6; f[17] = 0x44; f[18] = 0x24; f[19] = 0xf8; f[20] = 0x00;             /* mov byte  [rsp-8], 0 */
		f[21] = 0xc3;
	}
	img[TEXT_OFF + (uint64_t)n * 5u] = 0xc3;
	memcpy(img + shs_off, shstr, sizeof shstr);
	p = img + sh_off;
	shdr(p + 64 * 0, 0, 0, 0, 0, 0, 0);
	shdr(p + 64 * 1, 1, 1, 6, VB + TEXT_OFF, TEXT_OFF, text_len);
	shdr(p + 64 * 2, 7, 3, 0, 0, shs_off, sizeof shstr);
	return len;
}

static void row(kof_scanner *sc, unsigned n)
{
	struct kof_scan_option opt;
	uint64_t len = build(n);
	unsigned i, once = 0;

	CK(len != 0);
	memset(seen, 0, sizeof seen);
	n_calls = n_bad = n_held_calls = 0;
	held_sum = 0;
	memset(&opt, 0, sizeof opt);
	opt.max_produced_bytes = 64u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	(void)kscan_bytes(sc, img, len, "string_declare", &opt, NULL, NULL);
	for (i = 0; i < n; i++)
		once += seen[i] == 1u;
	printf("  N=%u: declared %u (each once %u, malformed %u), calls that left bytes held %u, held sum %lld\n", n, n_calls, once, n_bad,
	       n_held_calls, (long long)held_sum);
	CK(n_calls == n);           /* COUNT; old: 0 (no declare) */
	CK(once == n && !n_bad);
	CK(n_held_calls == 0u);     /* HELD */
	CK(held_sum == 0);          /* GROWTH */
}

int main(int argc, char **argv)
{
	kof_engine *eng;
	kof_scanner *sc;

	printf("string_declare\n");
	eng = keng_open(argc > 1 ? argv[1] : "build/test/databases-sigs");
	sc = eng ? kscan_new(eng) : NULL;
	if (!sc) {
		printf("  FAIL no engine\nFAIL\n");
		return 1;
	}
	row(sc, 200u);
	row(sc, 800u);
	kscan_free(sc);
	keng_close(eng);
	printf("%s\n", fails ? "FAIL" : "PASS");
	return fails ? 1 : 0;
}
