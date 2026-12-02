/*
 * plan_uncoat_ciphers.c - the rows of the owner's test plan (2026-12-01, /mnt/games/kofeng-test-plan-pipeline-uncoat-script.txt, PHAN 3.2 and 3.3) that the
 * existing tests of libuncoat do not already assert (the mapping is in the package's report): the gaps only, through <uncoat.h> alone, linked against
 * libkuncoat.a and nothing else. Every answer is compared with a reference written HERE (the textbook algorithm, not read from the product).
 *
 * ROWS
 *   PLAN-3.7   XOR_KEY: EVERY key length 1..256, an input shorter than the key, an input a multiple of it, a key of zeros is the identity, decode(encode)
 *              is the input (api_transform.c samples key lengths; this takes all of them)
 *   PLAN-3.8   XOR_COUNTER: every start 0..255 (the 8-bit wrap at 255 among them), 600 bytes past the wrap, against the formula in[i] ^ (k32 + i)
 *   PLAN-3.12  RC4 at the offsets RFC 6229 tabulates (0, 16, 240, 256, 752, 768, 1008, 1024, 1520, 1536, 2032, 2048, 3056, 3072, 4080, 4096) for the key
 *              lengths it lists (40, 56, 64, 80, 128, 192, 256 bit) and for 1 and 256 bytes, against the textbook RC4 (api_transform.c stops at 700
 *              bytes). The RFC's own byte vectors are NOT embedded: the test author could not check them against the RFC from here, and a wrong
 *              vector would be a wrong oracle; the textbook RC4 is the published algorithm itself
 *   PLAN-3.18  ADD and CAESAR with EVERY key 0..255 (api_transform.c samples seven), both directions, round trip; CAESAR's 0 mod 26 is BAD_ARG;
 *              REVERSE applied twice is the input, for every length 0..300
 * Why the old tests missed what this adds: (b) the keys and the stream offsets were sampled, not exhausted to the edge the plan names.
 */
#include <uncoat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
static unsigned long checks;
#define CK(cond, ...) do { checks++; if (!(cond)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static uint64_t rs = 0x2545f4914f6cdd1dull;
static uint8_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint8_t)rs; }

static struct kuncoat_step mk(uint32_t algo, uint32_t dir, uint32_t k32, const uint8_t *key, uint32_t kl)
{
	struct kuncoat_step s;

	memset(&s, 0, sizeof s);
	s.algo = algo;
	s.dir = dir;
	s.k32 = k32;
	s.key = key;
	s.key_len = kl;
	s.max_out = 0;
	return s;
}

static void ref_rc4(const uint8_t *key, size_t kl, const uint8_t *in, size_t n, uint8_t *out)
{
	uint8_t S[256], t;
	unsigned a, i, j;
	size_t k;

	for (a = 0; a < 256; a++)
		S[a] = (uint8_t)a;
	for (a = 0, j = 0; a < 256; a++) {
		j = (j + S[a] + key[a % kl]) & 255u;
		t = S[a]; S[a] = S[j]; S[j] = t;
	}
	i = j = 0;
	for (k = 0; k < n; k++) {
		i = (i + 1u) & 255u;
		j = (j + S[i]) & 255u;
		t = S[i]; S[i] = S[j]; S[j] = t;
		out[k] = (uint8_t)(in[k] ^ S[(S[i] + S[j]) & 255u]);
	}
}

static void xor_key(void)
{
	uint8_t key[256], in[1024], out[1024], back[1024], zero[256];
	unsigned kl, n, i, bad = 0;
	uint64_t p = 0;

	memset(zero, 0, sizeof zero);
	for (i = 0; i < sizeof key; i++)
		key[i] = rnd();
	for (i = 0; i < sizeof in; i++)
		in[i] = rnd();
	for (kl = 1; kl <= 256; kl++) {
		static const unsigned ns[] = { 0, 1, 2, 7, 255, 256, 257, 512, 1000 };
		unsigned k;

		for (k = 0; k < sizeof ns / sizeof *ns; k++) {
			struct kuncoat_step d = mk(KUNCOAT_ALGO_XOR_KEY, KUNCOAT_DECODE, 0, key, kl), z = mk(KUNCOAT_ALGO_XOR_KEY, KUNCOAT_DECODE, 0, zero, kl);
			enum kuncoat_status st;

			n = ns[k];
			st = kuncoat_transform(&d, in, n, out, sizeof out, &p);
			for (i = 0; i < n && st == KUNCOAT_OK; i++)
				bad += out[i] != (uint8_t)(in[i] ^ key[i % kl]);
			if (st != KUNCOAT_OK || p != n)
				bad++;
			st = kuncoat_transform(&d, out, n, back, sizeof back, &p);
			if (st != KUNCOAT_OK || p != n || memcmp(back, in, n))
				bad++;
			st = kuncoat_transform(&z, in, n, out, sizeof out, &p);
			if (st != KUNCOAT_OK || p != n || memcmp(out, in, n))
				bad++;
		}
	}
	CK(bad == 0u, "XOR_KEY: %u wrong answers over key lengths 1..256", bad);
}

static void xor_counter(void)
{
	uint8_t in[600], out[600];
	unsigned k, i, bad = 0;
	uint64_t p = 0;

	for (i = 0; i < sizeof in; i++)
		in[i] = rnd();
	for (k = 0; k < 256; k++) {
		struct kuncoat_step d = mk(KUNCOAT_ALGO_XOR_COUNTER, KUNCOAT_DECODE, k, NULL, 0);

		if (kuncoat_transform(&d, in, sizeof in, out, sizeof out, &p) != KUNCOAT_OK || p != sizeof in) {
			bad++;
			continue;
		}
		for (i = 0; i < sizeof in; i++)
			bad += out[i] != (uint8_t)(in[i] ^ (uint8_t)(k + i));
	}
	CK(bad == 0u, "XOR_COUNTER: %u wrong bytes over starts 0..255", bad);
}

static void rc4(void)
{
	static const unsigned kl[] = { 5, 7, 8, 10, 16, 24, 32, 1, 256 };
	static const unsigned off[] = { 0, 16, 240, 256, 752, 768, 1008, 1024, 1520, 1536, 2032, 2048, 3056, 3072, 4080, 4096 };
	uint8_t key[256], *in = calloc(1, 4112), *out = calloc(1, 4112), *want = calloc(1, 4112);
	unsigned k, o, bad = 0;
	uint64_t p = 0;

	for (k = 0; k < sizeof key; k++)
		key[k] = (uint8_t)(k + 1u);                     /* the RFC's keys are 0x01 0x02 ... */
	for (k = 0; k < sizeof kl / sizeof *kl; k++) {
		struct kuncoat_step d = mk(KUNCOAT_ALGO_RC4, KUNCOAT_DECODE, 0, key, kl[k]);

		ref_rc4(key, kl[k], in, 4112, want);
		if (kuncoat_transform(&d, in, 4112, out, 4112, &p) != KUNCOAT_OK || p != 4112) {
			bad++;
			continue;
		}
		for (o = 0; o < sizeof off / sizeof *off; o++)
			if (memcmp(out + off[o], want + off[o], 16)) {
				printf("    RC4 key of %u bytes differs at offset %u\n", kl[k], off[o]);
				bad++;
			}
	}
	CK(bad == 0u, "RC4: %u (key length, offset) cells differ from the textbook RC4", bad);
	free(in);
	free(out);
	free(want);
}

static void add_caesar_reverse(void)
{
	uint8_t in[300], out[300], back[300];
	unsigned k, i, n, bad = 0, bad_c = 0, bad_r = 0;
	uint64_t p = 0;

	for (i = 0; i < sizeof in; i++)
		in[i] = rnd();
	for (k = 0; k < 256; k++) {
		struct kuncoat_step d = mk(KUNCOAT_ALGO_ADD, KUNCOAT_DECODE, k, NULL, 0), e = mk(KUNCOAT_ALGO_ADD, KUNCOAT_ENCODE, k, NULL, 0);

		if (kuncoat_transform(&d, in, sizeof in, out, sizeof out, &p) != KUNCOAT_OK) {
			bad++;
			continue;
		}
		for (i = 0; i < sizeof in; i++)
			bad += out[i] != (uint8_t)(in[i] + k);
		if (kuncoat_transform(&e, out, sizeof out, back, sizeof back, &p) != KUNCOAT_OK || memcmp(back, in, sizeof in))
			bad++;
	}
	CK(bad == 0u, "ADD: %u wrong over keys 0..255", bad);
	for (k = 0; k < 256; k++) {
		struct kuncoat_step d = mk(KUNCOAT_ALGO_CAESAR, KUNCOAT_DECODE, k, NULL, 0), e = mk(KUNCOAT_ALGO_CAESAR, KUNCOAT_ENCODE, k, NULL, 0);
		enum kuncoat_status st = kuncoat_transform(&e, in, sizeof in, out, sizeof out, &p);

		if (k % 26u == 0u) {
			bad_c += st != KUNCOAT_BAD_ARG;
			continue;
		}
		if (st != KUNCOAT_OK) {
			bad_c++;
			continue;
		}
		for (i = 0; i < sizeof in; i++) {
			const uint8_t c = in[i];
			uint8_t w = c;

			if (c >= 'a' && c <= 'z')
				w = (uint8_t)('a' + (c - 'a' + k % 26u) % 26u);
			else if (c >= 'A' && c <= 'Z')
				w = (uint8_t)('A' + (c - 'A' + k % 26u) % 26u);
			bad_c += out[i] != w;
		}
		if (kuncoat_transform(&d, out, sizeof out, back, sizeof back, &p) != KUNCOAT_OK || memcmp(back, in, sizeof in))
			bad_c++;
	}
	CK(bad_c == 0u, "CAESAR: %u wrong over keys 0..255 (encode shifts forward by k %% 26; 0 mod 26 is BAD_ARG)", bad_c);
	for (n = 0; n <= 300; n++) {
		struct kuncoat_step r = mk(KUNCOAT_ALGO_REVERSE, KUNCOAT_DECODE, 0, NULL, 0);

		if (kuncoat_transform(&r, in, n, out, sizeof out, &p) != KUNCOAT_OK || kuncoat_transform(&r, out, n, back, sizeof back, &p) != KUNCOAT_OK ||
		    memcmp(back, in, n))
			bad_r++;
	}
	CK(bad_r == 0u, "REVERSE twice is not the input for %u lengths", bad_r);
}

int main(void)
{
	xor_key();
	printf("ROW PLAN-3.7  %s\n", fails ? "FAIL" : "PASS");
	{
		const int f0 = fails;

		xor_counter();
		printf("ROW PLAN-3.8  %s\n", fails > f0 ? "FAIL" : "PASS");
	}
	{
		const int f0 = fails;

		rc4();
		printf("ROW PLAN-3.12 %s\n", fails > f0 ? "FAIL" : "PASS");
	}
	{
		const int f0 = fails;

		add_caesar_reverse();
		printf("ROW PLAN-3.18 %s\n", fails > f0 ? "FAIL" : "PASS");
	}
	printf("plan_uncoat_ciphers: %lu checks, %d failed\n", checks, fails);
	return fails ? 1 : 0;
}
