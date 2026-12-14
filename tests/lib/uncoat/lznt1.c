/*
 * lznt1 - kuncoat_lznt1_decode: the chunks of an OVBA container with no signature byte (RtlDecompressBuffer format 2).
 * Hand-built chunks: all literals, a copy token whose offset field is the four-bit split at the start of a chunk, an
 * empty input, a chunk that claims more than the input holds, and the signature byte that LZNT1 does not have.
 */
#include <stdio.h>
#include <string.h>

#include <decompressors/ovba.h>

static int fails;
static uint8_t got[64];
static uint32_t got_n;

#define CK(c, ...) do { if (!(c)) { printf("  FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static int sink(void *user, const uint8_t *p, uint32_t n)
{
	(void)user;
	if (got_n + n <= sizeof got)
		memcpy(got + got_n, p, n);
	got_n += n;
	return 1;
}

static enum kuncoat_status run(const uint8_t *in, uint64_t n, uint64_t *produced)
{
	got_n = 0;
	return kuncoat_lznt1_decode(in, n, sink, NULL, produced);
}

int main(void)
{
	/* header 0xB008: compressed, signature 3, 8 + 3 = 11 bytes in all; flags 0, eight literals */
	static const uint8_t lit[] = { 0x08, 0xb0, 0x00, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h' };
	/* "abc" then a copy of 6 bytes from 3 back: flags 0x08 (token 3), token 0x2003 */
	static const uint8_t cpy[] = { 0x05, 0xb0, 0x08, 'a', 'b', 'c', 0x03, 0x20 };
	/* the same chunk behind OVBA's signature byte is not LZNT1: 0x01 reads as a header whose signature bits are wrong */
	static const uint8_t sig[] = { 0x01, 0x05, 0xb0, 0x08, 'a', 'b', 'c', 0x03, 0x20 };
	uint64_t made = 0;

	CK(run(lit, sizeof lit, &made) == KUNCOAT_OK && made == 8 && !memcmp(got, "abcdefgh", 8), "literals: %llu", (unsigned long long)made);
	CK(run(cpy, sizeof cpy, &made) == KUNCOAT_OK && made == 9 && !memcmp(got, "abcabcabc", 9), "copy token: %llu", (unsigned long long)made);
	CK(run(NULL, 0, &made) == KUNCOAT_OK && made == 0, "empty input");
	CK(run(lit, 6, &made) == KUNCOAT_TRUNCATED, "a chunk longer than the input");
	CK(run(sig, sizeof sig, &made) == KUNCOAT_CORRUPT, "OVBA's signature byte is not an LZNT1 chunk");
	CK(kuncoat_lznt1_decode(lit, sizeof lit, NULL, NULL, &made) == KUNCOAT_BAD_ARG, "no sink");
	printf("lznt1: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
