/*
 * object_label - what an object is called, from the state the engine holds, and the one text a
 * screen shows for a packer.
 *
 * kof_object_label names an object no module opened: a normalised view says what it is a view of, a
 * script says its language, and the format's name is what is left - each asserted, and a script with
 * no language known is "Script" and not a language it was never recognised as.
 *
 * kof_packer_label is the ONE composer of a packer's text, from the engine's two values
 * (kof_result.opened_by, kof_result.packer_build) and nothing else. Changed 2026-11-23: the packer
 * text was an argument of kof_object_label and the engine handed it "Unwrap:Gzip?Deflate" or "PE:UPX
 * 3.95" already composed (two composers, one in the engine's naming, one here); the engine now gives
 * the two values and this test pins the one text made of them: with a version, without one, with no
 * name, and cut to a buffer with the cut said in the return value. Exhaustive over a small alphabet
 * of names and versions, every buffer size, against an independent oracle.
 */
#include <stdio.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/kofcore/kofmod/kofsig.h"
#include "../../libkofeng/kofcore/kofmod/script.h"

static int fails;

#define EQ(got, want) do { \
	if (strcmp((got), (want))) { \
		printf("  FAIL %s:%d\n    got  \"%s\"\n    want \"%s\"\n", \
		       __FILE__, __LINE__, (got), (want)); \
		fails++; \
	} \
} while (0)

static const char *label(uint32_t level, uint8_t fmt, uint8_t sub)
{
	static char b[48];

	kof_object_label(level, fmt, sub, b, sizeof b);
	return b;
}

/* The oracle: the text as the contract in verdict.h states it, built without snprintf's formatting. */
static size_t oracle(const char *name, const char *ver, char *o)
{
	size_t n = 0;

	if (!name || !name[0]) {
		o[0] = 0;
		return 0;
	}
	n = strlen(name);
	memcpy(o, name, n);
	if (ver && ver[0]) {
		o[n++] = ' ';
		memcpy(o + n, ver, strlen(ver));
		n += strlen(ver);
	}
	o[n] = 0;
	return n;
}

static void packer_text(void)
{
	static const char *const names[] = { NULL, "", "U", "UPX", "MPRESS", "A b" };
	static const char *const vers[] = { NULL, "", "3", "3.95", "2.12-2.19 LZMA", "<= 3.8" };
	char b[64], want[64];
	unsigned i, j;
	size_t cap;
	int r;

	EQ((kof_packer_label("UPX", "3.95", b, sizeof b), b), "UPX 3.95");
	EQ((kof_packer_label("UPX", NULL, b, sizeof b), b), "UPX");
	EQ((kof_packer_label("UPX", "", b, sizeof b), b), "UPX");
	EQ((kof_packer_label(NULL, "3.95", b, sizeof b), b), "");
	EQ((kof_packer_label("", "3.95", b, sizeof b), b), "");
	/* a cut is said in the return value: the length of the whole text, snprintf style */
	memset(b, 'x', sizeof b);
	r = kof_packer_label("UPX", "3.95", b, 4);
	if (r != 8 || strcmp(b, "UPX") || b[4] != 'x') {
		printf("  FAIL %s:%d cut: r=%d b=\"%s\"\n", __FILE__, __LINE__, r, b);
		fails++;
	}
	if (kof_packer_label("UPX", "3.95", NULL, 10) != 8 || kof_packer_label("UPX", "3.95", b, 0) != 8) {
		printf("  FAIL %s:%d a NULL or empty buffer still answers the length\n", __FILE__, __LINE__);
		fails++;
	}
	/* every pair of the alphabet, every buffer size from 1 to the whole */
	for (i = 0; i < sizeof names / sizeof names[0]; i++)
		for (j = 0; j < sizeof vers / sizeof vers[0]; j++) {
			size_t n = oracle(names[i], vers[j], want);

			for (cap = 1; cap <= n + 1u; cap++) {
				memset(b, 'x', sizeof b);
				r = kof_packer_label(names[i], vers[j], b, cap);
				if (r != (int)n || strncmp(b, want, cap - 1u) || b[cap - 1u > n ? n : cap - 1u] != 0 || b[cap] != 'x') {
					printf("  FAIL %s:%d name %u ver %u cap %zu: r=%d b=\"%.*s\" want \"%s\"\n",
					       __FILE__, __LINE__, i, j, cap, r, (int)cap, b, want);
					fails++;
				}
			}
		}
}

int main(void)
{
	char tiny[6];

	/* The format's own name, for an object nothing opened. */
	EQ(label(KOF_LEVEL_NONE, KOF_FMT_PE, 0), "PE");
	EQ(label(KOF_LEVEL_NONE, KOF_FMT_ELF, 0), "ELF");
	EQ(label(KOF_LEVEL_NONE, KOF_FMT_UNKNOWN, 0), "Raw");

	/* A script by its language; one whose language is not known by its format. */
	EQ(label(KOF_LEVEL_NONE, KOF_FMT_SCRIPT, KOF_SCRIPT_PHP), "PHP");
	EQ(label(KOF_LEVEL_NONE, KOF_FMT_SCRIPT, KOF_SCRIPT_ANY), "Script");

	/* A normalised view says so. */
	EQ(label(KOF_LEVEL_NORMALIZE, KOF_FMT_PE, 0), "Norm");

	/* The subtype is read for a script and for nothing else. */
	EQ(label(KOF_LEVEL_NONE, KOF_FMT_ELF, KOF_SCRIPT_PHP), "ELF");

	/* Cut at the buffer, never past it, and NUL terminated. */
	kof_object_label(KOF_LEVEL_NORMALIZE, KOF_FMT_ZIP, 0, tiny, 3);
	EQ(tiny, "No");

	packer_text();

	printf("object label: Norm, script language, format name, cut; packer text: name, version, none, cut%s\n",
	       fails ? " - FAILED" : " - ok");
	return fails != 0;
}
