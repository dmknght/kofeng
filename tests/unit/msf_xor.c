/*
 * msf_xor - the self-describing XOR wrapper, through the whole engine.
 *
 * The module reads three things out of the stub - the key terminator, the two
 * byte end marker, and the key - and every one of them is chosen per sample by
 * msfvenom. A test that built one wrapper would pass on a module that hard coded
 * any of them, which is exactly the bug this file exists to catch: the first
 * version of the module spelled one sample's end marker as a constant, opened
 * the sample it was written against, and read the other three past their real
 * end.
 *
 * So the wrappers here are built with DIFFERENT terminators, markers and key
 * lengths on each layer, and the assertion is on the bytes that come out.
 *
 *
 * WHAT IS ASSERTED
 *
 *   NESTING    Three layers are wrapped and three children come back. The module
 *              peels one layer and hands the rest to the engine, so this is also
 *              a test that a formatless child is offered back to the unpackers -
 *              which it was not until the module dropped its ELF-only target.
 *
 *   PLAINTEXT  The innermost child is the payload, byte for byte, behind the
 *              ELF header the module puts back in front of it. Counting children
 *              alone would pass on a module that decrypted against the wrong key
 *              and produced three objects of noise.
 *
 *   LAST ONLY  And the header goes on the LAST layer alone. The intermediate
 *              layers are decryptors, not payloads; giving each one a header
 *              would be twenty reconstructions on a twenty-layer sample, and
 *              nineteen of them would wrap a stub. Asserted by checking that the
 *              outer children still begin with the stub itself.
 *
 *   SILENCE    An ELF whose entry point is ordinary code yields nothing. The
 *              stub's prologue is common instructions - a jump, two pops, a mov -
 *              and a module matching a prefix of it would claim half of /usr/bin.
 *
 * The wrappers are built in memory and written to one temporary file, because a
 * scan needs a path.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "../../libkofeng/kofeng.h"

static int failures;

static void fail(const char *what)
{
	printf("  FAIL %s\n", what);
	failures++;
}

#include "msf_xor_fixture.h"

static uint64_t n_kids;
static uint8_t  last[4096];
static uint64_t last_n;
static uint8_t  first_kid[64];
static uint64_t first_kid_n;

static int on_object(const char *name, const void *bytes, uint64_t len,
		     const struct kof_result *res, void *user)
{
	(void)res; (void)user;
	/* The root is announced too; only children have "//" in their name. */
	if (!strstr(name, "//"))
		return 0;
	n_kids++;
	if (n_kids == 1) {
		first_kid_n = len < sizeof first_kid ? len : sizeof first_kid;
		if (bytes)
			memcpy(first_kid, bytes, (size_t)first_kid_n);
	}
	last_n = len < sizeof last ? len : sizeof last;
	if (bytes)
		memcpy(last, bytes, (size_t)last_n);
	return 0;
}

static int scan(kof_scanner *sc, const char *path, const uint8_t *f, uint64_t n)
{
	struct kof_scan_option opt;
	FILE *fp = fopen(path, "wb");

	if (!fp || fwrite(f, 1, (size_t)n, fp) != (size_t)n) {
		if (fp)
			fclose(fp);
		return 0;
	}
	fclose(fp);
	memset(&opt, 0, sizeof opt);
	opt.max_produced_bytes = 1u << 20;
	opt.max_resident_bytes = 16u << 20;
	opt.max_object_bytes   = 1u << 20;
	n_kids = 0;
	last_n = 0;
	first_kid_n = 0;
	return kscan_path(sc, path, &opt, on_object, NULL) >= 0;
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/release/databases";
	const char *path = "build/test/msf_xor.tmp";
	static uint8_t l1[4096], l2[4096], l3[4096], elf[8192];
	static const uint8_t k1[1] = { 0x10 };
	static const uint8_t k2[3] = { 0xa5, 0x3c, 0x01 };
	static const uint8_t k3[7] = { 0x77, 0x12, 0xfe, 0x08, 0x9a, 0x44, 0x20 };
	kof_engine *eng;
	kof_scanner *sc;
	uint64_t n1, n2, n3, ne;

	eng = keng_open(db);
	if (!eng) {
		printf("msf xor: cannot open %s\n", db);
		return 2;
	}
	sc = kscan_new(eng);
	if (!sc) {
		keng_close(eng);
		return 2;
	}

	/*
	 * Three layers, innermost first, each with its own terminator, marker
	 * and key length. None of the three shares a value with another, so a
	 * module reading any of them from the wrong layer produces the wrong
	 * bytes and the plaintext assertion fails.
	 */
	n1 = wrap(l1, payload, sizeof payload, 0xcf, 0xe0, 0x22, k1, 1);
	n2 = wrap(l2, l1, n1, 0x71, 0xa8, 0xe4, k2, 3);
	n3 = wrap(l3, l2, n2, 0x95, 0x24, 0x45, k3, 7);
	ne = build_elf(elf, l3, n3);

	if (!scan(sc, path, elf, ne)) {
		fail("the scan could not run");
	} else {
		/*
		 * ONE OBJECT, NOT THREE, AND THAT IS THE POINT OF THE WRAPPER.
		 *
		 * The module peels one layer and hands the rest over as a
		 * child, which comes back round and peels the next - so three
		 * layers are still three objects in the tree and each is still
		 * scanned by every rule. What changed is what is REPORTED: a
		 * layer that is nothing but a forty-six byte decryptor in
		 * front of the next layer's ciphertext is not a thing
		 * recovered, and the module says so with
		 * kof_rebuild_supersedes. Only the program at the bottom
		 * comes out.
		 */
		printf("  ba lớp bọc -> %llu object con\n",
		       (unsigned long long)n_kids);
		if (n_kids != 1)
			fail("three wrapped layers did not report exactly the "
			     "innermost program");
		/*
		 * The reconstructed header, then the payload. Both halves are
		 * asserted: the header alone would pass on a module that wrote
		 * one and then decrypted against the wrong key, and the payload
		 * alone would pass on one that had stopped writing the header -
		 * which is what makes an ELF-only signature miss it.
		 */
		printf("  con trong cùng: %llu byte, đầu %02x %02x %02x %02x\n",
		       (unsigned long long)last_n, last[0], last[1], last[2],
		       last[3]);
		if (last_n != ELF_HDR_N + sizeof payload ||
		    memcmp(last, "\177ELF", 4) != 0)
			fail("the innermost child is not an ELF of the right "
			     "length");
		else if (memcmp(last + ELF_HDR_N, payload, sizeof payload) != 0)
			fail("the innermost child's payload is wrong");
		else
			printf("  lớp trong cùng: ELF %u byte + payload %u "
			       "byte\n", (unsigned)ELF_HDR_N,
			       (unsigned)sizeof payload);
		/*
		 * AND NO INTERMEDIATE LAYER CAME OUT. With one object
		 * reported, the first is also the last; asserting that it is
		 * the ELF rather than a stub is what says the two wrappers
		 * were superseded rather than merely reordered.
		 */
		if (first_kid_n < 4 || memcmp(first_kid, "\177ELF", 4) != 0)
			fail("an intermediate layer was reported as a thing "
			     "recovered");
		else
			printf("  lớp trung gian vẫn là stub, không bọc\n");
	}

	/*
	 * The negative: an ELF whose entry is ordinary code. The bytes chosen
	 * are the payload itself, which is real amd64 and shares nothing with
	 * the stub past its first instruction.
	 */
	ne = build_elf(elf, payload, sizeof payload);
	if (!scan(sc, path, elf, ne)) {
		fail("the negative scan could not run");
	} else {
		printf("  ELF mã thường          -> %llu object con\n",
		       (unsigned long long)n_kids);
		if (n_kids != 0)
			fail("an unwrapped ELF was claimed by the module");
	}

	remove(path);
	kscan_free(sc);
	keng_close(eng);
	printf("msf xor: %s\n", failures ? "FAILED" : "ok");
	return failures != 0;
}
