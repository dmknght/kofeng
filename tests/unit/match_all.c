/*
 * The any-format detector and similarity pass must both report on the same
 * ELF. Text normalization now happens per value. A whole-object normalized
 * child would duplicate the object and hide which pass scored the root.
 */
#include "caps_fix.h"
#include "notes.h"

static uint8_t buf[1u << 20];

static int on_object(const char *name, const void *bytes, uint64_t len,
                     const struct kof_result *res, void *user)
{
	unsigned *objects = user;
	struct note_list got;
	unsigned fmt = 0, region = 0;

	(void)name; (void)bytes; (void)len;
	notes_here(&got);
	(*objects)++;
	CK(res && res->level == KOF_LEVEL_NONE);
	CK(!got.lost);
	for (uint32_t i = 0; i < got.n; i++) {
		fmt += strstr(got.name[i], "AnyFmtTest") != NULL;
		region += strstr(got.name[i], "AnyRegion") != NULL;
	}
	CK(fmt == 1u);
	CK(region == 1u);
	return 0;
}

int main(int argc, char **argv)
{
	FILE *f = fopen("build/test/fixtures/plain-elf64", "rb");
	kof_engine *eng;
	kof_scanner *sc;
	struct kof_scan_option opt = {0};
	unsigned objects = 0;
	size_t n;

	if (!f) {
		puts("SKIP match_all requires the plain-elf64 fixture");
		return 0;
	}
	n = fread(buf, 1, sizeof buf, f);
	CK(n && fgetc(f) == EOF && !ferror(f));
	fclose(f);
	if (fails)
		return 1;
	eng = keng_open(argc > 1 ? argv[1] : "build/test/databases-sigs");
	sc = eng ? kscan_new(eng) : NULL;
	if (!sc) {
		fprintf(stderr, "match_all could not load the test database or create a scanner\n");
		keng_close(eng);
		return 1;
	}
	opt.max_produced_bytes = 64u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	notes_watch(sc);
	CK(kscan_bytes(sc, buf, n, "fixture.bin", &opt, on_object, &objects) > 0);
	CK(objects == 1u);
	kscan_free(sc);
	keng_close(eng);
	printf("match_all: %u objects, %d failures\n", objects, fails);
	return fails != 0;
}
