/*
 * child_level.c - every child carries the level its producer declared, through ONE path, and two
 * productions of one member, place or layer of one parent leave ONE child (owner, 2026-11-23).
 *
 * What is attacked, each from constructed bytes and the test modules of tests/sigs:
 *   - one producer per level: a container's members (layer_u, CONTAINER), a packer's layer (layer_p,
 *     UNPACK), a carve (level_carve, EMBEDDED), the script's normalised view (the host, NORMALIZE);
 *   - a packer inside a packer is two layers, UNPACK under UNPACK, one object a depth (never collapsed);
 *   - two producers of one layer on one parent (layer_p then layer_d): one child, the later content,
 *     its producer named, kof_stats.child_reused counted;
 *   - one place produced twice (level_carve mode 1): one child; the keep-or-replace table on contents that
 *     are whole or partial (modes 2 and 3) and the function itself, every cell;
 *   - two transforms in one pass give ONE child one level down, with both bits (mode 4);
 *   - a producer whose step makes no child (level_recover, RECOVER) is refused and counted, never silent;
 *   - the ledger: what every replaced or dropped content held is given back (the scanner's resident
 *     account after a scan is what it is after a scan that made no child).
 * WHY THE OLD TESTS MISSED THE DEFECTS THIS PINS: (a) no test asked a child how it came from its parent
 * - there was no field to ask, and "is a view" was read off the entry kind; (b) every test of two
 * producers on one parent expected two children (decrypt_layers, api_engine_modabi mode 18), so a
 * second object for the same layer was the pinned answer; (c) the refusal of an undeclared child did
 * not exist, so nothing could check it.
 */

#define _GNU_SOURCE

#include "caps_fix.h"
#include "caps_e2e.h"
#include "normalizer_ref.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/objctx_int.h"

#define MAXO 16u

struct obj {
	char     name[96];
	uint32_t depth, level, xf, method, broken;
	char     made_by[32];
	uint64_t len;
	uint8_t  head[16];
	uint8_t  tail[16];      /* the last 16 bytes */
};

struct run {
	unsigned   n;
	struct obj o[MAXO];
};

static uint32_t depth_of(const char *name)
{
	uint32_t d = 0;
	const char *p = name;

	while ((p = strstr(p, "//")) != NULL) {
		d++;
		p += 2;
	}
	return d;
}

static int collect(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct run *r = user;
	struct obj *o;

	if (r->n >= MAXO)
		return 0;
	o = &r->o[r->n++];
	memset(o, 0, sizeof *o);
	snprintf(o->name, sizeof o->name, "%s", name ? name : "");
	o->depth = depth_of(o->name);
	o->level = res->level;
	o->xf = res->xf;
	o->method = res->xf_method;
	o->broken = res->broken;
	snprintf(o->made_by, sizeof o->made_by, "%s", res->made_by ? res->made_by : "");
	o->len = len;
	memcpy(o->head, bytes, len < sizeof o->head ? (size_t)len : sizeof o->head);
	if (len >= sizeof o->tail)
		memcpy(o->tail, (const uint8_t *)bytes + len - sizeof o->tail, sizeof o->tail);
	return 0;
}

static struct kof_stats st0;

static void scan(const char *label, const void *b, size_t n, struct run *r)
{
	struct kof_scan_option opt;

	memset(r, 0, sizeof *r);
	memset(&opt, 0, sizeof opt);
	opt.heur_level = 1;
	st0 = *kscan_stats(e2e_sc);
	(void)kscan_bytes(e2e_sc, b, n, label, &opt, collect, r);
}

static uint64_t stat_delta(uint64_t now, uint64_t then)
{
	return now - then;
}

/* the ledger after a scan: what the scanner still holds when the tree is done */
static uint64_t resident(void)
{
	return e2e_sc->ledger.resident;
}

static void t_table(void)
{
	/* old \ new: COMPLETE COMPLETE -> replace, COMPLETE PARTIAL -> keep, PARTIAL * -> replace */
	CK(oc_kid_replaces(0, 0) == 1);
	CK(oc_kid_replaces(0, 1) == 0);
	CK(oc_kid_replaces(1, 0) == 1);
	CK(oc_kid_replaces(1, 1) == 1);
}

static void t_container(void)
{
	uint8_t b[8 + 24 + 24];
	struct run r;

	memset(b, 0, sizeof b);
	memcpy(b, "LAYU", 4);
	put16(b, 4, 24);
	put16(b, 6, 24);
	memset(b + 8, 0xa5, 24);
	memset(b + 32, 0x5a, 24);
	scan("ctr", b, sizeof b, &r);
	CK(r.n == 3u);
	CK(r.n == 3u && r.o[0].level == KOF_LEVEL_NONE && r.o[1].level == KOF_LEVEL_CONTAINER &&
	   r.o[2].level == KOF_LEVEL_CONTAINER);
	CK(r.n == 3u && r.o[1].xf == 0u && r.o[2].xf == 0u);             /* windows: the parent's own bytes */
	CK(r.n == 3u && !strcmp(r.o[1].made_by, "Layer-U"));
}

/* LAYP: "LAYP", eight bytes, then the rest XORed with 0x77 (tests/sigs/layer_p_00.c) */
static size_t wrap_p(uint8_t *out, const uint8_t *in, size_t n)
{
	size_t i;

	memcpy(out, "LAYP\0\0\0\0\0\0\0\0", 12);
	for (i = 0; i < n; i++)
		out[12 + i] = (uint8_t)(in[i] ^ 0x77u);
	return 12 + n;
}

static void t_nested(void)
{
	uint8_t pay[64], l1[96], l2[128];
	size_t n1, n2, i;
	struct run r;

	for (i = 0; i < sizeof pay; i++)
		pay[i] = (uint8_t)(0x80u | (i * 13u + 1u));
	n1 = wrap_p(l1, pay, sizeof pay);
	n2 = wrap_p(l2, l1, n1);
	scan("nested", l2, n2, &r);
	/* a packer in a packer: two layers of unpack, one object at depth 1 and one at depth 2 */
	CK(r.n == 3u);
	CK(r.n == 3u && r.o[1].depth == 1u && r.o[2].depth == 2u);
	CK(r.n == 3u && r.o[1].level == KOF_LEVEL_UNPACK && r.o[2].level == KOF_LEVEL_UNPACK);
	CK(r.n == 3u && r.o[2].len == sizeof pay && !memcmp(r.o[2].head, pay, 16));
	CK(r.n == 3u && !strcmp(r.o[1].made_by, "Layer-P") && (r.o[1].xf & KOF_XF_WRITTEN));
}

static void t_same_layer(void)
{
	uint8_t blob[12 + 64], pd[64];
	size_t i;
	struct run r;

	memcpy(blob, "LAYPLAYD\0\0\0\0", 12);
	for (i = 0; i < 64; i++) {
		blob[12 + i] = (uint8_t)(0x80u | (i * 29u + 3u));
		pd[i] = (uint8_t)(blob[12 + i] ^ 0x33u);
	}
	scan("layer", blob, sizeof blob, &r);
	/* two producers of ONE layer of this object (UNPACK, then DECRYPT): one child holding both contents - the
	 * first, then the later one as a further region of it (owner, 2026-11-23: never a second child, never dropped) */
	CK(r.n == 2u);
	CK(r.n == 2u && r.o[1].level == KOF_LEVEL_UNPACK && r.o[1].len == 128u && !strcmp(r.o[1].made_by, "Layer-P"));
	CK(r.n == 2u && r.o[1].len == 128u && !memcmp(r.o[1].tail, pd + 48, 16));
	CK(stat_delta(kscan_stats(e2e_sc)->child_reused, st0.child_reused) == 1u);
}

static void carve(uint8_t mode, struct run *r)
{
	uint8_t b[32];

	memset(b, 0, sizeof b);
	memcpy(b, "LVLC", 4);
	b[4] = mode;
	memcpy(b + 8, "PLACEPLC", 8);
	scan("carve", b, sizeof b, r);
}

static void t_carve(void)
{
	struct run r;

	carve(1, &r);           /* the same place twice: one child */
	CK(r.n == 2u && r.o[1].level == KOF_LEVEL_EMBEDDED && r.o[1].len == 8u && !r.o[1].broken);
	CK(stat_delta(kscan_stats(e2e_sc)->child_reused, st0.child_reused) == 1u);
	carve(2, &r);           /* whole, then partial: the whole one is kept */
	CK(r.n == 2u && r.o[1].broken == 0u);
	carve(3, &r);           /* partial, then whole: the whole one replaces it */
	CK(r.n == 2u && r.o[1].broken == 0u);
	carve(6, &r);           /* one place, two names: two members sharing one blob */
	CK(r.n == 3u && r.o[1].level == KOF_LEVEL_EMBEDDED && r.o[2].level == KOF_LEVEL_EMBEDDED);
	carve(7, &r);           /* the next object: its own child, never the last object's */
	CK(r.n == 2u && r.o[1].level == KOF_LEVEL_EMBEDDED && r.o[1].len == 8u);
	carve(8, &r);           /* a patch rewrites its range, the bytes outside stay */
	CK(r.n == 2u && r.o[1].len == 8u && !memcmp(r.o[1].head, "PLXYEPLC", 8));
	carve(9, &r);           /* two patches of different ranges: both in the one child */
	CK(r.n == 2u && r.o[1].len == 8u && !memcmp(r.o[1].head, "ABACEPCD", 8));
	carve(11, &r);          /* a partial content, then the whole one of that place: the whole stands, both transforms */
	CK(r.n == 2u && r.o[1].len == 8u && !memcmp(r.o[1].head, "PLACEPLC", 8) && !r.o[1].broken && r.o[1].xf == KOF_XF_DECRYPTED);
	carve(10, &r);          /* a partial patch does not write over a whole range */
	CK(r.n == 2u && r.o[1].len == 8u && !memcmp(r.o[1].head, "PLACEPLC", 8) && !r.o[1].broken);
}

static void t_two_transforms(void)
{
	/* a stored deflate block "PLACE" at 8, its length 10 in byte 5, then XOR of [8, 16) into the same child */
	static const uint8_t def[10] = { 0x01, 0x05, 0x00, 0xfa, 0xff, 'P', 'L', 'A', 'C', 'E' };
	uint8_t b[32];
	struct run r;

	memset(b, 0, sizeof b);
	memcpy(b, "LVLC", 4);
	b[4] = 4;
	b[5] = sizeof def;
	memcpy(b + 8, def, sizeof def);
	scan("twoxf", b, sizeof b, &r);
	CK(r.n == 2u && r.o[1].depth == 1u);
	CK(r.n == 2u && (r.o[1].xf & KOF_XF_DECODED) && (r.o[1].xf & KOF_XF_DECRYPTED) && r.o[1].method == KUNCOAT_METHOD_DEFLATE);
	/* two productions of one place, each with its own transform: one child holding both, the bits of both */
	b[4] = 5;
	scan("orxf", b, sizeof b, &r);
	CK(r.n == 2u && r.o[1].len == 13u && !memcmp(r.o[1].head + 8, "PLACE", 5));
	CK(r.n == 2u && r.o[1].xf == (KOF_XF_DECODED | KOF_XF_DECRYPTED) && r.o[1].method == KUNCOAT_METHOD_DEFLATE);
}

static void t_undeclared(void)
{
	uint8_t b[32];
	struct run r;

	memset(b, 0, sizeof b);
	memcpy(b, "LVLR", 4);
	memcpy(b + 4, "WOULDBE!", 8);
	scan("recover", b, sizeof b, &r);
	CK(r.n == 1u);          /* a RECOVER step makes no child: refused ... */
	CK(stat_delta(kscan_stats(e2e_sc)->child_undeclared, st0.child_undeclared) == 1u);       /* ... and said */
}

static void t_view(void)
{
	char enc[256], text[512];
	size_t el, n;
	struct run r;
	unsigned i, views = 0;

	el = nr_b64_enc((const uint8_t *)"NormScriptB64-a1f0c2", 20u, enc, 1, 0, 0);
	enc[el] = 0;
	n = (size_t)snprintf(text, sizeof text, "#!/bin/sh\n# a dropper\n  echo %s | base64 -d | sh\n\n"
			     "\n  rm -f /tmp/x\n  ls   -la\n   exit 0\n", enc);
	scan("view", text, n, &r);
	for (i = 1; i < r.n; i++)
		views += r.o[i].level == KOF_LEVEL_NORMALIZE && r.o[i].depth == 1u;
	CK(views == 1u);        /* the one view of this object, at its level */
}

static void t_ledger(void)
{
	uint8_t b[16];
	struct run r;
	uint64_t base;

	memset(b, 0x11, sizeof b);
	scan("plain", b, sizeof b, &r);
	base = resident();
	carve(1, &r);
	CK(resident() == base);  /* the replaced window's record was given back */
	carve(2, &r);
	CK(resident() == base);  /* and the dropped one's */
	carve(5, &r);
	CK(resident() == base);  /* and a child that was given a further region gives all of it back */
}

int main(int argc, char **argv)
{
	if (!e2e_open(argc > 1 ? argv[1] : NULL)) {
		printf("child_level: cannot open the test database\n");
		return 2;
	}
	t_table();
	t_container();
	t_nested();
	t_same_layer();
	t_carve();
	t_two_transforms();
	t_undeclared();
	t_view();
	t_ledger();
	printf("child_level: %s\n", fails ? "FAILED" : "ok");
	kscan_free(e2e_sc);
	keng_close(e2e_eng);
	return fails ? 1 : 0;
}
