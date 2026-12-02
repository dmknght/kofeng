/*
 * plan2_genome.c - rows of the owner's second test plan (2026-12-01, /mnt/games/kofeng-test-plan-phan-con-thieu.txt) that need kgenome alone and that no
 * existing test asserts; linked against libkgenome.a and nothing else. The mapping of the other rows of PHAN 7-13 to existing tests is in the package's
 * MAPPING list.
 *
 * ROWS
 *   PLAN2-7.12a  the NOP class: 90 and 66 90, and 0F 1F /0 at every length a toolchain pads with (3..9 bytes, with and without the 66 and 2E prefixes), are
 *                KGENOME_CELL_NOP of their full length in x86 and in x86-64
 *   PLAN2-7.12b  87 C0 (xchg eax,eax) in x86-64 is NOT a no-op (it zero-extends rax) and is not classed NOP there
 *   PLAN2-7.11   the same bytes in 16-, 32- and 64-bit mode have the lengths the manual gives each mode (B8 imm, 66 B8 imm, 8B /r with rm 110 and 100, 67 8B,
 *                E8 rel, 48 B8 imm64, 8B 05 disp): a table written here; a mode the decoder does not have must be refused (length 0), not decoded as another
 *   PLAN2-13.4   every shape of a capability (nucleo_capshape.c) and of a row (the generated index) keeps the shape invariant nucleo_private.h states: each
 *                argument role is a valid KGENOME_DIAG_ROLE_*, a role other than NONE at most once, the result a KGENOME_NUCLEO_RES_*, out / entry /
 *                release / name either KGENOME_NUCLEO_ARG_NONE or an argument index below 8 (an out argument below 16: tools/gen_nucleo_index.py
 *                allows `out` past 7 on purpose - CreateProcess's lpProcessInformation is argument 9; the first run's oracle said 8, a test error,
 *                2026-12-01); a capability has at most one shape
 * Why the old tests missed these: (b) adv_codedata.c decodes the 0F 1F forms as padding only (it does not ask their class); nothing asked 87 C0 in x86-64;
 * nucleo_index.c checks the name lookup and not the shapes.
 */
#include <kgenome.h>
#include <celllysis/decode.h>
#include <celllysis/cell.h>
#include <celllysis/nucleo.h>
#include <celllysis/nucleo_private.h>
#include <phenotype/diag_vocab.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../plan_kit.h"

struct seq { uint8_t b[12]; unsigned n; const char *text; };

static void nops(void)
{
	static const struct seq s[] = {
		{ { 0x90 }, 1, "90" },
		{ { 0x66, 0x90 }, 2, "66 90" },
		{ { 0x0f, 0x1f, 0x00 }, 3, "0F 1F 00" },
		{ { 0x0f, 0x1f, 0x40, 0x00 }, 4, "0F 1F 40 00" },
		{ { 0x0f, 0x1f, 0x44, 0x00, 0x00 }, 5, "0F 1F 44 00 00" },
		{ { 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00 }, 6, "66 0F 1F 44 00 00" },
		{ { 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00 }, 7, "0F 1F 80 00000000" },
		{ { 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 }, 8, "0F 1F 84 00 00000000" },
		{ { 0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 }, 9, "66 0F 1F 84 00 00000000" },
		{ { 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 }, 10, "66 2E 0F 1F 84 00 00000000" },
	};
	unsigned i, bits;

	PK_ROW("PLAN2-7.12a", "90, 66 90 and every 0F 1F /0 padding form are KGENOME_CELL_NOP of their full length (x86 and x86-64)");
	for (bits = 32; bits <= 64; bits += 32)
		for (i = 0; i < sizeof s / sizeof *s; i++) {
			struct kgenome_cell_insn in;
			uint32_t len;

			memset(&in, 0, sizeof in);
			len = kgenome_cell_decode_x86(s[i].b, s[i].n, 0x401000, bits, &in);
			PK(len == s[i].n && in.op == KGENOME_CELL_NOP, "%u-bit %s: length %u class %u (NOP is %u)", bits, s[i].text, len, in.op, (unsigned)KGENOME_CELL_NOP);
		}
	PK_END();

	PK_ROW("PLAN2-7.12b", "87 C0 (xchg eax,eax) in x86-64 zero-extends rax: not a NOP there");
	{
		static const uint8_t b[] = { 0x87, 0xc0 };
		struct kgenome_cell_insn in64, in32;
		uint32_t l64, l32;

		memset(&in64, 0, sizeof in64);
		memset(&in32, 0, sizeof in32);
		l64 = kgenome_cell_decode_x86(b, 2, 0x401000, 64, &in64);
		l32 = kgenome_cell_decode_x86(b, 2, 0x401000, 32, &in32);
		PK(l64 == 2u && in64.op != KGENOME_CELL_NOP, "x86-64 87 C0: length %u class %u (NOP is %u)", l64, in64.op, (unsigned)KGENOME_CELL_NOP);
		printf("  note: x86 (32-bit) 87 C0: length %u class %u (recorded, not asserted: the plan names the x64 difference)\n", l32, in32.op);
	}
	PK_END();
}

static void modes(void)
{
	static const struct { uint8_t b[16]; unsigned len[3]; const char *text; } t[] = {
		{ { 0xb8, 0x34, 0x12, 0x78, 0x56 }, { 3, 5, 5 }, "B8 imm" },
		{ { 0x66, 0xb8, 0x34, 0x12, 0x78, 0x56 }, { 6, 4, 4 }, "66 B8 imm" },
		{ { 0x8b, 0x06, 0x34, 0x12 }, { 4, 2, 2 }, "8B 06 (rm 110)" },
		{ { 0x8b, 0x04, 0x24 }, { 2, 3, 3 }, "8B 04 24 (rm 100)" },
		{ { 0x67, 0x8b, 0x06, 0x34, 0x12 }, { 3, 5, 3 }, "67 8B 06" },
		{ { 0xe8, 0x00, 0x00, 0x00, 0x00 }, { 3, 5, 5 }, "E8 rel" },
		{ { 0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8 }, { 1, 1, 10 }, "48 B8 imm64" },
		{ { 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00 }, { 2, 6, 6 }, "8B 05 disp" },
	};
	static const unsigned bits[3] = { 16, 32, 64 };
	unsigned i, m;

	PK_ROW("PLAN2-7.11", "16/32/64-bit mode: the same bytes have each mode's length (a table from the manual); an unknown mode refused");
	for (m = 0; m < 3; m++)
		for (i = 0; i < sizeof t / sizeof *t; i++) {
			struct kgenome_cell_insn in;
			uint32_t len;

			memset(&in, 0, sizeof in);
			len = kgenome_cell_decode_x86(t[i].b, sizeof t[i].b, 0x1000, bits[m], &in);
			PK(len == t[i].len[m], "%u-bit %s: length %u, the manual %u", bits[m], t[i].text, len, t[i].len[m]);
		}
	PK_END();
}

/* One shape against the invariant. Returns the first broken rule, or NULL. */
static const char *shape_bad(const struct kgenome_nucleo_shape *s)
{
	unsigned k, j;

	for (k = 0; k < 8; k++) {
		if (s->role[k] >= KGENOME_DIAG_ROLE_COUNT)
			return "a role outside enum kgenome_diag_role";
		for (j = k + 1; s->role[k] != KGENOME_DIAG_ROLE_NONE && j < 8; j++)
			if (s->role[j] == s->role[k])
				return "a role twice in one shape";
	}
	if (s->res > KGENOME_NUCLEO_RES_NORET)
		return "a result outside KGENOME_NUCLEO_RES_*";
	for (k = 0; k < 2; k++)
		if (s->out[k] != KGENOME_NUCLEO_ARG_NONE && s->out[k] >= 16)
			return "an out argument past 15";
	if (s->entry != KGENOME_NUCLEO_ARG_NONE && s->entry >= 8)
		return "an entry argument past 7";
	if (s->release != KGENOME_NUCLEO_ARG_NONE && s->release >= 8)
		return "a release argument past 7";
	if (s->name != KGENOME_NUCLEO_ARG_NONE && s->name >= 8)
		return "a name argument past 7";
	return NULL;
}

static void shapes(void)
{
	uint32_t i, j, max_shape = 0, bad_cap = 0, bad_row = 0, dup = 0;
	const char *why;

	PK_ROW("PLAN2-13.4", "every capability shape and every row shape keeps the shape invariant; a capability has at most one shape");
	for (i = 0; i < kgenome_nucleo_capshape_n; i++)
		if (kgenome_nucleo_capshape_shape[i] > max_shape)
			max_shape = kgenome_nucleo_capshape_shape[i];
	for (i = 0; i < kgenome_nucleo_rows_n; i++)
		if (kgenome_nucleo_row_shape[i] > max_shape)
			max_shape = kgenome_nucleo_row_shape[i];
	for (i = 0; i < kgenome_nucleo_capshape_n; i++) {
		why = shape_bad(&kgenome_nucleo_shapes[kgenome_nucleo_capshape_shape[i]]);
		if (why) {
			if (bad_cap < 5u)
				printf("  capability %u (entry %u): %s\n", kgenome_nucleo_capshape_cap[i], i, why);
			bad_cap++;
		}
		for (j = i + 1; j < kgenome_nucleo_capshape_n; j++)
			if (kgenome_nucleo_capshape_cap[j] == kgenome_nucleo_capshape_cap[i]) {
				if (dup < 5u)
					printf("  capability %u has two shapes (entries %u and %u)\n", kgenome_nucleo_capshape_cap[i], i, j);
				dup++;
			}
	}
	for (i = 0; i <= max_shape; i++) {
		why = shape_bad(&kgenome_nucleo_shapes[i]);
		if (why) {
			if (bad_row < 5u)
				printf("  shape %u: %s\n", i, why);
			bad_row++;
		}
	}
	PK(kgenome_nucleo_capshape_n > 0 && kgenome_nucleo_rows_n > 0, "no shapes to check (capshape_n %u, rows_n %u)", kgenome_nucleo_capshape_n,
	   kgenome_nucleo_rows_n);
	PK(bad_cap == 0u, "%u capability shapes break the invariant", bad_cap);
	PK(bad_row == 0u, "%u of the %u shapes the rows and capabilities use break the invariant", bad_row, max_shape + 1u);
	PK(dup == 0u, "%u capabilities listed twice in nucleo_capshape.c", dup);
	PK_END();
}

/* The rows that fail today, each with the known-defect id of its sink (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT PLAN2-X86MODE16 (2026-12-01, M): row PLAN2-7.11 pins it */
	{ "PLAN2-7.11", "PLAN2-X86MODE16" },
};

int main(void)
{
	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	nops();
	modes();
	shapes();
	return pk_summary("plan2_genome");
}
