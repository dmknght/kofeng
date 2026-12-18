/* The fact vocabulary, the values supplied by parsed objects, and the
 * conditions consumed by the scanner. All fixtures are in memory. */
#include "hostile_engine.h"
#include <kofmod/kofsig.h>
#include <kofmod/elf.h>
#include <kofmod/pe.h>
#include <kofmod/kofsym.h>
#include "../../libkofeng/analyzers/parsers/binaries/sym_pool.h"
#include "../../libkofeng/detectors/linkage/kofdiag.h"
#include "../../libkofeng/scanners/objctx_int.h"

/* Each row is a truth table for have < want, have == want, have > want.
 * The expected answer is independent of the engine's operator dispatch. */
static const struct comparison {
	const char *name;
	unsigned less, equal, greater;
} cmp[] = {
	[KOF_FACT_OP_NATIVE] = {"", 0, 0, 0},
	[KOF_FACT_OP_EQ] = {"==", 0, 1, 0},
	[KOF_FACT_OP_GT] = {">", 0, 0, 1},
	[KOF_FACT_OP_LT] = {"<", 1, 0, 0},
	[KOF_FACT_OP_GE] = {">=", 0, 1, 1},
	[KOF_FACT_OP_LE] = {"<=", 1, 1, 0}
};

static unsigned native(uint16_t base)
{
	if (base == KOF_FACT_SIZE_MIN)
		return KOF_FACT_OP_GE;
	if (base == KOF_FACT_SECTIONS || base == KOF_FACT_SEGMENTS ||
	    base == KOF_FACT_IMPORTS || base == KOF_FACT_EXPORTS)
		return KOF_FACT_OP_EQ;
	return KOF_FACT_OP_NATIVE;
}

static void operators(void)
{
	static const uint64_t values[] = {0, 1, UINT32_MAX, UINT64_C(1) << 63, UINT64_MAX};
	const unsigned count = sizeof values / sizeof values[0];

	for (unsigned op = 0; op < 16; op++) {
		int known = op < sizeof cmp / sizeof cmp[0];

		CK(!strcmp(kof_diag_op_name(op), known ? cmp[op].name : "?"), "operator spelling %u", op);
		for (uint16_t base = 0; base <= KOF_FACT_COUNT; base++) {
			unsigned def = native(base);
			uint16_t word = (uint16_t)(base | KOF_FACT_OP_WORD(op));
			int ok = base && base < KOF_FACT_COUNT && known && (!op || def);

			CK(kof_diag_fact_base(word) == base && kof_diag_fact_op(word) == op,
			   "decode fact %u op %u", base, op);
			CK(kof_diag_fact_op_ok(word) == ok, "legality of fact %u op %u", base, op);
			if (!ok)
				continue;
			uint16_t canon = kof_diag_fact_canon(word);
			CK(kof_diag_fact_native_op(base) == def, "default operator of fact %u", base);
			CK(canon == (op == def ? base : word) && kof_diag_fact_canon(canon) == canon,
			   "canonical encoding of fact %u op %u", base, op);
			if (!def)
				continue;
			const struct comparison *row = &cmp[op ? op : def];
			for (unsigned i = 0; i < count; i++)
				for (unsigned j = 0; j < count; j++) {
					int want = (int)(i < j ? row->less : i == j ? row->equal : row->greater);

					CK(kof_diag_fact_cmp(word, values[i], values[j]) == want &&
					   kof_diag_fact_cmp(canon, values[i], values[j]) == want,
					   "unsigned comparison fact %u op %u pair %u,%u", base, op, i, j);
				}
		}
	}
	CK(!kof_diag_fact_op_ok(UINT16_MAX), "reserved fact and operator");
}

static void value(const struct kof_diag_fact_req *rq, uint16_t fact, uint64_t expected)
{
	uint64_t got = ~expected;

	CK(kof_diag_fact_value(rq, fact, &got) && got == expected,
	   "fact %u expected %llu got %llu", fact, (unsigned long long)expected, (unsigned long long)got);
}

static void symbols(const struct kof_obj_ctx *ctx)
{
	uint8_t block[512];
	struct kof_symw w;
	struct kof_symrec r = {0};
	struct kof_diag_fact_req rq = {ctx, block, 0};
	uint64_t v;

	/* An explicit empty list has two zero counts. A partial list cannot
	 * answer either count, even if one half looks complete. */
	kof_symw_begin(&w, block, sizeof block, 0, 0);
	rq.sym_n = kof_symw_end(&w);
	value(&rq, KOF_FACT_IMPORTS, 0);
	value(&rq, KOF_FACT_EXPORTS, 0);
	kof_symw_begin(&w, block, sizeof block, 3, 0);
	for (unsigned i = 0; i < 3; i++) {
		static const char *const names[] = {"alpha", "beta", "gamma"};

		r.name = names[i];
		r.name_len = (uint32_t)strlen(r.name);
		r.flags = i == 1 ? KOF_SYM_F_DEFINED : KOF_SYM_F_UNDEFINED;
		CK(kof_symw_put(&w, &r), "symbol %u fits", i);
	}
	rq.sym_n = kof_symw_end(&w);
	value(&rq, KOF_FACT_IMPORTS, 2);
	value(&rq, KOF_FACT_EXPORTS, 1);
	block[KOF_SYM_H_TRUNC] = 1;
	CK(!kof_diag_fact_value(&rq, KOF_FACT_IMPORTS, &v), "partial import count is unknown");
	CK(!kof_diag_fact_value(&rq, KOF_FACT_EXPORTS, &v), "partial export count is unknown");
}

static void metadata(void)
{
	static struct kgenome_elf_info elf;
	static struct kgenome_pe_info pe;
	struct kof_obj_ctx ctx = {0};
	struct kof_diag_fact_req rq = {&ctx, NULL, 0};
	struct kof_diag d = {0};
	uint64_t v;

	CK(!kof_diag_fact_value(NULL, KOF_FACT_SIZE_MIN, &v), "missing request");
	CK(!kof_diag_fact_value(&rq, KOF_FACT_SIZE_MIN, NULL), "missing destination");
	ctx.format = KOF_FMT_SCRIPT;
	value(&rq, KOF_FACT_SIZE_MIN, 0);
	CK(!kof_diag_fact_value(&rq, KOF_FACT_SECTIONS, &v), "a script has no section count");
	CK(!oc_diag_fact_holds(&ctx, KOF_FACT_SECTIONS, 0), "unknown is distinct from zero");
	ctx.obj_size = UINT64_C(1) << 33;
	value(&rq, KOF_FACT_SIZE_MIN, ctx.obj_size);
	CK(oc_diag_fact_holds(&ctx, KOF_FACT_SIZE_MIN, ctx.obj_size), "minimum is inclusive");
	CK(!oc_diag_fact_holds(&ctx, KOF_FACT_SIZE_MIN, ctx.obj_size + 1), "minimum is 64-bit");
	ctx.format = KOF_FMT_ELF;
	ctx.file_header = &elf;
	CK(!kof_diag_fact_value(&rq, KOF_FACT_ENTRY_POINT, &v), "invalid ELF has no entry");
	elf.valid = 1;
	elf.phnum = 3;
	elf.entry_addr = UINT64_C(0x100000040);
	elf.entry_perm = KOF_PERM_R | KOF_PERM_X;
	value(&rq, KOF_FACT_SECTIONS, 0);
	value(&rq, KOF_FACT_SEGMENTS, 3);
	value(&rq, KOF_FACT_ENTRY_POINT, elf.entry_addr);
	value(&rq, KOF_FACT_ENTRY_PERM, elf.entry_perm);
	CK(oc_diag_fact_holds(&ctx, KOF_FACT_SECTIONS, 0), "ELF without a section table");
	CK(oc_diag_fact_holds(&ctx, KOF_FACT_ENTRY_PERM, KOF_PERM_X), "permission subset");
	CK(!oc_diag_fact_holds(&ctx, KOF_FACT_ENTRY_PERM, KOF_PERM_X | KOF_PERM_W), "all bits required");
	CK(!oc_diag_fact_holds(&ctx, KOF_FACT_ENTRY_POINT, 0x40), "entry uses the complete address");
	d.n_when = 3;
	d.when[0] = (struct kof_diag_when){KOF_FACT_FORMAT, KOF_FMT_ELF};
	d.when[1] = (struct kof_diag_when){KOF_FACT_SEGMENTS | KOF_FACT_OP_WORD(KOF_FACT_OP_GT), 2};
	d.when[2] = (struct kof_diag_when){KOF_FACT_SECTIONS, 0};
	CK(oc_diag_when_met(&ctx, &d), "format, segment threshold and section count hold");
	for (unsigned i = 0; i < d.n_when; i++) {
		d.when[i].val++;
		CK(!oc_diag_when_met(&ctx, &d), "failing condition %u blocks the conjunction", i);
		d.when[i].val--;
	}
	symbols(&ctx);
	ctx.format = KOF_FMT_PE;
	ctx.file_header = &pe;
	pe.sec_count = 5;
	pe.entry_rva = 0x1234;
	pe.entry_perm = KOF_PE_PERM_R | KOF_PE_PERM_X;
	value(&rq, KOF_FACT_SECTIONS, 5);
	value(&rq, KOF_FACT_ENTRY_PERM, pe.entry_perm);
	value(&rq, KOF_FACT_ENTRY_POINT, 0x1234);
	CK(!kof_diag_fact_value(&rq, KOF_FACT_SEGMENTS, &v), "PE sections do not imply ELF segments");
	CK(!oc_diag_fact_holds(&ctx, KOF_FACT_SEGMENTS, 0), "missing segment count cannot equal zero");
	symbols(&ctx);
}

int main(void)
{
	operators();
	metadata();
	printf("api_engine_facts: %u checks, %u failed\n", he_checks, he_fails);
	return he_fails != 0;
}
