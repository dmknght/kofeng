/*
 * subtype_one - the object descriptor and the subtype have ONE carrier (fix_pipe SUBTYPE, 2026-12-06; owner: "subtype cũng nên là một value
 * engine nắm giữ ... chỉ nên lưu một lần lúc parse metadata"; "Lưu giữ thông tin trong engine, không copy sang. ABI đổi được. không bumb version").
 *
 * WHAT THIS CATCHES:
 *   PIPE-7/36  the engine copied its context into a stack kgenome_obj at every call into the lib (kof_genome_obj, up to 5 per object) and the
 *              parse wrote its answer back (kof_genome_obj_store). Linked with --wrap=kof_genome_obj (mk/tests.mk UNIT_LIBS_subtype_one): every
 *              copy made while an ELF is scanned is counted. Old: > 0. New: 0 - the lib is handed &ctx->obj, the same bytes as ctx->subtype.
 *   PIPE-36b   a script's kind was kept in the parse view (kof_script_info.kind) AND in ctx->subtype. Old: the view's first member is `kind`.
 *              New: the view has no kind, the parse writes ctx->subtype once.
 *   PIPE-35    an island's subtype was written by its description and again from its declared language. Equal by construction (both are the
 *              parent's ctx->subtype), so no run can show a difference: the fix is the removal of the second write, read in review; the control
 *              below checks the parse still names the kind.
 * WHY THE OLD TESTS MISSED IT: class (c) - api_engine_modhelpers checked that the copy was faithful, not that there was none.
 */
#include "caps_fix.h"
#include "caps_e2e.h"
#include <stddef.h>
#include "../../libkofeng/analyzers/parsers/scripts/script_parse.h"
#include "../../libkofeng/analyzers/parsers/binaries/elf/elf_parse.h"
#include "../info_itab.h"

static unsigned copies;

/* The copy, if the tree still has it: counted, then done as before. */
struct kgenome_obj;
void __real_kof_genome_obj(const struct kof_obj_ctx *ctx, struct kgenome_obj *out) __attribute__((weak));
void __wrap_kof_genome_obj(const struct kof_obj_ctx *ctx, struct kgenome_obj *out);
void __wrap_kof_genome_obj(const struct kof_obj_ctx *ctx, struct kgenome_obj *out)
{
	copies++;
	if (__real_kof_genome_obj)
		__real_kof_genome_obj(ctx, out);
}

static uint8_t img[1u << 16];

int main(void)
{
	static const uint8_t code[] = { 0x48, 0x31, 0xc0, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3 };
	struct e2e r;
	uint64_t len = cf_elf64(img, sizeof img, code, sizeof code);

	/* PIPE-7/36: a whole scan of an ELF, and no copy of the descriptor */
	if (!e2e_scan(img, len, &r) || !r.n) {
		printf("  FAIL the ELF was not scanned (no test database? make test-sigs)\n");
		return 1;
	}
	printf("  descriptor copies during one ELF scan: %u\n", copies);
	CK(copies == 0u);

	/* the parse writes the descriptor IN PLACE: the context says ELF, executable (e_type 2), x86-64, after kof_elf_parse alone */
	{
		static struct kgenome_elf_info ei;
		struct kof_obj_ctx ctx;

		memset(&ctx, 0, sizeof ctx);
		memset(&ei, 0, sizeof ei); itab_elf(&ei);
		CK(kof_elf_parse(kof_buf_make(img, len), &ei, &ctx) && ctx.format == KOF_FMT_ELF && ctx.subtype == 2u &&
		   ctx.arch == KOF_ARCH_X86_64 && ctx.file_header == &ei && ctx.obj_size == len);
	}

	/* PIPE-36b: the parse view carries no kind; the kind is ctx->subtype, written by the parse */
	{
		static const char php[] = "<?php echo 'x'; ?>\n";
		struct kof_script_info info;
		struct kof_obj_ctx ctx;

		memset(&ctx, 0, sizeof ctx);
		CK(kof_script_parse(kof_buf_make((const uint8_t *)php, sizeof php - 1u), &info, &ctx) != 0);
		CK(ctx.subtype == KOF_SCRIPT_PHP);
		printf("  kof_script_info: from_shebang at offset %u (0 when the view has no kind of its own)\n",
		       (unsigned)offsetof(struct kof_script_info, from_shebang));
		CK(offsetof(struct kof_script_info, from_shebang) == 0u);
	}
	printf("subtype one: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
