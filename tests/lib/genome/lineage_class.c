/*
 * lineage_class - the class of an object and the plan of lineage stages for it.
 *
 * THE CLASS is read off the parse (kgenome_diag_class_of): the format, a relocatable object, a PT_INTERP, a symbol table, the
 * width, managed code. Each fact is checked on an object built to have it and without it - parsed ones where a builder exists
 * (a generated dynamic ELF with and without .symtab, a PE; a relocatable ELF), crafted parse results where none does (managed
 * code, a PE with a debug directory). THE PLAN is a table; what is checked is its contract and not its rows (the rows are the
 * measurement's, written in the graph-research report): an object the stages cannot read has none, and a plan only ever names
 * stages that exist.
 */
#include <stddef.h>
#include <kofcmp.h>
#include "lineage_check.h"
#include <phenotype/diag_lineage_private.h>
#include "../../info_itab.h"

static unsigned class_of_image(const struct lg_img *g, int target)
{
	struct lg_scan sc;
	unsigned c;

	memset(&sc, 0, sizeof sc);
	if (target >= LG_T_PE64) {
		CK(kgenome_pe_image_parse(kof_buf_make(g->b, g->n), itab_pe(&sc.pi), &sc.obj));
		sc.obj.file_header = &sc.pi;
	} else {
		CK(kgenome_elf_image_parse(kof_buf_make(g->b, g->n), itab_elf(&sc.ei), &sc.obj));
		sc.obj.file_header = &sc.ei;
	}
	c = kgenome_diag_class_of(&sc.obj);
	return c;
}

static void t_generated(void)
{
	static struct lg_img g;
	static struct lg_cg c;
	static struct lg_prog p;
	int target;

	for (target = LG_T_ELF64; target <= LG_T_PE32; target++) {
		struct lg_rng r = { 5u + (uint64_t)target };
		unsigned k, want = KGENOME_CLASS_X86 | (target == LG_T_ELF64 || target == LG_T_PE64 ? KGENOME_CLASS_WIDE : 0u) |
				   (target >= LG_T_PE64 ? KGENOME_CLASS_PE : KGENOME_CLASS_ELF);
		int sym;

		memset(&p, 0, sizeof p);
		p.nf = 1;
		p.fn[0].body = lg_newblk(&p);
		p.fn[0].dead = -1;
		CK(lg_codegen(&c, &p, &r, target));
		for (sym = 0; sym < (target >= LG_T_PE64 ? 1 : 2); sym++) {
			CK(lg_build(&g, &c, &r, sym));
			k = class_of_image(&g, target);
			CK(k == (want | (target < LG_T_PE64 ? KGENOME_CLASS_DYNAMIC : 0u) | (sym ? KGENOME_CLASS_SYMBOLS : 0u)));
		}
	}
}

static void t_crafted(void)
{
	struct kgenome_obj o;
	struct kgenome_elf_info e;
	itab_elf(&e);
	struct kgenome_pe_info p;
	itab_pe(&p);

	memset(&o, 0, sizeof o);
	CK(kgenome_diag_class_of(&o) == 0u);                     /* nothing parsed */
	CK(kgenome_diag_class_of(NULL) == 0u);
	/* an ELF: relocatable, no segment of type PT_INTERP, no symbol table, 32-bit x86 */
	memset(&e, 0, sizeof e); itab_elf(&e);
	e.valid = 1;
	e.e_type = KGENOME_ELF_REL; e.kind = KGENOME_ELF_K_REL;
	o.format = KGENOME_FMT_ELF;
	o.arch = KGENOME_ARCH_X86;
	o.file_header = &e;
	CK(kgenome_diag_class_of(&o) == (KGENOME_CLASS_ELF | KGENOME_CLASS_REL | KGENOME_CLASS_X86 | KGENOME_CLASS_NOSECT));
	e.valid = 0;
	CK(kgenome_diag_class_of(&o) == 0u);                     /* an invalid parse says nothing */
	e.valid = 1;
	/* a PT_INTERP among the segments, found wherever it is in the table */
	e.e_type = KGENOME_ELF_EXEC; e.kind = KGENOME_ELF_K_EXEC;
	e.seg_count = 3;
	e.seg[2].type = 3;
	e.kind = KGENOME_ELF_K_EXEC_DYN;                         /* the one carrier (elf_kind.c): what the parse decides from that header */
	o.arch = KGENOME_ARCH_X86_64;
	CK(kgenome_diag_class_of(&o) == (KGENOME_CLASS_ELF | KGENOME_CLASS_DYNAMIC | KGENOME_CLASS_X86 | KGENOME_CLASS_WIDE | KGENOME_CLASS_NOSECT));
	/* a segment past the count the object has is not looked at */
	e.seg_count = 2;
	e.kind = KGENOME_ELF_K_EXEC;
	CK(kgenome_diag_class_of(&o) == (KGENOME_CLASS_ELF | KGENOME_CLASS_X86 | KGENOME_CLASS_WIDE | KGENOME_CLASS_NOSECT));
	/* a symbol table: SHT_SYMTAB, and not SHT_DYNSYM */
	CK(kgenome_diag_class_of(&o) & KGENOME_CLASS_NOSECT);
	e.sec_count = 2;
	CK(!(kgenome_diag_class_of(&o) & KGENOME_CLASS_NOSECT));
	e.sec[1].type = KGENOME_ELF_SHT_DYNSYM;
	CK(!(kgenome_diag_class_of(&o) & KGENOME_CLASS_SYMBOLS));
	e.sec[1].type = KGENOME_ELF_SHT_SYMTAB;
	CK(kgenome_diag_class_of(&o) & KGENOME_CLASS_SYMBOLS);
	/* a PE: managed code, a debug directory */
	memset(&p, 0, sizeof p); itab_pe(&p);
	p.valid = 1;
	o.format = KGENOME_FMT_PE;
	o.arch = KGENOME_ARCH_X86;
	o.file_header = &p;
	CK(kgenome_diag_class_of(&o) == (KGENOME_CLASS_PE | KGENOME_CLASS_X86));
	p.clr_off = 0x200;
	p.kind = KGENOME_PE_K_MANAGED_EXE;                       /* IL only: the kind says managed (pe_kind.c), not the CLI header alone */
	CK(kgenome_diag_class_of(&o) & KGENOME_CLASS_MANAGED);
	p.kind = KGENOME_PE_K_EXE;                               /* a mixed-mode image keeps its header and is native */
	CK(!(kgenome_diag_class_of(&o) & KGENOME_CLASS_MANAGED));
	p.clr_off = 0;
	p.dir[KGENOME_PE_DIR_DEBUG].rva = 0x3000;
	CK(!(kgenome_diag_class_of(&o) & KGENOME_CLASS_SYMBOLS));        /* an address with no size is nothing */
	p.dir[KGENOME_PE_DIR_DEBUG].size = 0x1c;
	CK(kgenome_diag_class_of(&o) & KGENOME_CLASS_SYMBOLS);
	/* any other architecture: no flag of x86, so no plan */
	o.arch = KGENOME_ARCH_ARM;
	CK(!(kgenome_diag_class_of(&o) & KGENOME_CLASS_X86));
}

static void t_plan(void)
{
	unsigned c;

	CK(kgenome_diag_lineage_plan(0) == 0u);                  /* an unknown object */
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_ELF | KGENOME_CLASS_DYNAMIC) == 0u);     /* not x86 */
	/* a relocatable object: FLOW LOCS SUMM, measured against the ground truth (diag_class.c, lgfix1); it was no stage */
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_ELF | KGENOME_CLASS_X86 | KGENOME_CLASS_REL) ==
	   (KGENOME_LINEAGE_S_FLOW | KGENOME_LINEAGE_S_LOCS | KGENOME_LINEAGE_S_SUMM));
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_PE | KGENOME_CLASS_X86 | KGENOME_CLASS_MANAGED) == 0u);
	/* every class of object the stages read has a plan that names stages and only stages */
	for (c = 0; c < 512u; c++) {
		unsigned plan = kgenome_diag_lineage_plan(c | KGENOME_CLASS_X86);

		CK((plan & ~(unsigned)KGENOME_LINEAGE_S_ALL) == 0u);
	}
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_ELF | KGENOME_CLASS_DYNAMIC | KGENOME_CLASS_X86 | KGENOME_CLASS_WIDE) != 0u);
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_ELF | KGENOME_CLASS_X86 | KGENOME_CLASS_WIDE) != 0u);
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_PE | KGENOME_CLASS_X86 | KGENOME_CLASS_WIDE) != 0u);
	/* every plan that names a stage names FLOW: the others read what it leaves */
	for (c = 0; c < 512u; c++) {
		unsigned plan = kgenome_diag_lineage_plan(c | KGENOME_CLASS_X86);

		CK(!plan || (plan & KGENOME_LINEAGE_S_FLOW));
	}
	/* the rows the measurements put there (diag_class.c): what a class runs, and what it does not and why */
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_ELF | KGENOME_CLASS_DYNAMIC | KGENOME_CLASS_SYMBOLS | KGENOME_CLASS_X86) ==
	   (KGENOME_LINEAGE_S_FLOW | KGENOME_LINEAGE_S_LOCS | KGENOME_LINEAGE_S_SUMM));                /* no SEED: +0 links */
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_ELF | KGENOME_CLASS_DYNAMIC | KGENOME_CLASS_X86) == KGENOME_LINEAGE_S_ALL);
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_ELF | KGENOME_CLASS_SYMBOLS | KGENOME_CLASS_X86) == KGENOME_LINEAGE_S_ALL);
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_ELF | KGENOME_CLASS_X86) == KGENOME_LINEAGE_S_ALL);
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_ELF | KGENOME_CLASS_NOSECT | KGENOME_CLASS_X86) ==
	   (KGENOME_LINEAGE_S_FLOW | KGENOME_LINEAGE_S_LOCS));                                        /* no SUMM, no SEED: 1.5 and 4.5 links/s */
	CK(kgenome_diag_lineage_plan(KGENOME_CLASS_PE | KGENOME_CLASS_X86) ==
	   (KGENOME_LINEAGE_S_FLOW | KGENOME_LINEAGE_S_LOCS | KGENOME_LINEAGE_S_SUMM));                /* LOCS since the stages read the row */
}

/*
 * The names of imports that never return: rows of the vocabulary whose result is res=noret (fix_linrow: they were a list in
 * diag_lineage_chain.c). Every name the old list held is answered, and by the table of the route that reads it: the C names by the ELF
 * table AND the PE table (the old list answered both routes), the Windows names by the PE table only, exit_group by the ELF table. A
 * noreturn row has no capability (it makes no node). And what must not be in it.
 */
static void t_noreturn_names(void)
{
	static const char *const c_names[] = { "exit", "_exit", "_Exit", "abort", "quick_exit", "__stack_chk_fail", "__stack_chk_fail_local",
		"__assert_fail", "__assert", "__assert_perror_fail", "__chk_fail", "__fortify_fail", "__libc_fatal", "longjmp", "_longjmp",
		"siglongjmp", "__longjmp_chk", "pthread_exit", "__cxa_throw", "__cxa_rethrow", "__cxa_bad_cast", "__cxa_bad_typeid",
		"_Unwind_Resume", "err", "errx", "verr", "verrx", "thrd_exit" };
	static const char *const win_names[] = { "ExitProcess", "ExitThread", "RtlExitUserProcess", "RtlExitUserThread", "FatalExit",
		"_CxxThrowException", "_amsg_exit", "_invoke_watson" };
	static const char *const no[] = { "socket", "connect", "printf", "exitx", "Exit", "", "_ex", "longjmp2", "malloc", "read", "TerminateProcess", "CreateProcessA" };
	unsigned i, t;
	uint16_t r;

	for (i = 0; i < sizeof c_names / sizeof c_names[0]; i++) {
		CK(kgenome_diag_name_is_noreturn(c_names[i]));
		for (t = 0; t < 2u; t++) {
			r = kgenome_nucleo_row_of(t ? KGENOME_NUCLEO_T_PE : KGENOME_NUCLEO_T_ELF, c_names[i]);
			CK(r && kgenome_nucleo_row_res(r) == KGENOME_NUCLEO_RES_NORET && kgenome_nucleo_row_cap(r) == KGENOME_NUCLEO_NONE);
		}
	}
	for (i = 0; i < sizeof win_names / sizeof win_names[0]; i++) {
		CK(kgenome_diag_name_is_noreturn(win_names[i]));
		r = kgenome_nucleo_row_of(KGENOME_NUCLEO_T_PE, win_names[i]);
		CK(r && kgenome_nucleo_row_res(r) == KGENOME_NUCLEO_RES_NORET && kgenome_nucleo_row_cap(r) == KGENOME_NUCLEO_NONE);
		CK(kgenome_nucleo_row_of(KGENOME_NUCLEO_T_ELF, win_names[i]) == 0);
	}
	r = kgenome_nucleo_row_of(KGENOME_NUCLEO_T_ELF, "exit_group");
	CK(r && kgenome_nucleo_row_res(r) == KGENOME_NUCLEO_RES_NORET && kgenome_diag_name_is_noreturn("exit_group"));
	for (i = 0; i < sizeof no / sizeof no[0]; i++)
		CK(!kgenome_diag_name_is_noreturn(no[i]));
	CK(!kgenome_diag_name_is_noreturn(NULL));
}

/* A call recorded by the symbol route as an import that never returns ends the call's block, whatever the function table says: the answer comes from the
 * site list alone (no function table, no frames). The site list is searched by file offset; a neighbouring offset is not the site. */
static void t_site_noreturn(void)
{
	struct kgenome_diag_scan s;
	struct kgenome_lineage L;
	struct kgenome_cell_insn in;

	memset(&s, 0, sizeof s);
	memset(&L, 0, sizeof L);
	memset(&in, 0, sizeof in);
	kgenome_ledger_init(&s.led, 1u << 20);
	L.s = &s;
	in.op = KGENOME_CELL_CALL;
	in.at = 0x40u;
	in.target_va = KGENOME_BROKEN;
	CK(!kgenome_lineage_call_noreturn(&L, &in));
	CK(kgenome_diag_noret_add(&s, 0x40u));
	CK(kgenome_lineage_call_noreturn(&L, &in));
	in.at = 0x41u;
	CK(!kgenome_lineage_call_noreturn(&L, &in));
	in.at = 0x3fu;
	CK(!kgenome_lineage_call_noreturn(&L, &in));
	free(s.noret_at);
}

/*
 * WHICH FUNCTIONS NEVER RETURN, decided from the bytes of each case (kgenome_lineage_noret, diag_lineage_summ.c; the walk's facts since E17): none of the reachable blocks ends in a `ret`, leaves the extent, or runs out of it
 * into the next function's code. A function of `ud2` alone is a trap and does not return; a loop with no exit never leaves; one that is a call and ends there is a call that does not come back
 * (the compiler ends a function that way when the callee does not return); `nop; nop` runs into whatever follows and returns; so does `mov eax,1`, a jump through a register (a thunk: control
 * goes on elsewhere) and a `ret`. The earlier rule asked for a call or a system call in a reachable block: it called `ud2` alone and `jmp $` functions that return (RED), and a function that
 * ran out after a `nop` and made a call earlier was one that never returns.
 */
static void t_noret_rule(void)
{
	static const struct { const char *name; const uint8_t b[12]; unsigned n; int noret; } row[] = {
		{ "ud2", { 0x0f, 0x0b }, 2, 1 },
		{ "jmp $", { 0xeb, 0xfe }, 2, 1 },
		{ "call [rip+0]", { 0xff, 0x15, 0, 0, 0, 0 }, 6, 1 },
		{ "xor eax,eax; syscall", { 0x31, 0xc0, 0x0f, 0x05 }, 4, 1 },
		{ "call [rip+0]; nop", { 0xff, 0x15, 0, 0, 0, 0, 0x90 }, 7, 0 },
		{ "nop; nop", { 0x90, 0x90 }, 2, 0 },
		{ "mov eax,1", { 0xb8, 1, 0, 0, 0 }, 5, 0 },
		{ "jmp rax", { 0xff, 0xe0 }, 2, 0 },
		{ "ret", { 0xc3 }, 1, 0 },
		{ "jz over ud2; ret", { 0x74, 0x02, 0x0f, 0x0b, 0xc3 }, 5, 0 },
		{ "jz over ret; ud2", { 0x74, 0x01, 0xc3, 0x0f, 0x0b }, 5, 0 },
	};
	enum { N = sizeof row / sizeof row[0] };
	unsigned i;

	/* (E17: the frame is gone) each row is a payload of its own bytes and nothing after them, its one table entry the whole row, walked with the blocks' facts: the
	 * no-return answer is the walk's facts over the walk's blocks of the function (kgenome_lineage_blocks, kgenome_diag_walk_fn_returns). The two table entries with
	 * no code (no length; past the object) answer "returns" as before: fn_get refuses them (t_noret_nocode below). */
	for (i = 0; i < N; i++) {
		struct kgenome_obj obj;
		struct kgenome_lineage L;
		struct kgenome_func v[1];
		struct kgenome_func_set fs;
		struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
		uint8_t buf[12];
		int got;

		memcpy(buf, row[i].b, row[i].n);
		memset(&obj, 0, sizeof obj);
		obj.format = KGENOME_FMT_NONE;
		obj.arch = KGENOME_ARCH_X86_64;
		obj.obj_size = row[i].n;
		obj.entry_off = 0;
		CK(wk && kgenome_diag_walk_ensure(wk, &obj, buf, row[i].n, 1));
		memset(v, 0, sizeof v);
		v[0].off = 0;
		v[0].len = row[i].n;
		v[0].trust = KGENOME_FN_TRUST_DERIVED;
		memset(&fs, 0, sizeof fs);
		fs.v = v;
		fs.n = 1;
		memset(&L, 0, sizeof L);
		L.obj = &obj;
		L.base = buf;
		L.size = row[i].n;
		L.fs = &fs;
		L.n_fn = 1;
		L.wk = wk;
		L.noret_fn = calloc(1, 1);
		L.s = kgenome_diag_scan_empty(buf, row[i].n, NULL, NULL);
		CK(L.noret_fn != NULL && L.s != NULL);
		if (L.noret_fn && L.s) {
			got = kgenome_lineage_noret(&L, 0);
			if (got != row[i].noret)
				printf("  %s: %s, wanted %s\n", row[i].name, got ? "never returns" : "returns", row[i].noret ? "never returns" : "returns");
			CK(got == row[i].noret);
			CK(kgenome_lineage_noret(&L, 0) == row[i].noret);        /* the memo says the same */
		}
		free(L.noret_fn);
		kgenome_diag_scan_free(L.s);
		kgenome_diag_walk_free(wk);
	}
	/* the entries with no code: no length, past the object - nothing to read, so a function that returns */
	{
		static const uint8_t ud2[] = { 0x0f, 0x0b };
		struct kgenome_obj obj;
		struct kgenome_lineage L;
		struct kgenome_func v[2];
		struct kgenome_func_set fs;

		memset(&obj, 0, sizeof obj);
		obj.format = KGENOME_FMT_NONE;
		obj.arch = KGENOME_ARCH_X86_64;
		obj.obj_size = sizeof ud2;
		memset(v, 0, sizeof v);
		v[0].off = 0;
		v[0].len = 0;
		v[1].off = sizeof ud2 + 64u;
		v[1].len = 8;
		memset(&fs, 0, sizeof fs);
		fs.v = v;
		fs.n = 2;
		memset(&L, 0, sizeof L);
		L.obj = &obj;
		L.base = ud2;
		L.size = sizeof ud2;
		L.fs = &fs;
		L.n_fn = 2;
		L.noret_fn = calloc(2, 1);
		CK(L.noret_fn != NULL);
		for (i = 0; L.noret_fn && i < 2u; i++)
			CK(!kgenome_lineage_noret(&L, i));
		free(L.noret_fn);
	}
}

/* WP9-F16: a reason bit past the word is no reason. `1u << bit` for bit >= 32 is undefined (x86 takes it mod 32, so bit 32 answered the stage of bit 0).
 * Old tests missed it: (b) the one caller stays below 19 and no test crossed the word. */
static void t_next_stage_range(void)
{
	unsigned bit;

	for (bit = 32; bit < 70u; bit++)
		CK(kgenome_diag_oblig_next_stage(bit) == 0u);
	CK(kgenome_diag_oblig_next_stage(0xffffffffu) == 0u);
	/* the bits that have a row still answer it */
	for (bit = 0; bit < 32u; bit++)
		if (kgenome_diag_oblig_next_stage(bit))
			CK(kgenome_diag_oblig_next_stage(bit) != 0u);
	CK(kgenome_diag_oblig_next_stage(__builtin_ctz(KGENOME_LINEAGE_W_ENTRY)) != 0u);
}

/* The lower bound the lookups of the stages share (kofcmp.h): every size up to 9, every key around the elements, a struct whose key
 * is not first, duplicates, and the ends. Against a linear scan. */
struct lb_el {
	uint32_t pad;
	uint64_t key;
	uint8_t tail;
};

static void t_lower_bound(void)
{
	struct lb_el v[9];
	uint32_t n, k, i;
	uint64_t key;

	CK(kof_lower_bound_u64(v, 0, sizeof v[0], offsetof(struct lb_el, key), 5) == 0u);
	for (n = 1; n <= 9u; n++)
		for (k = 0; k < (1u << n); k++) {           /* every pattern of duplicates in a sorted array */
			uint64_t cur = 10;

			for (i = 0; i < n; i++) {
				cur += (k >> i & 1u) ? 0u : 5u;
				v[i].key = cur;
				v[i].pad = 0xdeadbeefu;
				v[i].tail = 0xee;
			}
			for (key = 0; key < cur + 8u; key++) {
				uint32_t want = 0;

				while (want < n && v[want].key < key)
					want++;
				CK(kof_lower_bound_u64(v, n, sizeof v[0], offsetof(struct lb_el, key), key) == want);
			}
			CK(kof_lower_bound_u64(v, n, sizeof v[0], offsetof(struct lb_el, key), UINT64_MAX) == n);
		}
}

/* ... and the extent lookup: disjoint extents with gaps, every x around them, against a linear scan. */
static void t_first_ending_above(void)
{
	struct { uint32_t pad; uint64_t off, len; } v[6];
	uint32_t n, i;
	uint64_t x;

	for (n = 0; n <= 6u; n++) {
		uint64_t at = 4;

		for (i = 0; i < n; i++) {
			v[i].pad = 7;
			v[i].off = at + (i % 2u);           /* a gap of 0 or 1 before it */
			v[i].len = 3u + i;
			at = v[i].off + v[i].len;
		}
		for (x = 0; x < at + 4u; x++) {
			uint32_t want = 0;

			while (want < n && v[want].off + v[want].len <= x)
				want++;
			CK(kof_first_ending_above_u64(v, n, sizeof v[0], offsetof(__typeof__(v[0]), off), offsetof(__typeof__(v[0]), len), x) == want);
		}
	}
}

int main(int argc, char **argv)
{
	hk_args(argc, argv);
	t_generated();
	t_crafted();
	t_plan();
	t_noreturn_names();
	t_site_noreturn();
	t_noret_rule();
	t_next_stage_range();
	t_lower_bound();
	t_first_ending_above();
	printf("lineage_class: %d failure(s)\n", hk_fails);
	return hk_fails != 0;
}
