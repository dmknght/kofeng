/*
 * diag_wrapper_seed.c - WHERE THE WALK STARTS: the seeds of an object, one dispatch (E18, split out of diag_wrapper_reach.c, which passed the 1500-line ceiling
 * when the ELF seeds became a table by kind). An ELF's from the row of its kind (seed_rows below, decided once by the parse), a PE's from its tables, a
 * payload's from its first byte. The descent that reads from them is diag_wrapper_reach.c's; so is main's finder (it keeps the instructions it decodes for
 * the descent), which the main_find strategy asks through the request.
 */
#include "diag_wrapper_private.h"
#include "fntab_build_private.h"
#include <genotype/image/image_addr.h>
#include <kofdebug.h>

/* ---- the seeds the loader's tables give ---- */


/* A seed is kept at any offset: the descent's push asks the ISA row whether an instruction may start there (alignment, ARM's Thumb bit: T1-D4) and refuses,
 * counts and says it (n_misaligned, the entry's why), for every seed, target and code pointer alike (F3 ADV-ALIGN, 2026-12-07; kgenome_cfg_isa_place). */
static void seed_add(struct kgenome_diag_wrapper_seeds *s, uint64_t off, uint32_t src)
{
	if (off == KGENOME_BROKEN)
		return;
	if (s->n == s->cap) {
		const uint32_t nc = kgenome_grow_cap(s->cap, 256u);
		const uint64_t add = nc ? (uint64_t)(nc - s->cap) * sizeof *s->v : 0u;
		struct kgenome_cfg_obj_seed *t;

		if (!nc) {
			s->nomem = 1;
			return;
		}
		if (s->lg && !kgenome_ledger_charge(s->lg, add)) {
			s->over = 1;    /* (said on the ledger by the charge, and by the walk's status below) */
			return;
		}
		if (!(t = realloc(s->v, (size_t)nc * sizeof *t))) {
			if (s->lg)
				kgenome_ledger_release(s->lg, add);
			s->nomem = 1;
			return;
		}
		s->charged += add;
		s->v = t;
		s->cap = nc;
	}
	s->v[s->n].off = off;
	s->v[s->n++].src = src;
}

static uint64_t rd_word(const uint8_t *p, unsigned w, int be)
{
	uint64_t v = 0;
	unsigned i;

	for (i = 0; i < w; i++)
		v |= (uint64_t)p[i] << (8u * (be ? w - 1u - i : i));
	return v;
}

/* A pointer-sized word at `p` (4 or 8 bytes; any other width through rd_word). Written so the compiler makes one load (and a byte swap for the other
 * order) of it (2026-11-30, perf idea 4: the byte loop of rd_word was 80% of the data-word scan, 2.6% of a walk). */
static inline uint64_t rd_ptr(const uint8_t *p, unsigned w, int be)
{
	if (w == 8u && !be)
		return (uint64_t)p[0] | (uint64_t)p[1] << 8 | (uint64_t)p[2] << 16 | (uint64_t)p[3] << 24 | (uint64_t)p[4] << 32 | (uint64_t)p[5] << 40 |
		       (uint64_t)p[6] << 48 | (uint64_t)p[7] << 56;
	if (w == 4u && !be)
		return (uint64_t)p[0] | (uint64_t)p[1] << 8 | (uint64_t)p[2] << 16 | (uint64_t)p[3] << 24;
	if (w == 8u)
		return (uint64_t)p[7] | (uint64_t)p[6] << 8 | (uint64_t)p[5] << 16 | (uint64_t)p[4] << 24 | (uint64_t)p[3] << 32 | (uint64_t)p[2] << 40 |
		       (uint64_t)p[1] << 48 | (uint64_t)p[0] << 56;
	if (w == 4u)
		return (uint64_t)p[3] | (uint64_t)p[2] << 8 | (uint64_t)p[1] << 16 | (uint64_t)p[0] << 24;
	return rd_word(p, w, be);
}


static uint64_t code_at(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_diag_wrapper_cspan *cs, uint64_t v)
{
	if (v < 0x1000u || v < cs->lo || v >= cs->hi)
		return KGENOME_BROKEN;
	return c->sp.off_of_va(c->sp.priv, v);
}

/* The RELATIVE relocation type of the machine (the addend is a load address the loader adds the base to), 0 when not read. */
static unsigned relative_type(unsigned machine)
{
	switch (machine) {
	case 3u:        /* i386 */
	case 62u:       /* x86-64 */
		return 8u;
	case 40u:       /* ARM */
		return 23u;
	case 183u:      /* AArch64 */
		return 1027u;
	case 20u:       /* PowerPC */
	case 21u:       /* PowerPC64 */
		return 22u;
	default:
		return 0u;      /* MIPS has no RELATIVE type (REL32 against symbol 0, read through the GOT): not read */
	}
}

/* The RELATIVE relocations of PT_DYNAMIC (DT_RELA / DT_REL tables): each addend (RELA) or the word in place (REL) that names code. */
static void seeds_rel(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_elf_info *e, const struct kgenome_diag_wrapper_cspan *cs, struct kgenome_diag_wrapper_seeds *s)
{
	const unsigned ps = e->elf_class == KGENOME_ELFCLASS_64 ? 8u : 4u, ty8 = relative_type(e->e_machine);
	const int be = e->elf_data == KGENOME_ELFDATA_BE;
	uint32_t i;

	if (!ty8)
		return;
	for (i = 0; i < e->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
		const struct kgenome_elf_seg *g = &e->seg[i];
		uint64_t tab[2] = { 0, 0 }, sz[2] = { 0, 0 }, ent[2] = { 3u * ps, 2u * ps }, d;
		unsigned t;

		if (g->type != 2u /* PT_DYNAMIC */ || g->file_off >= c->size)
			continue;
		for (d = g->file_off; d + 2u * ps <= g->file_off + g->file_size && d + 2u * ps <= c->size; d += 2u * ps) {
			const uint64_t tag = rd_word(c->base + d, ps, be), val = rd_word(c->base + d + ps, ps, be);

			if (!tag)
				break;
			if (tag == 7u)
				tab[0] = val;
			else if (tag == 8u)
				sz[0] = val;
			else if (tag == 9u)
				ent[0] = val;
			else if (tag == 17u)
				tab[1] = val;
			else if (tag == 18u)
				sz[1] = val;
			else if (tag == 19u)
				ent[1] = val;
		}
		for (t = 0; t < 2u; t++) {
			uint64_t ro, q;

			if (!tab[t] || !sz[t] || ent[t] < (t ? 2u : 3u) * ps || !kgenome_elf_va_to_off(e, tab[t], 0, &ro) || ro >= c->size)
				continue;
			for (q = 0; q + ent[t] <= sz[t] && ro + q + ent[t] <= c->size; q += ent[t]) {
				const uint64_t info = rd_word(c->base + ro + q + ps, ps, be);
				const unsigned ty = ps == 8u ? (unsigned)(info & 0xffffffffu) : (unsigned)(info & 0xffu);
				uint64_t add, wo;

				if (ty != ty8)
					continue;
				if (!t) {
					add = rd_word(c->base + ro + q + 2u * ps, ps, be);
				} else {                /* REL: the addend is the word the relocation patches */
					const uint64_t r_off = rd_word(c->base + ro + q, ps, be);

					if (!kgenome_elf_va_to_off(e, r_off, ps, &wo) || wo + ps > c->size)
						continue;
					add = rd_word(c->base + wo, ps, be);
				}
				seed_add(s, code_at(c, cs, add), KGENOME_FN_S_POINTER);
			}
		}
	}
}

/* Every pointer-sized word of the `n` file bytes at `a` (loaded at `va0`), aligned in address, outside the code extents and the unwind table [eh_off,
 * eh_off + eh_n), that names code: a callback, a vtable, an init array, the GOT, an import's thunk table. One loop for an ELF's segments and a PE's sections. */
struct wordscan {
	const struct kgenome_fntab_extent *ext;         /* the code extents, left out */
	uint32_t n_ext;
	struct kgenome_fntab_extent skip[4];            /* left out too: an ELF's .eh_frame, its file header, its program header table and its section header
							 * table (T1-D3: e_entry, the segments' and the sections' addresses are words that name code and are no pointer of the
							 * program; a PT_LOAD that maps the section table read .text's sh_addr as a pointer, audit_pmeta_elf PMA-7); len 0 none */
	unsigned ps;                                    /* the pointer size */
	int be;
};

static void words_in(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_diag_wrapper_cspan *cs, const struct wordscan *w, uint64_t a, uint64_t n, uint64_t va0,
		     struct kgenome_diag_wrapper_seeds *s)
{
	const struct kgenome_fntab_extent *ext = w->ext;
	const uint32_t n_ext = w->n_ext;
	const unsigned ps = w->ps;
	const int be = w->be;
	uint64_t end;
	uint32_t x;

	if (a >= c->size)
		return;
	end = n < c->size - a ? a + n : c->size;        /* (sizes are the file's: no sum that can wrap) */
	if (va0 % ps)
		a += ps - va0 % ps;
	while (a + ps <= end) {
		uint64_t b = end, skip = 0;

		/* the next stretch with no code extent and no unwind table in it */
		for (x = 0; x < n_ext + 4u; x++) {
			const struct kgenome_fntab_extent *q = x < n_ext ? &ext[x] : &w->skip[x - n_ext];
			const uint64_t xa = q->at, xb = q->at + q->len;

			if (xb <= xa)
				continue;
			if (a >= xa && a < xb)
				skip = xb > skip ? xb : skip;
			else if (xa > a && xa < b)
				b = xa;
		}
		if (skip) {
			a += (skip - a + ps - 1u) / ps * ps;
			continue;
		}
		for (; a + ps <= b; a += ps) {
			const uint64_t v = rd_ptr(c->base + a, ps, be);

			if (v >= cs->lo && v < cs->hi)          /* (code_at's first test, here so a word outside the code costs no call) */
				seed_add(s, code_at(c, cs, v), KGENOME_FN_S_POINTER);
		}
		if (a < b)
			a = b;          /* a stretch shorter than a word before the next extent: on to it (T1-D2: this loop did not end there) */
	}
}

/* Every loaded segment of an ELF, outside the code and .eh_frame. */
/* KNOWN DEFECT ADV-SEEDWORD (2026-12-01, M) [sev M]: seeds_words() seeds every loaded word that is a code address, with no decode check of what it names.
 * Trigger: a data word equal to the address of ASCII text inside .text. Effect: the text becomes a derived function.
 * Reproducer: tests/lib/genome/adv_codedata.c row ADV-C3c. Fix: a seed from a word is suspect until its bytes decode as a plausible run (no long printable run, no rare opcodes). */
static void seeds_words(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_elf_info *e, const struct kgenome_diag_wrapper_cspan *cs, const struct kgenome_fntab_extent *ext,
			uint32_t n_ext, struct kgenome_diag_wrapper_seeds *s)
{
	struct wordscan w;
	uint32_t i;

	memset(&w, 0, sizeof w);
	w.ext = ext;
	w.n_ext = n_ext;
	w.ps = e->elf_class == KGENOME_ELFCLASS_64 ? 8u : 4u;
	w.be = e->elf_data == KGENOME_ELFDATA_BE;
	(void)kgenome_elf_eh_frame(kof_buf_make(c->base, c->size), e, &w.skip[0].at, &w.skip[0].len);
	w.skip[1].len = e->elf_class == KGENOME_ELFCLASS_64 ? 64u : 52u;
	w.skip[2].at = e->phoff;
	w.skip[2].len = e->phoff < c->size ? (uint64_t)e->phnum * e->phentsize : 0u;
	w.skip[3].at = e->shoff;
	w.skip[3].len = e->shoff < c->size ? (uint64_t)e->shnum * e->shentsize : 0u;
	for (i = 0; i < e->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
		const struct kgenome_elf_seg *g = &e->seg[i];

		if (g->type == 1u /* PT_LOAD */)
			words_in(c, cs, &w, g->file_off, g->file_size, g->mem_addr, s);
	}
}

/*
 * ---- WHICH SEEDS AN ELF GETS: ONE DISPATCH ON ITS KIND (E18, owner 2026-12-08: "thế thì phải làm dispatch chuẩn khi nhận diện file ELF", ".ko thì phải đi từ
 * cái init module", "file ko mà strip thì sao? file .o cũng thế") ----
 *
 * The kind is decided ONCE by the parse (kgenome_elf_info.kind, elf_kind.c); the row of that kind lists the seed STRATEGIES, each a function of its own that
 * reads one source and adds its seeds, and calls no other. A row is run in its order (the descent reads the last seed first: a worklist), then the row's
 * descent options apply. Only sources that survive `strip` are read: the entry and what the start routine names, the dynamic table, the relocations, the
 * loaded words (init/fini arrays, the GOT, vtables), the dynamic symbols; never a .symtab NAME.
 *
 *   kind                        strategies, in order                                       descent options
 *   --------------------------  ---------------------------------------------------------  -----------------------------------------------
 *   EXEC, PIE_STATIC            main_find, dyn_relative, load_words, exports, entry, main  CODEPTR SWITCH, the library anchor (start routine)
 *   EXEC_DYN, PIE, SHARED, NONE main_find, dyn_relative, load_words, exports, entry, main  CODEPTR SWITCH
 *   REL (.o)                    reloc_targets, code_sections                               CODEPTR SWITCH HOLES
 *   LKM (.ko)                   module_starts, code_sections, reloc_targets                CODEPTR SWITCH HOLES
 *
 * The first two rows are the sequence every linked object had before (D12; byte-identical walks on the six sets, M). A relocatable object has no entry, no
 * segment and no dynamic table, so that sequence read nothing in it and its walk was EMPTY (every .o and .ko of the six sets: 0 blocks, M e18/wb): its sources
 * are its relocations. module_starts: struct module's init and exit as the parse read them from the relocations of .gnu.linkonce.this_module (MODINIT,
 * MODEXIT in kgenome_elf_info.starts). reloc_targets: every relocation whose target (symbol's file offset + addend, + 4 for an x86 PC-relative operand of an
 * instruction) lies in code - a call, a function pointer in data, a jump table. HOLES: every call in a relocatable object is a relocation's hole (`call` of
 * the next instruction), not a callee (cfg.h KGENOME_CFG_OBJ_Q_HOLES). code_sections: the first byte of every code section (E24, TODO(owner) at it).
 * LIMITS, named: RELA only (an i386 or 32-bit ARM object's REL relocations are not read: its walk stays empty, next: read the addend in place as seeds_rel
 * does for DT_REL); an operand followed by an immediate (x86 addend -5..-8) names a few bytes before its target (a data reference: seeded only if that lands
 * in code); `strip --strip-all` of a relocatable object deletes the relocations themselves (the object can no longer be linked or loaded): nothing is left to
 * seed from, as for the linker; a plain object's global function that no relocation of its own names (its one way in is the linker resolving its NAME from
 * another object) is not read - the strip-surviving equivalent of an export, owner decision if wanted. The defect D3-081 stays at its sink (sd_exports below): an executable's function named only in .symtab is not read.
 */

typedef void (*seed_strategy)(struct kgenome_diag_wrapper_seed_req *x);

/* main and the start routine: found by the descent's own finder (diag_wrapper_reach.c find_main: it keeps what it decodes and hands it to the descent, read
 * once), asked through the request. */
static void sd_main_find(struct kgenome_diag_wrapper_seed_req *x)
{
	x->main_find(x->main_user, &x->main_off, &x->start);
}

/* The RELATIVE relocations of the dynamic table. */
static void sd_dyn_relative(struct kgenome_diag_wrapper_seed_req *x)
{
	seeds_rel(x->c, x->e, x->cs, x->sd);
}

/* Every loaded word that names code. */
static void sd_load_words(struct kgenome_diag_wrapper_seed_req *x)
{
	seeds_words(x->c, x->e, x->cs, x->seg, x->n_seg, x->sd);
}

/* The defined functions of .dynsym (the exports the loader resolves). */
/* KNOWN DEFECT D3-081 (2026-12-01, R) [sev M]: (E18: still open, 081 is ET_EXEC dynamic) an executable's seeds read .dynsym, never .symtab (D12: a .symtab name
 * is no source that survives strip), so a function nothing calls and only .symtab names is never read (owner decision D3: unreached code is not decoded).
 * Trigger: corp300/081 (identd), whose identifying function is named in .symtab only. Effect: not in the table, the diagnose built on it does not match (S1
 * identity A/B). Reproducer: kofscanner -v on corp300/081, main before and after tier1-walk. Fix: owner decision (a source that survives strip, or the name). */
static void sd_exports(struct kgenome_diag_wrapper_seed_req *x)
{
	struct kgenome_fntab_list l;
	uint32_t i;

	memset(&l, 0, sizeof l);
	kgenome_fntab_symtab(kof_buf_make(x->c->base, x->c->size), x->e, x->c->obj->tables, 1, &l);   /* the object's symbol records (kgenome_obj.tables) */
	for (i = 0; i < l.n; i++)
		seed_add(x->sd, l.v[i].off, KGENOME_FN_S_DYNSYM);
	x->sd->nomem |= l.status == KGENOME_NOMEM;     /* the exports could not be listed: refused, not a walk short of them */
	x->sd->over |= (l.partial & KGENOME_FNTAB_P_CAP) != 0;        /* the .dynsym cap (elf_image.h): the exports after it seed nothing, a cut walk (OVER_BUDGET) */
	kgenome_fntab_list_free(&l);
}

/* The entry point. */
static void sd_entry(struct kgenome_diag_wrapper_seed_req *x)
{
	const uint64_t at = x->c->obj->entry_off;

	seed_add(x->sd, at < (uint64_t)-2 ? at : KGENOME_BROKEN, KGENOME_FN_S_ENTRY);
}

/* main, as main_find found it. */
static void sd_main(struct kgenome_diag_wrapper_seed_req *x)
{
	seed_add(x->sd, x->main_off, KGENOME_FN_S_POINTER);
}

/* A kernel module's init and exit: the starts the parse read from its struct module's relocations (elf_kind.c modinit). */
static void sd_module_starts(struct kgenome_diag_wrapper_seed_req *x)
{
	uint32_t i;

	for (i = 0; i < x->e->starts.n; i++)
		if (x->e->starts.v[i].src == KGENOME_START_MODINIT || x->e->starts.v[i].src == KGENOME_START_MODEXIT)
			seed_add(x->sd, x->e->starts.v[i].at, KGENOME_FN_S_ENTRY);
}

/* Is file offset `at` code (one of the merged extents)? */
static int in_code(const struct kgenome_diag_wrapper_seed_req *x, uint64_t at)
{
	uint32_t i;

	for (i = 0; i < x->n_seg; i++)
		if (at >= x->seg[i].at && at - x->seg[i].at < x->seg[i].len)
			return 1;
	return 0;
}

/* Is relocation type `ty` of machine `m` PC-RELATIVE (its value is the distance from the place it patches)? In an instruction that is how x86 names a callee or
 * a function's address (the CPU adds the next instruction's address: 4 bytes past the field, for the types a call, a jump or a `lea` compiles to); in DATA
 * it is how a table names an instruction it describes - the unwind table's ORC points, the return and call sites, the exception table, the alternatives
 * of a kernel module, the FDEs of .eh_frame - which are places inside a function, not functions (measured: Diamorphine's 113 .orc_unwind_ip words cut
 * module_show at every point the unwinder describes and the symbol route lost the symbol its call names, M e18/reld). */
static int reloc_pcrel(unsigned m, unsigned ty)
{
	switch (m) {
	case 62u:       /* x86-64: PC32, PLT32, GOTPCREL, PC16, PC8, PC64, GOTPC32, GOTPCRELX, REX_GOTPCRELX */
		return ty == 2u || ty == 4u || ty == 9u || ty == 13u || ty == 15u || ty == 24u || ty == 26u || ty == 41u || ty == 42u;
	case 3u:        /* i386: PC32, PLT32, GOTPC, PC16, PC8 */
		return ty == 2u || ty == 4u || ty == 10u || ty == 21u || ty == 23u;
	case 183u:      /* AArch64: PREL64, PREL32, PREL16 (data); in code every branch and ADR is relative and S + A is its target */
		return ty == 260u || ty == 261u || ty == 262u;
	default:
		return 0;
	}
}

/* The seed one relocation names, if any (sd_reloc_targets). */
static void reloc_seed(struct kgenome_diag_wrapper_seed_req *x, const struct kgenome_elf_reloc *r)
{
	const struct kgenome_elf_info *e = x->e;
	const int x86 = e->e_machine == 3u || e->e_machine == 62u;
	const int rel = reloc_pcrel(e->e_machine, r->type);
	const uint64_t at = r->sym + (uint64_t)r->addend + (x86 && r->code && rel && r->type != 13u && r->type != 15u && r->type != 21u &&
							   r->type != 23u && r->type != 24u ? 4u : 0u);

	if (r->defined && (r->code || !rel) && in_code(x, at))
		seed_add(x->sd, at, KGENOME_FN_S_POINTER);
}

/* Every relocation of a loaded section whose target is code (not .debug_*: strip deletes them): an instruction's operand (a call, a jump, a function's
 * address taken), and a word of data that holds an ADDRESS (a function pointer, an init array, a jump table); a PC-relative word of data names a place, not a
 * function (reloc_pcrel). Through the walk's ledger, given back when read.
 * ONE CODE TABLE (E23, PIPE-6: tests/lib/genome/reltab_one_owner.c): the code relocations are read from the object's own table when the owner registered it
 * with the walk (kgenome_diag_walk_routes: the engine's sc_relocs, a scan's in.relocs), and only the DATA relocations of loaded sections are built here; with
 * none registered (a tool that walks with no owner of the table) the walk builds both kinds itself, once.
 * LIMIT: an absolute word that names an instruction inside a function (a kernel module's .parainstructions, a jump table's case) is a seed of its own and cuts
 * the function there; next: a seed from data that lands inside a body the descent already owns is a target of that body, not an entry. */
static void sd_reloc_targets(struct kgenome_diag_wrapper_seed_req *x)
{
	const struct kgenome_elf_relocs *own = x->c->wk->rt.relocs;
	struct kgenome_elf_relocs t;
	uint32_t i;

	if (own)
		for (i = 0; i < own->n; i++)
			if (own->v[i].code)
				reloc_seed(x, &own->v[i]);
	(void)kgenome_elf_reloc_table_led(kof_buf_make(x->c->base, x->c->size), x->e,
					  (own ? 0u : KGENOME_ELF_RELOC_CODE) | KGENOME_ELF_RELOC_DATA | KGENOME_ELF_RELOC_LOADED, &t, x->c->wk->lg);
	if (t.status == KGENOME_NOMEM || t.status == KGENOME_OVER_BUDGET)
		KOF_TRACE("[cut] %s:%d seeds: the relocation table was refused (%s): the walk is cut\n", __FILE__, __LINE__, kgenome_status_name(t.status));
	x->sd->nomem |= t.status == KGENOME_NOMEM;
	x->sd->over |= t.status == KGENOME_OVER_BUDGET;        /* (refused by the ledger: the walk says it was cut) */
	for (i = 0; i < t.n; i++)
		reloc_seed(x, &t.v[i]);
	kgenome_elf_reloc_table_free(&t);
}

/*
 * THE START OF EVERY CODE SECTION of a relocatable object (E24, E23-REL-UNSEEDED fixed): a SHF_EXECINSTR section of PROGBITS is the unit the linker places,
 * so its first byte is code something enters - the structure, not a name, and strip (even --strip-all, which keeps the sections) leaves it. With
 * -ffunction-sections every function is a section of its own and so a seed; without, the section's first function is, and the descent reads on from it.
 * A function that no relocation names and that is not first in its section is still not read (the limit; next: the descent's fall-through past a
 * function's last return into the next instruction of the section).
 * TODO(owner): coordinator default 2026-12-08 (owner's dispatch: a seed is a strip-surviving structure of the kind) - the section starts of a REL, and of an
 * LKM after its struct module's init and exit. The alternative is no seed beyond the relocations (E18), which leaves give_root-shaped functions unread.
 */
static void sd_code_sections(struct kgenome_diag_wrapper_seed_req *x)
{
	const struct kgenome_elf_info *e = x->e;
	uint32_t i;

	for (i = 0; e->sec && i < e->sec_count && i < e->sec_cap; i++)
		if (kgenome_elf_sec_is_code(&e->sec[i]) && e->sec[i].file_size && in_code(x, e->sec[i].file_off))
			seed_add(x->sd, e->sec[i].file_off, KGENOME_FN_S_POINTER);
}

#define SEED_ROW_MAX 6u
#define SEED_ANCHOR  1u         /* an executable with no interpreter: its library is above the anchor (cfg.h, THE LIBRARY ANCHOR) */
struct seed_row {
	unsigned want;                                  /* KGENOME_CFG_OBJ_Q_* */
	unsigned flags;                                 /* SEED_ANCHOR */
	seed_strategy fn[SEED_ROW_MAX];                 /* in order; NULL ends the row */
};

/* THE SEEDS ARE NOT ONLY entry AND main, ON PURPOSE (measured 2026-12-10, tried and rejected): SEED_LINKED also seeds every loaded word and RELATIVE relocation that names code, the exports, the entry and main.
 * With { sd_main_find, sd_entry, sd_main } alone (direct calls from main) kofexaminer --blocks lists 857 units on /usr/bin/gdb against 21461 and 4378 on python3.14 against 13256 (aarch64, release); RSS fell 92 to 19 MB and 54 to 37 MB,
 * because the functions a C++ vtable, a callback table or a signal handler reaches are no longer read. gdb seeds: 45702, 45674 of them POINTER, 27 dynsym, 1 entry. Do not cut the row to save memory: the memory is the cost of the coverage (see AUD-WALK-WHOLE). */
#define SEED_LINKED { sd_main_find, sd_dyn_relative, sd_load_words, sd_exports, sd_entry, sd_main }
#define SEED_Q      (KGENOME_CFG_OBJ_Q_CODEPTR | KGENOME_CFG_OBJ_Q_SWITCH)
static const struct seed_row seed_rows[KGENOME_ELF_K_COUNT] = {
	[KGENOME_ELF_K_NONE]       = { SEED_Q, 0, SEED_LINKED },
	[KGENOME_ELF_K_EXEC]       = { SEED_Q, SEED_ANCHOR, SEED_LINKED },
	[KGENOME_ELF_K_EXEC_DYN]   = { SEED_Q, 0, SEED_LINKED },
	[KGENOME_ELF_K_PIE]        = { SEED_Q, 0, SEED_LINKED },
	[KGENOME_ELF_K_PIE_STATIC] = { SEED_Q, SEED_ANCHOR, SEED_LINKED },
	[KGENOME_ELF_K_SHARED]     = { SEED_Q, 0, SEED_LINKED },
	[KGENOME_ELF_K_REL]        = { SEED_Q | KGENOME_CFG_OBJ_Q_HOLES, 0, { sd_reloc_targets, sd_code_sections } },
	[KGENOME_ELF_K_LKM]        = { SEED_Q | KGENOME_CFG_OBJ_Q_HOLES, 0, { sd_module_starts, sd_code_sections, sd_reloc_targets } },
};

/* The row of an ELF's kind (a kind past the table reads as NONE's: the parse writes only the enum's values). */
static const struct seed_row *seed_row_of(const struct kgenome_elf_info *e)
{
	return &seed_rows[e->kind < KGENOME_ELF_K_COUNT ? e->kind : KGENOME_ELF_K_NONE];
}

/* ---- the seeds a PE's tables give (tier 1 for a PE, 2026-11-30: the same descent as an ELF's, its own tables) ---- */

/* The code at `rva` of the image, as a seed (an RVA the image declares; 0 is no address). */
static void seed_rva(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p, const struct kgenome_diag_wrapper_cspan *cs, uint64_t rva, uint32_t src,
		     struct kgenome_diag_wrapper_seeds *s)
{
	if (rva)
		seed_add(s, code_at(c, cs, p->image_base + rva), src);
}

/* The base relocations (HIGHLOW on x86, DIR64 on x64): the word each one fixes, in data AND in code (an instruction's absolute address, a table in .text),
 * when it is the address of code. Every read is bounded by the directory and the file. */
static void seeds_pe_reloc(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p, const struct kgenome_diag_wrapper_cspan *cs, struct kgenome_diag_wrapper_seeds *s)
{
	const struct kgenome_pe_dir *d;
	uint64_t ro, end, q;

	if (p->n_dirs <= KGENOME_PE_DIR_BASERELOC)
		return;
	d = &p->dir[KGENOME_PE_DIR_BASERELOC];
	if (!d->size || (ro = kgenome_pe_rva_to_off(p, d->rva)) == KGENOME_BROKEN || ro >= c->size)
		return;
	end = d->size < c->size - ro ? ro + d->size : c->size;
	for (q = ro; q + 8u <= end;) {
		const uint64_t page = rd_word(c->base + q, 4u, 0), bs = rd_word(c->base + q + 4u, 4u, 0);
		uint64_t e;

		if (bs < 8u || bs > end - q)
			break;                  /* a block that does not fit its directory: the rest is not read */
		for (e = q + 8u; e + 2u <= q + bs; e += 2u) {
			const unsigned w = (unsigned)rd_word(c->base + e, 2u, 0), ty = w >> 12, sz = ty == 10u ? 8u : ty == 3u ? 4u : 0u;
			uint64_t lo;

			if (!sz || (lo = kgenome_pe_rva_to_off(p, page + (w & 0xfffu))) == KGENOME_BROKEN || lo >= c->size || c->size - lo < sz)
				continue;
			seed_add(s, code_at(c, cs, rd_word(c->base + lo, sz, 0)), KGENOME_FN_S_POINTER);
		}
		q += bs;
	}
}

/* x64: the language handler every UNWIND_INFO of the exception table names (flags EHANDLER / UHANDLER, not a chained entry) and, read as a C scope table
 * (count, then {begin, end, filter, target} records), each scope's filter (a value above 1: 1 is EXCEPTION_EXECUTE_HANDLER) and target. A handler of another
 * language reads its own data there: a scope table is taken only while its records are ranges (end above begin) and its first SCOPE_MAX records are read, and every
 * value must still be the address of code (code_at). No function is taken from the table's own entries (owner 2026-11-30: the walk, not the metadata, finds
 * the functions); these are code the loader's unwinder calls, which no instruction names. */
#define SCOPE_MAX 64u
static void seeds_pe_unwind(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p, const struct kgenome_diag_wrapper_cspan *cs, struct kgenome_diag_wrapper_seeds *s)
{
	const kof_buf f = kof_buf_make(c->base, c->size);
	const struct kgenome_pe_dir *d;
	uint64_t po, i, n;

	if (!p->pe32_plus || p->machine != 0x8664u || p->n_dirs <= KGENOME_PE_DIR_EXCEPTION)
		return;
	d = &p->dir[KGENOME_PE_DIR_EXCEPTION];
	if (!d->size || (po = kgenome_pe_rva_to_off(p, d->rva)) == KGENOME_BROKEN || po >= c->size)
		return;
	n = d->size / 12u;
	for (i = 0; i < n && c->size - po >= 12u * (i + 1u); i++) {
		uint32_t ur, h, cnt, k;
		int cut;
		uint8_t fl, nc;
		uint64_t uo, ho;

		if (!kof_rd_u32(f, po + 12u * i + 8u, 0, &ur) || (uo = kgenome_pe_rva_to_off(p, ur & ~1u)) == KGENOME_BROKEN ||
		    !kof_rd_u8(f, uo, &fl) || !kof_rd_u8(f, uo + 2u, &nc))
			continue;
		fl = (uint8_t)(fl >> 3);
		if (!(fl & 3u) || (fl & 4u))
			continue;               /* no handler, or a chained entry (its handler is its root's) */
		ho = uo + 4u + 2u * (uint64_t)((nc + 1u) & ~1u);
		if (!kof_rd_u32(f, ho, 0, &h))
			continue;
		seed_rva(c, p, cs, h, KGENOME_FN_S_PDATA, s);
		/* A count above SCOPE_MAX bounds the WORK, not the evidence: the first SCOPE_MAX records are read (each must still be a range and code, so another
		 * language's data stops it at once) and, when they all were, the cut is said through `over` (the walk answers OVER_BUDGET). It was the whole table dropped, silently. */
		if (!kof_rd_u32(f, ho + 4u, 0, &cnt) || !cnt)
			continue;
		cut = cnt > SCOPE_MAX;
		if (cut)
			cnt = SCOPE_MAX;
		for (k = 0; k < cnt; k++) {
			uint32_t b, e, fi, t;

			if (!kof_rd_u32(f, ho + 8u + 16u * k, 0, &b) || !kof_rd_u32(f, ho + 12u + 16u * k, 0, &e) ||
			    !kof_rd_u32(f, ho + 16u + 16u * k, 0, &fi) || !kof_rd_u32(f, ho + 20u + 16u * k, 0, &t) || e <= b)
				break;          /* not a scope table */
			if (fi > 1u)
				seed_rva(c, p, cs, fi, KGENOME_FN_S_PDATA, s);
			seed_rva(c, p, cs, t, KGENOME_FN_S_PDATA, s);
		}
		if (cut && k == cnt)
			s->over = 1;
	}
}

/* A start-only table of the image (the export address table, the TLS callbacks, the load configuration's CF guard and SafeSEH lists): its entries as seeds,
 * each with the table's own source bit. */
static void seeds_pe_list(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p,
			  void (*fn)(kof_buf, const struct kgenome_pe_info *, struct kgenome_fntab_list *), struct kgenome_diag_wrapper_seeds *s)
{
	struct kgenome_fntab_list l;
	uint32_t i;

	memset(&l, 0, sizeof l);
	fn(kof_buf_make(c->base, c->size), p, &l);
	for (i = 0; i < l.n; i++)
		seed_add(s, l.v[i].off, l.v[i].source);
	if (l.status == KGENOME_NOMEM)
		s->nomem = 1;
	kgenome_fntab_list_free(&l);
}

/* The seeds of a PE: its declared tables, every word of a section outside the code that names code, and its base relocations. */
static void seeds_pe(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p, const struct kgenome_diag_wrapper_cspan *cs, const struct kgenome_fntab_extent *ext,
		     uint32_t n_ext, struct kgenome_diag_wrapper_seeds *s)
{
	struct wordscan w;
	uint32_t i;

	memset(&w, 0, sizeof w);
	w.ext = ext;
	w.n_ext = n_ext;
	w.ps = p->pe32_plus ? 8u : 4u;

	for (i = 0; i < p->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++)
		words_in(c, cs, &w, p->sec[i].file_off, p->sec[i].file_size, p->image_base + p->sec[i].mem_rva, s);
	seeds_pe_reloc(c, p, cs, s);
	seeds_pe_unwind(c, p, cs, s);
	seeds_pe_list(c, p, kgenome_fntab_pe_export, s);
	seeds_pe_list(c, p, kgenome_fntab_pe_tls, s);
	seeds_pe_list(c, p, kgenome_fntab_pe_cfg, s);
}

/* THE SEEDS OF AN OBJECT (the one dispatch: an ELF's row of its kind, a PE's tables, a payload's first byte), into rq->sd; with what the descent asks of
 * them: rq->want (KGENOME_CFG_OBJ_Q_*), rq->anchor, main and the start routine. */
void kgenome_diag_wrapper_seed(struct kgenome_diag_wrapper_seed_req *x)
{
	const struct kgenome_obj *obj = x->c->obj;

	x->main_off = x->start = KGENOME_BROKEN;
	x->want = SEED_Q;
	x->anchor = 0;
	if (x->e) {
		const struct seed_row *row = seed_row_of(x->e);
		unsigned k;

		for (k = 0; k < SEED_ROW_MAX && row->fn[k]; k++)
			row->fn[k](x);
		x->want = row->want;
		x->anchor = (row->flags & SEED_ANCHOR) != 0;
		return;
	}
	if (x->pe)
		seeds_pe(x->c, x->pe, x->cs, x->seg, x->n_seg, x->sd);
	/* KNOWN DEFECT RAWDUMP-WALK-SEED (2026-12-14, M) [sev M]: a payload with no format is walked from byte 0 over the whole buffer (kgenome_fntab_code_extents ignores the declared CODE/DATA regions); nothing says that this start is a guess.
	 * Trigger: a headerless x86-64 buffer with data before its code. Effect: measured 2026-12-14 on 0x40 bytes of ASCII text then 21 bytes of code at 0x40: 4 blocks (88 bytes), none of them the real code; with entry_off = 0x40 the walk gives the 2 right blocks. The junk blocks feed the string observer and the function table, unsaid.
	 * Reproducer: kgenome_diag_walk_ensure on a KGENOME_FMT_NONE obj (the experiment is not in the tree). Fix: a seed list with provenance (observed / declared / inferred), extents from the declared CODE regions, and a status that says "started from a guess". Entry done 2026-12-15: an emulator-made raw child carries the guest's last exec address as obj->entry_off, read by the seed below; extents and provenance are still open. */
	seed_add(x->sd, obj->entry_off < (uint64_t)-2 ? obj->entry_off : x->pe ? KGENOME_BROKEN : 0u, KGENOME_FN_S_ENTRY);     /* (a payload: its first byte) */
}
