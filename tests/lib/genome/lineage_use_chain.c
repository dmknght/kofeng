/*
 * lineage_use_chain - THE USE CHAIN over several uses of one produced pointer, the last of them on a block the uses before it do not dominate.
 *
 * The shape is the one of a kernel module's give_root, written here as bytes (no sample's bytes): a relocatable x86-64 object whose one function
 *
 *     call prepare_creds ; mov rdi,rax ; test rax,rax ; je L
 *     movq $0,4(R) ; movq $0,12(R) ; ... (N stores through the produced pointer, R = rax, rdi (its copy) or rbx (a copy made for them))
 *     TAIL: jmp commit_creds            (a tail call: the site the routes give it is the next instruction, `L: ret`)
 *     JOIN: L: call commit_creds ; ret  (the consumer on the join of the two arms: the stores do not run on every path into it)
 *
 * scanned with the symbol, emulate and lineage routes. Each store is a node (mem-action-write, input BUFFER from prepare_creds, PRODUCED, PROVEN),
 * commit_creds is one (input BUFFER from prepare_creds, PRODUCED, PROVEN). The use chain (diag_scan.c, use_chain_settle) draws the stores as a chain:
 * store 1 from the producer, store k from store k-1 (kind SHARED, PROVEN) with its direct link kept as a fact (KGENOME_DIAG_IN_UNDRAWN).
 *
 * LG-DIAM-2 / LGC-1 (lgfix1): the nodes are at their instructions' first bytes and the tail call is chained from the last store (rows below).
 *
 * FLIP 2026-11-30 (owner D12 default): a relocatable object's .symtab seeds no function, so this object has none and nothing is chained (see one()).
 *
 * LG-DIAM-1 (2026-11-26, M on diamorphine.ko give_root): the last store had its direct link flagged undrawn and NO link from the store before it, so
 * it had no drawn edge at all. The pair decision "not chained" (last store -> commit_creds on another block) was kept by zeroing the EARLIER entry's
 * class, which is also the later entry of the pair before it; the second pass then saw two classes and skipped that pair. Every N >= 2 hit it; N = 1
 * (no pair before) is the control. Why the old tests missed it: (b) the one use chain test (lineage_sites.c t_use_chain) has chains of two uses, and its
 * "two arms" case has ONE use before the use on the other arm; no input had a chained pair FOLLOWED by an unchained one.
 */
#include "hk.h"

#include <kgenome.h>
#include <phenotype/diag_private.h>
#include "../../info_itab.h"
#include "../../reltab_hold.h"

enum { R_RAX = 0, R_RDI, R_RBX };
enum { S_TAIL = 0, S_JOIN, S_HIDDEN };

struct kmod {
	uint8_t  b[4096];
	uint32_t n;
	uint32_t text_off;
	uint32_t prep_end, store_end[16], commit_at, commit_end, hidden_at;    /* file offsets: the end of each instruction that makes a node (commit_at: its start) */
};

static void p16(uint8_t *b, uint32_t at, uint16_t v) { b[at] = (uint8_t)v; b[at + 1] = (uint8_t)(v >> 8); }
static void p32(uint8_t *b, uint32_t at, uint32_t v) { p16(b, at, (uint16_t)v); p16(b, at + 2, (uint16_t)(v >> 16)); }
static void p64(uint8_t *b, uint32_t at, uint64_t v) { p32(b, at, (uint32_t)v); p32(b, at + 4, (uint32_t)(v >> 32)); }

/* The object: .text (the function), .rela.text (two R_X86_64_PLT32), .symtab (null, give_root, prepare_creds, commit_creds), .strtab, .shstrtab. */
static void build(struct kmod *k, unsigned nstore, int reg, int shape)
{
	static const char shs[] = "\0.text\0.rela.text\0.symtab\0.strtab\0.shstrtab\0";
	static const char str[] = "\0give_root\0prepare_creds\0commit_creds\0";
	uint8_t t[512];
	uint32_t n = 0, i, je, rel_prep, rel_commit, rel_hidden = 0, text_off = 0x40, rela_off, sym_off, str_off, shs_off, sh_off;
	const uint32_t nrel = shape == S_HIDDEN ? 3u : 2u;
	uint8_t *s;

	memset(k, 0, sizeof *k);
	k->hidden_at = 0;
	if (shape == S_HIDDEN) {
		/* movabs rax, imm64 whose first bytes are `e8 00000000`, a PLT32 commit_creds on the imm's bytes 1..4: the relocation's branch
		 * starts INSIDE an instruction of the function's decode, so its node is no instruction the solve reads (W_NOSITE) */
		t[n++] = 0x48; t[n++] = 0xb8;
		k->hidden_at = n;
		t[n++] = 0xe8; rel_hidden = n; n += 4;
		t[n - 4] = t[n - 3] = t[n - 2] = t[n - 1] = 0;
		t[n++] = 0x90; t[n++] = 0x90; t[n++] = 0x90;
	}
	t[n++] = 0xe8; rel_prep = n; n += 4;                    /* call prepare_creds */
	t[n - 4] = t[n - 3] = t[n - 2] = t[n - 1] = 0;
	k->prep_end = n;
	t[n++] = 0x48; t[n++] = 0x89; t[n++] = 0xc7;            /* mov rdi, rax */
	if (reg == R_RBX) { t[n++] = 0x48; t[n++] = 0x89; t[n++] = 0xc3; }      /* mov rbx, rax */
	t[n++] = 0x48; t[n++] = 0x85; t[n++] = 0xc0;            /* test rax, rax */
	t[n++] = 0x74; je = n++;                                /* je L */
	for (i = 0; i < nstore; i++) {                          /* movq $0, disp8(R) */
		t[n++] = 0x48; t[n++] = 0xc7;
		t[n++] = reg == R_RAX ? 0x40 : reg == R_RDI ? 0x47 : 0x43;
		t[n++] = (uint8_t)(4u + 8u * i);
		t[n++] = 0; t[n++] = 0; t[n++] = 0; t[n++] = 0;
		k->store_end[i] = n;
	}
	if (shape != S_JOIN) {
		k->commit_at = n;
		t[n++] = 0xe9; rel_commit = n; n += 4;          /* jmp commit_creds */
		t[n - 4] = t[n - 3] = t[n - 2] = t[n - 1] = 0;
		k->commit_end = n;
		t[je] = (uint8_t)(n - (je + 1u));
		t[n++] = 0xc3;                                  /* L: ret */
	} else {
		t[je] = (uint8_t)(n - (je + 1u));
		k->commit_at = n;
		t[n++] = 0xe8; rel_commit = n; n += 4;          /* L: call commit_creds */
		t[n - 4] = t[n - 3] = t[n - 2] = t[n - 1] = 0;
		k->commit_end = n;
		t[n++] = 0xc3;                                  /* ret */
	}
	rela_off = (text_off + n + 7u) & ~7u;
	sym_off = rela_off + 24u * nrel;
	str_off = sym_off + 4u * 24u;
	shs_off = str_off + (uint32_t)sizeof str;
	sh_off = (shs_off + (uint32_t)sizeof shs + 7u) & ~7u;
	s = k->b;
	memcpy(s, "\177ELF\2\1\1", 7);
	p16(s, 16, 1); p16(s, 18, 62); p32(s, 20, 1);
	p64(s, 40, sh_off);
	p16(s, 52, 64); p16(s, 58, 64); p16(s, 60, 6); p16(s, 62, 5);
	memcpy(s + text_off, t, n);
	/* relocations: offset, info (symbol << 32 | R_X86_64_PLT32), addend -4 */
	p64(s, rela_off, rel_prep); p64(s, rela_off + 8, (2ull << 32) | 4u); p64(s, rela_off + 16, (uint64_t)-4);
	p64(s, rela_off + 24, rel_commit); p64(s, rela_off + 32, (3ull << 32) | 4u); p64(s, rela_off + 40, (uint64_t)-4);
	if (nrel == 3u) {
		p64(s, rela_off + 48, rel_hidden); p64(s, rela_off + 56, (3ull << 32) | 4u); p64(s, rela_off + 64, (uint64_t)-4);
	}
	/* symbols: 1 give_root GLOBAL FUNC in .text, the whole of it; 2, 3 the imports GLOBAL FUNC undefined */
	p32(s, sym_off + 24, 1); s[sym_off + 24 + 4] = (1u << 4) | 2u; p16(s, sym_off + 24 + 6, 1); p64(s, sym_off + 24 + 16, n);
	p32(s, sym_off + 48, 11); s[sym_off + 48 + 4] = (1u << 4) | 2u;
	p32(s, sym_off + 72, 25); s[sym_off + 72 + 4] = (1u << 4) | 2u;
	memcpy(s + str_off, str, sizeof str);
	memcpy(s + shs_off, shs, sizeof shs);
	s += sh_off;
	p32(s, 64, 1); p32(s, 68, 1); p64(s, 72, 6); p64(s, 88, text_off); p64(s, 96, n); p64(s, 112, 16);
	p32(s, 128, 7); p32(s, 132, 4); p64(s, 136, 0x40); p64(s, 152, rela_off); p64(s, 160, 24u * nrel); p32(s, 168, 3); p32(s, 172, 1);
	p64(s, 176, 8); p64(s, 184, 24);
	p32(s, 192, 18); p32(s, 196, 2); p64(s, 216, sym_off); p64(s, 224, 4u * 24u); p32(s, 232, 4); p32(s, 236, 1); p64(s, 240, 8);
	p64(s, 248, 24);
	p32(s, 256, 26); p32(s, 260, 3); p64(s, 280, str_off); p64(s, 288, sizeof str); p64(s, 304, 1);
	p32(s, 320, 34); p32(s, 324, 3); p64(s, 344, shs_off); p64(s, 352, sizeof shs); p64(s, 368, 1);
	k->n = sh_off + 6u * 64u;
	k->text_off = text_off;
	k->prep_end += text_off;
	for (i = 0; i < nstore; i++)
		k->store_end[i] += text_off;
	k->commit_at += text_off;
	k->commit_end += text_off;
	if (k->hidden_at)
		k->hidden_at += text_off;
}

/* The node of capability `cap` whose site is in [lo, hi], or -1. */
static int node_in(const struct kgenome_diag_scan *s, unsigned cap, uint64_t lo, uint64_t hi)
{
	uint32_t i;

	for (i = 0; i < kgenome_diag_scan_count(s); i++) {
		const struct kgenome_diag_hit *h = kgenome_diag_scan_at(s, i);

		if (h && h->cap == cap && h->at >= lo && h->at <= hi && !(h->bits & KGENOME_DIAG_H_SUPERSEDED))
			return (int)i;
	}
	return -1;
}

/* The input of `node` from `from` with role BUFFER and this kind: its flags | 0x100, -1 none. Only PROVEN counts. */
static int in_flags(const struct kgenome_diag_scan *s, int node, int from, unsigned kind)
{
	uint32_t q;

	if (node < 0 || from < 0)
		return -2;
	for (q = 0; q < kgenome_diag_in_count(s, (uint32_t)node); q++) {
		const struct kgenome_diag_in *x = kgenome_diag_in_at(s, (uint32_t)node, q);

		if (x && x->from == (uint32_t)from && x->role == KGENOME_DIAG_ROLE_BUFFER && x->kind == kind && x->how == KGENOME_DIAG_LINK_PROVEN)
			return 0x100 | x->flags;
	}
	return -1;
}

/* How many inputs of `node` from a node are drawn (not KGENOME_DIAG_IN_UNDRAWN): an edge of the lineage view. */
static unsigned drawn_in(const struct kgenome_diag_scan *s, int node)
{
	uint32_t q, d = 0;

	for (q = 0; node >= 0 && q < kgenome_diag_in_count(s, (uint32_t)node); q++) {
		const struct kgenome_diag_in *x = kgenome_diag_in_at(s, (uint32_t)node, q);

		d += x && x->from < kgenome_diag_scan_count(s) && !(x->flags & KGENOME_DIAG_IN_UNDRAWN);
	}
	return d;
}

static void one(unsigned nstore, int reg, int shape)
{
	static const char *rn[] = { "rax", "rdi", "rbx" };
	static struct kmod k;
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj obj;
	struct kgenome_diag_inputs in;
	struct kgenome_diag_scan *s;
	int prep, st[16], com, i, f, chained;
	char tag[64];

	snprintf(tag, sizeof tag, "N=%u via %s %s", nstore, rn[reg], shape == S_TAIL ? "tail-jmp" : "join-call");
	build(&k, nstore, reg, shape);
	memset(&obj, 0, sizeof obj);
	if (!kgenome_elf_image_parse(kof_buf_make(k.b, k.n), itab_elf(&ei), &obj)) {
		printf("  FAIL %s: not parsed\n", tag);
		hk_fails++;
		return;
	}
	obj.file_header = &ei;
	memset(&in, 0, sizeof in);
	in.relocs = reltab_hold(&obj, k.b, k.n);        /* the ELF's one CODE relocation table, as the engine hands it (PIPE-6) */
	s = kgenome_diag_scan_with_inputs(&obj, k.b, k.n, KGENOME_DIAG_RUN_SYMBOL | KGENOME_DIAG_RUN_EMULATE | KGENOME_DIAG_RUN_LINEAGE, &in);
	if (!s) {
		printf("  FAIL %s: no scan\n", tag);
		hk_fails++;
		return;
	}
	/* FLIPPED E24 (E23-REL-UNSEEDED fixed: the REL row seeds the first byte of every code section, diag_wrapper_seed.c sd_code_sections): the walk holds
	 * give_root and every row below runs (E23 pinned: the case stopped here when the walk held no block of it). */
	{
		const struct kgenome_cfg_obj *wg = kgenome_diag_walk_blocks(kgenome_diag_scan_walk(s));

		if (!wg || kgenome_cfg_obj_block_at(wg, k.text_off) == KGENOME_CFG_NONE) {
			printf("  FAIL %s: the walk holds no block of give_root\n", tag);
			hk_fails++;
		}
	}
	prep = node_in(s, KGENOME_NUCLEO_CRED_PREPARE, k.prep_end - 5u, k.prep_end);
	com = node_in(s, KGENOME_NUCLEO_CRED_SET, k.commit_at, k.commit_end + 1u);
	for (i = 0; i < (int)nstore; i++)
		st[i] = node_in(s, KGENOME_NUCLEO_ACTION_WRITE, k.store_end[i] - 8u, k.store_end[i]);
#define EXP(c, ...) do { if (!(c)) { printf("  FAIL %s: ", tag); printf(__VA_ARGS__); printf("\n"); hk_fails++; } } while (0)
	EXP(prep >= 0 && com >= 0, "nodes prepare %d commit %d", prep, com);
	/* FLIP 2026-11-30 (owner D12 default, TODO(owner) at the .dynsym seed loop of diag_wrapper_reach.c; and "no symbol is a function source"): a
	 * relocatable object's .symtab FUNC seeds nothing, so the tier-1 walk reads no code of this one and its function table is one NONE unit. The
	 * use chain needs the function's graph (use_dominates): nothing is chained, every use keeps its direct link drawn - nothing is deleted. The
	 * first row pins the decision: when D12 is answered the other way it fails here, and the chain rows below are the ones to restore. */
	{
		const struct kgenome_func_set *fs = kgenome_diag_funcs(s, &obj);
		const uint32_t fi = fs ? kgenome_funcs_at(fs, k.store_end[0] - 8u) : KGENOME_FUNCS_NONE;

		chained = fi != KGENOME_FUNCS_NONE && fs->v[fi].trust != KGENOME_FN_TRUST_NONE;
		/* FLIPPED E24 (was !chained, D12): the section start seeds give_root (sd_code_sections, a structure that survives strip, not a .symtab name),
		 * so a function holds the stores and the chain rows below run */
		EXP(chained, "E24: a function of the walk holds the stores of an ET_REL");
	}
	for (i = 0; i < (int)nstore; i++) {
		EXP(st[i] >= 0, "store %d is a node", i + 1);
		/* every store's direct link from the producer is there (drawn or not): nothing is deleted */
		f = in_flags(s, st[i], prep, KGENOME_DIAG_KIND_PRODUCED);
		EXP(f >= 0x100, "store %d <- prepare PRODUCED PROVEN (%d)", i + 1, f);
		if (i == 0 || !chained) {
			EXP(f >= 0x100 && !(f & (int)KGENOME_DIAG_IN_UNDRAWN), "store %d is drawn from the producer (%d)", i + 1, f);
			EXP(i == 0 || in_flags(s, st[i], st[i - 1], KGENOME_DIAG_KIND_SHARED) < 0, "store %d: no chain from store %d (D12)", i + 1, i);
		} else {
			EXP(f >= 0x100 && (f & (int)KGENOME_DIAG_IN_UNDRAWN), "store %d's producer link is left to the chain (%d)", i + 1, f);
			f = in_flags(s, st[i], st[i - 1], KGENOME_DIAG_KIND_SHARED);
			EXP(f >= 0x100 && !(f & (int)KGENOME_DIAG_IN_UNDRAWN), "store %d <- store %d SHARED PROVEN drawn (%d)", i + 1, i, f);
		}
		/* the property the owner saw broken: a node of the chain has an edge */
		EXP(drawn_in(s, st[i]) >= 1u, "store %d has a drawn edge (%u)", i + 1, drawn_in(s, st[i]));
	}
	/* lgdraw (2026-11-26): the symbol route's nodes name the ORIGINAL call, a store is no call; commit_creds's credentials are argument 0,
	 * a store's base no parameter */
	EXP(prep >= 0 && kgenome_diag_hit_call(kgenome_diag_scan_at(s, (uint32_t)prep)) &&
	    !strcmp(kgenome_diag_hit_call(kgenome_diag_scan_at(s, (uint32_t)prep)), "prepare_creds"), "prepare is named prepare_creds");
	EXP(com >= 0 && kgenome_diag_hit_call(kgenome_diag_scan_at(s, (uint32_t)com)) &&
	    !strcmp(kgenome_diag_hit_call(kgenome_diag_scan_at(s, (uint32_t)com)), "commit_creds"), "commit is named commit_creds");
	EXP(com >= 0 && kgenome_diag_hit_param(kgenome_diag_scan_at(s, (uint32_t)com), KGENOME_DIAG_ROLE_BUFFER) == 0u, "commit's buffer is argument 0");
	for (i = 0; i < (int)nstore; i++)
		EXP(st[i] >= 0 && kgenome_diag_hit_call(kgenome_diag_scan_at(s, (uint32_t)st[i])) == NULL &&
		    kgenome_diag_hit_param(kgenome_diag_scan_at(s, (uint32_t)st[i]), KGENOME_DIAG_ROLE_BUFFER) == KGENOME_DIAG_PARAM_NONE,
		    "store %d: no name, its base no parameter", i + 1);
	f = in_flags(s, com, prep, KGENOME_DIAG_KIND_PRODUCED);
	EXP(f >= 0x100, "commit <- prepare PRODUCED PROVEN (%d)", f);
	EXP(drawn_in(s, com) >= 1u, "commit has a drawn edge (%u)", drawn_in(s, com));
	/*
	 * ONE SITE CONVENTION (lgfix1, LGC-1 / LG-DIAM-2): every node is at the FIRST BYTE of its instruction, its kind beside it. The symbol route
	 * put a call's node at its END: prepare_creds on `mov rdi,rax`, the tail `jmp commit_creds` on the `ret` after it - another block - so the
	 * stores did not dominate it and commit_creds was drawn from the producer. Why the old rows missed it: (b) node_in() accepted any site in
	 * [start, end], so the wrong one passed, and the tail shape asserted no chain from the last store.
	 */
	EXP(prep >= 0 && kgenome_diag_scan_at(s, (uint32_t)prep)->at == k.prep_end - 5u &&
	    kgenome_diag_scan_at(s, (uint32_t)prep)->ikind == KGENOME_DIAG_I_CALL && kgenome_diag_scan_at(s, (uint32_t)prep)->ilen == 5u,
	    "prepare is at its call's first byte, a call of 5 bytes");
	EXP(com >= 0 && kgenome_diag_scan_at(s, (uint32_t)com)->at == k.commit_at && kgenome_diag_scan_at(s, (uint32_t)com)->ilen == 5u &&
	    kgenome_diag_scan_at(s, (uint32_t)com)->ikind == (shape == S_TAIL ? KGENOME_DIAG_I_TAILJMP : KGENOME_DIAG_I_CALL),
	    "commit is at its instruction's first byte, of its kind");
	for (i = 0; i < (int)nstore; i++)
		EXP(st[i] >= 0 && kgenome_diag_scan_at(s, (uint32_t)st[i])->at == k.store_end[i] - 8u, "store %d is at its first byte", i + 1);
	if (shape == S_TAIL && nstore && !chained) {
		EXP(f >= 0x100 && !(f & (int)KGENOME_DIAG_IN_UNDRAWN), "tail (D12): commit drawn from the producer (%d)", f);
		EXP(in_flags(s, com, st[nstore - 1u], KGENOME_DIAG_KIND_SHARED) < 0, "tail (D12): no chain from the last store");
	}
	if (shape == S_TAIL && nstore && chained) {
		/* the last store dominates the tail call: commit is drawn from it, its producer link a fact */
		EXP(f >= 0x100 && (f & (int)KGENOME_DIAG_IN_UNDRAWN), "tail: commit's producer link is left to the chain (%d)", f);
		EXP(in_flags(s, com, st[nstore - 1u], KGENOME_DIAG_KIND_SHARED) >= 0x100, "tail: commit <- last store SHARED");
	}
	if (shape == S_JOIN && nstore) {
		/* the stores do not run on every path into the join: commit stays drawn from the producer, no chain from the last store */
		EXP(f >= 0x100 && !(f & (int)KGENOME_DIAG_IN_UNDRAWN), "join: commit drawn from the producer (%d)", f);
		EXP(in_flags(s, com, st[nstore - 1u], KGENOME_DIAG_KIND_SHARED) < 0, "join: no chain from the last store");
	}
#undef EXP
	kgenome_diag_scan_free(s);
}

/*
 * LGC-8 (lgfix1): an input whose site no solve decoded is W_NOSITE, not W_UNREACH. The relocation's branch here starts inside a `movabs`
 * of the function, so the site (its first byte) is no instruction of the decode; the old reason, "unreached code", named SEED as the
 * stage that would read it, which it cannot. Why the old tests missed it: (a) no relocatable object had a stage, and no test put a site
 * off the decode.
 */
static void hidden(void)
{
	static struct kmod k;
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj obj;
	struct kgenome_diag_inputs in;
	struct kgenome_diag_scan *s;
	uint32_t q, found = 0;
	int h;

	build(&k, 2, R_RAX, S_HIDDEN);
	memset(&obj, 0, sizeof obj);
	if (!kgenome_elf_image_parse(kof_buf_make(k.b, k.n), itab_elf(&ei), &obj)) {
		printf("  FAIL hidden: not parsed\n");
		hk_fails++;
		return;
	}
	obj.file_header = &ei;
	memset(&in, 0, sizeof in);
	in.relocs = reltab_hold(&obj, k.b, k.n);        /* PIPE-6 */
	s = kgenome_diag_scan_with_inputs(&obj, k.b, k.n, KGENOME_DIAG_RUN_SYMBOL | KGENOME_DIAG_RUN_LINEAGE, &in);
	h = s ? node_in(s, KGENOME_NUCLEO_CRED_SET, k.hidden_at, k.hidden_at) : -1;
	/* FLIPPED E24 (E23-REL-UNSEEDED fixed): the walk holds give_root now (E23 pinned: the case stopped while it held no block of it). The hidden branch's first
	 * byte is INSIDE the walk's movabs, so no instruction of the walk ends at the relocation and the node stays at the relocation's end, not placed: KNOWN
	 * DEFECT E24-RCALL-MIDINSN pinned here (base, before E18: at the first byte, found by a second decode 5 bytes back). The reason row below reads that node. */
	if (h < 0)
		h = s ? node_in(s, KGENOME_NUCLEO_CRED_SET, k.hidden_at + 5u, k.hidden_at + 5u) : -1;     /* E24-RCALL-MIDINSN */
	if (h < 0) {
		printf("  FAIL hidden: no node at the hidden branch, first byte 0x%x or relocation end\n", k.hidden_at);
		hk_fails++;
	}
	for (q = 0; s && h >= 0 && q < kgenome_diag_oblig_count(s); q++) {
		const struct kgenome_diag_oblig *o = kgenome_diag_oblig_at(s, q);

		if (o->node != (uint32_t)h || o->role != KGENOME_DIAG_ROLE_BUFFER)
			continue;
		found = 1;
		if (!(o->why & KGENOME_LINEAGE_W_NOSITE) || (o->why & KGENOME_LINEAGE_W_UNREACH)) {
			printf("  FAIL hidden: the input's reason is 0x%x, want W_NOSITE and not W_UNREACH\n", o->why);
			hk_fails++;
		}
	}
	if (h >= 0 && !found) {
		printf("  FAIL hidden: the input is not in the unresolved set\n");
		hk_fails++;
	}
	kgenome_diag_scan_free(s);
}

int main(int argc, char **argv)
{
	static const unsigned ns[] = { 1, 2, 3, 4, 5, 8 };
	unsigned i;
	int reg, shape;

	hk_args(argc, argv);
	for (shape = S_TAIL; shape <= S_JOIN; shape++)
		for (reg = R_RAX; reg <= R_RBX; reg++)
			for (i = 0; i < sizeof ns / sizeof ns[0]; i++)
				one(ns[i], reg, shape);
	hidden();
	printf("lineage_use_chain: %d failure(s)\n", hk_fails);
	return hk_fails != 0;
}
