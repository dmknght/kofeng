/*
 * diag_walk_pack.c - THE EVIDENCE READER OF THE WALK'S ENTRY PHASE (2026-12-17): what the code reached from the entry point does that a packer's stub does
 * (the classes E3..E8 of the owner's experiment, /mnt/games/normtest/sdis/sd_probe.c and REPORT_ep_static.md sections 10-12; their definitions are at
 * kgenome_diag_walk_ep in diag_scan.h). It is fed the instructions the entry phase's one decode reads (diag_walk_ep.c) and reads nothing itself.
 *
 * VALUES ARE THE CONSTANT MAP'S (celllysis kgenome_cell_state), reset where the descent starts a path and carried along it, as the descent follows it, and
 * this reader is the one that sets the map to READ LOADS (kgenome_cell_state.mem, opt-in, 2026-12-17): a register loaded from an address the map knows
 * holds the word the file has there and where it was read (its provenance); `lea` is computed by the map then (`lea rsi, [rip+X]; xor [rsi], al` is a
 * store at X). No second tracker: the fd link is read off that provenance.
 *
 * E3, E4 AND THE ELF SYSTEM CALL OF E8 READ ONLY WHAT IS DERIVED FROM CONSTANTS (kgenome_cell_state_addr answering 1, a syscall number with no provenance),
 * exactly the values the map held before it read loads: a value computed from a word of the file is the file's, not the memory's at that moment, and
 * those classes are decisive. The fd link (owner: "fd is the descriptor link between the data region taken from and the region written"; "the
 * destination written: its fd must be the fd of what was taken, leading to the destination written"):
 *   E5  a store into region B (address known) whose ADDRESS or whose stored VALUE was read from region A (a register's provenance): a link A -> B, in
 *       place (A == B) included. Recorded, not decisive (the probe: plain links are noisy on clean, REPORT_ep_static.md 10).
 *   E6  an E5 link whose written region B is executable or is the region the storing code runs from. Decisive.
 * Their `unknown` is cleared at the end of a descent that read its whole closure (kgenome_diag_walk_ep_rd_loops); a cut or stopped descent keeps it.
 * x86 and x86-64 only; the entry phase does not call this on another architecture (every class is `unknown` there).
 */
#include "diag_wrapper_private.h"
#include <genotype/image/pe_image.h>   /* kgenome_pe_imptab, kgenome_pe_imp_name */
#include <genotype/image/image_addr.h> /* kgenome_image_addr_to_off */

/* ---- the regions: a section (a segment when there is no section table), its address range and R/W/X ---- */

static void rgn_add(struct kgenome_diag_walk_ep_rd *rd, uint64_t va, uint64_t len, uint32_t perm)
{
	if (!len)
		return;
	if (rd->n_rg == KGENOME_DIAG_WALK_EP_RGN_MAX) {
		rd->rg_cut++;           /* (unreachable while the table holds the parsers' bounds) a region not held: E3/E4 cannot say no */
		rd->ev->unknown |= KGENOME_DIAG_EV_E3 | KGENOME_DIAG_EV_E4;
		return;
	}
	rd->rg[rd->n_rg].va = va;
	rd->rg[rd->n_rg].len = len;
	rd->rg[rd->n_rg++].perm = perm & (KGENOME_PERM_R | KGENOME_PERM_W | KGENOME_PERM_X);
}

static void rgn_build(struct kgenome_diag_walk_ep_rd *rd)
{
	const struct kgenome_obj *obj = rd->obj;
	uint32_t i;

	if (obj->format == KGENOME_FMT_PE) {
		const struct kgenome_pe_info *p = kgenome_obj_pe(obj);

		for (i = 0; i < p->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
			const struct kgenome_pe_sec *s = &p->sec[i];

			rgn_add(rd, p->image_base + s->mem_rva, s->mem_size > s->file_size ? s->mem_size : s->file_size, s->perm);
		}
		return;
	}
	if (obj->format == KGENOME_FMT_ELF) {
		const struct kgenome_elf_info *e = kgenome_obj_elf(obj);
		uint32_t n0 = rd->n_rg;

		for (i = 1; i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
			const struct kgenome_elf_sec *s = &e->sec[i];

			if (!(s->flags & KGENOME_ELF_SHF_ALLOC))
				continue;
			/* the section's size: the parser keeps sh_size in file_size for every type, NOBITS (.bss) included (EPWALK-ELF-BSS, measured not a defect
			 * 2026-12-17: tests/lib/genome/walk_ev_fd.c t_bss) */
			rgn_add(rd, s->mem_addr, s->file_size, KGENOME_PERM_R | ((s->flags & KGENOME_ELF_SHF_WRITE) ? KGENOME_PERM_W : 0u) |
				((s->flags & KGENOME_ELF_SHF_EXEC) ? KGENOME_PERM_X : 0u));
		}
		if (rd->n_rg > n0)
			return;
		for (i = 0; i < e->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
			const struct kgenome_elf_seg *g = &e->seg[i];

			if (g->type == KGENOME_ELF_PT_LOAD)
				rgn_add(rd, g->mem_addr, g->mem_size > g->file_size ? g->mem_size : g->file_size, g->perm);
		}
	}
}

/* The region that holds address `va`, or -1. */
static int rgn_of(const struct kgenome_diag_walk_ep_rd *rd, uint64_t va)
{
	uint32_t i;

	for (i = 0; i < rd->n_rg; i++)
		if (va >= rd->rg[i].va && va - rd->rg[i].va < rd->rg[i].len)
			return (int)i;
	return -1;
}

/* ---- the reader ---- */

/* The map's loads (kgenome_cell_state.mem): the little-endian word the file holds at address `va`, when every byte of it is in one mapped run of the file. */
static int rd_word(void *user, uint64_t va, unsigned size, uint64_t *out)
{
	const struct kgenome_diag_walk_ep_rd *rd = user;
	const uint64_t off = kgenome_image_addr_to_off(rd->obj, va);
	uint64_t v = 0;
	unsigned i;

	if (off == KGENOME_BROKEN || size - 1u > 7u || off >= rd->size || rd->size - off < size || va + (size - 1u) < va ||
	    kgenome_image_addr_to_off(rd->obj, va + (size - 1u)) != off + (size - 1u))
		return 0;
	for (i = 0; i < size; i++)
		v |= (uint64_t)rd->base[off + i] << (8u * i);
	*out = v;
	return 1;
}

void kgenome_diag_walk_ep_rd_init(struct kgenome_diag_walk_ep_rd *rd, const struct kgenome_obj *obj, const uint8_t *base, uint64_t size,
				  const struct kgenome_pe_imptab *imports, struct kgenome_diag_walk_ep_ev *ev)
{
	unsigned k;

	memset(rd, 0, sizeof *rd);
	rd->obj = obj;
	rd->base = base;
	rd->size = size;
	rd->wide = obj->arch == KGENOME_ARCH_X86_64;
	rd->keeps = kgenome_cell_call_keeps(obj->arch);
	rd->ev = ev;
	memset(ev, 0, sizeof *ev);
	for (k = 0; k < KGENOME_DIAG_EV_N; k++)
		ev->at[k] = KGENOME_BROKEN;
	/* E5 and E6: no until the descent has read its closure (kgenome_diag_walk_ep_rd_loops) - a link may be further along a path not read */
	ev->unknown = KGENOME_DIAG_EV_E5 | KGENOME_DIAG_EV_E6;
	if (obj->format == KGENOME_FMT_PE) {
		if (imports && kgenome_pe_imptab_is_of(imports, kof_buf_make(base, size)))
			rd->imports = imports;
		else
			ev->unknown |= KGENOME_DIAG_EV_E8;      /* no import table of these bytes: the slots cannot be named */
	}
	rgn_build(rd);
	rd->mem.read = rd_word;
	rd->mem.user = rd;
	rd->mem.wide = rd->wide;
	kgenome_cell_state_reset(&rd->st);
	rd->st.call_keeps = rd->keeps;
	rd->st.mem = &rd->mem;
}

static void fire(struct kgenome_diag_walk_ep_rd *rd, unsigned k, uint64_t at, int decisive)
{
	struct kgenome_diag_walk_ep_ev *ev = rd->ev;

	if (!(ev->fired & (1u << k)))
		ev->at[k] = at;
	ev->fired |= 1u << k;
	ev->unknown &= ~(1u << k);
	ev->n[k]++;
	if (decisive)
		rd->decisive = 1;
}

/* The region a store's value or address was read from, for the fd link: the provenance of the address (`asrc`, when `ak` is 2), else of a register operand
 * the store reads (its value). -1: none. A string move is not a link: the x86 decoder names no operand for movs/stos (n_op 0), so neither its source nor
 * its destination is known here (next: the map modelling rsi/rdi of a string operation). */
static int link_from(const struct kgenome_diag_walk_ep_rd *rd, const struct kgenome_cell_insn *in, unsigned wo, int ak, uint64_t asrc)
{
	unsigned o;
	uint64_t s;
	int r;

	if (ak == 2 && (r = rgn_of(rd, asrc)) >= 0)
		return r;
	for (o = 0; o < in->n_op && o < 3u; o++)
		if (o != wo && in->o[o].kind == KGENOME_CELL_O_REG && kgenome_cell_state_loaded(&rd->st, in->o[o].reg, &s) && (r = rgn_of(rd, s)) >= 0)
			return r;
	return -1;
}

/* E8 by import: the name of the slot an indirect call or jmp goes through, matched against the three families (the probe's substrings). */
static int api_packerish(const struct kgenome_diag_walk_ep_rd *rd, uint64_t slot)
{
	static const char *const want[] = {
		"VirtualProtect", "ProtectVirtualMemory",                       /* protect */
		"VirtualAlloc", "AllocateVirtualMemory", "HeapCreate",          /* alloc */
		"GetProcAddress", "LoadLibrary", "GetModuleHandle"              /* resolve */
	};
	const struct kgenome_pe_imptab *t = rd->imports;
	uint32_t i, k;

	for (i = 0; i < t->n; i++) {
		char nm[96];

		if (t->v[i].slot != slot)
			continue;
		if (!kgenome_pe_imp_name(kof_buf_make(rd->base, rd->size), &t->v[i], nm, sizeof nm))
			return 0;       /* by ordinal: no name to read */
		for (k = 0; k < sizeof want / sizeof want[0]; k++)
			if (strstr(nm, want[k]))
				return 1;
		return 0;
	}
	return 0;
}

void kgenome_diag_walk_ep_rd_insn(struct kgenome_diag_walk_ep_rd *rd, const struct kgenome_cell_insn *in, int path_start)
{
	unsigned o;

	if (path_start) {
		kgenome_cell_state_reset(&rd->st);      /* a path starts at a place several paths may reach: what the registers hold there is not known */
		rd->st.call_keeps = rd->keeps;
		rd->st.mem = &rd->mem;
	}
	/* E3, E4 (an address from constants), E5, E6 (the fd link): every store whose address is known */
	for (o = 0; o < in->n_op && o < 3u; o++) {
		const struct kgenome_cell_operand *m = &in->o[o];
		uint64_t a, src = 0;
		int w, h, ak, from;

		if (m->kind != KGENOME_CELL_O_MEM || !(m->flags & KGENOME_CELL_OF_WRITE) || in->op == KGENOME_CELL_LEA ||
		    !(ak = kgenome_cell_state_addr(&rd->st, in, m, rd->wide, &a, &src)))
			continue;
		if ((w = rgn_of(rd, a)) < 0)
			continue;
		h = in->at_va != KGENOME_BROKEN ? rgn_of(rd, in->at_va) : -1;
		if (ak == 1 && w != h)
			fire(rd, 3, in->at, 1);
		if (ak == 1 && (rd->rg[w].perm & KGENOME_PERM_X))
			fire(rd, 4, in->at, 1);
		if ((from = link_from(rd, in, o, ak, src)) < 0)
			continue;
		fire(rd, 5, in->at, 0);
		if ((rd->rg[w].perm & KGENOME_PERM_X) || w == h)
			fire(rd, 6, in->at, 1);
	}
	/* E8 */
	if ((in->op == KGENOME_CELL_CALL || in->op == KGENOME_CELL_JMP) && (in->flags & KGENOME_CELL_F_INDIRECT) && rd->imports) {
		uint64_t slot = kgenome_cell_slot_of(in, rd->wide, 0);

		/* D-W4 (fixed 2026-12-18): `mov esi, [__imp_X]; call esi` (MSVC x86 /O2) goes through the slot too. The register carries the word the file holds at
		 * the address it was loaded from, unchanged (the constant map's value of the load, kgenome_cell_state.mem: its provenance, and the value still the
		 * file's word there - an `add esi, 4` after the load keeps the provenance and changes the value): that address is the slot. */
		if (slot == KGENOME_BROKEN && in->n_op && in->o[0].kind == KGENOME_CELL_O_REG) {
			uint64_t src, v, w;

			if (kgenome_cell_state_loaded(&rd->st, in->o[0].reg, &src) && kgenome_cell_state_reg(&rd->st, in->o[0].reg, &v) &&
			    rd_word(rd, src, rd->wide ? 8u : 4u, &w) && v == w)
				slot = src;
		}
		if (slot != KGENOME_BROKEN && api_packerish(rd, slot))
			fire(rd, 8, in->at, 1);
	}
	if (rd->obj->format == KGENOME_FMT_ELF &&
	    (in->op == KGENOME_CELL_SYSCALL || (in->op == KGENOME_CELL_INT && in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM && in->o[0].imm == 0x80u))) {
		uint64_t nr;

		if (kgenome_cell_state_reg(&rd->st, KGENOME_CELL_REG_AX, &nr) && !kgenome_cell_state_loaded(&rd->st, KGENOME_CELL_REG_AX, NULL) &&
		    (rd->wide ? (nr == 10u || nr == 9u) : (nr == 125u || nr == 90u || nr == 192u)))
			fire(rd, 8, in->at, 1);
	}
	/* D-W3 (fixed 2026-12-18): a call the path goes past RETURNED, so its callee took its return address off the stack; tracked as a push, the next `pop`
	 * read the return address (Delphi `push eax; call; pop eax; ...; lock dec [eax-8]` was an E4 store into CODE at a "known" address, bz AsyncRat.abb
	 * and DangerousObject 08f5afca at 0x9b19). `call next` is the get-pc idiom: its push is the point. LIMIT: a direct call whose callee begins with `pop`
	 * (a get-pc subroutine) is read as one that returns; telling it needs the callee's first instruction, which this reader is not handed when it reads
	 * the call (the cursor's call_facts decodes it: a second decode here). Next: the descent's own answer when it has read the callee (sp->pops_at). */
	if (in->op == KGENOME_CELL_CALL)
		rd->st.call_plain = in->target != in->at + in->len;
	kgenome_cell_state_track(&rd->st, in);  /* (reads loads and computes `lea`: st.mem, set at init) */
}

/* ---- E7: a loop whose body transforms what it stores ---- */

static int xform(uint8_t op)
{
	return op == KGENOME_CELL_XOR || op == KGENOME_CELL_ROL || op == KGENOME_CELL_ROR || op == KGENOME_CELL_NOT || op == KGENOME_CELL_NEG ||
	       op == KGENOME_CELL_ADD || op == KGENOME_CELL_SUB;
}

/* D-W1 (fixed 2026-12-18): `xor r, r` sets r to zero and transforms nothing; it was the register-xor form of 63 of the 64 first E7 fires on the
 * wine set (arp.exe body 0x13a9..0x13de, `xor ecx, ecx` at 0x13ca). The same register on both sides, by the decoder's register number (width aside: the
 * x86 zeroing forms name the same register at the same width). */
static int zeroing(const struct kgenome_cell_insn *in)
{
	return in->op == KGENOME_CELL_XOR && in->n_op >= 2u && in->o[0].kind == KGENOME_CELL_O_REG &&
	       in->o[1].kind == KGENOME_CELL_O_REG && in->o[0].reg == in->o[1].reg;
}

static int mem_write(const struct kgenome_cell_insn *in)
{
	unsigned o;

	for (o = 0; o < in->n_op && o < 3u; o++)
		if (in->o[o].kind == KGENOME_CELL_O_MEM && (in->o[o].flags & KGENOME_CELL_OF_WRITE))
			return 1;
	return 0;
}

/* The probe's rule over the instructions of [lo, hi): a transform of memory, or a register xor/rol/ror and a mov or string store. */
/* KNOWN DEFECT EPWALK-E7-STOS (2026-12-17, M) [sev M]: body_transforms() counts a string store by mem_write(), and the x86 decoder names no operand for
 * stos/movs (n_op 0), so the probe's "register xor + string store" form never fires E7. Trigger: a loop `xor al, k; stosb; dec ecx; jnz`. Effect: no E7.
 * Reproducer: tests/lib/genome/walk_ev_fd.c t_e7 (the stosb row). Fix: count KGENOME_CELL_STRING as the store by its op, not by an operand. */
static int body_transforms(const struct kgenome_cell_insn *v, uint32_t n, uint64_t lo, uint64_t hi)
{
	uint32_t i;
	int xr = 0, st = 0;

	for (i = kgenome_diag_wrapper_insn_find(v, n, lo); i < n && v[i].at < hi; i++) {
		const int mw = mem_write(&v[i]);

		if (mw && xform(v[i].op))
			return 1;
		if (!mw && (v[i].op == KGENOME_CELL_XOR || v[i].op == KGENOME_CELL_ROL || v[i].op == KGENOME_CELL_ROR) && !zeroing(&v[i]))
			xr = 1;
		if (mw && (v[i].op == KGENOME_CELL_MOV || v[i].op == KGENOME_CELL_STRING))
			st = 1;
	}
	return xr && st;
}

/* One terminal of the open descent (cfg.h kgenome_cfg_obj_terminals, address order): a direct branch to a place the descent read at or below it is the probe's loop
 * (with no layout: the target is a leader, so a block starts there, and a block start at or below the branch is at or below the branch's own block's start; the
 * block ends at the branch, so the body is [target, branch end)). */
struct loops_rd {
	struct kgenome_diag_walk_ep_rd *rd;
	const struct kgenome_cell_insn *v;
	uint32_t n;
	int loops;
};

static int loop_at(void *user, const struct kgenome_cfg_obj_term_at *t)
{
	struct loops_rd *l = user;

	if ((t->term != KGENOME_CFG_OBJ_T_COND && t->term != KGENOME_CFG_OBJ_T_JUMP) || !t->tgt_read || t->target > t->at)
		return 0;
	l->loops = 1;
	if (body_transforms(l->v, l->n, t->target, t->at + t->len))
		fire(l->rd, 7, t->target, 0);
	return 0;
}

void kgenome_diag_walk_ep_rd_loops(struct kgenome_diag_walk_ep_rd *rd, const struct kgenome_cfg_obj *g, const struct kgenome_cell_insn *v, uint32_t n, int whole)
{
	struct loops_rd l = { rd, v, n, 0 };

	if (!g)
		return;
	if (g->status == KGENOME_OK && !rd->decisive)
		rd->ev->unknown &= ~(KGENOME_DIAG_EV_E5 | KGENOME_DIAG_EV_E6);     /* the closure was read: no link is a no */
	(void)kgenome_cfg_obj_terminals(g, loop_at, &l);
	if (!(rd->ev->fired & KGENOME_DIAG_EV_E7) && l.loops && !whole)
		rd->ev->unknown |= KGENOME_DIAG_EV_E7;  /* a loop whose body the cache does not hold whole: not a no */
}

const char *kgenome_diag_ev_names(uint32_t classes, char *dst, uint32_t dstn)
{
	uint32_t k, at = 0;

	if (!dst || !dstn)
		return "";
	dst[0] = 0;
	for (k = 3; k < KGENOME_DIAG_EV_N; k++) {
		if (!(classes & (1u << k)))
			continue;
		if (at + 4u >= dstn)
			break;
		if (at)
			dst[at++] = ',';
		dst[at++] = 'E';
		dst[at++] = (char)('0' + k);
		dst[at] = 0;
	}
	if (!at && dstn >= 2u) {
		dst[0] = '-';
		dst[1] = 0;
	}
	return dst;
}
