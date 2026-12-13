/*
 * diag_pe.c - nodes from what a PE IMPORTS: the calls that go through its
 * import address table.
 *
 * WHY THIS EXISTS. The syscall sweep finds a node where a program enters the
 * kernel, and a Windows program does not: it enters through ntdll, and nearly
 * everything it does is a call to an imported function. MEASURED before this
 * routine, on the 300 PE the engine is tested against: 0 files with a node that
 * has a name. 61 had nodes at all and every one was OPAQUE - a `0f 05` the
 * sweep could not give a number to, which is what bytes in a packed section
 * look like. The vocabulary already knew the names (VirtualAlloc, connect, recv,
 * WSASocketA ...); nothing connected an import to the place that calls it.
 *
 * THE TABLE LISTS THE NAMES AND THE DECODER FINDS THE SITES. The import table
 * (kgenome_pe_imptab, one walk shared with the symbol block) gives every import with the address of the slot the loader fills; a call
 * through that slot is `call [rip+disp]` on x64 and `call [abs32]` on x86, and
 * the slot address is computable from the instruction without running it. So a
 * node is found by decoding the executable sections once and asking, for each
 * indirect call, "is the slot one of the imports the vocabulary has a word for".
 *
 * THE x86 THUNK. A 32-bit toolchain usually does not call the slot directly. It
 * calls a stub, `jmp [slot]`, that lives with the import table, so a call site
 * is `call rel32` to an address that holds nothing but a jump. A direct call to
 * a stub is a call to the import, and is recorded as one, at the CALL - which is
 * where the program says what it is doing, and where one stub called from nine
 * places is nine acts and not one.
 *
 * THE TABLE'S HALF ONLY. This finds what the import table names and reads no
 * arguments: a node says "this call is `connect`" and nothing about which
 * socket. A program that reads the loader data and so resolves its own APIs - a
 * Metasploit stager, a packer's stub - has none of them in the table, and what
 * it calls is named by the analysis in diag_apihash.c, a route of its own.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "diag_scan.h"
#include "diag_private.h"
#include "diag_scan_private.h"     /* kgenome_diag_pe_foreign */
#include <kofdebug.h>
#include <kofcore.h>
#include <kofcmp.h>
#include <celllysis/capability.h>
#include <celllysis/cell.h>
#include <genotype/image/pe_image.h>
#include <celllysis/celllysis.h>
#include <celllysis/nucleo.h>
#include <celllysis/space.h>

struct pe_imp {
	uint64_t slot;          /* the address a call goes through            */
	uint64_t name_off;      /* where the import's name is, 0 if unknown   */
	uint16_t cap;
	uint16_t row;           /* the vocabulary's row of the import (kgenome_diag_hit.row) */
	uint8_t  noret;         /* an import that never returns (ExitProcess ...): no node, an end of block */
};

struct pe_acc {
	struct pe_imp *v;
	uint32_t       n, cap_n;
};

/* A direct call, kept to be matched against the stubs once all are known. */
struct pe_call {
	uint64_t at;            /* file offset of the call                    */
	uint64_t target_va;
};

/* The imports the vocabulary has a word for, out of the object's import
 * table. The table is the scanner's when it handed one over - the symbol block
 * is built from the same - and this scan's own otherwise. */
static int grow(struct kgenome_diag_scan *s, void **v, uint32_t *cap, uint32_t n, size_t each, uint32_t floor);

static void gather_imports(struct kgenome_diag_scan *s, struct pe_acc *a, kof_buf f,
			   const struct kgenome_pe_imptab *t)
{
	uint32_t k;

	for (k = 0; k < t->n; k++) {
		const struct kgenome_pe_imp *im = &t->v[k];
		char name[KGENOME_PE_IMP_DLLLEN];
		uint16_t cap, row;
		struct pe_imp *e;
		int nr;

		/*
		 * BY ORDINAL: named when the library's ordinals are fixed by its ABI (ws2_32, wsock32: kgenome_nucleo_ordinal_name), and
		 * skipped otherwise - a build's own ordinal names nothing. Such a node has no name in the file (no symref) and carries
		 * its row all the same (kgenome_diag_hit.row): the readers ask the row, not the name.
		 */
		if (!kgenome_pe_imp_name(f, im, name, sizeof name)) {
			const char *on = im->dll < t->n_dll ? kgenome_nucleo_ordinal_name(t->dll[im->dll], im->ordinal) : NULL;

			if (!on)
				continue;
			(void)snprintf(name, sizeof name, "%s", on);
		}
		cap = kgenome_nucleo_name_lookup(KGENOME_NUCLEO_T_PE, name, &row);
		nr = cap == KGENOME_NUCLEO_NONE && kgenome_nucleo_row_res(row) == KGENOME_NUCLEO_RES_NORET;
		if (cap == KGENOME_NUCLEO_NONE && !nr)
			continue;
		if (!grow(s, (void **)&a->v, &a->cap_n, a->n, sizeof *a->v, 64u))
			return;         /* the imports from here on are not looked at: said */
		e = &a->v[a->n++];
		e->slot = im->slot;
		e->cap = cap;
		e->row = row;
		e->noret = (uint8_t)nr;
		e->name_off = im->nameoff;
	}
}

/* Ordered by `slot`, which kof_cmp_u64 reads as the first member. */
_Static_assert(offsetof(struct pe_imp, slot) == 0,
	       "kof_cmp_u64 reads the key from the start of the element");

static const struct pe_imp *imp_find(const struct pe_acc *a, uint64_t slot)
{
	struct pe_imp key;

	if (!a->n)              /* bsearch's base is nonnull, and here it is NULL */
		return NULL;
	key.slot = slot;
	return bsearch(&key, a->v, a->n, sizeof *a->v, kof_cmp_u64);
}

static void add_node(struct kgenome_diag_scan *s, uint64_t at,
		     const struct pe_imp *im)
{
	struct kgenome_diag_hit *h;

	if (im->noret) {
		(void)kgenome_diag_noret_add(s, at);
		return;
	}
	h = kgenome_diag_hit_add(s, at, im->cap, 0);
	kgenome_diag_hit_site(h, at, KGENOME_CELL_CALL, 0, 0);     /* a call; its length is not carried to here */
	if (h)
		h->row = im->row;
	if (h && im->name_off) {
		h->symref = im->name_off;
		h->bits |= KGENOME_DIAG_H_SYMREF;
	}
}

struct pe_walk {
	struct pe_acc  imp;
	struct pe_imp *thunk;           /* a `jmp [slot]`: .slot is ITS address */
	uint32_t       n_thunk, cap_thunk;
	struct pe_call *call;
	uint32_t       n_call, cap_call;
};

/* One more cell of the route's working tables, charged to the scan's ledger first (RP-L1; given back at the route's end). A stub, a call
 * or an import that is not recorded is an import call never matched: said (OVER_BUDGET refused, NOMEM not made). */
static int grow(struct kgenome_diag_scan *s, void **v, uint32_t *cap, uint32_t n, size_t each, uint32_t floor)
{
	if (n < *cap)
		return 1;
	{
		uint32_t nc = kgenome_grow_cap(*cap, floor);
		const uint64_t more = (uint64_t)(nc - *cap) * each;
		void *nv;

		if (!nc || !kgenome_ledger_charge(&s->led, more)) {
			kgenome_diag_note(s, nc ? KGENOME_OVER_BUDGET : KGENOME_NOMEM);
			KOF_TRACE("[cut] diag_pe grow: %u entries kept, growth refused\n", n);
			return 0;
		}
		nv = realloc(*v, (size_t)nc * each);
		if (!nv) {
			kgenome_ledger_release(&s->led, more);
			kgenome_diag_note(s, KGENOME_NOMEM);
			KOF_TRACE("[cut] diag_pe grow: %u entries kept, growth refused\n", n);
			return 0;
		}
		*v = nv;
		*cap = nc;
	}
	return 1;
}

/* One call of the object's one decode, from the walk's table (E2: kgenome_diag_walk_xfers; this route read every code section again through
 * kgenome_diag_code_run, 13.5 M instructions on corp300 with the sigs database, M one/e2/s0_hist.txt). A call through an import slot is a node; a
 * direct call is kept until the stubs are known, because a call to a stub is a call to the import. Bytes the walk did not reach are no call (a switch
 * table of 32-bit offsets inside the code is not the end of the section: the walk reads past it). */
static void pe_call(struct kgenome_diag_scan *s, struct pe_walk *w, const struct kgenome_cell_xfer *x, int wide)
{
	if (x->op != KGENOME_CELL_CALL)
		return;
	if ((x->flags & KGENOME_CELL_F_INDIRECT) && x->mem != KGENOME_CELL_XM_NONE) {
		const uint64_t slot = kgenome_cell_xfer_slot(x, wide, 0);
		const struct pe_imp *im = slot == KGENOME_BROKEN ? NULL : imp_find(&w->imp, slot);

		if (im)
			add_node(s, x->at, im);
	} else if (!(x->flags & KGENOME_CELL_F_INDIRECT) && x->target_va != KGENOME_BROKEN &&
		   grow(s, (void **)&w->call, &w->cap_call, w->n_call, sizeof *w->call, 256u)) {
		struct pe_call *c = &w->call[w->n_call++];

		c->at = x->at;
		c->target_va = x->target_va;
	}
}

/*
 * THE IMPORT TABLE THIS SCAN READS: the object's ONE table, made by its owner (the engine's oc_pe_imports, or a
 * caller that holds the object) and handed over in kgenome_diag_inputs. The scan never builds one of its own
 * (PIPE-2, 2026-12-06: it built a second table of the same bytes whenever the route was not SYMBOL). The PE
 * route, the lineage and the API-hash run read the same one. A valid PE handed none has no import table here,
 * and the scan says so (BAD_INPUT): a missing input, not "imports nothing".
 */
const struct kgenome_pe_imptab *kgenome_diag_imports(struct kgenome_diag_scan *s,
					     const struct kgenome_obj *obj)
{
	static const struct kgenome_pe_imptab none;
	const struct kgenome_pe_info *p = obj ? kgenome_obj_pe(obj) : NULL;

	if (s->imports) {
		/* The scanner's table that stopped short is a partial import list, whoever
		 * asks: the scan says so here and not only in the route that happens to run. */
		kgenome_diag_note(s, s->imports->status);
		return s->imports;
	}
	if (obj && obj->format == KGENOME_FMT_PE && p && p->valid)
		kgenome_diag_note(s, KGENOME_BAD_INPUT);
	return &none;
}

void kgenome_diag_run_pe_symbol(struct kgenome_diag_scan *s,
			    const struct kgenome_obj *obj,
			    const uint8_t *base, uint64_t size)
{
	const struct kgenome_pe_info *p;
	struct pe_walk w;
	struct kgenome_diag_walk *wk;
	const struct kgenome_diag_stub *stub;
	const struct kgenome_cell_xfer *xf;
	const struct kgenome_pe_imptab *tab;
	enum kgenome_status xst;
	kof_buf f;
	uint32_t i, n_stub, n_xf;
	int wide;

	if (!obj || obj->format != KGENOME_FMT_PE)
		return;
	p = kgenome_obj_pe(obj);
	if (!p || !p->valid)
		return;
	/* the call and import-slot shapes below are x86's (`call [slot]`, `jmp [slot]`); an ARM64 PE is walked (kgenome_pe_walk_machine) and says so, it does not run this
	 * route over a trace it cannot read (before 2026-12-13 the walk refused it and this route noted NOMEM, which was not true) */
	if (kgenome_diag_pe_foreign(obj)) {
		kgenome_diag_note(s, KGENOME_UNSUPPORTED);
		return;
	}
	wide = p->pe32_plus != 0;
	memset(&w, 0, sizeof w);
	f.p = base;
	f.n = size;
	tab = kgenome_diag_imports(s, obj);
	/* (A table that stopped short is noted by kgenome_diag_imports.) */
	gather_imports(s, &w.imp, f, tab);
	/* No imports does not end it: a stager has none worth the name, and what
	 * it calls is named by the analysis in diag_apihash.c. */
	if (w.imp.n)
		qsort(w.imp.v, w.imp.n, sizeof *w.imp.v, kof_cmp_u64);

	/*
	 * EVERY CALL THE WALK READ, from its table (in address order): the walk descends from what runs over every code section (kgenome_pe_sec_is_code).
	 * A table the walk could not make, or made in part (a cut walk), is said; the code is not read again.
	 */
	wk = kgenome_diag_scan_walk(s);
	if (!kgenome_diag_walk_ensure(wk, obj, base, size, 1)) {
		kgenome_diag_note(s, KGENOME_NOMEM);    /* the code could not be held: no nodes, said */
		goto out;
	}
	xf = kgenome_diag_walk_xfers(wk, &n_xf, &xst);
	kgenome_diag_note(s, xst);
	for (i = 0; i < n_xf; i++) {
		if (s->halt)
			goto out;
		pe_call(s, &w, &xf[i], wide);
	}

	/* The stubs, now that all of them are known (the walk met every `jmp [slot]` through a fixed slot): a direct call to one whose slot is an import is a call to the import. */
	stub = kgenome_diag_walk_thunks(wk, &n_stub);
	for (i = 0; i < n_stub; i++) {
		const struct pe_imp *im = imp_find(&w.imp, stub[i].slot);
		const uint64_t va = im ? kgenome_image_off_to_addr(obj, stub[i].at) : KGENOME_BROKEN;

		if (va == KGENOME_BROKEN || !grow(s, (void **)&w.thunk, &w.cap_thunk, w.n_thunk, sizeof *w.thunk, 256u))
			continue;
		w.thunk[w.n_thunk] = *im;
		w.thunk[w.n_thunk++].slot = va;         /* the stub's own address */
	}
	if (w.n_thunk) {
		qsort(w.thunk, w.n_thunk, sizeof *w.thunk, kof_cmp_u64);
		for (i = 0; i < w.n_call; i++) {
			struct pe_imp key, *t;

			key.slot = w.call[i].target_va;
			t = bsearch(&key, w.thunk, w.n_thunk, sizeof *w.thunk,
				    kof_cmp_u64);
			if (t)
				add_node(s, w.call[i].at, t);
		}
	}
out:
	/* (the calls through thunks are noted after the code is read: the list is put in address order once, by its reader, kgenome_diag_noret_settle) */
	kgenome_ledger_release(&s->led, (uint64_t)w.imp.cap_n * sizeof *w.imp.v + (uint64_t)w.cap_thunk * sizeof *w.thunk +
			       (uint64_t)w.cap_call * sizeof *w.call);  /* what grow charged: the capacities */
	free(w.imp.v);
	free(w.thunk);
	free(w.call);
}
