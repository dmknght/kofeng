/*
 * objctx_child_image.c - what a module declares about the image of the child it is building: imports, sections, layout, directories, the entry, derive. Split from objctx_child.c; the text is unchanged.
 */

#define _GNU_SOURCE

#include "../kofcore/kofplatform.h"
#include <genotype/image/elf_rebuild.h>

#include "objctx_int.h"
#include "../kofcore/kofdebug.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * THE PARENT AGAIN, AS THE START OF THIS CHILD - see `derive` in kofsig.h.
 *
 * Emitted through the ordinary path rather than handed over by reference, so
 * every budget sees a child the size of its parent, which is what it is. The
 * saving this is for is not memory - it is that the module stops having to
 * re-emit bytes it is not changing, and with them the sort and the overlap
 * resolution it was getting wrong: measured on strxor_tab_00.c, once dropping
 * 114353 bytes and once letting an over-long record swallow its neighbour.
 *
 * REFUSED ON A SINK THAT IS NOT EMPTY. Deriving says where the child STARTS;
 * after anything has been emitted it would mean appending a copy of the parent
 * to it, which no caller wants and which would silently double an object.
 */
/*
 * ---- WHAT A MODULE DECLARES ABOUT THE CHILD IT IS BUILDING ------------------
 *
 * See `section` in kofsig.h for why these exist rather than a synthesised
 * header. The table is the module's statement; nothing here writes a container
 * out of it, and nothing here parses one back.
 */
#define DECL_SEC_MAX 96u        /* what a PE may declare, which is the most any
				 * producer here has reason to */

/*
 * ---- WHAT THE CHILD IMPORTS - see `import` in kofsig.h ---------------------
 *
 * The bounds are the same kind the section table has and are chosen the same
 * way: from what the one container doing this actually holds. MPRESS's hint
 * list is capped at 32 libraries and 512 functions by the module that reads
 * it, so a table of 1024 entries cannot be filled by it, and the pool holds
 * every name those entries can carry at the 64-byte cap that module enforces.
 * A container that wanted more would be refused here and would say so, which
 * is the behaviour a cap is for.
 */
#define DECL_IMP_MAX  1024u
#define DECL_POOL_MAX (64u * 1024u)

/* Put a string in the pool once, and answer where it is. The same library name
 * arrives once per function it exports, so interning is not an economy - it is
 * what keeps the pool bounded by the NUMBER of names rather than by the number
 * of entries. */
static int imp_intern(struct kof_scanner *sc, const char *s, uint32_t *off)
{
	uint32_t k, n = 0;

	if (!s)
		return 0;
	while (s[n]) {
		if (n >= DECL_POOL_MAX)
			return 0;
		n++;
	}
	if (!n)
		return 0;
	/* KNOWN DEFECT IMPORT-POOL-SEARCH (2026-12-15, R) [sev L]: imp_intern tries every byte offset in the import pool on each miss.
	 * Trigger: many distinct names. Prefix comparisons grow quadratically with the number of equal-length names.
	 * Fix: Index names by hash and verify candidate matches. Preserve suffix sharing if needed for the pool limit. */
	for (k = 0; k + n < sc->pend.imp_pool_n; k++)
		if (!memcmp(sc->pend.imp_pool + k, s, n) && !sc->pend.imp_pool[k + n]) {
			*off = k;
			return 1;
		}
	if (sc->pend.imp_pool_n + n + 1u > DECL_POOL_MAX)
		return 0;
	memcpy(sc->pend.imp_pool + sc->pend.imp_pool_n, s, n);
	sc->pend.imp_pool[sc->pend.imp_pool_n + n] = 0;
	*off = sc->pend.imp_pool_n;
	sc->pend.imp_pool_n += n + 1u;
	return 1;
}

/*
 * A SLOT IS AN RVA OF THE CHILD'S OWN IMAGE, and the module that declares one is not trusted to say so.
 *
 * The slot goes two places: the thunk the writer fills in the image, and the descriptor's FirstThunk,
 * which is 32 bits wide. A slot near 2^64 wrapped past the library's bounds check (norm_defect_image
 * N1, fixed at the call), one above 2^32 was cut to 32 bits and described a slot somewhere else, and one
 * past the image was silently not written while its descriptor still pointed there. So the slot is
 * checked HERE against the image, where the refusal reaches the module as a 0 (engine_defect2 E3):
 * zero is "no slot" and is always fine; otherwise the whole thunk must lie inside the image, tested as
 * `slot <= image - width`, never as a sum, so it cannot wrap.
 */
static int imp_slot_fits(uint64_t iat_rva, uint64_t img_n, uint32_t width)
{
	if (!iat_rva)
		return 1;
	return iat_rva <= 0xffffffffull && img_n >= width && iat_rva <= img_n - width;
}

/* Defined with kof_scan_emu_unpack, which is the other caller. */

int oc_rebuild_import(const struct kof_obj_ctx *ctx, const char *dll,
		    const char *fn, uint32_t ordinal, uint64_t iat_rva)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	struct kgenome_imp_decl *d;
	uint32_t dll_off = 0, fn_off = 0;

	if (!sc || !dll || !*dll)
		return 0;
	/* One or the other, never both and never neither - a PE import is a
	 * name or a number, and an entry that is neither describes nothing. */
	if ((ordinal != 0) == (fn != NULL && *fn != 0))
		return 0;
	if (ordinal > 0xffffu)
		return 0;
	{
		const uint32_t width = oc_child_is64(ctx) ? 8u : 4u;

		/* Whatever the image is, a slot of more than 32 bits is not an RVA. With the image in hand
		 * (declared before the imports, as a producer that places the table does) the slot must
		 * also lie in it; without it the placement of the table checks again (oc_rebuild_import_at). */
		if (iat_rva > 0xffffffffull - width)
			return 0;
		if (sc->sink.fixed && sc->sink.mem && !imp_slot_fits(iat_rva, sc->sink.len, width))
			return 0;
	}
	if (!sc->pend.imp) {
		/* Both or neither: one made and the other refused left a half that the next call used
		 * (a NULL pool) or overwrote (a leak) - engine_defect2 E3. A refusal is said, as a full
		 * table is. */
		/* KNOWN DEFECT IMPORT-TABLE-CHARGE (2026-12-15, R) [sev M]: oc_rebuild_import retains two allocations outside the scanner memory budget.
		 * Trigger: the first import reserves 1024 declarations and a 64 KiB pool per scanner without a room check or a charge. Both survive cache trims.
		 * Fix: Reserve and account for the pair as retained scanner memory, rolling back the reservation on failure and releasing it on disposal. */
		struct kgenome_imp_decl *tab = calloc(DECL_IMP_MAX, sizeof *tab);
		char *pool = tab ? calloc(DECL_POOL_MAX, 1u) : NULL;

		if (!tab || !pool) {
			free(tab);
			free(pool);
			KOF_TRACE("[child] import: refused, the declaration table could not be allocated\n");
			oc_scan_capped(sc, KOF_BROKEN_LIMIT);
			return 0;
		}
		sc->pend.imp = tab;
		sc->pend.imp_pool = pool;
	}
	/* Refused for room, and said: a module building an import table that
	 * does not fit gets 0 back and the child would otherwise be written with
	 * the entries it did not know were missing. */
	if (sc->pend.n_imp >= DECL_IMP_MAX) {
		KOF_TRACE("[child] import: refused, %u entries is the table's cap\n", DECL_IMP_MAX);
		oc_scan_capped(sc, KOF_BROKEN_LIMIT);
		return 0;
	}
	if (!imp_intern(sc, dll, &dll_off) ||
	    (!ordinal && !imp_intern(sc, fn, &fn_off))) {
		KOF_TRACE("[child] import: refused, the name pool is spent\n");
		oc_scan_capped(sc, KOF_BROKEN_LIMIT);
		return 0;
	}

	d = &sc->pend.imp[sc->pend.n_imp++];
	d->iat_rva = iat_rva;
	d->dll_off = dll_off;
	d->fn_off = fn_off;
	d->ordinal = (uint16_t)ordinal;
	d->_pad = 0;
	return 1;
}

uint64_t oc_rebuild_import_bytes(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (!sc || !sc->pend.n_imp)
		return 0;
	return kgenome_pe_imports_size(sc->pend.imp, sc->pend.n_imp,
				   sc->pend.imp_pool, sc->pend.imp_pool_n,
				   oc_child_is64(ctx));
}

/*
 * A SECTION NAME, EIGHT BYTES AT MOST, taken from whatever the module passed.
 * The loop it replaces read `name[w]` for w up to seven whatever the string's
 * length, so a short name was read past its terminator at the one boundary this
 * file exists to harden - and the bytes after it were copied into the table.
 */
static void sec_name_copy(char dst[9], const char *name)
{
	unsigned w = 0;

	if (name)
		for (; w < 8u && name[w]; w++)
			dst[w] = name[w];
	for (; w < 9u; w++)
		dst[w] = 0;
}

/*
 * WHERE THE TABLE GOES, AND THE ROOM FOR IT, WHICH IS ONE ACT AND NOT TWO.
 *
 * A module says "put it here" and the engine writes it when the child closes -
 * but the child's buffer was sized before any of this was knowable, from the
 * sections declared to oc_rebuild_image, and the table does not fit in it.
 *
 * Measured on 445.exe: the payload is cut back to where the image ends by
 * layout_of_produced, leaving about 2.7 KB of the allocation spare, and the
 * table for its 349 imports needs about 7.8 KB. Asking the module to reserve
 * the room itself is not possible - it cannot know the size until it has
 * declared every import, and by then the buffer exists.
 *
 * So the reservation happens here, where both facts are in hand: the engine
 * computed the size and the engine owns the buffer. It is a bounded, one-time
 * growth for a table the engine is about to write, charged to the same budget
 * as everything else, and refused by the same ceilings.
 */
int oc_rebuild_import_at(const struct kof_obj_ctx *ctx, uint64_t rva)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	uint64_t need, end;

	if (!sc || !sc->pend.n_imp || !sc->sink.fixed || !sc->sink.mem)
		return 0;
	need = kgenome_pe_imports_size(sc->pend.imp, sc->pend.n_imp,
				   sc->pend.imp_pool, sc->pend.imp_pool_n,
				   oc_child_is64(ctx));
	if (!need)
		return 0;
	end = rva + need;
	if (end < rva)
		return 0;
	/*
	 * THE SLOTS AGAINST THE IMAGE AS IT WILL BE, and against the table: a slot declared before the
	 * image existed could not be checked then (oc_rebuild_import), and one on the table would be written
	 * twice, which the writer refuses whole - both are refused HERE, where the module can still be
	 * told, and before anything is grown (engine_defect2 E3).
	 */
	{
		const uint32_t width = oc_child_is64(ctx) ? 8u : 4u;
		const uint64_t img_n = sc->sink.len > end ? sc->sink.len : end;
		uint32_t i;

		for (i = 0; i < sc->pend.n_imp; i++) {
			const uint64_t slot = sc->pend.imp[i].iat_rva;

			if (!imp_slot_fits(slot, img_n, width))
				return 0;
			if (slot && slot < end && slot + width > rva)
				return 0;
		}
	}
	if (end > sc->sink.cap) {
		uint64_t add = end - sc->sink.cap;
		uint8_t *mem;

		if (end > sc->ledger.obj_cap || add > sc->ledger.budget || add > oc_scan_room(sc)) {
			KOF_TRACE("[child] import table at rva=%llu: refused, growing by %llu byte(s) is over a ceiling\n",
				  (unsigned long long)rva, (unsigned long long)add);
			oc_scan_broken(sc, KOF_BROKEN_LIMIT);
			return 0;
		}
		mem = realloc(sc->sink.mem, (size_t)end);
		if (!mem) {
			oc_scan_broken(sc, KOF_BROKEN_LIMIT);
			return 0;
		}
		/* The tail has never been written and must not be whatever the
		 * allocator had there: the table does not fill it exactly and
		 * the rest goes into the child. */
		memset(mem + sc->sink.cap, 0, (size_t)add);
		sc->sink.mem = mem;
		sc->sink.cap = (size_t)end;
		sc->ledger.budget -= add;
		scan_charge(sc, add);
	}
	if (end > sc->sink.len)
		sc->sink.len = (size_t)end;
	sc->pend.imp_at = rva;
	sc->pend.imp_set = 1;
	return 1;
}

/*
 * WHERE THE DECLARED IMAGE ENDS: the largest rva + size over the table, 0 when there is none or one of
 * them wraps 2^64. It was the end of the LAST section declared, which is the largest only while the
 * table is ordered and disjoint - and a table recovered from a decoded payload (oc_rebuild_layout_of_image)
 * is sorted but may overlap, so the header said SizeOfImage was smaller than a section it described
 * (engine_defect2 E6). One answer for the allocation, the layout and the close.
 */
uint64_t oc_sec_span(const struct kof_scanner *sc)
{
	uint64_t span = 0;
	uint32_t k;

	for (k = 0; k < sc->pend.n_sec; k++) {
		const uint64_t end = sc->pend.sec[k].rva + sc->pend.sec[k].vsize;

		if (end < sc->pend.sec[k].rva)
			return 0;
		if (end > span)
			span = end;
	}
	return span;
}

int oc_rebuild_section(const struct kof_obj_ctx *ctx, const char *name,
		     uint64_t rva, uint64_t vsize, uint32_t perm,
		     uint32_t flags)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	struct kgenome_sec_decl *d;
	uint32_t k;

	if (!sc->pend.sec) {
		sc->pend.sec = calloc(DECL_SEC_MAX, sizeof *sc->pend.sec);
		if (!sc->pend.sec) {
			oc_scan_capped(sc, KOF_BROKEN_LIMIT);   /* said, as a full table is */
			return -1;
		}
	}
	if (vsize == 0 || rva + vsize < rva)
		return -1;              /* empty, or the end wraps 2^64 (engine_defect2 E6) */
	/*
	 * A REGION IS UNIQUE BY ITS ADDRESS, SO DECLARING IT AGAIN REPLACES IT.
	 *
	 * This is what lets a module LOOK AT WHAT IT BUILT before it says what
	 * the thing is. Declaring up front is unavoidable - the engine sizes
	 * the image from the table - but a declaration made before the content
	 * exists is a guess about the PARENT, and getting that backwards was
	 * measured: vmprotect_pe.c marked its destinations hollow from the
	 * parent's shape, so in a child that had just been filled they still
	 * read as empty, the module accepted the same table again, and
	 * explorer.exe came back as seven identical objects.
	 *
	 * So: declare the layout, fill it, read it back, and say again what is
	 * there. The second word is the one that stands. Nothing is appended
	 * twice and no index has to be carried around for it - the address is
	 * the identity.
	 */
	for (k = 0; k < sc->pend.n_sec; k++)
		if (sc->pend.sec[k].rva == rva) {
			struct kgenome_sec_decl *e = &sc->pend.sec[k];

			/* An extent may be corrected, but not over its
			 * neighbour: the table stays ordered and disjoint or
			 * the engine cannot lay the child out from it. */
			if (k + 1u < sc->pend.n_sec &&
			    rva + vsize > sc->pend.sec[k + 1u].rva)
				return -1;
			sec_name_copy(e->name, name);
			e->vsize = vsize;
			e->perm = perm;
			e->flags = flags;
			return (int)k;
		}
	if (sc->pend.n_sec >= DECL_SEC_MAX) {
		/* A table that is full is a cap, and a cap is reported: the imports say so when theirs is
		 * (oc_rebuild_import), and a module that ignores the -1 would otherwise build a child without
		 * the sections it declared and call it whole (engine_defect2 E6). */
		KOF_TRACE("[child] section: refused, %u section(s) is the table's cap\n", DECL_SEC_MAX);
		oc_scan_capped(sc, KOF_BROKEN_LIMIT);
		return -1;
	}
	/* THE TABLE STAYS ORDERED AND DISJOINT, as the comment above has always said: a correction was held to
	 * it and an append was not, so a descending or overlapping declaration was stored, and the engine laid
	 * the child out from a table it could not lay out from (engine_defect2 E6). Touching is fine. */
	if (sc->pend.n_sec &&
	    rva < sc->pend.sec[sc->pend.n_sec - 1u].rva + sc->pend.sec[sc->pend.n_sec - 1u].vsize)
		return -1;
	d = &sc->pend.sec[sc->pend.n_sec];
	sec_name_copy(d->name, name);
	d->rva = rva;
	d->vsize = vsize;
	d->perm = perm;
	d->flags = flags;
	return (int)sc->pend.n_sec++;
}

/* Forget the layout - see `sections_reset` in kofsig.h. The image is
 * untouched; a module that clears the table and declares nothing gets a child
 * with no header, which kof_rebuild_done refuses. */
int oc_rebuild_reset(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	sc->pend.n_sec = 0;
	return 1;
}

/* The layout the produced image carries - see `layout_of_produced`. */
uint64_t oc_rebuild_layout_of_image(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	uint64_t entry = 0, base = 0;
	uint32_t n;

	if (!sc->sink.fixed || !sc->sink.mem || !sc->sink.len)
		return 0;
	if (!sc->pend.sec) {
		sc->pend.sec = calloc(DECL_SEC_MAX, sizeof *sc->pend.sec);
		if (!sc->pend.sec) {
			oc_scan_capped(sc, KOF_BROKEN_LIMIT);
			return 0;
		}
	}
	n = kgenome_pe_layout_of(kof_buf_make(sc->sink.mem, sc->sink.len),
			     sc->pend.sec, DECL_SEC_MAX, &entry, &base,
			     sc->pend.dir);
	if (!n)
		return 0;
	/*
	 * AND THE CHILD ENDS WHERE ITS LAST SECTION DOES.
	 *
	 * The image was sized from what the container DECLARED, which is not
	 * where the header found inside it says the image ends. Those trailing
	 * bytes are past every section, so no claim covers them and the
	 * partition calls them an OVERLAY - measured on a UPX child, 3233 bytes
	 * of it on a file that carries nothing appended at all.
	 *
	 * Declaring them as padding does not help: padding is deliberately left
	 * out of the section table, so the last claim would still end before
	 * them. They are dropped, which is also what the path this replaces
	 * did - it built a file sized to the sections and never carried the
	 * remainder at all.
	 */
	{
		uint64_t end;

		sc->pend.n_sec = n;
		end = oc_sec_span(sc);

		/*
		 * ONLY PADDING IS DROPPED. The bytes past the last section were
		 * cut whatever they held, on the strength of one UPX child whose
		 * 3233 were zeros the container's declared size had left behind.
		 * A tail with a non-zero byte in it is not that: it is something
		 * the image carries after its sections, the partition will call it
		 * an overlay, and a rule scoped to OVERLAY is entitled to see it.
		 */
		if (end && end < sc->sink.len) {
			size_t z;

			for (z = (size_t)end; z < sc->sink.len; z++)
				if (sc->sink.mem[z])
					break;
			if (z == sc->sink.len) {
				KOF_TRACE("[child] layout: %llu padding byte(s) past the last section dropped\n",
					  (unsigned long long)(sc->sink.len - (size_t)end));
				sc->sink.len = (size_t)end;
			} else {
				KOF_TRACE("[child] layout: %llu byte(s) past the last section kept as an overlay\n",
					  (unsigned long long)(sc->sink.len - (size_t)end));
			}
		}
		sc->pend.n_sec = n;
		sc->pend.entry_rva = entry;
		sc->pend.entry_set = entry ? 1 : 0;
		/* Where the image ends, for a caller with something to put
		 * behind it - see layout_of_produced. */
		return end ? end : (uint64_t)sc->sink.len;
	}
}

/*
 * A directory a module REBUILT, which overrides whatever the parent had - see
 * `child_dir` in kofsig.h.
 */
int oc_rebuild_dir(const struct kof_obj_ctx *ctx, uint32_t idx,
		       uint64_t rva, uint64_t size)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (idx >= 16u)
		return 0;
	sc->pend.dir[idx].rva = rva;
	sc->pend.dir[idx].size = size;
	sc->pend.dir[idx].set = 1;
	return 1;
}

/* The child's entry point, which is often knowable only after its content
 * exists - mpress_pe.c reads it out of a fix-up stub it has just decompressed. */
int oc_rebuild_entry_point(const struct kof_obj_ctx *ctx, uint64_t rva)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	sc->pend.entry_rva = rva;
	sc->pend.entry_set = 1;
	return 1;
}

/*
 * THE CHILD IS AN IMAGE THE ENGINE LAYS OUT, from the sections just declared.
 *
 * The other half of `section` in kofsig.h. A module declares where things go,
 * asks for the image, writes content at addresses with kof_rebuild_poke in whatever
 * order suits it, and the engine writes the header at the close. No module
 * synthesises a container and no engine parses one back.
 *
 * ZERO FILLED, so a section a module never writes to reads as absent rather
 * than as whatever was in the allocator's memory - which matters most for the
 * sections that ARE absent, the hollow ones.
 */
/* Where the next write lands in a fixed sink - see `at` in kofsig.h. */
int oc_rebuild_at(const struct kof_obj_ctx *ctx, uint64_t off)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	/* Anywhere inside the extent, for the reason oc_rebuild_write gives: the cursor
	 * may be placed past what currently counts as the child, because a cut
	 * back to the image's end is not a cut to the space that was paid
	 * for. */
	if (!sc->sink.fixed || off > sc->sink.cap)
		return 0;
	sc->sink.at = off;
	return 1;
}

int oc_rebuild_image(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	uint64_t span;
	uint8_t *mem;

	if (!oc_can_produce(sc) || !sc->cur.src)
		return 0;
	oc_rebuild_mark(sc, KOF_XF_IMAGE, 0, NULL);
	if (sc->sink.len || sc->sink.spilled || !sc->pend.n_sec)
		return 0;
	span = oc_sec_span(sc);
	/*
	 * OVER THE OBJECT CAP IS THIS LAYOUT'S BOUND, NOT THE TREE'S (rule 4). It refuses this
	 * declaration and says so (a cut, no stop), and the module may declare a smaller one -
	 * emu_harvest.h does, with the image alone. It was the sticky stop below: measured on a
	 * Themida run (fis_0D43BB34), image 16.7 MB plus 4 MB the loader allocated, over the
	 * 16 MiB cap, and the decrypted program was dropped with nothing able to try again.
	 */
	if (span && span > sc->ledger.obj_cap) {
		KOF_TRACE("[child] image: refused, %llu byte(s) of declared sections is over the object cap %llu\n",
			  (unsigned long long)span, (unsigned long long)sc->ledger.obj_cap);
		oc_scan_limit(sc);
		return 0;
	}
	if (!span || span > sc->ledger.budget || span > oc_scan_room(sc)) {
		KOF_TRACE("[child] image: refused, %llu byte(s) of declared sections is over a ceiling (or none declared)\n",
			  (unsigned long long)span);
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		return 0;
	}
	mem = calloc(1, (size_t)span);
	if (!mem) {
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		return 0;
	}
	KOF_TRACE("[child] image: %llu byte(s) laid out from %u section(s)\n",
		  (unsigned long long)span, sc->pend.n_sec);
	if (sc->sink.mem)
		oc_scan_release(sc, sc->sink.cap);      /* an empty buffer it replaces is given back with its capacity (MEM-0) */
	free(sc->sink.mem);
	sc->sink.mem = mem;
	sc->sink.cap = (size_t)span;
	sc->sink.len = (size_t)span;
	sc->sink.fixed = 1;             /* fixed size, written at a cursor */
	sc->sink.at = 0;
	sc->pend.image = 1;
	/*
	 * The format whose vocabulary the declared sections will be turned into
	 * regions with, remembered HERE because this is the last point that has
	 * the context - oc_kid_push, where the table is built, does not. A module
	 * that says otherwise with kof_rebuild_as overrides it.
	 */
	sc->pend.img_fmt = ctx->format;

	sc->ledger.budget -= span;
	scan_charge(sc, span);
	return 1;
}

int oc_rebuild_derive(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	kof_buf b;
	uint8_t *mem;

	if (!oc_can_produce(sc) || !sc->cur.src)
		return 0;
	oc_rebuild_mark(sc, KOF_XF_DERIVED, 0, NULL);
	if (sc->sink.len || sc->sink.spilled)
		return 0;
	b = kof_src_buf(sc->cur.src);
	if (!b.p || !b.n)
		return 0;

	/* The same three ceilings oc_rebuild_write applies, asked once for the whole
	 * copy rather than once per megabyte - a derive is all or nothing, and
	 * half a copy of an object is not a prefix of anything. */
	if (b.n > sc->ledger.budget ||
	    b.n > sc->ledger.obj_cap ||
	    b.n > oc_scan_room(sc)) {
		KOF_TRACE("[child] derive: refused, %llu byte(s) is over a ceiling\n", (unsigned long long)b.n);
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		return 0;
	}

	/*
	 * ONE ALLOCATION AND ONE COPY, NOT A RUN THROUGH THE SINK.
	 *
	 * Through oc_rebuild_write this would cross SINK_SPILL at one megabyte, put the
	 * remaining four and a bit into a temporary file, and turn every later
	 * kof_rebuild_poke into a positioned write to a descriptor - on the sample
	 * this was written for, 259 of them. The size is known in full before
	 * the first byte moves, so none of that is necessary: take the memory
	 * once, copy once, and every edit afterwards is a memcpy.
	 *
	 * It also means a derived child never spills, which is deliberate. A
	 * module that derives is editing an object it has already been given
	 * whole, so the memory was there to begin with.
	 */
	/* A DERIVED CHILD IS A PRIVATE FLAT COPY, AND IT HAS TO BE (COPY-DERIVE, decided 2026-12-10: not a defect). The child is parsed and emulated as the
	 * object it is, and every reader of an object takes a flat kof_buf (kof_src_buf); a patch list over a borrowed base would be flattened at the first read,
	 * which is this copy made later. norm_patch could keep patches because its one reader is the string pipeline, which reads them. Cost: one object-sized
	 * buffer, charged to the ledger (scan_charge below), bounded by the object cap, while parent and child live; the one producer is strxor_tab_00. */
	mem = malloc((size_t)b.n);
	if (!mem) {
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		return 0;
	}
	memcpy(mem, b.p, (size_t)b.n);
	if (sc->sink.mem)
		oc_scan_release(sc, sc->sink.cap);      /* an empty buffer it replaces is given back with its capacity (MEM-0) */
	free(sc->sink.mem);
	sc->sink.mem = mem;
	sc->sink.cap = (size_t)b.n;
	sc->sink.len = (size_t)b.n;
	sc->sink.fixed = 1;
	sc->sink.at = 0;

	sc->ledger.budget -= b.n;
	scan_charge(sc, b.n);

	/* And the fact that makes it safe to offer this child to everyone
	 * else: the module that derived it does not see it again. */
	sc->pend.derived_by = sc->mod.cur;
	KOF_TRACE("[child] derive: %llu byte(s) copied from the parent as the child's start\n",
		  (unsigned long long)b.n);
	return 1;
}
