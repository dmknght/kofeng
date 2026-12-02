/*
 * objctx_child_same.c - WHICH CHILD A PUSH IS: its level, its identity among this object's children, and
 * the index that finds an earlier production of the same member, place or layer (owner, 2026-11-23: one
 * declared level a child, one child a layer, reuse is an overwrite). oc_kid_push (objctx_child_sink.c) is
 * the one caller; split from it by purpose (that file was over its 1500-line ceiling), no logic moved.
 */

#define _GNU_SOURCE

#include "../kofcore/kofplatform.h"
#include "../kofcore/kofdebug.h"
#include "objctx_int.h"
#include <stdlib.h>
#include <string.h>

static uint32_t kid_home(const struct kof_scanner *sc, uint64_t key, uint32_t level)
{
	uint64_t h = (key ^ ((uint64_t)level << 56)) * 0x9e3779b97f4a7c15ull;

	return (uint32_t)(h >> 32) & (sc->child.hcap - 1u);
}

/* Put child `i` in the index (its key is not 0). The table always has room: it is twice the list. */
void oc_kid_index_put(struct kof_scanner *sc, uint32_t i)
{
	uint32_t h = kid_home(sc, sc->child.key[i], kof_src_level_of(sc->child.list[i]));

	while (sc->child.hix[h])
		h = (h + 1u) & (sc->child.hcap - 1u);
	sc->child.hix[h] = i + 1u;
}

/* The index for a list of `nc` rows: rebuilt from the children held when it grows. */
int oc_kid_index_grow(struct kof_scanner *sc, uint32_t nc)
{
	uint32_t want = 16u, i;
	uint32_t *nh;

	while (want < 2u * nc)
		want *= 2u;
	if (want <= sc->child.hcap)
		return 1;
	nh = calloc(want, sizeof *nh);
	if (!nh)
		return 0;
	free(sc->child.hix);
	sc->child.hix = nh;
	sc->child.hcap = want;
	for (i = 0; i < sc->child.n; i++)
		if (sc->child.key[i])
			oc_kid_index_put(sc, i);
	return 1;
}

/*
 * Empty the index of the children held, in time of their number and not of the table: each keyed
 * child's cluster is cleared from its home to the first empty slot. Linear probing puts a child in the
 * run of occupied slots that starts at or before its home, so a child whose slot an earlier clear did
 * not reach still has an unbroken run from its home to it.
 */
void oc_kid_index_clear(struct kof_scanner *sc)
{
	uint32_t i, h;

	if (!sc->child.hix)
		return;
	for (i = 0; i < sc->child.n; i++) {
		if (!sc->child.key[i])
			continue;
		h = kid_home(sc, sc->child.key[i], kof_src_level_of(sc->child.list[i]));
		while (sc->child.hix[h]) {
			sc->child.hix[h] = 0;
			h = (h + 1u) & (sc->child.hcap - 1u);
		}
	}
}

/*
 * THE LEVEL OF THE CHILD BEING PUSHED - the one place it is decided (owner, 2026-11-23: no child
 * without a declared level). A module's is its declared step (kof_level_of_step; the build requires
 * the step), and a host level said during a module's turn contradicts it: refused. A host producer's
 * is what it said through oc_rebuild_host. KOF_LEVEL_NONE is "nothing declared one": the step
 * RECOVER, which makes no child, and a host producer that said nothing.
 */
uint32_t oc_kid_level(const struct kof_scanner *sc)
{
	if (sc->mod.cur) {
		uint32_t l = kof_level_of_step(sc->mod.cur->step);

		return sc->pend.level && sc->pend.level != l ? (uint32_t)KOF_LEVEL_NONE : l;
	}
	return sc->pend.level < KOF_LEVEL_COUNT ? sc->pend.level : (uint32_t)KOF_LEVEL_NONE;
}

/*
 * THE SAME-OBJECT RULE (owner, 2026-11-23): "each level takes ONE object produced from one parent" for
 * the two levels that are a form of the parent itself, and one object a member or place for the two
 * that are things the parent holds. Reuse is an OVERWRITE, never a second object; one table, read here
 * and nowhere else:
 *
 *   NORMALIZE, UNPACK     one child a parent (OC_KEY_ONE): a second view, or a second attempt at the
 *                         same layer (another module, the emulated run after a static unpack),
 *                         replaces the first
 *   CONTAINER, EMBEDDED   one child a declared entry (OC_KEY_ENTRY, the index) or, with no entry, a
 *                         place: the parent offset its first byte was read from, with the name it was
 *                         given (OC_KEY_FROM: two records sharing one blob are two members). A
 *                         zip of N members is N children; a member or a place produced again
 *                         replaces its first production
 *   no identity (0)       a child with neither an entry nor a place, and text the program computes
 *                         (KOF_XF_EVALUATED: two strings an eval runs from one call site are two
 *                         programs, told apart by their bytes in objctx_script.c) - always new
 *
 * PER PARENT ONLY (owner, 2026-11-23: a packer in a packer is two layers of unpack): an UNPACK child of
 * an UNPACK child is a real child one level deeper; only two producers of one level on the SAME parent
 * meet here. The parent's own bytes are never written: the rule replaces a child by a child.
 */
#define OC_KEY_ENTRY (1ull << 62)
#define OC_KEY_FROM  (2ull << 62)
#define OC_KEY_ONE   (3ull << 62)

uint64_t oc_kid_key(const struct kof_scanner *sc, uint32_t level)
{
	if (level == KOF_LEVEL_NORMALIZE || level == KOF_LEVEL_UNPACK)
		return OC_KEY_ONE;
	if (sc->pend.entry != KOF_ENTRY_NONE)
		return OC_KEY_ENTRY | sc->pend.entry;
	if (sc->pend.xf & KOF_XF_EVALUATED)
		return 0;
	if (sc->pend.from_set) {
		/* a member is its NAME at its place: two records of a container that share one blob are two
		 * members (ctr_liars zip/share), and a place produced again under the same name is the same one */
		uint64_t h = sc->pend.from;
		uint32_t i;

		for (i = 0; i < sc->pend.label_len; i++)
			h = (h ^ (uint8_t)sc->pend.label[i]) * 1099511628211ull;
		return OC_KEY_FROM | (h & ~(3ull << 62));
	}
	return 0;
}

/*
 * MAY A RANGE BE WRITTEN, when a production meets an earlier one of the same member, place or layer over
 * the same bytes - a pure function of the two contents' states, the one place it is decided (owner,
 * 2026-11-23: a weaker later step must not delete evidence). "Partial" is a content that does not hold
 * all of what it is of: cut by a bound or declared PARTIAL (kof_src_cut).
 *
 *     old \ new     COMPLETE    PARTIAL
 *     COMPLETE      write       keep
 *     PARTIAL       write       write
 *
 * Read for a patch's range (kof_rebuild_state .patch) and for a whole content that would stand in the
 * earlier one's place; a later content that is neither is a further region of the child (oc_kid_merge),
 * and so writes over nothing. 1: the later bytes are written; 0: the earlier ones stay.
 */
int oc_kid_replaces(int old_partial, int new_partial)
{
	return old_partial || !new_partial;
}

/*
 * A LATER PRODUCTION OF A LAYER THAT ALREADY HAS ITS CHILD GOES INTO THAT CHILD (owner, 2026-11-23: one
 * child a layer; "append" is a new child, which is what is not done - content added to the child is):
 *
 *   a patch (kof_rebuild_state .patch)    written at its offset over the child, every byte outside the
 *                                         range kept; not written over a whole range by a partial one
 *   the same bytes                        nothing to add
 *   the earlier partial, the later whole  OC_MERGE_REPLACE: the whole object rebuilt stands in its place
 *   anything else                         a further region of the child, behind what it holds
 *
 * The child keeps its slot (its name) and its producer (made_by: the base content's); its xf ORs the later
 * one's - fixed width, no list. BOUNDED BY THE OBJECT CAP: what does not fit is cut, the child marked LIMIT
 * and the cut said (rule 4); the memory is the scanner's room, asked first, and a refusal is said the same
 * way. The later source itself is the caller's to let go.
 */
int oc_kid_merge(struct kof_scanner *sc, uint32_t at, struct kof_objsrc *kid, uint32_t level, uint32_t xf)
{
	struct kof_objsrc *old = sc->child.list[at];
	kof_buf ob = kof_src_buf(old), nb = kof_src_buf(kid);
	int op = kof_src_cut(old) != 0, np = kof_src_cut(kid) != 0;
	uint32_t m0 = 0;
	uint32_t x0 = kof_src_xf_of(old, &m0);
	uint64_t off, end, n, cap = sc->ledger.obj_cap;
	uint8_t *b;
	int cut = 0;

	sc->st.child_reused++;
	kof_src_declare_level(old, level, x0 | xf, m0 ? m0 : sc->pend.xf_method);
	if (!sc->pend.patch) {
		if (op && !np)
			return OC_MERGE_REPLACE;
		if (nb.n == ob.n && (!nb.n || !memcmp(nb.p, ob.p, (size_t)nb.n))) {
			KOF_TRACE("[child] push: the same %llu byte(s) as child %u, nothing to add\n", (unsigned long long)nb.n,
				  (unsigned)at);
			return OC_MERGE_INTO;
		}
	} else if (!oc_kid_replaces(op, np)) {
		KOF_TRACE("[child] push: a partial patch over whole child %u: not written, the child kept\n", (unsigned)at);
		return OC_MERGE_INTO;
	}
	off = sc->pend.patch ? sc->pend.patch_at : ob.n;
	if (off > cap) {
		off = cap;
		cut = 1;
	}
	end = nb.n > cap - off ? cap : off + nb.n;
	cut |= end - off < nb.n;
	n = end > ob.n ? end : ob.n;
	if (!n || n > oc_scan_room(sc) || !(b = malloc((size_t)n))) {
		KOF_TRACE("[child] push: %llu byte(s) for child %u over the room: the later content is not added, said\n",
			  (unsigned long long)n, (unsigned)at);
		kof_src_mark_cut(old, KOF_BROKEN_LIMIT);
		oc_scan_limit(sc);
		return OC_MERGE_INTO;
	}
	/* KNOWN DEFECT COPY-MERGE (2026-12-02, R) [sev M]: merging a later push into an existing child allocates a new buffer of the merged size and copies the old bytes into it, so the old and the new
	 * object are alive together until kof_src_rebytes replaces the old. Root cause: the old bytes are heap-owned by the child (or a spill) and could be grown in place, but the code always builds a fresh one.
	 * Trigger: a module pushing a child whose name an earlier push made (OC_MERGE_INTO). Effect: peak of old + merged (about 2x the child) charged to the ledger, per merge.
	 * Reproducer: none committed (read; the mem_cap stress does not merge). Fix: realloc the old buffer when it is a heap block the child owns (kof_src_rebytes with the grown pointer), copy only the new range. */
	memcpy(b, ob.p, (size_t)ob.n);
	if (off > ob.n)
		memset(b + ob.n, 0, (size_t)(off - ob.n));
	memcpy(b + off, nb.p, (size_t)(end - off));
	scan_charge(sc, n);
	/* the new bytes are produced and charged; when the child dies they go back (a window's had no account) */
	(void)kof_src_rebytes(old, b, n);       /* the old bytes go back to THEIR account (a spill file's is the disk's) */
	kof_src_on_free(old, oc_scan_release_cb, sc);
	if (cut) {
		kof_src_mark_cut(old, KOF_BROKEN_LIMIT);
		oc_scan_limit(sc);
	}
	KOF_TRACE("[child] push: %llu byte(s) %s child %u at %llu (now %llu)%s\n", (unsigned long long)(end - off),
		  sc->pend.patch ? "patched into" : "added to", (unsigned)at, (unsigned long long)off, (unsigned long long)n,
		  cut ? ", cut at the object cap" : "");
	return OC_MERGE_INTO;
}

/* The child this one replaces, or sc->child.n when it is new: one probe of the index (kid_index_put). */
uint32_t oc_kid_same(const struct kof_scanner *sc, uint32_t level, uint64_t key)
{
	uint32_t h, i;

	/* A PATCH THAT NAMES NO MEMBER OR PLACE OF ITS OWN is a range of the last child of its level - the one its
	 * producer just made (kof_rebuild_state .patch) */
	if (sc->pend.patch && !key) {
		for (i = sc->child.n; i > 0; i--)
			if (kof_src_level_of(sc->child.list[i - 1u]) == level)
				return i - 1u;
		return sc->child.n;
	}
	if (!key || !sc->child.hix)
		return sc->child.n;
	for (h = kid_home(sc, key, level); sc->child.hix[h]; h = (h + 1u) & (sc->child.hcap - 1u)) {
		i = sc->child.hix[h] - 1u;
		if (sc->child.key[i] == key && kof_src_level_of(sc->child.list[i]) == level)
			return i;
	}
	return sc->child.n;
}
