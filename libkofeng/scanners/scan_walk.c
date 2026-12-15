/*
 * scan_walk.c - from a path to objects: the directory walk and the tree of one file.
 *
 * read_dir enumerates, scan_one decides what a name is, scan_tree opens a file as a
 * source and drives the object pipeline (sx_scan_object) over it and over every
 * child that comes back, on an explicit stack of layers and not on the C stack.
 * What it hands to the pipeline is a buffer and a few arguments; what the pipeline
 * hands back is a result and a list of kids. The per-object context that crosses
 * (language, declared regions, wants) is set on the scanner here, before each call -
 * which is the seam the pipeline rewrite replaces with an explicit input.
 */

/*
 * IMPROVE embed-walk-1 (owner, 2026-11-01; NOTE ONLY, nothing built; measured on /home/dmknght/Desktop/MalwareLab, 14208 files, header scan only): the walk of an object must also look,
 * in the object's own DATA - the variables, byte arrays compiled into the image - for an ELF HEADER, because a payload can be carried as data INSIDE the loaded segment (it is not past the
 * ELF's logical end, so it is not appended). Measured: 102 files hold a validated ELF header inside their logical end, 89 of them under new_Mirai (e.g. i.3_detected, 307960 bytes: ELF
 * headers of x86-64, ARM, SPARC, MIPS and i386 of 1400-2400 bytes each, at 0x382cc 0x38a80 0x3916c 0x39780 0x3a0cc, all inside an R-X PT_LOAD); the carve module finds none of them (3 files run).
 * Not verified: that the program writes those arrays out. A header is validated, not 4 magic bytes: 7f 45 4c 46 alone is in 48 of 513 ELF as a libc constant; validated = class, data, version,
 * type 2 or 3, a known machine, e_ehsize 52/64, e_phentsize 32/56, e_phnum > 0; the embedded extent comes from its own header (the union rule of IMPROVE appended-carve-1). */

/*
 * IMPROVE embed-var-1 (owner, 2026-11-03; the measurement behind KOF_STAGE_EMBED (objtree_embed.c, built 2026-11-03); experiment exp_embvar, MalwareLab 4738 ELF hosts): which signal tells an ELF held in a VARIABLE from a constant
 * that merely starts with the 4 magic bytes. Measured: the validated header alone separates them (1198 candidates in 102 files; 0 false hits on 2828 magic-only occurrences and 3999
 * random offsets; 0 of 2485 benign hosts except one real cubin). Entropy has no floor above string-only data (strings 0.51..6.10 bits, candidates 0.09..7.93, 1192 of 1198 inside the
 * string range). The declared extent fits before the segment end for 1198 of 1198, so it only confirms. A reference from code is seen for 3 of 41 x86 candidates (the sweep reads
 * x86 only, its map is partial on static hosts) and no product says WHICH call the address reaches. Order when built: magic (0.2 ms/MB), header (23 ns), extent fit, then entropy
 * and xref as evidence only. Corpus bias: the 1198 candidates are 42 distinct ELFs in 13 distinct host files. */

/*
 * IMPROVE embed-sniff-1 (owner, 2026-11-03; the measurement behind KOF_STAGE_EMBED (objtree_embed.c, built 2026-11-03; no magic field was added: the pointer/symbol sources only); experiment exp_embsniff, MalwareLab 5855 ELF/PE hosts, 4384 MB, the engine's own kof_parser_list rows run at EVERY offset
 * as a child-like window, hits verified by readelf / unzip / zlib / file): the sniff chain CAN be reused on a variable or a data region, but only behind a per-format second check and a
 * candidate source, because most rows are not sniffs of a boundary. In data (1079 MB): ELF 1617 accepted, 1170 real (no libc constant passes the validated header; 9 of the 1479 that pass fail readelf's dynamic-segment check only; the other 447 are the 4 magic bytes in libc
 * constants, the engine's ELF parse accepts them), PE 30/30 real, 7z/rar/xz/cab/rtf 13/13 real (few), gzip 30 accepted 9 real (reserved flags and the first deflate block remove the rest),
 * zip 736 accepted on "PK\3\4" 8 real (members of a real zip and constants; the tail probe accepts every offset before an appended EOCD, 22498 hits, never use it in a variable), tar
 * 1557 / pdf 1345 / arj 143 accepted 0 real, script 138398 accepted (128 per MB) 21 real, and those 21 are exactly the rows whose shebang NAMES an interpreter (sheb_kind != KOF_SCRIPT_ANY:
 * 21 real of 27 named, 6 of 15226 unnamed "#!" + binary accepted). Cost: a declining chain is ~25 ns per offset plus the zip tail probe (8-280 ns) plus the script row (about 2 ns per
 * window byte per offset: 530 ns at 256 B, 4-5 us at 4 KiB, 80-90 us at 64 KiB); every-offset over the host cost 0.82 us per byte (script window 256). Sources, recall of the 1251 real in
 * data: magic anchors 100% (679 candidates per MB of data; the chain exposes NO magic, kof_parser has no field for it, and bases/decomp/overlay.c keeps a second short magic list because of that),
 * pointer words in data 93% of hits but 45% of distinct contents, ELF only (4338 per MB, 2 ms per MB), OBJECT symbols 0.3% (stripped hosts; 17% in the 485 hosts that have them), xref 0.4%
 * (x86 only: 2558 of 5855 hosts cannot be asked, 1771 are ARM and carry 1131 of the 1251). Not seen by any sniff: encoded variables (xor tables, PLAN str-decode-1), raw zlib, PE resource leaves
 * (no kgenome API walks the tree), tar and arj with no strong magic. Overlap: 51 of 2159 real candidates start inside the declared extent of another (44 are zip members); of 576 real past
 * the host's logical end only 220 start AT it, which is all appended_00.c / overlay.c reach. Rule when built: a candidate inside an accepted child's extent is not offered; magic first,
 * the format's own check second, the sniff row third, the parse last. Corpus bias: 40 distinct ELFs in 99 hosts. */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "objtree.h"
#include <dirent.h>
#include <errno.h>
#include "../kofcore/kofplatform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static void sx_note_unreadable(struct walk *w);


static void scan_one(struct walk *w, const char *path);

int sx_push_dir(struct walk *w, const char *path, size_t len, uint32_t depth)
{
	if (w->n == w->cap) {
		size_t nc = w->cap ? w->cap * 2 : 64;
		struct pending *nv = realloc(w->stack, nc * sizeof *nv);
		if (!nv) {
			w->out_of_memory = 1;
			return 0;
		}
		w->stack = nv;
		w->cap = nc;
	}
	w->stack[w->n].path = kof_strdup_n(path, len);
	if (!w->stack[w->n].path) {
		w->out_of_memory = 1;
		return 0;
	}
	w->stack[w->n].depth = depth;
	w->n++;
	return 1;
}

/* Grow the reusable buffer to hold at least `need` bytes including the terminator. */
static int path_reserve(struct walk *w, size_t need)
{
	if (need <= w->path_cap)
		return 1;
	{
		size_t nc = w->path_cap ? w->path_cap : 256;
		char *nv;
		/* The ceiling is what keeps this a loop and not a wrap: nc past
		 * half of size_t doubles to zero, which is not less than `need`
		 * and so ends the loop with a zero-byte allocation. */
		while (nc < need) {
			if (nc > (size_t)-1 / 2u) {
				w->out_of_memory = 1;
				return 0;
			}
			nc *= 2;
		}
		nv = realloc(w->path_buf, nc);
		if (!nv) {
			w->out_of_memory = 1;
			return 0;
		}
		w->path_buf = nv;
		w->path_cap = nc;
	}
	return 1;
}

/*
 * HOW DEEP AN OBJECT MAY BE UNPACKED, AND WHY IT IS NOT A NUMBER.
 *
 * A fixed depth is wrong in both directions at once. Twenty layers of a
 * meterpreter payload is twenty passes over about a kilobyte - measured, a
 * twenty deep chain of this engine's own XOR unwrapper is 21 objects and
 * finishes instantly - while twenty layers of a five megabyte archive is a
 * hundred megabytes of decompression, which is the shape a bomb takes. Pick a
 * number that allows the first and it permits the second; pick one that refuses
 * the second and it truncates the first.
 *
 * So the allowance is derived from what a layer COSTS, which is the size of the
 * object about to be opened:
 *
 *     allowed = CHAIN_BYTES / size, clamped to [CHAIN_MIN, CHAIN_MAX]
 *
 *        200 B  ->  64   a stager encoded over and over
 *      64 KB    ->  64   still nothing
 *       1 MB    ->  64
 *       5 MB    ->  12   an archive: roughly the ten to twenty a reader expects
 *      16 MB    ->   4
 *      64 MB+   ->   4   the floor, so something is always looked at
 *
 * The floor matters as much as the ceiling: an object too large to descend far
 * into still gets four levels, because refusing outright would hide a payload
 * behind one big container. And this bounds LAYERS, not bytes - the produced
 * byte budget already bounds those, tree wide, and a second byte limit here
 * would be the same rule written twice.
 */
#define CHAIN_BYTES  (64u << 20)

#define CHAIN_MIN    4u

#define CHAIN_MAX    64u

static uint32_t depth_allowance(uint64_t size)
{
	uint64_t n;

	if (!size)
		return CHAIN_MAX;
	n = (uint64_t)CHAIN_BYTES / size;
	if (n > CHAIN_MAX)
		return CHAIN_MAX;
	if (n < CHAIN_MIN)
		return CHAIN_MIN;
	return (uint32_t)n;
}

/*
 * THE NAME OF A LAYER IS ALLOCATED TO ITS REAL LENGTH AND CHARGED.
 *
 * It is the parent's whole name, then "//", the index, ":" and the label, and it was
 * composed into a char[512] first: a parent path of a few hundred bytes (a deep
 * directory, or an archive inside an archive) pushed the index and the label off the
 * end, and two different members came out with ONE name - the thing the index is
 * there to prevent. Now it is as long as it is. The bytes are taken from the names
 * quota (KOF_SCAN_NAMES, reserved in the scanner's fixed cost, so charged to the
 * engine's budget) and given back when the name is freed: a name too long to afford
 * is a child that is not walked and is SAID (tree_mark_refused, limit_hits), not a
 * silent cut. The charge is recomputed from the string at free time, which is safe
 * because a layer's name is never edited.
 */
static char *layer_name_alloc(struct walk *w, size_t chars, int *refused)
{
	char *nm;

	if (!oc_names_take(w->sc, (uint64_t)chars + 1u)) {
		if (refused)
			*refused = 1;
		return NULL;
	}
	nm = malloc(chars + 1u);
	if (!nm)
		oc_names_give(w->sc, (uint64_t)chars + 1u);
	return nm;
}

static void layer_name_free(struct walk *w, char *nm)
{
	if (!nm)
		return;
	oc_names_give(w->sc, strlen(nm) + 1u);
	free(nm);
}

struct layer {
	struct kof_objsrc *src;
	char              *name;
	uint32_t           depth;    /* in the object tree, for max_depth */
	/*
	 * PACKER layers only.
	 *
	 * Separate from `depth` because the two answer different questions and
	 * conflating them was the bug: max_depth bounds how far the walk goes and
	 * must count every child, while the heuristic weighs how many times this
	 * program was wrapped to be hidden and must count none of the containers.
	 */
	uint32_t           pdepth;
	/* And what that producer DECLARED has to be done to it, with the
	 * lowest --heur level the ask is honoured at. See child_want in
	 * kofsig.h for why a declaration beats anything inferred later. */
	uint32_t           want, want_level;
	/* And where its producer said the program will be - see pend_xw. */
	struct kof_scan_xw xw;
	/*
	 * The family its producer decodes, inherited as a prediction, or NULL.
	 *
	 * A pointer into a pack mapping, valid for the life of the engine, so it
	 * is copied here as-is. It is what carries the Meterp guess down through
	 * the formatless intermediate layers a decoder peels, on which no
	 * heuristic fires - see sx_scan_object.
	 */
	const char        *inherit_predict;
	/*
	 * The module that DERIVED this object, or NULL.
	 *
	 * A derived object is the parent with ranges changed, so the module
	 * that changed them must not be offered it again - see `derive` in
	 * kofsig.h. A NEW object carries NULL and is offered to everyone,
	 * which is what keeps a zip inside a zip working.
	 */
	const struct kof_module *derived_by;
};

/* The layers still to be walked: the stack that makes the walk depth-first without
 * recursion. */
struct layer_stack {
	struct layer *v;
	uint32_t      n, cap;
};

/*
 * THE SCAN OF ONE OBJECT OF THE TREE: tell the scanner what the walk knows about it
 * (what the producer declared, the regions, the language) and run the pipeline on it. Fills *res; nothing is reported here.
 */
static void tree_scan_object(struct walk *w, const struct layer *cur,
			     struct kof_result *res)
{
	struct kof_objsrc *src = cur->src;

	/*
	 * Cleared WHOLE, not field by field.
	 *
	 * It was three assignments, and that is a shape that goes stale
	 * the moment the struct grows: the heuristic fields were added
	 * and every object carried whatever the stack happened to hold,
	 * so a zip reported itself packed. A memset cannot forget a
	 * field, which is the only property worth having here.
	 */
	memset(res, 0, sizeof *res);

	/*
	 * What the producer said this object is the content of, put
	 * where a host can read it. Set before the scan rather than
	 * after, so a callback fired from inside it sees the same
	 * answer as one fired after.
	 */
	res->entry_of = kof_src_entry_of(src);
	res->entry_kind = kof_src_kind_of(src);
	/* And how it came from its parent, what was done to its bytes and who made them - the engine's stamp
	 * (oc_kid_push), read off the source and nowhere else. */
	res->level = (uint8_t)kof_src_level_of(src);
	res->xf = kof_src_xf_of(src, &res->xf_method);
	res->made_by = kof_src_made_by(src);
	/* And whether it stands for its parent in a tree a person reads - see
	 * kof_result.stands_for_parent. */
	res->stands_for_parent = (uint8_t)kof_src_stands_for_parent_of(src);
	w->sc->cur.src = src;
	w->sc->cur.name = cur->name;
	/*
	 * And the regions, if the producer named any - the one object
	 * that does is a normalised view. Pointed at from the scanner here
	 * because a resolver is reached through ctx, and ctx is built
	 * inside sx_scan_object with nowhere to carry a table of its own.
	 * The table is the source's and lives as long as `src`, which
	 * cur.src holds for the whole of the object's scan.
	 *
	 * Cleared for every other object, unconditionally, because a
	 * table left standing would describe the PREVIOUS object and
	 * the ranges it names are ranges into different bytes.
	 */
	{
		const struct kof_src_region *r = NULL;
		uint32_t nr = kof_src_regions_of(src, &r);

		w->sc->cur.rgn = nr ? r : NULL;
		w->sc->cur.n_rgn = nr;
		w->sc->cur.rgn_fmt = kof_src_region_fmt_of(src);
	}
	w->sc->cur.lang = (uint8_t)kof_src_lang_of(src,
					&w->sc->cur.subtype,
					&w->sc->cur.subfam);
	kof_scan_kids_reset(w->sc);
	w->sc->cur.want = cur->want;
	w->sc->cur.want_level = cur->want_level;
	w->sc->cur.xw = cur->xw;
	w->sc->cur.derived_by = cur->derived_by;
	sx_scan_object(w->sc, kof_src_buf(src), w->opt, res, cur->pdepth,
		    cur->inherit_predict, kof_src_fmt_of(src));
	w->sc->cur.name = NULL;
	/*
	 * A FILE THAT WAS NOT READ IN FULL: it ended before the size the system reported
	 * (truncated while it was read) or a read failed - DAMAGED - or it was larger than
	 * the scanner's room for a file and only a head of it was held - LIMIT (objsrc.c,
	 * kof_src_file). Nothing this object, or anything unpacked from these bytes, said
	 * about the part that is missing is the file's. Asked of the ROOT, not of this source:
	 * an object decoded from the bytes is a heap buffer that no longer remembers where it
	 * came from. First reason wins, as every other reason is recorded, and found++ in
	 * tree_report keeps the file out of the clean cache.
	 */
	if (w->root && !res->broken)
		res->broken = kof_src_cut(w->root);
	/*
	 * AND THIS OBJECT'S OWN: a member that met its own bound while it was decoded
	 * (oc_entry_cut - the object cap, the declared-ratio clamp) is the bytes up to the
	 * cut and says Limit itself, so the parent's walk could go on to the entries after it.
	 */
	if (!res->broken)
		res->broken = kof_src_cut(src);
	/*
	 * A MEMBER WHOSE NAME IS PAST ITS FORMAT'S STANDARD (oc_name_limit). The member
	 * was opened - its bytes are evidence - but without the name, and the object
	 * says so: damaged, and counted in kof_stats.names_invalid, because a name that
	 * cannot be real is a structure that does not hold together.
	 */
	if (kof_src_name_bad(src)) {
		w->sc->st.names_invalid++;
		if (!res->broken)
			res->broken = KOF_BROKEN_DAMAGED;
	}
	w->sc->cur.src = NULL;
	w->sc->cur.derived_by = NULL;
}

/* "<parent>//<index>:<label>", or "<parent>//<index>" for a child with no label. */
static size_t kid_name_chars(const char *parent, uint32_t index, const char *label)
{
	char digits[16];
	size_t ll = strlen(label);

	return strlen(parent ? parent : "?") + 2u +
	       (size_t)snprintf(digits, sizeof digits, "%u", index) +
	       (ll ? 1u + ll : 0u);
}

static char *kid_name(struct walk *w, const char *parent, uint32_t index,
		      const char *label, int *refused)
{
	char digits[16];
	size_t pl, ll, dl;
	char *nm;

	if (!parent)
		parent = "?";
	pl = strlen(parent);
	ll = strlen(label);
	dl = (size_t)snprintf(digits, sizeof digits, "%u", index);
	nm = layer_name_alloc(w, pl + 2u + dl + (ll ? 1u + ll : 0u), refused);
	if (!nm)
		return NULL;
	memcpy(nm, parent, pl);
	memcpy(nm + pl, "//", 2u);
	memcpy(nm + pl + 2u, digits, dl);
	if (ll) {
		nm[pl + 2u + dl] = ':';
		memcpy(nm + pl + 3u + dl, label, ll);
	}
	nm[pl + 2u + dl + (ll ? 1u + ll : 0u)] = 0;
	return nm;
}


/*
 * WHETHER THE CHILDREN OF `cur` GO ONTO THE STACK: the walk was not interrupted, the host
 * has not said "do not descend" (kof_objtree_may_open) and the depth bound lets them in.
 * One answer for tree_mark_refused, which has to know before the verdict is out, and
 * tree_take_kids, which does it - two spellings of this condition would be two policies.
 */
static int tree_descends(const struct walk *w, const struct layer *cur)
{
	return !w->aborted && !w->out_of_memory && kof_objtree_may_open(w->opt) &&
	       (!w->opt->max_object_depth || cur->depth + 1 <= w->opt->max_object_depth);
}

/*
 * ROOM FOR `need` LAYERS on the stack, taken BEFORE the callback of the object that produced
 * them. Doubling first, the exact size when that is refused; 0 and the stack is as it was.
 *
 * The growth used to happen as each child was pushed, after the object's result had gone to
 * the host: a refusal there dropped the children that did not fit with `w->incomplete` as the
 * only trace, and the object that held them had already been reported clean (a sweep that
 * refused each allocation of 4 KiB and up lost members silently in 8 of the 32 it refused,
 * whatever the format - tests/unit/view_tables_arch.c). Asked here, the refusal is the
 * object's Limit, said with the verdict.
 */
static int stack_reserve(struct layer_stack *sk, uint64_t need)
{
	uint64_t nc = sk->cap ? sk->cap : 16u;
	struct layer *nv;

	if (need <= sk->cap)
		return 1;
	if (need > 0x7fffffffu)
		return 0;
	while (nc < need)
		nc *= 2u;
	nv = realloc(sk->v, (size_t)nc * sizeof *nv);
	if (!nv && nc > need) {
		nc = need;
		nv = realloc(sk->v, (size_t)nc * sizeof *nv);
	}
	if (!nv)
		return 0;
	sk->v = nv;
	sk->cap = (uint32_t)nc;
	return 1;
}

/*
 * A LAYER THE DEPTH ALLOWANCE WILL REFUSE, said before the verdict is: marks *res
 * as not fully examined when a child of the object just scanned is too costly to
 * descend into.
 */
static void tree_mark_refused(struct walk *w, struct layer_stack *sk, const struct layer *cur,
			      struct kof_result *res)
{
	uint32_t i;
	int cut = 0;

	/*
	 * A LAYER LEFT UNOPENED IS SAID SO, BEFORE THE VERDICT IS.
	 *
	 * The cost limit below refuses children, and refusing one in
	 * silence would report an object as examined when a layer of it
	 * was never looked at - the failure this engine's budgets are
	 * careful never to produce. Decided here rather than at the push
	 * because the callback has not fired yet: after it, the verdict
	 * for this object is already out.
	 *
	 * It reads as "not fully examined", the same channel a
	 * decompressor uses when its budget runs out, because it is the
	 * same statement: something was produced and nobody looked at it.
	 * Measured over 12.9GB and 60 248 objects it never once fires -
	 * so this is a guard for the file that has not turned up yet
	 * rather than a thing the scan does today.
	 */
	for (i = 0; i < w->sc->child.n && !cut; i++)
		if (cur->depth + 1u >
		    depth_allowance(kof_src_buf(w->sc->child.list[i]).n)) {
			KOF_TRACE("[cut] %s:%d child %u of %llu bytes is past the depth allowance (depth %u)\n", __FILE__, __LINE__, (unsigned)i, (unsigned long long)kof_src_buf(w->sc->child.list[i]).n, (unsigned)cur->depth + 1u);
			cut = 1;
		}
	/*
	 * AND A CHILD WHOSE NAME DOES NOT FIT THE NAMES QUOTA, for the same reason:
	 * tree_take_kids refuses it (a name is never cut to fit), and refusing in
	 * silence would report this object as examined when a layer of it was not
	 * looked at. Counted the way take_kids will charge, child by child, so the two
	 * agree on which children are refused; the layers already waiting hold their
	 * names in the account.
	 */
	if (!cut && tree_descends(w, cur)) {
		uint64_t room = w->sc->ledger.names < w->sc->ledger.names_max
			      ? w->sc->ledger.names_max - w->sc->ledger.names : 0u;

		for (i = 0; i < w->sc->child.n; i++) {
			uint64_t need;

			if (cur->depth + 1u >
			    depth_allowance(kof_src_buf(w->sc->child.list[i]).n))
				continue;
			need = (uint64_t)kid_name_chars(cur->name, i,
				kof_src_label_of(w->sc->child.list[i])) + 1u;
			if (need > room) {
				KOF_TRACE("[cut] %s:%d child %u: its name needs %llu bytes of the names quota, %llu left: not walked\n", __FILE__, __LINE__, (unsigned)i, (unsigned long long)need, (unsigned long long)room);
				cut = 1;
				break;
			}
			room -= need;
		}
	}
	/*
	 * AND THE STACK THEY WILL STAND ON: every child that is not skipped above takes a layer,
	 * so the room for all of them is taken now (stack_reserve). A refusal is the object's
	 * Limit, counted once; the children that fit are still walked.
	 */
	if (w->sc->child.n && tree_descends(w, cur) &&
	    !stack_reserve(sk, (uint64_t)sk->n + w->sc->child.n)) {
		KOF_TRACE("[cut] %s:%d the layer stack cannot hold %llu children over %llu: refused\n", __FILE__, __LINE__, (unsigned long long)w->sc->child.n, (unsigned long long)sk->n);
		cut = 1;
	}
	/*
	 * COUNTED WHATEVER THE OBJECT ALREADY SAYS (RSN-1, fixed 2026-12-01): a refusal is a limit that fired, and it is counted
	 * once for the object; the object's reason is the first one (an earlier DAMAGED stands). The checks ran only on an object
	 * with no reason yet, so a refusal under a damaged parent was a silent cut.
	 */
	if (cut) {
		w->sc->st.limit_hits++;
		if (!res->broken)
			res->broken = KOF_BROKEN_LIMIT;
	}
}

/*
 * THE REPORT OF ONE OBJECT: count it, attach what the engine knows about how it
 * came to exist, and hand it to the host - the verdict events first, then the
 * callback. A wrapper the module marked superseded is not reported below the root.
 */
static void tree_report(struct walk *w, const struct layer *cur,
			struct kof_result *res)
{
	w->objects++;
	/*
	 * WHETHER THIS FILE PRODUCED ANYTHING, counted where the answer
	 * is - see sx_scan_file, which will not remember a file that did.
	 *
	 * `broken` counts too. An object the scan could not finish is
	 * not a clean one: remembering it would turn a truncated read,
	 * a budget that ran out or a parse that gave up into a
	 * permanent verdict of "nothing here".
	 */
	if (res->has_verdict || res->broken)
		w->found++;
	{
		kof_buf ob = kof_src_buf(cur->src);

		/* What the producer declared this object is to be read
		 * with, or the block the engine completed for it, passed on
		 * in place rather than rebuilt by the host - see
		 * kof_result.syms and kof_scan_result_syms. */
		res->syms = kof_scan_result_syms(w->sc, cur->src, &res->n_syms);
		res->fixed = kof_src_fixed_of(cur->src, &res->n_fixed);
		/* The packer of THIS object as two values - the name the
		 * module that opened it declared, and the version it read
		 * from the file - see kof_result.opened_by. */
		res->opened_by = kof_db_content(w->sc->eng, w->sc->obj.open.opened_by);
		res->packer_build = w->sc->obj.open.packer_build[0]
				 ? w->sc->obj.open.packer_build : 0;
		/*
		 * A WRAPPER IS NOT REPORTED AS A THING RECOVERED.
		 *
		 * `superseded` is the module saying the child it just
		 * produced is what this object WAS - see `supersede`
		 * in kofsig.h. The object has been scanned by then and
		 * every rule has run on it; what is skipped is the
		 * line that says it came out, because a decryptor and
		 * the ciphertext behind it are not two findings.
		 *
		 * NOT AT THE TOP LEVEL. The file the caller handed
		 * over is reported whatever any module says about it,
		 * and that is checked here rather than trusted to
		 * every module.
		 */
		if (!cur->name)
			w->undelivered++;
		/*
		 * THE VERDICT FIRST, already composed - see kof_on_event_detected. The
		 * engine says which object has one and hands it over decoded, so a host
		 * never walks the evidence deciding for itself.
		 */
		if (res->has_verdict && cur->name &&
		    !(w->sc->obj.open.superseded && cur->depth))
			w->file_reported = 1;
		if (w->opt->on_event_detected && res->has_verdict && cur->name &&
		    !(w->sc->obj.open.superseded && cur->depth)) {
			w->file_events++;
			w->opt->on_event_detected(cur->name, res->verdict.name,
						  &res->verdict, w->opt->event_user);
		}
		if (w->cb && cur->name && !(w->sc->obj.open.superseded && cur->depth) &&
		    w->cb(cur->name, ob.p, ob.n, res, w->user) != 0)
			w->aborted = 1;
	}
}

/*
 * THE OBJECT'S CHILDREN, onto the stack of layers still to be walked - or, when the
 * walk was interrupted, the mark that the file has parts nobody examined.
 */
static void tree_take_kids(struct walk *w, struct layer_stack *sk,
			   const struct layer *cur)
{
	uint32_t i;

	/*
	 * Take the children before anything else can reset them.
	 *
	 * On max_object_depth and not on max_depth: the second is how
	 * deep into DIRECTORIES the walk goes, and reading it here was
	 * what made one number mean two policies. See the note on both
	 * in kofeng.h.
	 *
	 * The built-in allowance below still applies whatever these
	 * say, so a caller that sets neither is bounded exactly as
	 * before - the difference is only that it can now bound one
	 * axis without the other.
	 */
	if (tree_descends(w, cur)) {
		/*
		 * PUSHED BACKWARDS SO THEY COME OUT FORWARDS.
		 *
		 * The stack is what makes this depth-first without
		 * recursion, and a stack reverses whatever order things
		 * go onto it. Pushed 0..n-1, the children came back
		 * n-1..0 - so an archive listed its last entry first,
		 * and a dropper carrying one payload per architecture
		 * showed them bottom to top in the viewer's tree. The
		 * numbering was right all along; only the order they
		 * were walked in was backwards.
		 */
		for (i = w->sc->child.n; i-- > 0; ) {
			if (sk->n == sk->cap) {
				uint32_t nc = sk->cap ? sk->cap * 2 : 16;
				struct layer *nv = realloc(sk->v,
							   nc * sizeof *nv);
				if (!nv) {
					w->out_of_memory = 1;
					w->incomplete = 1;
					break;
				}
				sk->v = nv;
				sk->cap = nc;
			}
			/*
			 * The index AND the name, not the name alone.
			 *
			 * An index on its own says nothing about which of
			 * fifty entries was found, which is what this used
			 * to print. A name on its own is not unique: an
			 * archive may hold two entries with the same name,
			 * and sanitising two different names can collapse
			 * them into one string. Together they are always
			 * exactly one entry.
			 */
			/*
			 * The cost limit, asked about the CHILD rather
			 * than about this object: what a layer costs is
			 * the size of the thing that layer produced, and
			 * a bomb's children are larger than it is. Asking
			 * the parent would let a small archive hand back
			 * a huge one at full depth, which is the case the
			 * limit exists for.
			 */
			if (cur->depth + 1u >
			    depth_allowance(kof_src_buf(w->sc->child.list[i]).n))
				continue;   /* said above, before the verdict */
			{
				int refused = 0;

				sk->v[sk->n].name = kid_name(w, cur->name, i,
					kof_src_label_of(w->sc->child.list[i]), &refused);
				if (!sk->v[sk->n].name && refused) {
					/* The names quota is full: this child is not walked, and the
					 * file is not clean (tree_mark_refused said so before the
					 * verdict, and the counter moves). */
					w->incomplete = 1;
					KOF_TRACE("[cut] %s:%d child %u not walked: the names quota is full (limit_hits)\n", __FILE__, __LINE__, (unsigned)i);
					w->sc->st.limit_hits++;
					continue;
				}
				if (!sk->v[sk->n].name)
					w->out_of_memory = 1;
			}
			sk->v[sk->n].src = kof_src_ref(w->sc->child.list[i]);
			sk->v[sk->n].depth = cur->depth + 1;
			/* a packer layer is a child of level UNPACK: read off the source, the one carrier */
			sk->v[sk->n].pdepth = cur->pdepth +
				(kof_src_level_of(w->sc->child.list[i]) == KOF_LEVEL_UNPACK ? 1u : 0u);
			sk->v[sk->n].want = w->sc->child.want
					? w->sc->child.want[i] : 0u;
			sk->v[sk->n].want_level = w->sc->child.want_level
					? w->sc->child.want_level[i] : 0u;
			if (w->sc->child.xw)
				sk->v[sk->n].xw = w->sc->child.xw[i];
			else
				memset(&sk->v[sk->n].xw, 0, sizeof sk->v[sk->n].xw);
			sk->v[sk->n].inherit_predict =
				w->sc->child.family ? w->sc->child.family[i]
						  : NULL;
			sk->v[sk->n].derived_by = w->sc->child.derived_by
				? w->sc->child.derived_by[i] : NULL;
			sk->n++;
		}
	} else if ((w->aborted || w->out_of_memory) && w->sc->child.n > 0) {
		/*
		 * THE CHILDREN THIS OBJECT PRODUCED ARE NOT WALKED, because the
		 * walk was asked to stop (or ran out of memory) - so the file
		 * has parts nobody examined. That is not the policy of a caller
		 * who asked not to descend (heur_off, max_object_depth: "off
		 * means do not descend, never do not look"); it is an
		 * interruption, and a file that was interrupted is not clean -
		 * see sx_scan_file.
		 */
		w->incomplete = 1;
	}
}

/*
 * ONE TREE: the root, and every object under it, depth first.
 *
 * The steps of one object are the functions above - tree_scan_object, then
 * tree_mark_refused, tree_report, tree_take_kids - and this is the loop that
 * hands them the layer in hand and then takes the next one off the stack.
 */
static void scan_tree_body(struct walk *w, struct kof_objsrc *root, const char *path);

/* A scan is running on this scanner for as long as this call is: kof_scan_trim reads it. */
static void scan_tree(struct walk *w, struct kof_objsrc *root, const char *path)
{
	w->sc->busy++;
	scan_tree_body(w, root, path);
	if (--w->sc->busy == 0)
		kof_scan_root_release(w->sc);
}

static void scan_tree_body(struct walk *w, struct kof_objsrc *root, const char *path)
{
	struct layer_stack sk = { NULL, 0, 0 };
	/* The root is not copied into the stack; it is scanned first and its
	 * children seed it. A root came off the disk (no packer layer, depth
	 * 0), nothing produced it (no declared ask, no watch), it inherits no
	 * prediction and nothing derived it - all of which is the zero value. */
	struct layer cur;

	w->root = root;
	memset(&cur, 0, sizeof cur);
	cur.src = kof_src_ref(root);

	/* THE LAST TREE'S LAST OBJECT LETS GO INTO THE LEDGER THAT CHARGED IT, before this tree's begins (RP-L-ORDER, 2026-12-01): its products were
	 * kept to the next object's begin (a host reads them after the scan) and given back after kof_scan_budget had started this tree at the kept
	 * buffers, so the saturating release ate this tree's start and they were held, unseen, while the root began. Idempotent: the root's own
	 * begin (scan_pipeline.c) finds nothing left. */
	sx_obj_begin(w->sc);
	kof_scan_budget(w->sc, kof_src_buf(root).n, w->opt);
	OC_MEM(w->sc, "tree begin %s size %llu", path, (unsigned long long)kof_src_buf(root).n);
	/* After the budget, which starts the resident account: the name is charged to it. */
	cur.name = layer_name_alloc(w, strlen(path), NULL);
	if (cur.name)
		memcpy(cur.name, path, strlen(path) + 1u);
	/* Every other allocation failure in this function sets out_of_memory so
	 * the walk is reported incomplete rather than clean - this one didn't,
	 * which meant an OOM here dropped the root's finding silently instead
	 * (the callback guard below already tolerates a NULL name, so nothing
	 * crashes; it just never gets called). */
	if (!cur.name)
		w->out_of_memory = 1;

	for (;;) {
		struct kof_result res;

		tree_scan_object(w, &cur, &res);
		tree_mark_refused(w, &sk, &cur, &res);
		tree_report(w, &cur, &res);
		/*
		 * AND WHAT THE FILE SIZED IS GIVEN BACK, now that the host has seen the object: the tables of its parsed view (zip, pdf, and the section
		 * and segment tables of an ELF or a PE) and the extent buffers that grew for it. Nothing reads either after the callback - the children are
		 * already collected, and the next object parses its own - so holding them would charge the ledger, for the rest of the tree, for the
		 * structure of an object that is finished. (It was at the end of the pipeline, before the callback; a published image must outlive it.)
		 */
		sx_views_release(w->sc);
		tree_take_kids(w, &sk, &cur);
		kof_scan_kids_reset(w->sc);

		/* Nothing to release by hand: a produced source gives its bytes back
		 * when it is destroyed, so every path that drops one - here, the
		 * child cap, an aborted walk - accounts for it without knowing that
		 * it has to. */
		kof_src_unref(cur.src);
		layer_name_free(w, cur.name);

		if (w->aborted || sk.n == 0) {
			/* Children still waiting are children nobody looked at. */
			if (sk.n > 0)
				w->incomplete = 1;
			break;
		}
		sk.n--;
		cur = sk.v[sk.n];
	}

	while (sk.n > 0) {
		sk.n--;
		kof_src_unref(sk.v[sk.n].src);
		layer_name_free(w, sk.v[sk.n].name);
	}
	free(sk.v);
	w->root = NULL;
	w->sc->obj.diag.host_insn = NULL;      /* the host's collector is the caller's, for this scan call */
	w->sc->obj.diag.host_reset = NULL;
	w->sc->obj.diag.host_done = NULL;
	w->sc->obj.diag.host_user = NULL;
	OC_MEM(w->sc, "tree end %s", path);
}

/*
 * THE FILE'S OTHER STREAMS, EACH SCANNED AS A FILE OF ITS OWN.
 *
 * On NTFS a file is a set of named streams and every tool shows one of them.
 * Measured on this machine: a 218KB PE written to `host.txt:hidden.exe` leaves
 * host.txt reporting 29 bytes, and a walk that scans what readdir returns
 * scans those 29 bytes and reports the file clean. The engine could always
 * READ it - naming the stream by hand parsed it correctly as a PE - so what
 * was missing was not a parser, it was anybody ever naming it.
 *
 * SCANNED AS A FILE, NOT AS A CHILD OBJECT. A stream is not something the file
 * contains: it has its own size, its own format and its own verdict, and the
 * only thing it shares with the unnamed stream is a directory entry. So it
 * goes through the same scan_one - cached, unpacked and reported on the same
 * terms as anything else, under a name a person can hand back to the scanner
 * verbatim.
 *
 * IT CALLS scan_one AND NOT sx_scan_file, which is what makes the recursion
 * impossible rather than merely bounded: sx_scan_file is the pair of them and
 * scan_one enumerates nothing, so a stream is never asked for streams of its
 * own. On NTFS that question returns the same list again, so a flag guarding
 * against it would be a flag the correctness depended on.
 */
static void scan_streams(struct walk *w, const char *path)
{
	struct kof_stream_walk sw;
	size_t plen;
	int alias;

	if (w->aborted || w->out_of_memory)
		return;
	if (!kof_streams_open(&sw, path))
		return;

	/*
	 * `path` MAY BE w->path_buf ITSELF, AND path_reserve REALLOCATES IT.
	 *
	 * sx_read_dir builds each entry in w->path_buf and hands that pointer
	 * straight to sx_scan_file, so by the time this runs `path` is very often
	 * the buffer about to be grown. The first version reserved inside the
	 * loop and then did memcpy(w->path_buf, path, plen) - which, on the
	 * one directory deep enough to make the buffer grow, copied from the
	 * block realloc had just freed. It segfaulted on
	 * SysWOW64\WindowsPowerShell and on nothing smaller, which is exactly
	 * how a use-after-free behaves: harmless until the allocator reuses
	 * the page.
	 *
	 * So the aliasing is settled BEFORE anything can move, and the reserve
	 * happens ONCE for the longest suffix the enumeration can produce -
	 * sw.name is a fixed array, so there is a longest. Nothing inside the
	 * loop can reallocate after that.
	 */
	alias = (path == w->path_buf);
	plen = strlen(path);
	if (!path_reserve(w, plen + sizeof sw.name + 1u)) {
		kof_streams_close(&sw);
		return;
	}
	if (!alias)
		memcpy(w->path_buf, path, plen);
	/* When it DID alias, realloc preserved the bytes and they are already
	 * at w->path_buf; `path` is now dangling and is not touched again. */

	while (!w->aborted && !w->out_of_memory && kof_streams_next(&sw)) {
		size_t nl = strlen(sw.name);

		/* Subtraction, so the test cannot be the overflow it guards
		 * against - see the same form throughout this tree. */
		if (plen > w->path_cap || nl + 1u > w->path_cap - plen)
			break;          /* cannot happen; the reserve sized it */
		/*
		 * The suffix is appended verbatim - ":hidden.exe:$DATA" - which
		 * is what the enumeration returned and what CreateFile accepts.
		 * Taking it apart to drop the ":$DATA" would be work with a way
		 * to be wrong and nothing to gain.
		 */
		memcpy(w->path_buf + plen, sw.name, nl + 1u);
		scan_one(w, w->path_buf);
	}
	kof_streams_close(&sw);
}

/*
 * A FILE IS ITS CONTENT AND ITS OTHER STREAMS, and the split is load bearing.
 *
 * scan_one has three early returns - the cache answered, the file would not
 * open, the scan was aborted - and the streams must be enumerated ANYWAY. The
 * cache one is the case that matters: it is keyed on the unnamed stream's size
 * and timestamps, so a file whose content has not changed stays cached while a
 * new alternate stream appears beside it. Enumerating only after a successful
 * scan would make that stream invisible for as long as the cache held, which
 * is exactly the silence this whole feature exists to end.
 */
void kof_scan_read_hook(struct kof_scanner *sc, const struct kof_src_read_io *io)
{
	sc->read_io = io;
}

void sx_scan_file(struct walk *w, const char *path)
{
	scan_one(w, path);
	scan_streams(w, path);
}

static void scan_one(struct walk *w, const char *path)
{
	struct kof_objsrc *src;
	uint64_t before;
	int err = 0;

	/*
	 * ALREADY ANSWERED - asked here because here is where a file is about
	 * to be opened, and the point of asking is not to open it.
	 *
	 * The engine does not know what answers. It calls out and is told yes
	 * or no; the key, where it is kept and whether it can be trusted are
	 * the caller's, for the reasons set out beside cache_seen in kofeng.h.
	 */
	if (w->opt->should_stop &&
	    w->opt->should_stop(w->opt->stop_user)) {
		/* Asked before the file is opened, so a host that has said
		 * stop does not pay for one more mapping. The walk's own
		 * abort flag carries it out of every enclosing loop. */
		w->aborted = 1;
		return;
	}
	if (w->opt->cache_seen &&
	    w->opt->cache_seen(w->opt->cache_user, path)) {
		w->sc->st.cached++;
		return;
	}

	{
		struct kof_src_file_req rq;

		kof_scan_scratch(w->sc, w->opt);
		rq.path = path;
		rq.budget = w->sc->eng->budget;
		kof_scan_file_room(w->sc, &rq.room, &rq.limit);
		rq.io = w->sc->read_io;
		rq.spill_open = oc_spill_file_open;
		rq.spill_write = oc_spill_file_write;
		rq.spill_user = w->sc;
		src = kof_src_file(&rq, &err);
	}
	if (!src) {
		sx_note_unreadable(w);
		return;
	}
	/* A head of a larger file is a limit that fired, and counted like the others. */
	if (kof_src_cut(src) == KOF_BROKEN_LIMIT) {
		KOF_TRACE("[cut] %s:%d the source is a head of a larger file (a bound of the read cut it): limit_hits\n", __FILE__, __LINE__);
		w->sc->st.limit_hits++;
	}
	before = w->found;
	w->incomplete = 0;
	w->file_reported = 0;
	w->file_events = 0;
	w->sc->file_held = kof_src_charged(src);
	scan_tree(w, src, path);
	w->sc->file_held = 0;
	kof_src_unref(src);
	/*
	 * THE ENGINE'S OWN CHECK THAT A COUNTED FILE WAS TOLD. A file whose objects
	 * had a verdict is one a roll-up counts (kverdict_filemap_fold reads
	 * kof_result.verdict), and the host was owed a verdict event for it. A file
	 * that is counted and had none is a verdict LOST - a defect of the delivery
	 * above - so it is counted where a host can read it (kof_stats.verdict_lost,
	 * shown by kofscanner as an error) and not left to a test to find. Only a
	 * host that asked for events can be owed any.
	 */
	if (w->opt->on_event_detected && w->file_reported) {
		w->sc->st.verdicts_counted++;
		/* verdict_lost is the difference of the two, derived where the stats are read (kof_scan_stats: DUP-2, fixed 2026-12-01) */
		if (w->file_events)
			w->sc->st.verdicts_delivered++;
		else
			KOF_TRACE("[verdict] LOST: %s was counted and no event was delivered\n", path);
	}
	/*
	 * A STOP THAT ARRIVED DURING THE SCAN. should_stop is asked between modules
	 * and between children, where the callback cannot reach, and when it says
	 * yes the object ends there with whatever it had found so far - which for a
	 * file the detectors had not yet reached is nothing. Nothing found is what
	 * the cache is told to remember, so a cancelled scan wrote the file down as
	 * clean and the next run skipped it for good (tests/unit/scan_logic.c).
	 * Asked again here: a stop that came after the file finished costs one cache
	 * miss, which is cheap beside a detection that is never made.
	 */
	if (w->opt->should_stop && w->opt->should_stop(w->opt->stop_user))
		w->incomplete = 1;

	/*
	 * KEPT ONLY WHEN NOTHING WAS FOUND, and that is the whole rule.
	 *
	 * Storing a file that HAD a finding would mean skipping it next time,
	 * and skipping something already known to be bad is the one outcome a
	 * cache must never produce. It has been produced here before: an
	 * earlier version stored clean unconditionally, so a detection wrote
	 * itself down as clean and every later run passed over it in silence.
	 *
	 * So a file with a finding is simply not remembered. It is scanned
	 * again next time and reported in full, which is also what makes the
	 * stored set a set - present or absent, no verdict to go stale.
	 */
	if (w->opt->cache_keep && w->found == before && !w->incomplete)
		w->opt->cache_keep(w->opt->cache_user, path);
	/*
	 * AND A FINDING IS TOLD TO THE CACHE TOO, which is not the same
	 * statement as not remembering it.
	 *
	 * Not remembering leaves whatever an EARLIER run wrote down. This file
	 * was reached because nothing was consulted or because what was
	 * consulted did not answer for it - and if a set somewhere still calls
	 * it clean, the next run that does trust that set walks past a
	 * detection this one just reported. Saying so is the caller's to act
	 * on; the engine knows no more than the path it just scanned.
	 */
	else if (w->opt->cache_drop && w->found != before)
		w->opt->cache_drop(w->opt->cache_user, path);
}

/* A name the walk could not read, counted so that a subtree that silently
 * vanishes does not read as a subtree with nothing in it. */
static void sx_note_unreadable(struct walk *w)
{
	if (w->q)
		w->unreadable++;
	else
		w->sc->st.unreadable++;
}

void sx_read_dir(struct walk *w, const char *dir, uint32_t depth)
{
	size_t dir_len = strlen(dir);
	struct dirent *de;
	DIR *d;

	d = opendir(dir);
	if (!d) {
		/* Unreadable, or a path the system would not accept. Counted, because a
		 * subtree that silently vanishes reads as a subtree with nothing in it. */
		sx_note_unreadable(w);
		return;
	}
	/* readdir answers NULL both at the end and on an error; errno is what tells
	 * them apart, so it is cleared before every call. An error is counted like a
	 * directory that did not open: the rest of it was not seen
	 * (tests/unit/scan_walk_fail.c, WALK-READDIR-IO). */
	for (;;) {
		size_t nl, total;
		struct stat sb;

		if (w->aborted || w->out_of_memory)
			break;
		errno = 0;
		de = readdir(d);
		if (!de) {
			if (errno)
				sx_note_unreadable(w);
			break;
		}

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;

		nl = strlen(de->d_name);
		total = dir_len + 1 + nl + 1;
		if (!path_reserve(w, total))
			break;
		memcpy(w->path_buf, dir, dir_len);
		w->path_buf[dir_len] = '/';
		memcpy(w->path_buf + dir_len + 1, de->d_name, nl + 1);

		/*
		 * lstat, never stat: THE ENGINE DOES NOT FOLLOW SYMLINKS (the owner's
		 * decision, a symlink-attack defence), so a link is neither a file nor a
		 * directory here and is skipped like a socket or a device. That is also
		 * what makes this walk finite: a link to an ancestor was the one way a tree
		 * became a loop. kof_scan_option.follow_symlinks is ignored (kofoption.h).
		 */
		if (kof_lstat(w->path_buf, &sb) != 0) {
			sx_note_unreadable(w);
			continue;
		}

		if (S_ISDIR(sb.st_mode)) {
			if (!w->opt->recurse_dirs)
				continue;
			/*
			 * max_depth 0 is "no limit of ours", and it is bounded all the same: every
			 * level is a full path handed to opendir, the kernel refuses a path past
			 * PATH_MAX (4096 bytes, so about 2000 levels of "/x"), and a directory it
			 * refuses is counted in `unreadable` above, not skipped quietly. Measured
			 * by tests/unit/hostile_engine_scan.c (2100 levels made by chdir).
			 */
			if (w->opt->max_depth && depth + 1 > w->opt->max_depth)
				continue;
			sx_push_dir(w, w->path_buf, dir_len + 1 + nl, depth + 1);
		} else if (S_ISREG(sb.st_mode)) {
			if (w->q)
				sx_mtq_put(w, w->path_buf, dir_len + 1 + nl);
			else
				sx_scan_file(w, w->path_buf);
		}
		/* anything else - socket, device, fifo - is not an object */
	}
	closedir(d);
}

/*
 * WHAT A WALK ANSWERS when memory ran out in it (out_of_memory): no object reached the callback
 * - the root's record or name was refused - is KOF_ERR_NOMEM, not a count; a tree that was
 * delivered in part keeps its count and the cut is counted in limit_hits, as every other
 * budget that ends a tree early is. Measured by silent_oom_sweep (OOM_WALK_ROOT).
 */
/* KNOWN DEFECT ADDMENU-D1 (2026-11-26, M) [sev L]: a file the host's verdict cache skipped is answered as one that did not open.
 * Trigger: a single file whose verdict the cache holds (0 objects, the file opened fine). Effect: `none` (KOF_ERR_OPEN) is returned and
 * kofscanner prints "cannot scan <file>" for a file it did not need to scan. Reproducer: kofscanner --db D --scan-files F twice (the
 * second run: "cached 1 file(s) unchanged since the last scan" and "cannot scan F"). Fix: count the files the host skipped, answer 0. */
int sx_walk_result(struct walk *w, int none)
{
	if (w->out_of_memory) {
		if (w->objects == w->undelivered)
			return KOF_ERR_NOMEM;
		KOF_TRACE("[cut] %s:%d out of memory in the walk: %llu of %llu objects were not delivered (limit_hits)\n", __FILE__, __LINE__, (unsigned long long)w->undelivered, (unsigned long long)w->objects);
		w->sc->st.limit_hits++;
	}
	return w->objects ? (int)w->objects : none;
}

/*
 * Scan bytes the caller already has, under a name of their choosing.
 *
 * Same machinery as a file: one source, then scan_tree, which is the part that
 * knows how an object turns into a tree of them. The directory walk above is
 * about finding files; this is about scanning one thing, and the two share
 * everything below that distinction.
 *
 * It exists because a tool that has already scanned a file may want to ask a
 * DIFFERENT question about one object inside it - kofviewer runs the
 * interpreter on a node the reader picked, having built the tree with the
 * static unpackers - and re-scanning the whole file with different options
 * would answer that question about every object instead of the one asked about.
 *
 * The bytes are borrowed, not taken: they must outlive the call.
 */
int kof_scan_bytes(struct kof_scanner *sc, const void *bytes, uint64_t n,
		   const char *name, const struct kof_scan_option *opt,
		   kof_on_object cb, void *user)
{
	static const struct kof_scan_option conservative;
	struct kof_objsrc *src;
	struct walk w;
	struct kof_raw_view raw;
	struct kof_scan_option options;

	if (!sc || !bytes || !n)
		return KOF_ERR_ARG;
	memset(&w, 0, sizeof w);
	w.sc   = sc;
	w.opt  = opt ? opt : &conservative;
	w.cb   = cb;
	w.user = user;

	/*
	 * A window over nothing: kof_src_window needs a parent, and there is no
	 * parent here. kof_src_heap takes ownership of a heap block and this
	 * caller's bytes are not one, so the source is built to borrow - see
	 * kof_src_borrow.
	 */
	if (opt && opt->as_format == KOF_FMT_DECLARED_RAW) {
		const struct kof_raw_view *rv = &raw;
		uint64_t end = 0;
		uint32_t i;

		/* The declared-view contract ignores a foreign size. Copy the
		 * snapshot once for alignment and keep callbacks from changing
		 * a span after it was checked. */
		memset(&raw, 0, sizeof raw);
		if (opt->as_view && opt->as_view_len == sizeof raw)
			memcpy(&raw, opt->as_view, sizeof raw);
		options = *opt;
		options.as_view = &raw;
		options.as_view_len = sizeof raw;
		opt = w.opt = &options;
		if (rv->count > KOF_MAX_REGIONS)
			return KOF_ERR_ARG;
		for (i = 0; i < rv->count; i++) {
			uint32_t m = rv->region[i].mask;
			uint64_t off = rv->region[i].off, len = rv->region[i].len;

			if ((m != KOF_SCAN_CODE && m != KOF_SCAN_DATA && m != KOF_SCAN_UNKNOWN && m != KOF_SCAN_STRING) ||
			    off < end || !len || off >= n || len > n - off)
				return KOF_ERR_ARG;
			end = off + len;
		}
	}
	src = kof_src_borrow(bytes, n);
	if (!src)
		return KOF_ERR_OPEN;
	if (opt && opt->as_format == KOF_FMT_DECLARED_RAW) {
		const struct kof_raw_view *rv = opt->as_view;
		struct kof_src_desc d = { .fmt = KOF_FMT_DECLARED_RAW, .arch = rv ? rv->arch : 0, .entry_off = KOF_NA };
		uint32_t i, nr = 0, count = rv ? rv->count : 0;
		struct kof_src_region *r = calloc(2u * count + 1u, sizeof *r);
		uint64_t end = 0;

		if (!r) {
			kof_src_unref(src);
			return KOF_ERR_NOMEM;
		}
		for (i = 0; i < count; i++) {
			uint64_t off = rv->region[i].off, len = rv->region[i].len;

			if (off > end)
				r[nr++] = (struct kof_src_region){ KOF_SCAN_UNKNOWN, end, off - end };
			r[nr++] = (struct kof_src_region){ rv->region[i].mask == KOF_SCAN_STRING ? KOF_SCAN_DATA : rv->region[i].mask, off, len };
			end = off + len;
		}
		if (end < n)
			r[nr++] = (struct kof_src_region){ KOF_SCAN_UNKNOWN, end, n - end };
		d.info = kof_src_vsegs(r, nr, rv ? rv->base : 0, n, &d.info_len);      /* before the regions are taken */
		kof_src_declare_regions(src, KOF_FMT_UNKNOWN, &r, nr);
		kof_src_declare_fmt(src, KOF_FMT_DECLARED_RAW);
		kof_src_declare_desc(src, &d);
	}
	scan_tree(&w, src, name ? name : "");
	kof_src_unref(src);
	free(w.path_buf);
	return sx_walk_result(&w, 0);
}

int kof_scan_walk(struct kof_scanner *sc, const char *path,
		  const struct kof_scan_option *opt, kof_on_object cb, void *user)
{
	struct walk w;
	struct stat sb;
	int rc;

	memset(&w, 0, sizeof w);
	w.sc   = sc;
	w.opt  = opt;
	w.cb   = cb;
	w.user = user;

	/* lstat: a path that IS a symlink is not a directory and not a file, so it falls to
	 * the single-file branch below, where the open refuses it (O_NOFOLLOW). */
	if (kof_lstat(path, &sb) != 0)
		return KOF_ERR_OPEN;

	if (!S_ISDIR(sb.st_mode)) {
		/* The single-file case needs it too: this name is what the
		 * callback reports and what a repair is keyed on. */
		char sq[4096];

		if (kof_path_squash(path, sq, sizeof sq))
			sx_scan_file(&w, sq);
		else
			sx_scan_file(&w, path);
		rc = sx_walk_result(&w, KOF_ERR_OPEN);
		free(w.path_buf);
		return rc;
	}

	if (!opt->recurse_dirs)
		return KOF_ERR_OPEN;

	{
		/* Both slashes: the trailing one would put "//" in every child
		 * path, and an internal one makes the file itself unspellable
		 * - see path_squash. */
		char sq[4096];
		size_t n = kof_path_squash(path, sq, sizeof sq);

		if (!n || !sx_push_dir(&w, sq, n, 0))
			goto done;
	}

	/* Depth first, by taking from the end: a directory's children are examined
	 * before its siblings, which keeps the pending set small and the page cache
	 * warm. Breadth first would hold a whole level at once. */
	while (!w.aborted && !w.out_of_memory && w.n > 0) {
		struct pending p = w.stack[--w.n];
		sx_read_dir(&w, p.path, p.depth);
		free(p.path);
	}

done:
	while (w.n > 0)
		free(w.stack[--w.n].path);
	free(w.stack);
	free(w.path_buf);
	/* Running out of heap mid-walk is reported, not fatal: what was scanned before
	 * it is still a result, and the caller can tell the walk was cut short. */
	return sx_walk_result(&w, 0);
}
