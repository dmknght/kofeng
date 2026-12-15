/*
 * OLD-DISEASE (owner, 2026-10-28): the parts of this file about diseases are the OLD logic - a disease as (maltype, free-text
 * behaviour path), its id and its records in the pack. The NEW disease is the pair (ACT, OBJ) of kofmod/diseaselist.h and has no
 * text. Nothing is removed yet: this is marked for review and removal in the disease rework (changing the pack layout or version is
 * the owner's decision). `grep -rn OLD-DISEASE` lists every marked place.
 */
/*
 * kofresult.h - what a scan answers with: the verdict (a finding), the diagnose report,
 * kof_result and the verdictor's input (the statistics are kofstats.h). *
 * A part of <koftypes.h>, which includes it: a host still includes koftypes.h (or
 * kofeng.h) and nothing else. Split from it by purpose; nothing was changed.
 */

#ifndef KOFRESULT_H
#define KOFRESULT_H

#include <stddef.h>
#include <stdint.h>
#include "kofobjname.h"
#include <kofmod/infected.h>
#include <kofmod/kofbroken.h>   /* enum kof_broken */

struct kof_range;

/*
 * WHERE ONE PART OF A NAME SITS INSIDE IT.
 *
 * Offsets rather than pointers, because a finding is copied by value all over
 * this tree and a pointer into a struct does not survive that. `n` of 0 means
 * the part is absent; the text is name[at] for n bytes and is NOT terminated
 * there, so print it with "%.*s".
 */
struct kof_name_span {
	uint16_t at, n;
};

/* The ids a verdict lists of the diagnoses and of the diseases (kof_finding.diag,
 * .disease). Over it the list is cut and the total says so. */
#define KOF_VERDICT_TRACE 16u

/*
 * THE VERDICT OF AN OBJECT - the only finding there is. It is made from the diseases the
 * object has (kof_verdict_make) and says which diagnoses matched; nothing else in a
 * result is named like it.
 */
struct kof_finding {
	/*
	 * <verdict word>#<target>/<Type>:<behaviour>[!<engine>][?<other types>], composed
	 * by the verdictor from the diseases - see kof_verdict_make. The target is
	 * not authored, so a module cannot claim a format it was not run against.
	 */
	char     name[224];

	/*
	 * THE SAME NAME, ALREADY TAKEN APART.
	 *
	 * Because the alternative was every reader taking it apart again, each
	 * knowing the punctuation the engine had just finished writing. The engine
	 * knows every part before it joins them, so it says where each landed.
	 * `family` is the behaviour path of the lead disease, `shape` the word after
	 * the '!' (the engine that answered), `reason` what follows the '?'.
	 */
	struct kof_name_span target, maltype, family, shape;
	struct kof_name_span reason;

	/*
	 * NON-ZERO WHEN `name` HAD TO BE CUT. The name is a fixed array; the part that
	 * gives is the FAMILY, so the engine word and the reason are kept whole and
	 * `family.n` is shorter than the behaviour the disease declared. The flag says so.
	 */
	uint8_t  name_cut;

	/*
	 * ---- WHAT THE ENGINE STORES, AS VALUES ---------------------------
	 *
	 * The name above is a STRING, and a string is a decoded thing: it has a word
	 * order, separators and spellings. These are the facts behind it, each an enum,
	 * and kof_verdict_name is the one place that turns them into the line a person
	 * reads. A reader that wants to GROUP or FILTER takes these and parses nothing.
	 */
	uint8_t  verdict;        /* enum kof_verdict_id - how sure      */
	uint8_t  engine;         /* enum kof_engine_id  - what answered */
	uint8_t  type;           /* enum kof_maltype    - what it is    */
	uint8_t  fmt;            /* enum kof_format     - of the object */
	uint8_t  arch;           /* enum kgenome_arch                       */
	/* KNOWN DEFECT DEAD2-3 (2026-10-29, M) [sev L]: type_known has no writer and no reader anywhere in the tree (kofexamine, kofscanner, tests and the engine included), so it is always 0 and says "unknown" for every finding.
	 * Trigger: any finding. Effect: a host that reads it is told no disease is named. Reproducer: grep -rnw type_known (one hit, this line).
	 * Fix: set it where kof_verdict_make knows the lead disease has a name, or remove the member at the next ABI move (it is a public struct: the owner decides). */
	uint8_t  type_known;     /* 0 when a disease the database does not name led it */

	/*
	 * ---- WHAT THE VERDICT IS MADE OF -------------------------------------
	 *
	 * A verdict is the diseases the object has and the diagnoses that matched and
	 * declare them; the name is composed from the diseases (kof_verdict_make), and
	 * these are the way back from the name to its causes:
	 *
	 *   diag[]     ids of the matched diagnoses that declared a disease, in
	 *              database order; kdb_diagnose_name turns one into its name and
	 *              kdb_diagnose_disease into the disease it declares
	 *   disease[]  ids of every disease of the verdict, each once;
	 *              kdb_disease_name / kdb_disease_type
	 *
	 * BOUNDED, AND SAYING SO. `n_*` is how many ids are stored (at most
	 * KOF_VERDICT_TRACE), `*_total` how many there were: total > n is a verdict
	 * that was composed from every disease and lists only the first n of them.
	 */
	uint32_t n_diag, diag_total;
	uint32_t diag[KOF_VERDICT_TRACE];
	uint32_t n_disease, disease_total;
	uint32_t disease[KOF_VERDICT_TRACE];
};

/*
 * WHAT THE CATALOG SAYS OF A VERDICT (APPENDED to kof_result, `cat`; kof_finding did not change). Filled when at least one
 * diagnose that carries catalog facts (family, variant, tag, type: KDIG_SEC_META) matched, zero (level NONE) otherwise.
 * The verdict's name is then made of these (kof_verdict_make_cat); the ids are the pack's 64-bit catalog ids and a name
 * shows their first 8 hex digits (the rule of the catalog file names), because a pack carries ids, not names.
 *
 *   level       KOF_VCAT_VARIANT: the lead (family, variant); KOF_VCAT_TAG: only the tag (a fired diagnose with no variant)
 *   cover       permille of the lead variant's tags (the tags of every diagnose that declares it) that matched
 *   jaccard     the lead variant's Jaccard index over tags, families and variants (kof_vmatch), permille
 *   n_groups    how many (family, variant) groups the matched diagnoses fall in: more than 1 is a competing claim,
 *               the lead is only the first by the rule in verdictor/vdecide.c (TEMPORARY, not measured)
 *   n_fired     how many matched diagnoses carry catalog facts
 *   other_types mask of the kof_maltype values the other matched diagnoses carry (each diagnose keeps its own type)
 *   cut         1 when a bound of the matching cut its input (the verdict then may lack a group)
 */
enum { KOF_VCAT_NONE = 0, KOF_VCAT_TAG = 1, KOF_VCAT_VARIANT = 2 };
struct kof_verdict_cat {
	uint8_t  level, type, cut, pad;
	uint32_t other_types;
	uint32_t cover, jaccard;
	uint32_t n_groups, n_fired;
	uint64_t family_id, variant_id, tag_id;
};

/*
 * "This object did not come from an entry" - the root of a walk, a payload an
 * emulator wrote, anything a container did not describe.
 *
 * Not zero, because zero is a real entry index and the first one at that. Not
 * KGENOME_NA either: that is UINT64_MAX and this field is 32 bits, so spelling it
 * with the wider constant would truncate to 0xffffffff by accident rather than
 * by decision. One name, stated once, is what stops the two being confused.
 */
#define KOF_ENTRY_NONE 0xffffffffu

/*
 * ---- WHERE THE INFECTION IS ----------------------------------------------
 *
 * A module that has located damage can say where, and a reader that is looking
 * at the file wants it: BODY is the malware's own bytes, DAMAGE is the host's own
 * bytes that were overwritten. Marking them the same colour would tell a reader to
 * delete the program's entry point.
 *
 * A FACT ABOUT A PLACE, not a verdict: the object is named by its diseases
 * (kof_result.verdict) whether or not a module marks anything here.
 *
 * DECLARED, NEVER INFERRED. The engine does not guess a range; a module says so or
 * nothing is said.
 */
#define KOF_MAX_INFECTED 16u

struct kof_infected {
	uint64_t off;
	uint64_t len;
	uint32_t kind;       /* KOF_INF_* */
	uint32_t _pad;
};

/* The most declared regions one object reports - the size of kof_result.region (a fixed table, so a
 * struct a host compiled against stays the size it was). A producer may declare MORE (the engine's own
 * table is as long as the producer's, scanners/scan_pipeline.c): n_region is then this many and the rest
 * are not delivered. The clip is said: the object reads KOF_BROKEN_LIMIT and kof_stats.limit_hits moves (scan_pipeline.c); it is not the producer's bound. */
#define KOF_MAX_REGIONS 16u

/*
 * WHAT EACH LOADED DIAGNOSE MAKES OF AN OBJECT - delivered in kof_result.diag
 * to a caller that asked for it with kscan_explain (kofeng.h).
 *
 * ONE STATE PER DIAGNOSE, in the order the checks run - the first that fails is
 * the reason, so a state also says how far the diagnose got:
 *
 *   SHAPE     the file is not the kind this diagnose is about (its conditions)
 *   NO_ROUTE  the analysis it is written for is not one this file offers
 *   SIGNS     the file lacks an import or a symbol reference the diagnose needs
 *   SEEN      the gate is open and the analysis ran, but the nodes did not
 *             form the diagnose's tree. It says NOTHING about how close: a
 *             diagnose that declares only an analysis has its gate open on
 *             every file that offers it (measured: 122 of 255 ELF)
 *   MATCH     the tree was found; `at` says where each node is
 *
 */
#define KOF_DIAG_REPORT_NODES 32u

enum kof_diag_state {
	KOF_DIAG_ST_SHAPE = 1,
	KOF_DIAG_ST_NO_ROUTE,
	KOF_DIAG_ST_SIGNS,
	KOF_DIAG_ST_SEEN,
	KOF_DIAG_ST_MATCH
};

/*
 * WHAT ONE MATCHER OF A DETECTION FORM CAME TO, for the pull API kscan_explain (kofeng.h, kdet_*). Filled only for a
 * form diagnose (string markers, similarity blocks) and only when the report was asked for: a normal scan records nothing.
 * `result` is KDET_M_NO / YES, or NOT_ASKED when the expression's short circuit never needed this matcher.
 *   find        n markers were searched in the regions `mask`; `found` of them were there
 *   similarity  n blocks were scored; `pct` is the lowest percentage seen (the first one short of `need`, when it failed),
 *               `need` the percentage the matcher demands
 *   fact        a file metadata condition (the form's fact leaf, or a metadata query: KOF_META); `result` is whether the object
 *               holds it; for a query `n` is the objects it asked (at most 255) and `found` 1 when the answer is yes, and `obj` the
 *               object its ID was bound to (1-based; 0: no ID, or the form did not hold)
 *   anomaly     one anomaly of the object's parse (the form's anomaly leaf); `result` is whether the parse raised it
 */
#define KOF_DIAG_REPORT_MATCH 16u

enum { KDET_M_FIND = 1, KDET_M_SIMILAR = 2, KDET_M_FACT = 3, KDET_M_ANOMALY = 4 };
enum { KDET_M_NO = 0, KDET_M_YES = 1, KDET_M_NOT_ASKED = 2 };

struct kof_diag_match {
	uint8_t  kind;        /* KDET_M_FIND, KDET_M_SIMILAR, or a leaf that is no search: KDET_M_FACT, KDET_M_ANOMALY */
	uint8_t  result;      /* KDET_M_NO, KDET_M_YES, KDET_M_NOT_ASKED */
	uint8_t  n, found;
	uint16_t pct, need;
	uint32_t mask;        /* the region mask a find searched */
	/* A metadata query whose object ID was bound when the form held: 1 + the index of the object (in its group's order, kof_meta_count)
	 * the ID was given - the lowest that made the expression true; 0 otherwise. */
	uint32_t obj;
};

/*
 * A MARKER OR A BLOCK OF A DETECTION FORM, and what it came to on this object - the third level of the pull API (kscan_explain):
 * diagnose, matcher, part. Filled only for a form that MATCHED and only when the report was asked for.
 *   marker  `hit`: found in the regions the matcher names; `off` / `plen`: where the first occurrence is and how long (place == 1);
 *           `region`: the region bit it lies in. `id` is the marker's index in the form.
 *   block   `hit`: the matcher's percentage was reached by this block; `pct` / `matched` / `n`: what share of its n hashes the object holds;
 *           `id`: kof_mutation_fold of its hashes (the id kofexaminer --blocks lists for the unit it matches); `mask`, `norm`, `side`:
 *           what it was cut from. `off` / `plen` / `region`: the unit of the object that holds the most of its hashes (place == 1;
 *           `place_hits` of them). The similarity matcher counts windows without positions, so the place is found by one more walk over
 *           the object's units, made only for the report.
 */
#define KOF_DIAG_REPORT_PARTS 16u

enum { KDET_P_MARKER = 1, KDET_P_BLOCK = 2 };

/* The conditions of one diagnose a report holds: KOF_DIAG_MAX_WHEN (kofmod/kofdiagtree.h), the most a record may state - a
 * compile-time assertion in the engine holds the two equal, so no condition is left out of a report. */
#define KOF_DIAG_REPORT_GATE 16u
enum kof_gate_state { KOF_GATE_NOT_ASKED = 0, KOF_GATE_YES = 1, KOF_GATE_NO = 2, KOF_GATE_UNKNOWN = 3 };

struct kof_diag_part {
	uint8_t  matcher;
	uint8_t  kind;        /* KDET_P_MARKER / KDET_P_BLOCK */
	uint8_t  hit;
	uint8_t  place;
	uint8_t  pct;         /* block */
	uint8_t  side;        /* block: enum kgenome_mutation_side */
	uint8_t  pad;
	uint16_t n;           /* block: its hashes; marker: its length */
	uint16_t pad2;
	uint32_t id;
	uint32_t unit_id;     /* block: the id (kof_mutation_fold of its block, as kofexaminer --blocks prints it) of the unit of the OBJECT that is the place; 0 without a place */
	uint32_t mask;        /* regions searched / region cut from */
	uint32_t matched;     /* block */
	uint32_t place_hits;  /* block: hashes the place holds */
	uint32_t region;      /* region bit of the place */
	uint64_t off, plen;
	const char *region_name;   /* the parser's name of the place's region, NULL when it has none (static text) */
	const char *mask_name;     /* the same for `mask` when it is one region, "ALL" for the whole object */
	char        func[40];      /* the function the place is, when the unit is one and the symbols name it (copied, cut), else empty */
};

struct kof_diag_report {
	const char *name;
	uint32_t    id;                     /* kof_diag_id32_(name) */
	uint8_t     state;                  /* enum kof_diag_state */
	uint8_t     n_node;                 /* nodes the diagnose declares, at most
					 * KOF_DIAG_REPORT_NODES: a diagnose of more
					 * reports its first ones (it matches on all) */
	uint8_t     n_bound;                /* nodes found: n_node on MATCH, else 0 */
	uint16_t    cap[KOF_DIAG_REPORT_NODES];  /* what node k is */
	uint64_t    at[KOF_DIAG_REPORT_NODES];   /* where, as an offset into the object */
	uint8_t     form;                   /* 1 when this is a detection form: match[] is meaningful */
	uint8_t     n_match_total;          /* matchers the form has (match[] holds the first KOF_DIAG_REPORT_MATCH) */
	struct kof_diag_match match[KOF_DIAG_REPORT_MATCH];
	uint8_t     n_part;                 /* parts listed in part[] (a form that matched, and a report was asked for) */
	uint8_t     n_part_total;           /* parts the form has in the matchers that were asked (part[] holds the first KOF_DIAG_REPORT_PARTS) */
	struct kof_diag_part part[KOF_DIAG_REPORT_PARTS];
	/* WHAT EACH CONDITION OF THE DIAGNOSE CAME TO (its KOF_TARGET_* and KOF_DIAG_HAS_* lines, in the record's order): enum
	 * kof_gate_state. A gate condition (KOF_FACT_ANOMALY, KOF_FACT_NUCLEO) can be UNKNOWN - the engine could not look - which
	 * is never a NO; the others are YES or NO. NOT_ASKED: the scan did not reach it (a nucleo condition is asked only after the
	 * form's expression answered yes). Last: the members above keep their offsets. */
	uint8_t     n_gate;                 /* conditions the diagnose states (at most KOF_DIAG_REPORT_GATE) */
	uint8_t     gate[KOF_DIAG_REPORT_GATE];
};

/*
 * ONE INPUT OF A VALUE-FLOW NODE, for a reader of the whole graph rather than a module's
 * matcher - kofmod/kofdiagtree.h's wire record is the module's own, lossier copy of the
 * same analysis (the first two inputs, no certainty), because a matcher's "is there an
 * edge" question does not need either. A reader showing one function's own graph does:
 * `how` is what tells a MUST link (KGENOME_DIAG_LINK_PROVEN, enum kgenome_diag_link,
 * phenotype/diag_vocab.h) from a MAY one, and the third and fourth input of a node are
 * never cut here the way the wire record cuts them.
 */
struct kof_diag_lineage_in {
	uint16_t from;    /* a record index of kof_result.lineage, or KOF_GR_FROM_NONE/_STACK */
	uint8_t  role;    /* enum kgenome_diag_role */
	uint8_t  how;     /* enum kgenome_diag_link */
	uint8_t  kind;    /* enum kgenome_diag_kind - PRODUCED or SHARED; a merge of the two under one
			   * word is the mistake this field exists to prevent (CLAUDE.md, link-has-
			   * two-kinds) */
	uint8_t  flags;   /* KGENOME_DIAG_IN_* (KGENOME_DIAG_IN_UNDRAWN: a fact the drawing leaves to its use chain) */
	/* WHICH PARAMETER of the consumer's call this input is (0-based, the call's own argument order: kgenome_nucleo_call_arg over the shape
	 * the routes read the roles from), or KOF_LINEAGE_PARAM_NONE when the input is no argument of a call (a system call's NUMBER, the
	 * CONTENT an exec runs, the base of a memory access, the operand of a jump: the node's shape names no argument), or
	 * KOF_LINEAGE_PARAM_UNKNOWN when the shape names arguments and none of them plays this role. Appended 2026-11-26 (the members above keep
	 * their offsets): the Lineage tab names a link by it (owner: "arg_<id>"). */
	uint8_t  param;
};
#define KOF_LINEAGE_PARAM_NONE    0xfeu
#define KOF_LINEAGE_PARAM_UNKNOWN 0xffu

/* ONE NODE of the object's value-flow graph - see kof_result.lineage. Carries the same fields
 * kgenome_diag_hit does, borrowed for the callback's length like diag/n_diag: a viewer that drops
 * attr/val/symref here has nowhere else to recover what a node actually wrote or named. */
struct kof_diag_lineage_rec {
	uint64_t at;      /* offset into the object */
	uint64_t attr;    /* which part of an object this is about, 0 when none - see kgenome_diag_hit.attr */
	uint64_t val;     /* the constant this node wrote, valid only when bits & KGENOME_DIAG_H_VAL */
	uint64_t symref;  /* file offset of a NUL-terminated name this node's operand pointed at,
			   * valid only when bits & KGENOME_DIAG_H_SYMREF (a relocatable object only) */
	int32_t  symadd;  /* how far into the symbol named by symref */
	uint16_t cap;     /* enum kgenome_nucleo_cap - kgenome_nucleo_cap_name reads it as text */
	uint16_t flags;   /* KOF_FLOWF_* observed at this site */
	uint8_t  bits;    /* KGENOME_DIAG_H_* - which of attr/val/symref/symadd above are valid */
	uint8_t  n_in;
	struct kof_diag_lineage_in in[4];
	/* a system call's number (kgenome_diag_hit.nr): its class, enum kgenome_diag_nr - RESULT is a number another node returned - and then
	 * the record that returned it (nr_from), how sure (nr_how, enum kgenome_diag_link) and how many producers reached it (nr_n). Last: the
	 * members above keep their offsets. */
	uint8_t  nr, nr_n;
	uint16_t nr_from;
	uint8_t  nr_how;
	/* EVERY INPUT of the node: `in[]` above is its view (the first four of the roles a pack can name); all of them, the view's first, are
	 * kof_result.lineage_in[in_first .. in_first + n_all) - a node has as many as the program gave it (a system call's NUMBER among them) */
	uint32_t in_first, n_all;
	/* THE ORIGINAL CALL the node is - the import, symbol or system call the engine translated into `cap` (kgenome_diag_hit_call): a string
	 * of the vocabulary's static tables, valid for the life of the process; NULL when the engine has no name (a memory access, a jump, an
	 * opaque number, a script's node). Appended 2026-11-26 (the members above keep their offsets): the Lineage tab's box shows it. */
	const char *call;
};

/* THE OBFUSCATION SCORES OF A SCRIPT OBJECT, one record per unit (kof_result.obf): the lib's kgenome_diag_text_obf_rec at the API boundary, as
 * kof_diag_lineage_rec is the lib's node; `state`/`flags` are the lib's values (scan_forms.c asserts it), `kind` is the unit in the tree's words. */
#define KOF_OBF_FILE    0u      /* the object's own bytes, [0, size) */
#define KOF_OBF_PLACE   1u      /* an island of the object's island table (a server tag's body): `at`/`len` its bytes in this object */
#define KOF_OBF_ISLAND  2u      /* the object IS an island its parent's evaluator carved: its own bytes, `at` the call site in the parent */
#define KOF_OBF_SCORED   0u     /* both numbers are the unit's */
#define KOF_OBF_NO_MODEL 1u     /* the language has no model */
#define KOF_OBF_NO_CODE  2u     /* the unit holds no code token */
#define KOF_OBF_LIMIT    3u     /* the budget or memory refused the unit: kof_obf_set.status says which */
#define KOF_OBF_F_JSD_CUT 0x1u  /* the 3-grams read the first 64 KiB of the unit's normalised text only */
struct kof_obf_score {
	uint64_t at, len;
	uint64_t line, col;             /* `at` as L<line>-C<column>, 1-based, in the bytes `at` is in (kof_script_line_col: CR, LF, CRLF one break; bytes) */
	uint8_t  kind, state, flags;    /* KOF_OBF_FILE..ISLAND; KOF_OBF_SCORED..LIMIT (numbers 0 unless SCORED); KOF_OBF_F_* */
	double   malewo, jsd3;          /* MaLeWo; Jen-Shannon (JS divergence of character 3-grams, as a conformal position) */
};
struct kof_obf_set {
	const struct kof_obf_score *v;  /* the object's own unit first (FILE, or ISLAND), then each PLACE; borrowed for the callback */
	uint32_t n;                     /* 0: not a script object, or a normalised view (it stands for its parent) */
	uint8_t  status;                /* the lib's enum kgenome_status: 0 complete, else what cut the set short */
};

/*
 * HOW AN OBJECT CAME FROM ITS PARENT - the LEVEL of a child (owner, 2026-11-23: every child
 * producer declares one, and no child is made without one).
 *
 *   CONTAINER   a member the parent's structure declared (archive, OLE, PDF), and a stream
 *               of such an entry decompressed or decoded
 *   EMBEDDED    found inside the parent by looking, not declared as a member (a PE overlay)
 *   NORMALIZE   the parent itself written another way (`//0:norm`)
 *   UNPACK      what a packer, a cipher or an encoder hid (static or emulated)
 *
 * A code island - the text an eval()/create_function() call runs - is EMBEDDED, like a carved
 * PE (owner, 2026-11-23: "only the data representation differs"): what it is is its format,
 * and that it was computed by the program is its transform (KOF_XF_EVALUATED), not a level.
 *
 * DERIVED FROM enum kof_analyze, NOT BESIDE IT: a module's level IS its declared step
 * (kof_level_of_step, scanners/scan_types.h, the one mapping), so a module never states a
 * level. The step enum cannot itself be the carrier: its zero is UNWRAP (there is no "none"
 * for a root), UNPACK and DECRYPT are one level, RECOVER produces nothing, and the host's own
 * producers (the view, the declared entries, the embedded objects) have no module step. KOF_LEVEL_NONE is a root - a file the host was given - and is never the level of
 * a child: a child that has no level is refused and counted (oc_kid_push).
 */
enum kof_child_level {
	KOF_LEVEL_NONE = 0,
	KOF_LEVEL_CONTAINER,
	KOF_LEVEL_EMBEDDED,
	KOF_LEVEL_NORMALIZE,
	KOF_LEVEL_UNPACK,
	KOF_LEVEL_COUNT
};

static inline const char *kof_child_level_name(uint32_t level)
{
	switch (level) {
	case KOF_LEVEL_NONE:      return "ROOT";
	case KOF_LEVEL_CONTAINER: return "CONTAINER";
	case KOF_LEVEL_EMBEDDED:  return "EMBEDDED";
	case KOF_LEVEL_NORMALIZE: return "NORMALIZE";
	case KOF_LEVEL_UNPACK:    return "UNPACK";
	default:                  return "?";
	}
}

/*
 * WHAT THE PRODUCING STEP DID TO THE BYTES, as bits: recorded by the engine from the primitive
 * the bytes came through (a module does not state it; the engine saw it). Zero is a window:
 * the parent's own bytes, unchanged.
 */
#define KOF_XF_WRITTEN    (1u << 0)   /* bytes the producer wrote itself (emit) */
#define KOF_XF_DECODED    (1u << 1)   /* a decompressor or decoder ran; the method is kof_result.xf_method */
#define KOF_XF_DECRYPTED  (1u << 2)   /* a cipher was undone (decrypt) */
#define KOF_XF_EMULATED   (1u << 3)   /* memory an emulated run left (emu_take) */
#define KOF_XF_IMAGE      (1u << 4)   /* laid out from declared sections, header written by the engine */
#define KOF_XF_DERIVED    (1u << 5)   /* a copy of the parent with ranges changed (derive) */
#define KOF_XF_GATHERED   (1u << 6)   /* ranges of the parent joined (gather) */
#define KOF_XF_EVALUATED  (1u << 7)   /* text the program computes and runs, resolved by the engine (an eval island) */

struct kof_result {
	/* And where it found the infection - see struct kof_infected. */
	struct kof_infected infected[KOF_MAX_INFECTED];
	uint32_t n_infected;

	/*
	 * THE DIAGNOSES AN OBJECT CARRIES ARE NOT REPORTED HERE, and the
	 * array that used to be was removed rather than left empty.
	 *
	 * A diagnose is a STEP, not an answer: it says a shape is present,
	 * which is true of a packer and a stager alike, and the disease it
	 * declares is where the verdict comes from. Publishing the step made the
	 * engine narrate its own routine - every scan that happened to run
	 * the analysis printed lines a reader could do nothing with - and it
	 * gave a second, weaker way to ask what a file does, beside the
	 * verdict that is the answer.
	 */
	/*
	 * The engine stopped before it had finished with this object, because a
	 * limit ran out - almost always the produced-bytes budget on something
	 * that expands far beyond its own size.
	 *
	 * A separate field and not a level, because it is not a finding: the
	 * verdict is "do not know", and it has to be distinguishable from "clean".
	 * Reporting an exhausted budget as clean is what turns a decompression
	 * bomb from a nuisance into a way of not being scanned.
	 *
	 * The VALUE says why, because the three reasons call for different actions
	 * and a single bit made them one word. A limit is the caller's own setting
	 * and can be raised; an unsupported coding is this engine's gap and a bug
	 * report; a damaged object is the file's own problem and neither of those.
	 * Telling somebody "not fully examined" when the answer is "this build has
	 * no LZMA" wastes their afternoon.
	 */
	uint32_t broken;      /* enum kof_broken, zero when the object was finished */

	/*
	 * HOW MANY MODULES ACTUALLY RAN ON THIS OBJECT.
	 *
	 * Zero means NOTHING EVALUATED IT, and that has to be distinguishable
	 * from "everything applicable evaluated it and found nothing" - for the
	 * same reason `broken` above is a separate field. Both are the verdict
	 * "do not know" arriving by different routes, and both were being
	 * reported as clean.
	 *
	 * It happens: a formatless blob - a payload lifted out of a variable,
	 * a decoder's output, anything with no header - matches no module's
	 * declared target, so the prefilter excludes every one of them and the
	 * object comes back with no findings. Measured on one: 40 modules
	 * considered, 0 ran, all 40 excluded by target. That object reported
	 * exactly as /usr/bin/ls, which had 31 run on it.
	 *
	 * A COUNT and not a flag, because "one module ran" and "thirty-one ran"
	 * are different amounts of confidence in a clean verdict, and a caller
	 * that wants to say so has the number.
	 */
	uint32_t examined;

	/*
	 * WHICH ENTRY OF ITS PARENT THIS OBJECT CAME FROM, or KOF_ENTRY_NONE.
	 *
	 * The link between the two halves of what a parse says about one thing.
	 * ctx->entries describes a stream WHERE IT LIES IN THE FILE - coded,
	 * with its chain and its length; the child is that stream's CONTENT,
	 * which has no offset in the file at all. They are one thing in two
	 * states, and nothing connected them: a host saw a row for the coded
	 * stream and a row for the decoded object and had no way to know they
	 * were the same stream.
	 *
	 * IN THE RESULT AND NOT IN THE NAME. A host learns about a child
	 * through the scan callback, which hands it a name, some bytes and this
	 * - so the result is the only channel that reaches it. Putting the index
	 * in the composed name instead would have changed what every dump
	 * filename and every finding is called, to carry one number.
	 *
	 * Appended rather than inserted, like every other field here: a caller
	 * built against an older header still reads the ones it knows.
	 */
	uint32_t entry_of;

	/*
	 * WHAT THE PRODUCER SAID THIS OBJECT IS - enum kof_entry_kind.
	 *
	 * Beside entry_of because a host needs both and for the same reason:
	 * the FORMAT of decoded content is almost always KOF_FMT_UNKNOWN, so a
	 * host deciding what to offer for an object cannot decide it from the
	 * format alone. "Disassemble" is right for a payload a decoder peeled
	 * out of a stub and wrong for a page description stream, and both
	 * arrive formatless.
	 *
	 * KOF_ENT_UNKNOWN when nothing said, which is the honest default and
	 * is what an unidentified blob genuinely is.
	 */
	uint32_t entry_kind;

	/*
	 * THE PACKER OF THIS OBJECT, AS TWO VALUES. The engine composes no text from them:
	 * kof_packer_label (verdictor/verdict.h) is the one place that does, for a screen.
	 *
	 * `opened_by` is the NAME of the module that opened this object - the word it declared
	 * with KOF_TARGET_CONTENT: "UPX", "MPRESS", "VMProtect"; for a container or a carve the
	 * same declaration, "Deflate", "OVBA", "Overlay" (the step is opened_by_packer and
	 * `level`, not a word in the name). NULL when nothing opened it, or when the module
	 * that did declared no content. Every module of one packer declares the same word, so a
	 * packer has one name whichever of its modules opened the file and whether or not it
	 * could read a version.
	 *
	 * IT NAMES WHAT THE OBJECT IS, NOT WHERE IT CAME FROM. 111.exe IS an MPRESS file; what
	 * MPRESS hands back is a VMProtect one. Written as "which module produced this", every
	 * row said the layer ABOVE it, so the name is on the object the module opened (the first
	 * module to produce a child from it), not on the child.
	 *
	 * Points into the loaded database: valid for as long as the engine is open.
	 */
	const char *opened_by;

	/*
	 * AND THE VERSION OF THAT PACKER, as the module READ IT FROM THE BINARY - "3.95",
	 * "2.12-2.19 LZMA", "<= 3.8" - or NULL when it could not or did not look. The version
	 * alone: no format and no name (the host refuses a module's build string that carries a
	 * ':' or '?', a format word or the module's own name, and the object then has none).
	 *
	 * WHY A FACT ABOUT THE OBJECT AND NOT A DEBUG NOTE. It decides what the rest of the
	 * numbers mean: MPRESS writes no version anywhere, and its seven known builds put the
	 * packed section, the fix stub and the coding at different offsets from the entry, so a
	 * module that reads them without settling the build is reading whatever is there. A note
	 * is dropped unless somebody asked for notes.
	 *
	 * A RANGE IS AN HONEST ANSWER. "2.12-2.19" is what the evidence supports when several
	 * builds share a stub layout. RetDec's tables read the same way - see THIRD-PARTY.md.
	 *
	 * Valid for the duration of the callback, like everything else here.
	 */
	const char *packer_build;

	/*
	 * Was this object opened by a packer module (the file on disk that an
	 * unpacker recognised), as opposed to produced by one - which is its
	 * `level` (KOF_LEVEL_UNPACK, the one carrier; the field that said it a
	 * second time is gone, 2026-11-24). Both are true of a packed sample and
	 * they are different objects: this marks the file, the level marks what
	 * came out of it.
	 */
	uint8_t  opened_by_packer;
	/*
	 * THE EMULATOR RAN ON THIS OBJECT AND SOMETHING CAME OUT.
	 *
	 * Published rather than kept inside the scan, because it answers a
	 * question every reader of a result asks and none of them can work out
	 * for themselves: kofviewer offers "unpack with the emulator" as an
	 * action, and without this it offers it again on an object that has
	 * already been unpacked that way - spending a second run of up to 268
	 * million instructions to produce the children that are already on the
	 * tree beside it.
	 *
	 * SUCCESS ONLY, AND THAT IS THE WHOLE OF ITS MEANING. A run that
	 * produced nothing leaves this zero, so the action stays available: a
	 * failed run says the emulator did not reach anything THIS TIME, which
	 * a larger budget or a later build may change, and marking it would
	 * turn "we tried" into "there is nothing here". The two are different
	 * claims and only one of them is true.
	 */
	uint8_t  emu_unpacked;

	/*
	 * THE SYMBOL RECORDS THIS OBJECT IS TO BE READ WITH, when its own bytes
	 * cannot produce them.
	 *
	 * Only a RENDERING carries these. A normalised view's headers describe
	 * the file before the transform, so every offset in them is stale
	 * wherever something collapsed ahead of it and the builder finds
	 * nothing: measured on a static bot, the file yields 677 records and
	 * its view yields zero - no SYM_EXP and no SYM_IMP at all, which is the
	 * half of an object a similarity question is most often about.
	 *
	 * So the producer hands them over, and the engine hands them on. A host
	 * that builds its own block - kofviewer does - must prefer this one,
	 * for the reason every other field here exists: a second answer
	 * computed from what the host can see drifts from the engine's, and
	 * both look authoritative.
	 *
	 * And an object whose block the engine COMPLETED (an import a module
	 * reported) carries that block: the engine's own, read in place.
	 *
	 * BORROWED FOR THE CALL. The bytes belong to the object and are valid
	 * until the callback returns; a host that wants them afterwards copies
	 * them, as it already copies the regions. NULL and 0 for everything the
	 * engine did not render or complete.
	 */
	const uint8_t *syms;
	uint32_t n_syms;

	/*
	 * THE UNITS OF THE PARENT'S CUT THAT A VIEW'S DECODE REWROTE, in this object's own
	 * offsets, sorted and apart. A view is cut again by what its bytes hold, and a decoded
	 * payload is not what the parent's strings were, so the cut would come out different -
	 * these are the units it leaves whole. A host that cuts a view into blocks passes them
	 * to the cut (kof_scan_cut.fixed) for the reason every field here exists: the units it
	 * shows are the ones the scanner credits.
	 *
	 * BORROWED FOR THE CALL, like syms. NULL and 0 for everything but a view whose decode
	 * rewrote something.
	 */
	const struct kof_range *fixed;
	uint32_t n_fixed;

	/*
	 * WHAT EACH DIAGNOSE MADE OF THIS OBJECT, when the caller asked - see
	 * kscan_explain. NULL and 0 otherwise.
	 *
	 * THIS IS NOT THE LISTING THAT WAS REMOVED, and it is not a way to ask what
	 * a file does: a diagnose is a step and the verdict is the answer. It is for
	 * a tool that helps someone WRITE a rule, which has to see the step to build
	 * on it. Opt-in for that reason, and costed as the scan's own analysis: it
	 * runs the diagnoses no verdict reads, so it is not free and no scan asks
	 * for it by default.
	 *
	 * BORROWED FOR THE CALL, like syms: valid until the callback returns - the
	 * array and what it holds. The one exception is each `name`, which is the
	 * database's own string and lives as long as the engine does, so a host that
	 * copies the array keeps names that are still good.
	 */
	const struct kof_diag_report *diag;
	uint32_t n_diag;

	/*
	 * THE OBJECT'S WHOLE VALUE-FLOW GRAPH, when the caller asked - see kscan_explain,
	 * same opt-in as `diag` above and built by the same analysis (this is every node
	 * that analysis made, not the ones a diagnose's tree bound). NULL and 0 otherwise.
	 *
	 * BORROWED FOR THE CALL, like `diag`: valid until the callback returns.
	 */
	const struct kof_diag_lineage_rec *lineage;
	uint32_t n_lineage;
	/* every input of every record (kof_diag_lineage_rec.in_first, n_all), borrowed the same way */
	const struct kof_diag_lineage_in *lineage_in;
	uint32_t n_lineage_in;
	/*
	 * WHAT THE NODE TABLE'S MANAGEMENT DID, by class (kgenome_diag_scan_drops): nodes refused a slot because the table or the ledger was full,
	 * and nodes the keep rule dropped afterwards - on no link with a capability, or with no capability - none of them named by a loaded
	 * diagnose. Zero when the table never filled. Set for every object the diagnose scan read, whether or not the report was asked for.
	 */
	uint32_t nodes_refused, nodes_dropped_unlinked, nodes_dropped_nocap;

	/*
	 * REGIONS THE PRODUCER DECLARED, when nothing could parse them out.
	 *
	 * Empty for almost every object: a file is identified and its parser
	 * says where its parts are. A NORMALISED VIEW is the exception, and it
	 * is an exception a reader cannot recover on its own. The view keeps its
	 * parent's header byte for byte, so anything that identifies it from its
	 * bytes gets an ELF or a PE and believes the offsets in that header -
	 * which describe the parent, before the padding came out. The regions it
	 * computes are then off by however much was collapsed before them.
	 *
	 * Reported here so a host does not have to guess. kofviewer had exactly
	 * that fault: it re-identified every object it was given, so a view's
	 * data region was drawn at the parent's offsets, landed partly in kept
	 * code, and showed the padding there as though the view still carried
	 * it.
	 */
	struct kof_scan_region {
		uint32_t mask;      /* the region bit, in the parent's vocabulary */
		uint64_t off, len;  /* where it is in THIS object */
	} region[KOF_MAX_REGIONS];
	uint32_t n_region;
	/* Which format's region vocabulary region[].mask is written in - the
	 * PARENT's. A bit is meaningless without it: 1u << 5 is UNCLAIMED in an
	 * ELF and OVERLAY in a PE. Zero when n_region is zero. */
	uint8_t  region_fmt;

	/*
	 * WHAT LANGUAGE THIS OBJECT IS, when a reading of its bytes would say
	 * something else.
	 *
	 * The same problem region[] is here for, one field along. A normalised
	 * script is declared its parent's format, and its LANGUAGE is the
	 * parent's too - but the decode rewrites the view's own text, so a host
	 * that identifies the bytes it was handed can come back with a
	 * different answer: a shell dropper whose payload decodes to PHP reads
	 * as PHP. The engine scans it as the shell script it is a view of, and
	 * a host that re-sniffs then contradicts the verdict it was given -
	 * kofexaminer printed "skipped: targets another kind of this format"
	 * beside a rule the engine had just fired.
	 *
	 * `subtype` is the format's own vocabulary, as ctx->subtype carries it;
	 * `subfamily` is the script family. Both are meaningful only when
	 * `lang_known` is set, which is when the producer declared them.
	 */
	uint8_t  subtype;
	uint8_t  subfamily;
	uint8_t  lang_known;
	/*
	 * APPENDED: the object's own diagnose analysis ran out of its budget and the
	 * object is NOT marked broken, because it opened into a child that carries the
	 * evidence (a packer's stub: the emulate route spent its instructions on it).
	 * What would have been `KOF_BROKEN_LIMIT` is said here instead, for -v and an
	 * examiner; kof_stats.analysis_moot counts them. Zero for every other object,
	 * and always zero on one whose cut was its ONLY analysis (that one is LIMIT).
	 */
	uint8_t  analysis_moot;

	/*
	 * THE OBJECT'S VERDICT, when it has diseases: `has_verdict` is 1 and
	 * `verdict` is the finding composed from them (kof_verdict_make), carrying the
	 * ids of the diagnoses that matched and of the diseases they and the modules
	 * declared - see the last fields of struct kof_finding. Detection is at least
	 * one disease; the name is a function of the diseases' type and behaviour and
	 * nothing else.
	 */
	struct kof_finding verdict;
	uint8_t has_verdict;
	/*
	 * NON-ZERO WHEN THE SET OF DISEASES THE VERDICT WAS READ FROM MAY BE MISSING ONE:
	 * an allocation failed, or a diagnose that was going to be asked could not say
	 * because a limit was reached on the analysis it reads. A 'no' from such a diagnose
	 * is not evidence. With no verdict and nothing else found the object is marked
	 * broken; this says so for an object that has findings or a verdict already.
	 */
	uint8_t verdict_incomplete;
	/* APPENDED LAST (ABI: a host rebuilds; nothing precedes it that moved): the catalog facts of the verdict, see
	 * struct kof_verdict_cat. All zero for a verdict made of diseases only and for an object with none. */
	struct kof_verdict_cat cat;
	/*
	 * APPENDED (owner, 2026-11-17, the gate of a signature): WHAT THE PARSE SAID WAS WRONG WITH THIS OBJECT, as the engine
	 * holds it - the anomaly word of the object's own view (kof_parser.anomalies over ctx->file_header; for a normalised view
	 * that is the parent's description it inherits, never a parse of the view's bytes) and the format whose parser names its
	 * bits (kof_parser_of(anomaly_fmt)->anomaly_name). KOF_FMT_UNKNOWN and 0 for an object the engine keeps no view of. The
	 * word a signature's anomaly condition is answered from (scanners/objctx_diag_gate.c), so a tool that offers the
	 * conditions offers exactly what the engine will check.
	 */
	uint8_t  anomaly_fmt;
	uint64_t anomalies;
	/*
	 * APPENDED (owner, 2026-11-18: "chỉ là cái đoạn string lấy được kiểu payload được thực thi"): THIS NORMALISED VIEW STANDS
	 * FOR ITS PARENT in a tree a person reads. Set on one kind of object only: the view (KOF_LEVEL_NORMALIZE) of a payload the
	 * script route carved because it is executed (an island: the resolved argument of eval/assert/create_function/..., kind
	 * KOF_ENT_SCRIPT, level EMBEDDED, KOF_XF_EVALUATED; objctx_script.c decides it where the view is made). A host shows the view's row in place of
	 * its parent's; the parent is still scanned and still reported (its `broken`, its verdict, its other children).
	 * Zero for every other object: a file's own view, a PE or ELF view, a container entry, an island with no view.
	 */
	uint8_t  stands_for_parent;
	/*
	 * APPENDED (owner, 2026-11-18: a PE/ELF must never be shown as "not parsed"): THE IMAGE DESCRIPTION THE ENGINE HOLDS
	 * for an ELF or PE object (ctx->file_header, a struct kgenome_elf_info or kgenome_pe_info of image_len bytes, the
	 * format being image_fmt) and its entry's file offset (KGENOME_NA when it has none). A declared RAW child (an emulator layer
	 * snapshot) has no description (image NULL, image_fmt KOF_FMT_UNKNOWN) but has an entry: where its layer began, as an offset
	 * of the child's bytes, or KGENOME_NA (owner, 2026-12-15). For a normalised view it is the
	 * parent's description moved through the view's own boundary table (kgenome_pe_info_remap / kgenome_elf_info_remap,
	 * scan_norm.c), never a parse of the view's bytes, whose header still describes the parent. Valid for the duration of
	 * the callback, as syms is, AND ITS TABLES WITH IT (seg, sec, sec_link, sec_info, or sec: pointers into a block the engine
	 * frees at the end of the object): a host that keeps it keeps kgenome_elf_info_pack / kgenome_pe_info_pack of it, not the bytes
	 * (image_len) alone. NULL, 0 and KOF_FMT_UNKNOWN for every other object, and for a view the
	 * engine could not carry one for (the copy was refused by memory).
	 */
	const void *image;
	uint32_t    image_len;
	uint8_t     image_fmt;
	uint64_t    image_entry_off;
	/*
	 * APPENDED (owner, 2026-11-23: "trích xuất island -> norm cơ bản -> tính obf score -> norm -> scan ... trích xuất island nên là một nhánh
	 * trong loop đệ quy"): THE OBFUSCATION SCORES OF A SCRIPT OBJECT, made once by the SCORE stage of its own pipeline (scan_forms.c,
	 * sx_script_score), after its parse and before its normalised view and its detection. The ONE carrier of the scores: an island the
	 * evaluator carved is a child of the tree and carries its own (kind KOF_OBF_ISLAND), so a host lists a file's islands by reading its
	 * children's results, never by asking for a second scoring. Borrowed for the callback, like `lineage`.
	 */
	struct kof_obf_set obf;
	/* APPENDED 2026-11-23: how this object came from its parent (enum kof_child_level, stamped once by oc_kid_push: NONE for a root;
	 * a module's is its KOF_ANALYZE_STEP), what the step did to its bytes (KOF_XF_*, 0 a window; the bits of both when two productions
	 * met, kof_stats.child_reused), the last decoder's method (enum kuncoat_method) and who made the content that survived (the module's
	 * KOF_TARGET_CONTENT, NULL for the host; valid while the engine is open). One carrier: an object a packer produced is level UNPACK. */
	uint8_t  level;
	uint32_t xf, xf_method;
	const char *made_by;
	/* APPENDED 2026-12-15 (design kofeng-emulator-events-v1, step 1): WHAT EACH FORCED EMULATED RUN OF THIS OBJECT DID, one profile a
	 * run in the order run (struct kof_emu_profile, kofemuprof.h). Borrowed for the callback, like `lineage`; NULL and 0 for an object
	 * no forced run (KOF_EMU_ONLY) was made on. */
	const struct kof_emu_profile *emu_profile;
	uint32_t n_emu_profile;
};

/* enum kof_broken, why an object was not finished: <kofmod/kofbroken.h>, the one vocabulary the host and a module share. */

/*
 * WHAT THE VERDICTOR IS GIVEN to name an object: the diseases it has, resolved to
 * their type and behaviour, the ids of the diagnoses that matched, and the two
 * facts about the object a name carries. The scanner fills it; the verdictor reads
 * nothing else of the scan.
 *
 * `name` is the behaviour as the database spells it ("flood-network/raw-header"),
 * NULL when the database does not name the id; `type` is a kof_maltype, or 0xff
 * when it is not known.
 */
struct kof_verdict_disease {
	uint32_t    id;
	uint8_t     type;
	const char *name;
};

struct kof_verdict_in {
	const struct kof_verdict_disease *dis;
	uint32_t n_dis;
	const uint32_t *diag;   /* ids of the matched diagnoses that declare a disease */
	uint32_t n_diag;
	uint8_t fmt;            /* enum kof_format of the object */
	uint8_t arch;           /* enum kgenome_arch */
};

#endif /* KOFRESULT_H */
