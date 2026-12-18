/*
 * detectors/linkage/kofdiag.h - the matcher of a diagnose: does the code an
 * object holds do what a diagnose says.
 *
 * LINKAGE is the quality of the links between nodes. What it reads is built by
 * the genotyping of the object (libgenome/phenotype/diag_scan.h, included
 * here so a caller of the matcher sees the whole of it); what is here walks a
 * diagnose tree over those nodes and names the result.
 *
 * SEPARATE FROM THE BYTE MATCHERS, which are the other half of detection: they
 * ask what the BYTES are - a declared pattern, a block's similarity - and this
 * asks what the CODE DOES. They fail in different places, which is the only
 * reason to carry both: a recompile defeats the first and leaves the second; a
 * packer defeats the second and leaves the first once the payload is out.
 */

#ifndef KOFENG_KOFDIAG_H
#define KOFENG_KOFDIAG_H

#include <phenotype/diag_scan.h>
#include "../../analyzers/parsers/binaries/funcs.h"
#include <stdint.h>

#include "../../kofcore/koftypes.h"
#include "../../kofcore/kofmod/kofsig.h"   /* struct kof_obj_ctx */
#include "../../kofcore/kofcore.h"            /* kof_buf */
#include "../../kofcore/kofmod/kofdiagtree.h"

/*
 * DOES THIS DIAGNOSE CARRY THIS NAME - read at a call site its tree BOUND,
 * across every place the tree matched, and at no other.
 *
 * ONE NAME, because a list is the module's to compose: any is `||` and all is
 * `&&` over this, as kof_find_str_any and _all are over kof_find_str, and a
 * list passed across the module boundary is an array of pointers that a
 * position-independent module cannot keep out of writable data (measured: five
 * names put 40 bytes in .data and the builder refused the module).
 *
 * A name is a place a name was SEEN: a module that places a probe on two
 * symbols has two matches of the same tree with a name each, and both names
 * are carried. A diagnose that did not match at all carries nothing.
 *
 * kgenome_diag_str_at and _count are the ones that walk the list by capability,
 * for a caller that wants the list itself; THIS is the one a verdict reaches.
 */
int         kof_diag_scan_name(struct kgenome_diag_scan *,
			       const struct kof_diag *, const char *name);
/*
 * DOES THIS OBJECT CARRY THIS DIAGNOSE. 1 or 0, and on 1 the node each of
 * the diagnose's nodes bound to is written to `bind_out`, in the order the
 * diagnose declares them. That is what a signature joins two diagnoses on -
 * see the note on kof_diag_share, which asks for a node of a given
 * capability that both of them bound.
 *
 * `bind_out` must have room for the diagnose's node count; NULL asks for the
 * bit alone, which is what kof_diag() costs.
 *
 * THE SCAN IS NOT const (2026-11-14): a child linked to its parent through nodes
 * in between is found over the value-flow graph, which is built on the first
 * ask and kept by the scan (charged to its ledger, like the join's), and the
 * matcher's scratch is charged there while it runs.
 */
/*
 * DOES A NODE OF `cap` BOUND BY `b` REACH ANY NODE BOUND BY `a`, following
 * value-flow links - the transitive join a verdict asks. See the note in
 * kofdiag.c. The bind arrays are what kof_diag_match returned.
 */
int kof_diag_flow_join(struct kgenome_diag_scan *, uint16_t cap,
		       const uint16_t *a_bind, uint8_t na,
		       const uint16_t *b_bind, uint8_t nb);

int kof_diag_match(struct kgenome_diag_scan *, const struct kof_diag *,
		   uint16_t *bind_out, uint8_t *n_bind);

/*
 * THE MATCHER WITH THREE ANSWERS. A 0 from kof_diag_match is an answer only when
 * the scan it reads is whole; when a limit was reached on it (the node store
 * filled, a run was stopped while it was still going) the calls past that point
 * are not in the graph and "no" would be a guess presented as a fact.
 *
 *   KOF_DIAG_MATCH_YES      1   it matched (a match is evidence however full the scan)
 *   KOF_DIAG_MATCH_NO       0   it did not, and the scan was whole
 *   KOF_DIAG_MATCH_UNKNOWN -1   it did not match, and a limit was reached: cannot say
 *                               (a limit of the scan, or of this match: the work
 *                               bound of a link through nodes in between, a join's
 *                               walk, scratch the ledger refused - see kofdiag.c)
 *
 * kof_diag_match stays the plain boolean for a caller that only asks "found".
 */
#define KOF_DIAG_MATCH_NO       0
#define KOF_DIAG_MATCH_YES      1
#define KOF_DIAG_MATCH_UNKNOWN (-1)
int kof_diag_match_known(struct kgenome_diag_scan *, const struct kof_diag *,
			 uint16_t *bind_out, uint8_t *n_bind);

/*
 * SERIALISE THE GRAPH INTO THE RECORD BLOCK A RULE READS - see
 * kofmod/kofdiagtree.h. Returns the bytes written, or 0.
 *
 * A COPY, and deliberately: the engine's node array is its own working state
 * and grows while the analysis runs, while a rule reads a block that does not
 * move under it. The cost is bounded by the DATABASE rather than the object -
 * the graph has already been pruned to the capabilities some diagnose named.
 *
 * A RECORD CARRIES TWO LINKS (KOF_GR_IN_FIT), a node of the scan up to four. A
 * node with more has its first two written and the scan is noted
 * KGENOME_TRUNCATED: the scan is therefore not const, and the cut is read where
 * every other cut of the graph is (kof_scan_incomplete).
 */
uint32_t kof_diag_graph_build(struct kgenome_diag_scan *s, uint8_t *out,
			      uint32_t cap);

/*
 * READ ONE DIAGNOSE RECORD, as carried in a diag-<kind>.kdig pack. 1 on success, 0 when the bytes do not add up - and a
 * file that does not add up is refused WHOLE. The caller owns `node` and
 * `name`; nothing here allocates, so a load cannot fail halfway and leave
 * something to free.
 */
/*
 * THE STORAGE A RECORD IS LOADED INTO - one concept, the caller's: the node
 * array, the name and the string store beside the signs, each with its capacity.
 * `needs` may be NULL (with needs_cap 0) for a caller that wants no sign words.
 */
struct kof_diag_store {
	struct kof_diag_node *node;
	char                 *name;
	char                 *needs;
	uint32_t              name_cap;
	uint32_t              needs_cap;
	uint8_t               max_node;
};

int kof_diag_load(kof_buf rec, struct kof_diag *out, const struct kof_diag_store *st);

/* What kof_diag_load will take of a store for this record: the nodes it declares (`*n_node`, 0 for a form) and the bytes of
 * the string store (the answer, at least 1). Bytes that do not add up answer the record's length plus one (and no node when
 * the node part is what does not): such a record is refused by the load anyway. */
uint32_t kof_diag_needs_bound(kof_buf rec, uint32_t *n_node);

/* Give back the detection form a loaded record holds (KDIG_SEC_FORM); a graph record holds none. The engine does this
 * for every diagnose it loaded when it is freed; a caller that loads a record itself does it when it is done. */
void kof_diag_form_free(struct kof_diag *d);

/*
 * IS THIS GATE CONDITION ONE THE ENGINE'S OWN TABLES NAME (KOF_FACT_ANOMALY, KOF_FACT_NUCLEO): an anomaly is a format the
 * parser table has and a bit its parser names (kof_parser_anomaly_bit); a capability is one nucleo names, never NONE. 1 or
 * 0; a fact that is not a gate condition answers 1 (its value is the fact's own business). The ONE check, asked by the
 * source reader (databases/diagsrc_resolve.c) and by the loader for every record: a file can say anything.
 */
int kof_diag_gate_valid(uint16_t fact, uint64_t val);

/*
 * THE LEAVES OF A DETECTION FORM THAT NAME THE ENGINE'S OWN TABLES (pack/diagform.h, KOF_FORM_M_FACT, KOF_FORM_M_ANOMALY):
 * a fact leaf names a fact the engine publishes with a comparison that fact takes (kof_diag_fact_op_ok), and not the two
 * gate facts, which have leaves of their own; an anomaly leaf names a format and a bit its parser names
 * (kof_diag_gate_valid). 1 when every leaf does, else 0. The ONE check, asked by the loader for every record and by the
 * source reader (databases/diagsrc_form_resolve.c) for every source, after kof_form_check.
 */
struct kof_form;
int kof_diag_form_leaves_valid(const struct kof_form *f);

/*
 * WHAT A FACT'S VALUE IS FOR ONE OBJECT - the ONE carrier of it (owner, 2026-11-25: the file metadata a draft states).
 * The gate compares a condition against it (oc_diag_fact_holds, scanners/objctx_diag_gate.c) and the viewer seeds a draft's row
 * from it, so the two cannot read a number two ways. Answers KOF_FACT_ENTRY_PERM, KOF_FACT_SECTIONS, KOF_FACT_SEGMENTS,
 * KOF_FACT_IMPORTS, KOF_FACT_EXPORTS and KOF_FACT_ENTRY_POINT of an ELF (a valid parse) or a PE; 1 with *val set, 0 when the
 * object has no answer (another format, a fact it does not have, a fact not listed here). SEGMENTS is the program headers an
 * ELF declares (phnum after clamping, as SECTIONS is shnum; a PE has none), ENTRY_POINT the entry its header declares in the
 * format's own word (e_entry, AddressOfEntryPoint), all four new facts compared by equality. The two symbol facts count the
 * halves of the object's symbol block (`sym`, `sym_n`: the scanner's oc_syms, a tool's copy of the same block); no block is
 * no symbols (0), and a block the cap cut (kof_sym_truncated) is no answer - a count of what was kept is not the file's.
 */
struct kof_diag_fact_req {
	const struct kof_obj_ctx *ctx;
	const uint8_t            *sym;
	uint32_t                  sym_n;
};
int kof_diag_fact_value(const struct kof_diag_fact_req *rq, uint16_t fact, uint64_t *val);

/*
 * THE COMPARISON A CONDITION STATES (owner, 2026-11-25: "toán tử thì click vào hiển thị lên cái menu gồm ==, >, <, >=, <=").
 *
 * TODO(owner): the encoding. Default implemented: the operator is the top four bits of the condition's fact
 * (KOF_FACT_OP_SHIFT), so a condition is still (u16 fact, u64 val) - no record layout and no version moved - and an older
 * engine REFUSES it: its loader and its reader both reject a fact >= KOF_FACT_COUNT. Zero is the fact's own comparison
 * (SIZE_MIN >=, the counts ==), and the reader writes an operator equal to it as zero (kof_diag_fact_canon), so
 * KOF_DIAG_HAS_ATTRB(KOF_FACT_SIZE_MIN, n) and KOF_DIAG_HAS_ATTRB(KOF_FACT_SIZE_MIN | KOF_FACT_OP_GE, n) are one record,
 * the record every older source already makes. Spelled in a source as a word joined to the fact with `|`. Alternative:
 * a fact per comparison (SIZE_MAX, SECTIONS_MIN...), which multiplies the facts by five.
 *
 * Only the numeric facts take one (kof_diag_fact_op_ok): KOF_FACT_SIZE_MIN, _SECTIONS, _SEGMENTS, _IMPORTS, _EXPORTS.
 * kof_diag_fact_cmp is the ONE comparison the gate makes and kof_diag_op_name the one spelling a tool shows.
 */
enum kof_diag_op {
	KOF_FACT_OP_NATIVE = 0,
	KOF_FACT_OP_EQ, KOF_FACT_OP_GT, KOF_FACT_OP_LT, KOF_FACT_OP_GE, KOF_FACT_OP_LE,
	KOF_FACT_OP_COUNT
};
#define KOF_FACT_OP_SHIFT 12u
#define KOF_FACT_OP_WORD(op) ((uint16_t)((unsigned)(op) << KOF_FACT_OP_SHIFT))

static inline uint16_t kof_diag_fact_base(uint16_t fact)
{
	return (uint16_t)(fact & ((1u << KOF_FACT_OP_SHIFT) - 1u));
}

static inline unsigned kof_diag_fact_op(uint16_t fact)
{
	return (unsigned)fact >> KOF_FACT_OP_SHIFT;
}

int         kof_diag_fact_op_ok(uint16_t fact);
uint16_t    kof_diag_fact_canon(uint16_t fact);
unsigned    kof_diag_fact_native_op(uint16_t base);
int         kof_diag_fact_cmp(uint16_t fact, uint64_t have, uint64_t want);
const char *kof_diag_op_name(unsigned op);

#endif /* KOFENG_KOFDIAG_H */
