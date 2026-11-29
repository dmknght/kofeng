#ifndef KOFENG_DIAGFORM_H
#define KOFENG_DIAGFORM_H

/*
 * pack/diagform.h - THE DETECTION FORM OF A DIAGNOSE: what a signature used to declare (string markers, a named
 * range, similarity blocks) and to compute in its kof_scan (and / or / not over the answers), as one value.
 *
 * ONE REPRESENTATION for every owner of it: the source reader's resolver (databases/diagsrc_form.c) FILLS a
 * struct kof_form, ksigbuilder writes it as the KDIG_SEC_FORM sections of the record, the pack loader READS it back
 * (kof_diag_load), the engine's evaluator walks it, and the editor's Generate reaches it through the source. The
 * encoder and the decoder are the two functions below and nothing else spells the wire layout.
 *
 * WHAT A FORM ASKS AND WHO ANSWERS. A MATCHER is one question: "FIND" (the markers it names, searched in a region
 * mask - all of them, any of them, at least `thresh` of them - or one marker at an offset counted from the object's
 * start, entry point or end) or "SIM" (every block it names scores at least `pct` percent). The engine answers a
 * FIND with the pattern matcher over the extents of the mask (the search a module's kof_find_str asks) and a SIM
 * with the similarity set's kof_mutation_pct; this layer only says WHAT is asked. An EXPRESSION is a tree of
 * leaf (a matcher), not, and, or over the matchers, in an array whose children come before their parent, the root
 * last: evaluated depth first with the C operators' short circuit, a matcher answered at most once per object.
 *
 * THE WIRE, little endian, a stream of items [tag u8][len u16][body] cut into KDIG_SEC_FORM sections of at most 255
 * bytes (the loader concatenates the bodies; a cut may fall anywhere):
 *
 *   STR   (1)  kind u8 (KOF_STR_LITERAL | KOF_STR_HEX), flags u8 (KOF_STR_*), then the bytes of the literal or the
 *              compiled hex program (what a .ksig pack's string pool holds, so one matcher reads both)
 *   FIND  (2)  rule u8, thresh u8 (MULTI, RANGE_MULTI), anchor u8 (AT, RANGE_*), nargs u8, mask u32 (a RANGE_* rule: the
 *              span, end - start), at i64, then nargs string indices
 *   BLOCK (3)  mask u32, reserved u8 (0; it was the normalizer, removed 2026-10-31: any other value is refused), side u8, n_hash u16, then n_hash u32
 *   SIM   (4)  pct u8, nargs u8, then nargs block indices
 *   EXPR  (5)  n u8, then n x { op u8, a u8, b u8 }
 *
 * A CONDITION LEAF THAT IS NOT A SEARCH (owner, 2026-11-26: "Các cái metadata hay là các cái khác cũng phải được gọi trong
 * condition"): a FACT (file metadata or the file format, with its comparison: the condition KOF_DIAG_HAS_ATTRB states, as
 * a named leaf) and an ANOMALY (one bit of the object's anomaly word, the condition KOF_DIAG_HAS_ANOMALY states) are
 * matchers too, answered by the gate's own functions (oc_diag_fact_holds, oc_diag_gate_shape). TODO(owner): the encoding.
 * Default implemented: a FIND item whose rule says which (KOF_FORM_R_FACT, KOF_FORM_R_ANOMALY), no markers (nargs 0, so
 * the item is 16 bytes), the mask slot the fact word (enum kof_diag_fact | KOF_FACT_OP_WORD; 0 for an anomaly) and the at
 * slot the value ((format << 32) | bit for an anomaly). No item, field, layout or version moved, and an older engine
 * REFUSES the record, never skips the leaf: its decoder wants a FIND of 17 bytes or more (one marker at least), and its
 * check knows no rule past KOF_FORM_R_RANGE_MULTI. A leaf names no marker and no block, so it is asked at whichever stage
 * the rest of the form is.
 *
 * A METADATA LEAF IS A QUERY (owner, 2026-11-29: "Metadata là query trong quá trình xử lý conditional chứ không phải là declare ...
 * Metadata là phải dùng macro để gọi kết quả"): ONE comparison, "<group>.<attribute> <operator> <value>", answered by the engine's one
 * query function (kof_meta_query, detectors/linkage/kofmeta.h). A FIND item of its own length and the rule KOF_FORM_R_QUERY:
 *
 *   QUERY (2)  rule u8 (11), group u8, op u8, n_val u8, attr u16, field_on u8, arith u8, field u16, num u64, id u8, then n_val x
 *              { tag u8, len u8, bytes[len] } (tag: enum kof_meta_vtag; NUM: 8 bytes, the value; TEXT: the name; ANY / NONE / INVALID:
 *              none). `id`: the leaf's object ID, 0 for none ("any"), 1..255 the number a source and a panel show (kofmeta.h, OBJECT IDS).
 *
 * RULE 10 IS RETIRED (metaid 2026-11-29, owner: an ID byte in the query, no version bump): it was the same query without the ID byte.
 * Its record is refused whole with that sentence, never read as a query of a shifted layout; rule 11 is the query with it, which an
 * engine before it refuses as a rule it does not know.
 *
 * TODO(owner): the encoding. Default implemented: a FIND item, so no item, field, layout or version moved, and an older engine REFUSES
 * the record, never skips the leaf: its decoder reads a FIND of 17 bytes or more as 16 bytes and `nargs` (byte 3, here n_val) markers
 * and refuses any other length - a query is 19 bytes (its rule included) and at least 2 a value, always longer than 16 + n_val - and its check knows no
 * rule past KOF_FORM_R_RANGE_MULTI. A query must fit one item's u16 length (kof_form_query_check), or it is refused, never cut.
 * RULE 9 IS RETIRED: it was the declared metadata block (KOF_DIAG_META: a selector, clauses and a chain; metaeng 2026-11-29, replaced
 * the same day by the owner's query design). A record carrying it is refused whole with that sentence.
 *
 * Matchers are numbered in the order their FIND and SIM items appear, strings and blocks in the order of theirs. A
 * stream, an index or an expression that does not add up is REFUSED WHOLE by the decoder (a form half read is a
 * diagnose that matches something its author did not write); every bound below is a hard limit that fails with a
 * reason and never cuts (CLAUDE.md rule 4: it bounds the cost of a hostile record, it deletes no evidence).
 */

#include <stddef.h>
#include <stdint.h>

/*
 * THE TABLES OF A FORM GROW WITH WHAT IT HOLDS (owner, 2026-11-26: "số lượng phần tử trong từng condition cũng không được limit như trước
 * mà phải cấp phát động"): str, match, block and node are allocated to their count (kof_form_add_*), and a matcher's names to theirs. What
 * bounds a count is the WIRE's field that carries it, and nothing else: a marker, a block and a matcher are named by an index of one byte
 * (FIND and SIM arguments, an EXPR leaf), a matcher lists its names with a count of one byte, the expression counts its nodes in one byte.
 * Past a width the reader and the decoder refuse with the reason; nothing is cut. The cost of a hostile record is bounded by the stream
 * (KOF_FORM_MAX_WIRE) and the engine's ledger (the load's heap is charged, keng_open). Was 64 markers, 64 matchers, 32 blocks, 16 names a
 * matcher and 128 nodes: fixed arrays, not the record's limits. A wider count needs a wider field, which is a layout change (the owner's).
 */
#define KOF_FORM_MAX_STR    256u   /* a marker index is one byte (FIND arguments) */
#define KOF_FORM_MAX_MATCH  256u   /* a matcher index is one byte (an EXPR leaf) */
#define KOF_FORM_MAX_BLOCK  256u   /* a block index is one byte (SIM arguments) */
#define KOF_FORM_MAX_ARG    255u   /* the count of names a matcher lists is one byte (FIND / SIM nargs) */
#define KOF_FORM_MAX_NODE   255u   /* the expression's node count is one byte (EXPR n) */
#define KOF_FORM_MAX_WIRE   65536u /* the whole stream of one diagnose */
#define KOF_FORM_HASH_MAX   128u   /* KOF_MUTATION_MAX_HASH */

enum kof_form_item {
	KOF_FORM_I_STR = 1,
	KOF_FORM_I_FIND = 2,
	KOF_FORM_I_BLOCK = 3,
	KOF_FORM_I_SIM = 4,
	KOF_FORM_I_EXPR = 5
};

/* What kind of question a matcher is. */
enum kof_form_match_kind { KOF_FORM_M_FIND = 0, KOF_FORM_M_SIM = 1, KOF_FORM_M_FACT = 2, KOF_FORM_M_ANOMALY = 3, KOF_FORM_M_QUERY = 4 };

/*
 * How a FIND combines its markers: kof_find_str_all, _any, _multi (>= thresh), _at.
 *
 * FIND IN RANGE (owner, 2026-11-25: "find at và find in range"; a string counts when its match STARTS in [start, end],
 * both ends included): RANGE_ALL, RANGE_ANY and RANGE_MULTI combine the markers as ALL, ANY and MULTI do, each looked up
 * with kof_match_starts in [anchor + at, anchor + at + span], and the answer returns as soon as the mode is decided (any: the
 * first hit). An offset is a range of span 0, so "at least N at an offset" is RANGE_MULTI with span 0. TODO(owner): the
 * encoding. Default implemented: three rule values and the FIND item's mask slot carries the span - no field, item length
 * or version moved, and an older engine refuses the rule ("a matcher has a rule this build does not know"). The span is a
 * u32, so a range is at most 4 GiB long (the engine holds at most 512 MiB of an object).
 */
enum kof_form_rule {
	KOF_FORM_R_ALL = 0,
	KOF_FORM_R_ANY = 1,
	KOF_FORM_R_MULTI = 2,
	KOF_FORM_R_AT = 3,
	KOF_FORM_R_RANGE_ALL = 4,
	KOF_FORM_R_RANGE_ANY = 5,
	KOF_FORM_R_RANGE_MULTI = 6,
	/* THE WIRE'S RULE OF A LEAF THAT IS NOT A SEARCH (see the head of this file): read into KOF_FORM_M_FACT and
	 * KOF_FORM_M_ANOMALY, never a FIND's rule in memory. */
	KOF_FORM_R_FACT = 7,
	KOF_FORM_R_ANOMALY = 8,
	/* 9: the retired declared metadata block (see the head of this file): refused. THE WIRE'S RULE OF A METADATA QUERY: read into
	 * KOF_FORM_M_QUERY. */
	KOF_FORM_R_BLOCK_RETIRED = 9,
	/* 10: the query before its object ID byte (metaid): refused. */
	KOF_FORM_R_QUERY_RETIRED = 10,
	KOF_FORM_R_QUERY = 11
};

/* A RANGE_* rule, and the searching rule whose combination it shares (ALL, ANY, MULTI). */
static inline int kof_form_rule_is_range(unsigned rule)
{
	return rule >= KOF_FORM_R_RANGE_ALL && rule <= KOF_FORM_R_RANGE_MULTI;
}

static inline unsigned kof_form_rule_mode(unsigned rule)
{
	return kof_form_rule_is_range(rule) ? rule - KOF_FORM_R_RANGE_ALL : rule;
}

enum kof_form_op { KOF_FORM_OP_LEAF = 0, KOF_FORM_OP_NOT = 1, KOF_FORM_OP_AND = 2, KOF_FORM_OP_OR = 3 };

/* Where an AT matcher counts its offset from: enum kof_anchor (kofsearch.h), written here so the layout does not
 * include a module header. */
#define KOF_FORM_ANCHOR_BOF   0u
#define KOF_FORM_ANCHOR_ENTRY 1u
#define KOF_FORM_ANCHOR_EOF   2u

struct kof_form_node {
	uint8_t op, a, b;           /* enum kof_form_op; LEAF: a = matcher; NOT: a = node; AND, OR: a, b = nodes */
};

struct kof_form_str {
	uint32_t off;               /* into `pool`: aligned for a hex program */
	uint16_t len;
	uint8_t  kind;              /* enum kof_pack_str_kind */
	uint8_t  flags;             /* KOF_STR_* */
};

/*
 * A METADATA QUERY IN MEMORY (KOF_FORM_M_QUERY). The numbers are kofmeta.h's (enum kof_meta_group, the attribute ids, enum kof_meta_op,
 * enum kof_meta_arith, enum kof_meta_vtag), which this layer does not read: what a query NAMES is checked by kof_meta_query_why
 * (detectors/linkage/kofmeta.h), through kof_diag_form_leaves_valid, as a fact leaf's fact is. Every count and length is the wire's byte.
 */
#define KOF_FORM_QTEXT_MAX 255u        /* a name's bytes: one byte counts them */

struct kof_form_qval {
	uint8_t  tag;               /* enum kof_meta_vtag */
	uint8_t  text_n;            /* TEXT: the name's length; else 0 */
	uint64_t num;               /* NUM: a word's value (an enum's, a flag's bit); else 0 */
	char     text[KOF_FORM_QTEXT_MAX + 1u];   /* TEXT: the name, NUL terminated (a NUL inside it is refused) */
};

struct kof_form_query {
	uint8_t  group;             /* enum kof_meta_group */
	uint8_t  op;                /* enum kof_meta_op */
	uint16_t attr;              /* the attribute (a kofmeta attribute id) */
	uint8_t  field_on;          /* a number compared with another number of the same object (Field...) */
	uint8_t  arith;             /* field_on: enum kof_meta_arith; else 0 */
	uint16_t field;             /* field_on: the attribute compared with; else 0 */
	uint64_t num;               /* a number: the value (in the attribute's fixed point), or Field...'s operand */
	uint8_t  id;                /* the object ID (kofmeta.h, OBJECT IDS): 0 none, else the number; checked by kof_meta_query_why */
	uint8_t  n_val;             /* is / has: the list */
	struct kof_form_qval *val;  /* n_val of them, owned */
};

struct kof_form_match {
	uint8_t  kind;              /* enum kof_form_match_kind */
	uint8_t  rule;              /* FIND: enum kof_form_rule */
	uint8_t  thresh;            /* MULTI: how many of the markers; SIM: the percentage */
	uint8_t  anchor;            /* AT, RANGE_*: KOF_FORM_ANCHOR_* */
	uint8_t  n;                 /* names listed: strings (FIND) or blocks (SIM) */
	uint8_t  n_cap;             /* room in `arg` (kof_form_add_match) */
	uint8_t *arg;               /* the names: marker (FIND) or block (SIM) indices; owned by the form */
	uint32_t mask;              /* FIND, not AT and not RANGE_*: the regions searched */
	int64_t  at;                /* AT: the step from the anchor; RANGE_*: the step of the range's start */
	uint32_t span;              /* RANGE_*: end - start (the wire's mask slot); 0 is one place */
	uint16_t fact;              /* FACT: enum kof_diag_fact | KOF_FACT_OP_WORD (the wire's mask slot) */
	uint64_t val;               /* FACT: the value it is compared with; ANOMALY: (format << 32) | bit (the wire's at slot) */
	struct kof_form_query *query; /* QUERY: the leaf; owned by the form */
};

struct kof_form_block {
	uint32_t mask;              /* where the block was cut from */
	uint8_t  side;              /* enum kgenome_mutation_side */
	uint16_t n_hash;
	uint32_t first;             /* into `hash` */
};

struct kof_form {
	uint16_t n_str, n_match, n_block, n_node;
	uint16_t cap_str, cap_match, cap_block, cap_node;     /* rows allocated: the tables grow (see KOF_FORM_MAX_STR) */
	struct kof_form_str   *str;
	struct kof_form_match *match;
	struct kof_form_block *block;
	struct kof_form_node  *node;
	uint8_t  *pool;             /* the markers' bytes (owned) */
	uint32_t  pool_n, pool_cap;
	uint32_t *hash;             /* every block's hashes, one after the other (owned) */
	uint32_t  n_hash, hash_cap;
	/* The engine's: where block 0 sits in the similarity set (loader writes it, nothing else reads it). */
	uint32_t  blk_base;
	/* How many of the matchers are SIM: a form with any is answered by the similarity stage, one with none by the
	 * detect stage. A form of strings AND blocks (owner, 2026-11-26: one condition over every kind of leaf) is answered
	 * at the similarity stage, its markers searched there in the same object (see oc_diag_forms). */
	uint16_t  n_sim;
};

/* An empty form: the resolver and the decoder start from it. Returns NULL for want of memory. */
struct kof_form *kof_form_new(void);
void kof_form_free(struct kof_form *f);

/* Append a marker and return its index, or -1 when the table is full, the bytes are too long for their kind or memory
 * is refused. `flags` are KOF_STR_*; a hex program is placed at an offset KOF_HEX_PROG_ALIGN divides. */
int kof_form_add_str(struct kof_form *f, uint8_t kind, uint8_t flags, const uint8_t *p, uint32_t n);
/* Append a block and return its index, or -1 (table full, more than KOF_FORM_HASH_MAX hashes, memory). */
int kof_form_add_block(struct kof_form *f, uint32_t mask, uint8_t side, const uint32_t *h, uint32_t n);
/* Append a matcher, zeroed, with room for `nargs` names (n is 0: the caller lists them in arg[] and counts them), and return it; NULL when
 * the table holds KOF_FORM_MAX_MATCH, `nargs` is past KOF_FORM_MAX_ARG, or memory is refused. */
struct kof_form_match *kof_form_add_match(struct kof_form *f, uint32_t nargs);
/* Append an expression node and return its index, or -1 (KOF_FORM_MAX_NODE held, or memory refused). */
int kof_form_add_node(struct kof_form *f, uint8_t op, uint8_t a, uint8_t b);

/*
 * A METADATA QUERY: kof_form_query_new makes one with room for `n_val` list values (zeroed and counted: the caller fills them), NULL when
 * the count is past its byte or memory is refused; kof_form_query_free frees one. kof_form_add_query appends a QUERY matcher that owns `q`
 * (freed with the form) and returns it, or NULL (and `q` is not taken).
 */
struct kof_form_query *kof_form_query_new(uint32_t n_val);
void kof_form_query_free(struct kof_form_query *q);
struct kof_form_match *kof_form_add_query(struct kof_form *f, struct kof_form_query *q);
/*
 * THE QUERY'S OWN BYTES, the QUERY item's body after its rule byte: one encoder and one decoder, used by the form's wire and by the
 * source item that carries a leaf (databases/diagsrc.h, KDS_META_LEAF). kof_form_query_check says whether it is whole (NULL, or the
 * reason), kof_form_query_size is its length (0: not whole), kof_form_query_write puts it at `out`; kof_form_query_read makes a query of
 * exactly `n` bytes, or NULL with the reason in *why.
 */
const char *kof_form_query_check(const struct kof_form_query *q);
size_t kof_form_query_size(const struct kof_form_query *q);
size_t kof_form_query_write(const struct kof_form_query *q, uint8_t *out);
struct kof_form_query *kof_form_query_read(const uint8_t *p, size_t n, const char **why);

/*
 * THE FORM IS WHOLE: every index inside its table, every count in its bound, a tree for an expression. The same
 * function the decoder ends with and the resolver asks, so a source the builder accepts is a record the loader reads.
 * Returns NULL when it is, else a reason (a static string). What a FACT or an ANOMALY leaf NAMES (a fact the engine
 * publishes, an anomaly a parser names) is the engine's table, which this layer does not read: the loader and the reader
 * ask kof_diag_form_leaves_valid (detectors/linkage/kofdiag.h) after this.
 */
const char *kof_form_check(const struct kof_form *f);

/*
 * THE WIRE. kof_form_wire_size is the stream's length, kof_form_wire_write puts it at `out` (that many bytes), and
 * kof_form_section_size / kof_form_section_write cut a stream of `n` bytes into [KDIG_SEC_FORM][len][chunk] sections
 * of at most 255 bytes: what a record carries. A form past KOF_FORM_MAX_WIRE answers 0 (a reason the caller reports).
 */
size_t kof_form_wire_size(const struct kof_form *f);
size_t kof_form_wire_write(const struct kof_form *f, uint8_t *out);
size_t kof_form_section_size(size_t wire_n);
size_t kof_form_section_write(const uint8_t *wire, size_t wire_n, uint8_t *out);

/*
 * Read a stream (the concatenated section bodies) into a new form. NULL when the stream does not add up - and
 * `*why`, when given, is the reason. A hex program is checked by kof_hex_prog_valid, a literal by its bound, every
 * index and the expression tree by kof_form_check: a record is a file, and a file can say anything.
 */
struct kof_form *kof_form_decode(const uint8_t *p, size_t n, const char **why);

/* The expression, spelled with matcher numbers ("0 & !1 | (2 & 3)"), for a report and a test: `out` is NUL terminated
 * and cut at `cap`, the return is the length it wanted. */
size_t kof_form_expr_text(const struct kof_form *f, char *out, size_t cap);

#endif /* KOFENG_DIAGFORM_H */
