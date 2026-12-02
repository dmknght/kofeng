/*
 * kofmeta.h - THE FILE METADATA A DIAGNOSE MAY STATE, as the engine describes an object: the groups an object of a format has, the
 * object of a group a clause is about, the attributes of that object with their data types and operators, and read-only accessors
 * that answer what the engine sees in one file (the names present, an attribute's value). The viewer's Metadata table is built from
 * this and computes nothing of its own (owner, 2026-11-29: "Dĩ nhiên các phần menu và info là thừa hưởng API và info từ engine").
 *
 * WHAT IS OFFERED IS WHAT THE ENGINE PARSES ROBUSTLY. Left out, on purpose (owner, 2026-11-29: "dynamic, interperter, notes hình như
 * engine chưa phân tích và không bền"): ELF dynamic, interpreter, notes. Left out for want of a carrier in the engine's description:
 * PE version info, the Rich header, TLS and debug contents (their data directories are offered as directories), and anomalies (owner,
 * 2026-11-29: they stay a condition's A leaves).
 *
 * A METADATA LEAF IS A QUERY, ONE COMPARISON (owner, 2026-11-29: "gate là declare để filter. Metadata là query trong quá trình xử lý
 * conditional chứ không phải là declare ... Metadata là phải dùng macro để gọi kết quả"; "metadata chỉ nên là leaf condition để condition
 * phức tạp hơn trong block condition"): "this object's <group>.<attribute> <operator> <value>", answered by ONE function, kof_meta_query,
 * which a diagnose's condition calls through its leaf (KOF_META, databases/diagsrc_form_meta.c) and a module through kof_meta()
 * (kofmod/kofread.h). There are no clauses, no chain and no groups inside a leaf: logic is the condition's, and so is negation (its Not).
 *   number   ==, <, <=, >, >= a number, or another number of the same object through + - * / (Field...). A real attribute (entropy,
 *            0.0 to 8.0) is a real number, read with any number of decimals and compared as one (owner 2026-11-29: "cái dấu . thì
 *            convert sang float"); its 64-bit slot holds the double's bits (kof_meta_num_text / _read), so no record layout moved.
 *   name     is [list]: the value is one of the names listed (the names the engine sees in the open file; no pattern, no typing).
 *   enum     is [list]: one of the words listed, or any (the value is present), none (no object of the group has it), invalid (present,
 *            and no word of the enum is its value).
 *   flags    has [list]: every flag listed is set; has_any [list]: at least one is.
 * A group of several objects (sections, segments, directories, imports, exports) answers yes when ANY of its objects does (unless an
 * object ID binds the leaf: see OBJECT IDS below); a count is the group's own (one object). The author writes no loop (owner: "lookup
 * name thay vì kiểu for rồi loop như thằng yara").
 * The declared-block encoding before it (KOF_DIAG_META: a selector, clauses and a chain; metaeng / metamenu 2026-11-29) is gone: the
 * reader refuses such a source with that sentence, and a record of it (form rule 9) is refused by the loader.
 * OPEN (owner, 2026-11-29): the values come only from the file open, so a leaf whose value one file has and another lacks can make a
 * signature break on the other variant; the same holds for anomaly leaves. Scripting gets the same shape later (its own groups).
 *
 * TODO (owner 2026-11-29: "các cái chưa có trong bảng lưu vào comment cho tôi. cả mấy cái đang thiếu vừa nói xong") - metadata conditions
 * useful against malware that the leaf design cannot express yet (the coordinator's list of common YARA-style metadata rules, not checked
 * rule by rule):
 *   1. Entry point outside the code section / in the last section / in a writable section (packers, file infectors): these become
 *      ENGINE ANOMALIES (A leaves), not metadata conditions (owner 2026-11-29: "cái entry nằm ngoài section code, hoặc ở section cuối,
 *      hoặc ở section ghi được thì sửa comment là sẽ cho vào anomaly"). Not built.
 *   2. The LAST section executable, or raw size 0 with a large virtual size (packers, infectors).
 *   3. imphash equal to a known value (PE family rules) - the engine computes no imphash.
 *   4. Rich header matching a known toolchain - no carrier.
 *   5. Version info CompanyName "Microsoft" with no digital signature (masquerading) - no version info / signature carrier.
 *   6. Overlay present with high entropy (droppers) - overlay entropy not offered.
 *   7. RCDATA resource large with high entropy (droppers) - resource entropy not offered.
 *   8. Export ServiceMain / DllRegisterServer with the DLL characteristic (svchost / regsvr DLLs) - partial.
 *   9. "every section writable", "count of sections with entropy > 7 >= 2" - no all / count.
 *   Model rules (tenable elf_format.yar: ELF_FakeSectionHdrs, ELF_FakeDynSym): cross-view consistency (the entry's VA through its segment
 *   vs through its section; DT_SYMTAB mapped to a file offset vs the SHT_DYNSYM section's offset). Owner: NO for-loops or nesting (a YARA
 *   limitation); what matters is comparing offsets and addresses with each other.
 *   MISSING MECHANISMS:
 *   (a) every object (entry point, section, segment) carries BOTH its file offset and its virtual address (VA / RVA), named consistently;
 *       today the entry's "offset" holds the address (METAENG-D3);
 *   (b) comparison of one attribute with ANOTHER attribute (the right side an attribute, not a constant);
 *   (c) arithmetic + - * / on attribute values;
 *   (d) which object an attribute belongs to when two are compared, chosen by an engine lookup that returns ONE object (the segment /
 *       section containing the entry or an address, the section of type T, the section named N from the list), with va->offset /
 *       offset->va conversions by the engine. OPEN: a lookup that finds several objects (first / false + anomaly / true if any), and one
 *       that finds none.
 *   Enum and string types stay as they are (is [list], any / none / invalid); owner: no more complexity there.
 *   (b) and (c) exist in the engine's query for a source (field(...), the same object) but have no way in from the panel since
 *   2026-11-29 ("cái menu khi click lên number trong metadata loại bỏ hoàn toàn"); (d) is not built.
 *
 * OBJECT IDS (metaid 2026-11-29, owner: "id là được xử lý trong metadata. Cái condition không liên quan"). The design decided:
 *   - A leaf stays an independent "any" (some object of its group answers it) unless an ID BINDS it. Within ONE condition expression
 *     (one form, sub conditions included) leaves with the same (group, ID) are the SAME object, different IDs of one group are
 *     DIFFERENT objects, and the expression is true when SOME assignment of objects to IDs makes it true (Not and Or apply under that
 *     assignment). An ID is a leaf's own byte (struct kof_form_query.id), so the condition's logic did not change.
 *   - Only a group of several objects takes one (kof_meta_attr_takes_id): sections, segments, PE sections, data directories, and an
 *     import's or an export's entry. A whole-group value (number_of_*), the File, the Entry point, a header, the resources (one object
 *     in this engine's description) and the signature take none.
 *   - No arithmetic or comparison ACROSS groups or objects; field() stays within one object.
 *   - A leaf of several comparisons (one leaf "type is PT_LOAD and flags has W") was REJECTED by the owner (it explodes the conditions)
 *     in favour of IDs.
 *   - Deferred, not built: entry anomalies (item 1 above), a pattern anchored at an object's offset, a count quantifier ("at least N
 *     sections where..."), a symbol search in the TUI.
 * THE NAMES ARE YARA'S (owner 2026-11-29: "thằng yara dùng tên thế nào mình dùng như thế"): an attribute is the elf / pe module's field
 * (number_of_sections, virtual_address, raw_data_size, size_of_image, linker_version.major...), a word is the module's constant
 * (SHT_PROGBITS, SHF_WRITE, PT_LOAD, PF_R, ET_EXEC, EM_X86_64, MACHINE_I386, SUBSYSTEM_WINDOWS_GUI, SECTION_MEM_EXECUTE,
 * IMAGE_DIRECTORY_ENTRY_IMPORT), checked against https://yara.readthedocs.io/en/stable/modules/{elf,pe}.html on 2026-11-29. What the
 * modules do not name keeps the system header's spelling with the module's prefix (SHT_INIT_ARRAY, SHF_TLS, PT_GNU_RELRO, EM_RISCV,
 * IMAGE_DIRECTORY_ENTRY_GLOBALPTR) or, with no prefix to borrow, the engine's word (class, linking, entropy, the entry point's
 * permissions R / W / X). The elf. / pe. prefix is the group's (a source's elf_section, pe_section), not the attribute's.
 */
#ifndef KOFENG_KOFMETA_H
#define KOFENG_KOFMETA_H

#include <stddef.h>
#include <stdint.h>
#include <kofcore.h>

struct kof_obj_ctx;
struct kof_form_query;
struct kgenome_pe_imptab;

/* The groups, in the order a menu lists them: the common ones, then each format's. KOF_MG_ELF_HEADER is no group a menu offers any more
 * (owner, 2026-11-29: "Đề xuất bỏ menu header ... type, machine, class trong header cho vào menu file"): its id stays, so ids do not move. */
enum kof_meta_group {
	KOF_MG_FILE = 0, KOF_MG_ENTRY,
	KOF_MG_ELF_HEADER, KOF_MG_ELF_SECTION, KOF_MG_ELF_SEGMENT,
	KOF_MG_PE_HEADER, KOF_MG_PE_SECTION, KOF_MG_PE_DIR, KOF_MG_PE_IMPORT, KOF_MG_PE_EXPORT, KOF_MG_PE_RESOURCE, KOF_MG_PE_SIGNATURE,
	KOF_MG_COUNT
};

/* How the objects of a group are walked: one object, sections by name, segments by type, directories by name (the walk lists them). */
enum kof_meta_sel { KOF_MS_NONE = 0, KOF_MS_NAME, KOF_MS_TYPE, KOF_MS_DIR };

/* The data type of an attribute: what operators it takes and what a value of it is. */
enum kof_meta_type { KOF_MT_NUM = 0, KOF_MT_NAME, KOF_MT_FLAGS, KOF_MT_ENUM };

/* The operators, by data type (kof_meta_ops): a number's comparisons, a name's and an enum's "is" (a list: one of them), the flags' "has"
 * (every flag listed is set) and "has_any" (at least one is: metaid, owner 2026-11-29 "flag ... đổi thành all of"; a panel shows them
 * as "all of" / "any of", and "has" for one flag, where the two are one). No negated operator: negation is the condition's Not. */
enum kof_meta_op { KOF_MO_EQ = 0, KOF_MO_LT, KOF_MO_LE, KOF_MO_GT, KOF_MO_GE, KOF_MO_IS, KOF_MO_HAS, KOF_MO_HAS_ANY, KOF_MO_COUNT };

/* The values of a list that are not a word of the enum (owner: "any là chấp nhận bất kỳ. None là so sánh nếu như mà giá trị không có"). */
enum kof_meta_vtag { KOF_MV_NUM = 0, KOF_MV_TEXT, KOF_MV_ANY, KOF_MV_NONE, KOF_MV_INVALID, KOF_MV_COUNT };

/* The arithmetic a number may be compared through when its value is another field ("Field..."). */
enum kof_meta_arith { KOF_MA_NONE = 0, KOF_MA_ADD, KOF_MA_SUB, KOF_MA_MUL, KOF_MA_DIV, KOF_MA_COUNT };

/* An attribute: its id (unique over every group), its group, its data type, its word, and the engine fact it is 1:1 with (0: none). */
struct kof_meta_attr {
	uint16_t id;
	uint8_t  group;
	uint8_t  type;
	const char *name;
	uint16_t fact;           /* a KOF_FACT_* this attribute is, or 0 */
	uint8_t  fact_native;    /* the kof_meta_op the fact means with no operator of its own (KOF_MO_COUNT: it takes ==, <, <=, >, >=) */
	uint8_t  fmt;            /* the object format that has it (KOF_FMT_*), 0: every format the group is offered for */
	uint8_t  whole;          /* the group's own value (a count), not one of its objects' */
	uint8_t  real;           /* a real number (entropy): the value's 64 bits are an IEEE-754 double's; 0: a whole number */
	uint8_t  vtags;          /* an enum's list values beyond its words that CAN happen (1u << KOF_MV_ANY | _NONE | _INVALID):
				  * any and none only where the value can be absent, invalid only where it is read raw from the file */
};

/* THE OBJECT IN HAND, as the engine described it: its context (format, size, the parsed view kof_elf / kof_pe answer) and its bytes
 * (the names a section table points at, the entropy of a section). */
struct kof_meta_desc {
	const struct kof_obj_ctx *ctx;
	kof_buf                   bytes;
};

const char *kof_meta_group_name(unsigned group);
unsigned    kof_meta_group_sel(unsigned group);
/* The groups an object of `format` has, in menu order, into out[cap]; their count. */
unsigned    kof_meta_groups(uint8_t format, uint8_t *out, unsigned cap);
/* The attributes of `group` (a pointer into the engine's table, *n of them), and one by its id (NULL: no such attribute). */
const struct kof_meta_attr *kof_meta_attrs(unsigned group, unsigned *n);
/* The attributes of `group` a file of `format` has, in menu order: their ids into out[cap], their count. What a menu lists. */
unsigned    kof_meta_attrs_of(uint8_t format, unsigned group, uint16_t *out, unsigned cap);
/* A number of attribute `attr` as a person reads it ("7.25" for an entropy, "4096" otherwise; its length) and back (1, or 0 when `p` is
 * no number of it: decimal or 0x for a whole one; for a real one, digits, then '.' and digits or not - read as the double nearest, and
 * printed with two decimals or as many more as reading it back to the same double takes). No locale is consulted either way. */
size_t      kof_meta_num_text(uint16_t attr, uint64_t v, char *out, size_t cap);
int         kof_meta_num_read(uint16_t attr, const char *p, size_t n, uint64_t *v);
/* The word of a list value that is not the enum's own: "any", "none", "invalid" (NULL for KOF_MV_NUM / KOF_MV_TEXT), and back. */
const char *kof_meta_vtag_word(unsigned tag);
/* May attribute `a`'s list hold `tag` (any / none / invalid)? Only what can happen on a file (owner 2026-11-29: "có một số vị trí hơi
 * thừa giữa invalid và none. VÍ dụ linking"): the editor's value list and the query's check both ask here. */
int         kof_meta_vtag_allowed(const struct kof_meta_attr *a, unsigned tag);
int         kof_meta_vtag_of_word(const char *w, size_t n, uint8_t *tag);
const struct kof_meta_attr *kof_meta_attr(uint16_t id);
/* The operators of a data type, in menu order, into out[cap]; their count. And an operator's word. */
unsigned    kof_meta_ops(unsigned type, uint8_t *out, unsigned cap);
const char *kof_meta_op_name(unsigned op);
const char *kof_meta_arith_name(unsigned arith);
/* The k-th word of a flags or enum attribute and its value (bit or number): 0 past the last. */
int         kof_meta_word(uint16_t attr, unsigned k, const char **word, uint64_t *val);
/* The word of value `val` of an enum or flag attribute (one flag bit), or NULL. */
const char *kof_meta_word_of(uint16_t attr, uint64_t val);

/* The objects of `group` in this file, as the words a clause names them by (section names, segment types and "entry", directory
 * names), into out[cap][64]; their count. */
unsigned    kof_meta_objects(const struct kof_meta_desc *d, unsigned group, char (*out)[64], unsigned cap);
/* The value of attribute `attr` of the object `sel` names (the first object of that name; NULL: the group's own value for a group that is
 * one object or a whole attribute, else the first object the group lists: kof_meta_objects), as a number (a real attribute's: the double's
 * bits) or as a name: 1 when the engine has it, 0 when it does not. */
int         kof_meta_value(const struct kof_meta_desc *d, unsigned group, const char *sel, uint16_t attr, uint64_t *num,
			   char *text, size_t cap);
/* The names a NAME attribute takes in this file (section names, imported libraries and functions, exported names), into out[cap][64];
 * how many there are (only `cap` are filled). */
unsigned    kof_meta_names(const struct kof_meta_desc *d, uint16_t attr, char (*out)[64], unsigned cap);

/*
 * THE ENGINE FACT A LEAF IS, when it is one: attribute `attr` with operator `op` 1:1 with a KOF_DIAG_FACT (its fact word, the operator
 * in it, into *fact). 0 when it has no such fact: it is then a KOF_META leaf. kof_meta_fact_op / kof_meta_op_of_fact turn a number's
 * operator into the fact's comparison word (KOF_FACT_OP_*) and back: the one table the Gate's option rows and the Metadata rows share.
 */
int         kof_meta_fact(uint16_t attr, unsigned op, uint16_t *fact);
unsigned    kof_meta_fact_op(unsigned op);
unsigned    kof_meta_op_of_fact(unsigned fop);
/* The reverse: the attribute and operator a fact word (KOF_FACT_* | KOF_FACT_OP_WORD) is, the first attribute of the table that is that
 * fact (a section count is the ELF header's before the PE header's). 1 when the fact is an attribute's. */
int         kof_meta_of_fact(uint16_t fact, uint16_t *attr, uint8_t *op);

/*
 * ---- THE QUERY ----------------------------------------------------------------------------------------------------------------
 *
 * kof_meta_query answers one leaf (struct kof_form_query, databases/pack/diagform.h) for the object in hand, true or false only. What the
 * engine has no answer for is FALSE and said in `miss`: the group has no object in this file (NO_OBJECT), the value is absent
 * (NO_FIELD; "none" is the query that asks for that), a division by zero or a Field... result past 64 bits (DIV_ZERO, OVERFLOW), a name
 * or a table the description cut so that its known part does not decide it (CUT). Cost: one walk of the group's table, stopping at the
 * first object that answers yes (every object when the caller asks for the answer OBJECT BY OBJECT: `bits`, what an object ID needs);
 * an object's entropy is computed the first time a query of the scanned object asks for it, and read from `cache` after.
 */
enum kof_meta_miss { KOF_MM_NONE = 0, KOF_MM_NO_OBJECT, KOF_MM_NO_FIELD, KOF_MM_DIV_ZERO, KOF_MM_OVERFLOW, KOF_MM_CUT };

/*
 * THE ENTROPY OF EVERY OBJECT, ONCE PER SCANNED OBJECT (metaid: it was a histogram pass per leaf and per object asked), SIZED TO THE
 * OBJECTS THE FILE HAS (2026-12-02, owner: "entropy nên cấp phát động ... theo số vùng engine phát hiện"): kof_meta_slots says how many
 * (an ELF's sections, then its segments; a PE's sections), kof_meta_cache_make allocates exactly that, and a table that grows (METAENG-D2)
 * grows it with no constant to move. Slot k of an ELF's sections is k, of its segments sec_count + k; a PE's is the section's index.
 * The caller owns it and frees it with the object (kof_meta_cache_free; the engine charges kof_meta_cache_bytes to the tree's ledger);
 * `passes` counts the histograms made (a test reads it). An object past `n` is computed for the call, not kept. With none (`n` 0) the
 * query computes for the call, as a tool's does.
 *
 * `work` is the TREE'S allowance of histogram bytes (kof_scan_ledger.entropy_left), or NULL for none (a tool): a range the allowance
 * does not hold is not counted, the value is absent (KOF_MM_CUT) and `cut` says so, for the caller to report once (`said`).
 */
struct kof_meta_cache {
	uint64_t *have;                     /* n bits */
	uint64_t *ent;                      /* n doubles' bits: one allocation with `have` */
	uint32_t n;
	uint32_t passes;
	uint64_t *work;
	uint8_t  cut, said;
	/* HOW MANY OBJECTS EACH GROUP HAS (kof_meta_count), asked once per object: [group * 2 + entries]; `counted` bit k says count[k] is made. An import or an export is
	 * walked entry by entry (the names read) only to be counted, and a form with object IDs asked again for every ID of every diagnose (META-RECOUNT, 2026-12-02). */
	uint32_t count[KOF_MG_COUNT * 2u];
	uint32_t counted;
};

struct kof_meta_desc;
uint32_t kof_meta_slots(const struct kof_meta_desc *d);
uint64_t kof_meta_cache_bytes(uint32_t n);
int      kof_meta_cache_make(struct kof_meta_cache *c, uint32_t n);
void     kof_meta_cache_free(struct kof_meta_cache *c);

struct kof_meta_query_req {
	struct kof_meta_desc         desc;    /* the object in hand */
	const struct kof_form_query *q;
	/* The symbol block (a count of imports or exports, kof_diag_fact_value), asked only for such a count; NULL: none. */
	const uint8_t *(*syms)(const struct kof_obj_ctx *ctx, uint32_t *n);
	/* The object's one import table (the scanner keeps it: oc_pe_imports), asked only for an import's name; NULL: the query builds one
	 * for the call and frees it (a tool's context). */
	const struct kgenome_pe_imptab *(*imports)(const struct kof_obj_ctx *ctx);
	/* The scanned object's entropies (see struct kof_meta_cache); NULL: computed for the call. */
	struct kof_meta_cache *cache;
	/* THE ANSWER OBJECT BY OBJECT (an object ID binds the leaf): every object of the group is asked, the walk does not stop, and bit j of
	 * bits[] is set when object j (in the walk's order: kof_meta_count) answers yes; `bits_n` objects fit. NULL: the walk stops at the
	 * first yes. */
	uint64_t *bits;
	uint32_t  bits_n;
};

struct kof_meta_query_res {
	uint8_t  hit;         /* the answer: some object answered yes */
	uint8_t  miss;        /* enum kof_meta_miss: why the engine had no answer, on the objects asked (NONE when it had one) */
	uint32_t objects;     /* the objects asked (the walk stops at the first that answers yes, unless `bits`) */
};

int         kof_meta_query(const struct kof_meta_query_req *rq, struct kof_meta_query_res *res);
/* Is `q` a query this engine answers: a group it has, an attribute of it, an operator of the attribute's type, a value of the type (a
 * number or Field... for a number; a list of names; of the enum's words and any / none / invalid; of flags). NULL when it is, else the
 * reason. The reader, the loader and the module slot ask it. */
const char *kof_meta_query_why(const struct kof_form_query *q);
/* Does attribute `attr` take an object ID (OBJECT IDS above): an attribute of ONE object of a group of several. */
int         kof_meta_attr_takes_id(uint16_t attr);
/* How many objects a leaf of `attr` with an ID is asked about in this file: the group's objects in the query's own walk order (an
 * import's and an export's entries for those groups), what bit j of kof_meta_query_req.bits is; `imports` as in the query (NULL: built
 * for the call). 0 for an attribute that takes no ID. What a panel's New ID is bounded by, and what the engine sizes bits[] with. */
uint32_t    kof_meta_count(const struct kof_meta_desc *d, uint16_t attr,
			   const struct kgenome_pe_imptab *(*imports)(const struct kof_obj_ctx *ctx), struct kof_meta_cache *cache);

/* THE WORDS A SOURCE SPELLS A LEAF WITH (KOF_META, databases/diagsrc_form_meta.c): a group's word ("elf_section") and an attribute's
 * (its name in lower case, every run of other characters one '_': "holds_entry"), both ways. */
const char *kof_meta_group_word(unsigned group);
int         kof_meta_group_of_word(const char *w, size_t n, uint8_t *group);
size_t      kof_meta_attr_word(uint16_t attr, char *out, size_t cap);
const struct kof_meta_attr *kof_meta_attr_of_word(unsigned group, const char *w, size_t n);

#endif /* KOFENG_KOFMETA_H */
