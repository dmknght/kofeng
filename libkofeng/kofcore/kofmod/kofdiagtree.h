/*
 * OLD-DISEASE (owner, 2026-10-28): the parts of this file about diseases are the OLD logic - a disease as (maltype, free-text
 * behaviour path), its id and its records in the pack. The NEW disease is the pair (ACT, OBJ) of kofmod/diseaselist.h and has no
 * text. Nothing is removed yet: this is marked for review and removal in the disease rework (changing the pack layout or version is
 * the owner's decision). `grep -rn OLD-DISEASE` lists every marked place.
 */
/*
 * kofmod/kofdiagtree.h - A DIAGNOSE: what a program does, as a tree of nucleo
 * groups and the proven links between them.
 *
 * A diagnose NAMES NO FAMILY AND CARRIES NO VERDICT. It says "a region was
 * allocated writable and executable in one call, something filled it, and
 * control went into it" and stops there. Whether that is a Metasploit
 * stager, a beacon or a self-unpacking installer is a question for a
 * signature, which reads the diagnose result as a fact - see kof_diag.
 *
 * WHY SEPARATE FROM A SIGNATURE AT ALL. Two reasons, and both are about
 * what changes when:
 *
 *   - BEHAVIOUR IS SLOW. The shape above has been the same since the first
 *     runtime packer. A family name changes weekly. Keeping them in one
 *     file means the slow thing is rewritten every time the fast thing is.
 *   - ONE SHAPE, MANY FAMILIES. Embedding the shape in each family's rule
 *     is N copies of one piece of knowledge, and the copy that is not
 *     updated is the one that stops matching.
 *
 * SO IT IS A TREE, AND THE TREE IS THE RELATION. There are no edge records.
 * A node names its parent and says WHICH OF ITS OWN INPUTS came from that
 * parent - see `role`. Three fields carry what a general edge table would.
 *
 * THE TREE IS A PROVENANCE TREE AND NOT A SEQUENCE, which is the one thing
 * about it that reads wrong at first. In
 *
 *     p = mmap(RWX);  read(fd, p, n);  jmp p;
 *
 * `jmp` is NOT a child of `read` although it runs after it. Both take their
 * value from `mmap`, so both are children of `mmap`. That is what makes an
 * inserted node harmless: a `sleep` between the two is simply a node
 * nothing is matched against, and MEASURED - msfvenom's x86-64 stager has
 * exactly that sleep and matches with it there.
 *
 * WHAT IS DELIBERATELY ABSENT, because each was tried and cost more than it
 * bought:
 *
 *   - ORDER. Static order is LAYOUT order, not execution order - measured
 *     on a Watchbog sample where the walk read fork, wait, exec while the
 *     program runs fork, exec, wait: the compiler lays the parent's arm
 *     before the child's. Proving real order needs dominance, which needs a
 *     control-flow graph, which this does not build.
 *   - DISTANCE. A count of instructions between two nodes is the one part
 *     of a rule an author can evade by inserting one instruction.
 *   - A JOIN OF TWO DIAGNOSES: the verdict's (kof_diag_share). One diagnose's own two blocks
 *     meeting at a node is KOF_DIAG_DECLARE_JOIN (owner, 2026-11-14).
 */

#ifndef KOFMOD_KOFDIAGTREE_H
#define KOFMOD_KOFDIAGTREE_H

#include <stdint.h>

#include "kofcap.h"
#include "disease.h"      /* KOF_DECLARE_DISEASE */

struct kof_form;          /* databases/pack/diagform.h: the detection form of a diagnose */

/*
 * WHICH ANALYSIS THIS DIAGNOSE USES TO FIND ITS NODES, as a set.
 *
 * DECLARED, because the engine has routines and no way to tell from a
 * diagnose's capabilities which of them it is about. KOF_NUCLEO_ALLOC_EXEC is
 * reachable BOTH ways - `mmap` in a static ELF, `VirtualAlloc` in a PE - while a
 * diagnose about LoadLibrary followed by GetProcAddress has only names and one
 * about raw shellcode has only system calls. What the diagnose says is which
 * analysis it is written for.
 *
 *   SYMBOL   read the imports and compare names. NOT ONE INSTRUCTION is decoded.
 *   SYSCALL  a system call is in no symbol table. The code is scanned for the
 *            instruction, decoded, and the number resolved out of a register.
 *   APIHASH  the APIs a PE resolves for itself have no name in its import table;
 *            its own resolver is run against the modelled loader.
 *
 * THE ROUTE THAT RUNS IS WHAT THE DIAGNOSE DECLARED AND THE FILE CAN SERVE.
 * A static ELF serves SYMBOL and SYSCALL whether or not it keeps a section table
 * or symbols (those say how it was linked, not that its code has no system
 * call); a dynamically linked ELF and an object file serve SYMBOL only; a PE
 * serves SYMBOL and APIHASH. The engine reads that off the file
 * (diag_servable in scanners/objctx_diag.c). What keeps the SYSCALL sweep from
 * being the cost of every scan - it was 90% of the time of 254 ELF files when
 * every static one was swept - is the gate, not the route: a diagnose whose
 * shape conditions or imports are unmet asks for no route, and one no verdict
 * reads is not run. That replaced a second statement of the same fact in the
 * diagnose, a condition on the interpreter, which had to be kept in step with
 * what the file was.
 */
#define KOF_DIAG_ANALYSIS_SYSCALL (1u << 0)
#define KOF_DIAG_ANALYSIS_SYMBOL  (1u << 1)
/*
 * RUN THE SPAN BETWEEN KNOWN SITES. The only route that resolves a value
 * through arithmetic the other two cannot follow, and the only one that sees
 * anything which is not a call: a field read out of a structure, a write
 * into one, a control-register move. Diamorphine's syscall table patch is
 * entirely made of those, so a diagnose about it has no other route.
 *
 * IT COSTS MORE THAN THE OTHER TWO and is asked for rather than assumed. It
 * enriches the nodes the analyses above found - links resolved, names read - so
 * it is not one of them and is declared on its own, as KOF_DIAG_USE_EMU(). This
 * is only the bit it sets in the record, beside the three analyses.
 */
#define KOF_DIAG_USES_EMU (1u << 2)
#define KOF_DIAG_ANALYSIS_APIHASH (1u << 3)
/*
 * TEXT  a script's calls, by the names its language's table has, and the values that flow between them (nesting and
 *       assignment). The text is read by its lexer, so a name in a comment or a literal is not a call. Served by a script
 *       in a language the lib lexes AND has a table for (php); the gate is derived like SYMBOL's, from the capabilities the
 *       diagnose names, which a script "imports" by calling them.
 */
#define KOF_DIAG_ANALYSIS_TEXT    (1u << 4)

/* The role an argument plays at a diagnose node (KOF_DIAG_ROLE_*) and how far a
 * link was established (KOF_DIAG_LINK_*): defined by libgenome with the diagnose
 * walk that records them. */
#include <phenotype/diag_vocab.h>

/* module-facing names: the lib defines KGENOME_*, the ABI keeps the old spelling.
 * Object-like macros, so a module (and the signature language) still writes the
 * old name, `struct cell_insn` and `enum kof_arch` included. Engine code uses
 * the KGENOME_ / kgenome_ name. */
#define kof_diag_role                      kgenome_diag_role

/*
 * THE `parent` OF THE ROOT. One tree, one root, and the root is the node
 * the engine starts from - see the note on the anchor below.
 *
 * NOT CALLED KOF_DIAG_DECLARE_HEAD, although that is what it marks: the word is
 * already the authoring macro a few screens down, and two meanings on one
 * name in one header is a compile error on the good day and a wrong value
 * on the bad one.
 */
#define KOF_DIAG_NO_PARENT 0xffu

/*
 * Bits in kof_diag_node.bits.
 *
 * BIT 0 WAS KOF_DIAG_B_TOUCH, the diagnose offering a node as a join point.
 * It is gone, and the reason is worth keeping: a diagnose describes ONE
 * behaviour's links, so which of its nodes happens to also belong to
 * another behaviour is not a fact about it. The join is asked for at the
 * verdict, which is the only place that knows which two behaviours are
 * being put together - see kof_diag_share, which now names the capability
 * the two must meet at.
 */

/*
 * WHICH KIND OF EDGE THE DIAGNOSE WILL ACCEPT - see enum kof_diag_kind.
 *
 * NEITHER BIT SET MEANS EITHER, and that is the default on purpose: most
 * relations are provenance, a diagnose that does not care should not have to
 * say so, and every pack built before these bits existed carries zero here
 * and goes on meaning what it meant.
 *
 * SAYING IT MATTERS WHERE THE ORDER IS THE BEHAVIOUR. A module that fills a
 * buffer from userspace and writes one back has two edges to the allocation
 * and both are provenance; what makes it a hooked syscall rather than an
 * ioctl handler is that the second copy holds the SAME object the first one
 * filled. That is the shared edge, and a diagnose that cannot demand it
 * cannot tell the two apart.
 */
#define KOF_DIAG_B_PRODUCED (1u << 1)
#define KOF_DIAG_B_SHARED   (1u << 2)

/*
 * THE NODE DEMANDS THE VALUE IT WROTE - see KOF_DIAG_ACTION and `val` below.
 *
 * A VALUE, WHICH THE NOTE ON ATTRIBUTES SAYS DOES NOT BELONG IN MATCHING -
 * and that note is about a value the AUTHOR chose, a path or an address. A
 * value the OPERATING SYSTEM fixes is the other thing entirely, and the
 * vocabulary already matches on one: a syscall number. Zero written into a
 * credential is root, on every architecture and every kernel, because that
 * is what uid 0 MEANS; it is not a constant anybody picked.
 *
 * WHY IT IS NEEDED AT ALL. Without it a credential diagnose can say "the
 * object prepare_creds returned was written into and then installed", and
 * nfsd does exactly that - it builds credentials to act for a remote user.
 * What separates the two is not the shape and not how rare the symbols are:
 * it is that one writes the remote user's ids and the other writes zero.
 * Matching on rarity proves a file resembles no clean file; matching on the
 * value proves what the file DOES.
 */
#define KOF_DIAG_B_VAL      (1u << 3)

/*
 * THE NODE'S OBJECT IS A FIELD OF A NAMED SYMBOL - see KOF_DIAG_HAS_FIELD.
 *
 * A FIELD, which is the whole of the claim, not the symbol. A kernel module
 * hands THIS_MODULE to the kernel constantly - it is the handle every
 * registration takes - and that is an opaque pointer passed on. Reaching
 * INTO it is a different act: the fields of a module's own struct module are
 * the kernel's bookkeeping about it, and editing them is editing what the
 * kernel believes.
 *
 * MEASURED on 900 clean kernel modules from this machine: 2699 references to
 * __this_module and 2698 of them are offset zero, the handle. One driver
 * reads +0x18, its own name. No clean module reaches any other field. Both
 * Diamorphine builds and both hcrootkit builds do.
 *
 * It needs the relocation table, so it is answerable on a RELOCATABLE object
 * and nowhere else - an operand naming a symbol is a hole in a .ko, and the
 * name is in the relocation beside it.
 */
#define KOF_DIAG_B_FIELD_OF (1u << 4)
/* The node of the SECOND block (second root) that must reach what the first bound - KOF_DIAG_DECLARE_JOIN;
 * a record carrying it has two roots, which an older loader refuses whole (kofdiag_load.c blocks_ok). Bit 0
 * (the retired KOF_DIAG_B_TOUCH) is not reused. */
#define KOF_DIAG_B_JOIN     (1u << 5)

/*
 * ONE NODE. Eight bytes and then its attributes.
 *
 * `cap` IS A NUCLEO GROUP ID AND NEVER A SYSCALL NUMBER OR A NAME. That is
 * the single most important property of this record:
 *
 *   - a rule written against `proc-start` matches execve on Linux and
 *     CreateProcess on Windows, because the group is what both resolve to;
 *   - adding an alias to the vocabulary - __GI_dup2, NtAllocateVirtualMemory
 *     - makes every existing rule see it, with no rebuild of the rule.
 *
 * Store the number or the name instead and both properties are lost. The
 * engine expands the group through nucleo for the object's format and
 * architecture, and THAT is what it looks for.
 *
 * SO THE GROUP IDS MUST BE FROZEN. Adding a word to a group is free;
 * renumbering a group breaks every rule that named it. Same discipline the
 * SIM_IT ids and the engine ids are held to.
 */
struct kof_diag_node {
	uint16_t cap;            /* enum kgenome_nucleo_cap - a GROUP, see above  */
	uint16_t flags;          /* KOF_FLOWF_* the node must carry         */
	uint8_t  parent;         /* index, or KOF_DIAG_NO_PARENT               */
	uint8_t  role;           /* enum kof_diag_role - which input        */
	uint8_t  bits;           /* KOF_DIAG_B_*                            */
	uint8_t  attr_len;       /* bytes of attribute following            */
	/*
	 * attr[attr_len] follows ON THE WIRE, see the note on attributes
	 * below. It is a run of (kind, length, payload), and this build
	 * decodes the kinds it knows into the fields after this point - a
	 * reader that does not know a kind skips it by its length, which is
	 * the whole reason the run carries one.
	 */
	uint64_t val;            /* KDIG_ATTR_VALUE, when KOF_DIAG_B_VAL    */
	/* KDIG_ATTR_SYM, when KOF_DIAG_B_FIELD_OF. The engine's storage. */
	const char *sym;
};

/*
 * WHY THE ATTRIBUTE RUN CARRIES ITS OWN LENGTH rather than being a fixed
 * struct: so a pack built today still reads when a later build adds an
 * attribute kind. The same reason dbcore.h gives for keeping a mutation
 * block's hashes in a second section rather than inside the block.
 *
 * WHAT BELONGS IN IT, and the line is the one the vocabulary already draws
 * between what the SYSTEM fixes and what the AUTHOR chose:
 *
 *   in   the CLASS of an argument - a path under a system directory, an
 *        executed program that is a shell. The class survives a variant
 *        renaming its dropper.
 *   out  the VALUE itself - "/usr/bin/mand", 185.10.68.100. That is
 *        evidence to report, not a thing to match on; matching it is
 *        pattern matching with extra steps.
 */

/*
 * THE ANCHOR MUST BE RARE, and this is a property a diagnose is responsible
 * for rather than one the engine can fix.
 *
 * Matching starts by finding every node in the object that could be the
 * root, and descends from each. A root of KOF_NUCLEO_ALLOC_EXEC costs one
 * descent - measured, zero clean binaries in 846 of /usr/bin allocate
 * writable-and-executable in one call. A root of KOF_NUCLEO_READ would cost
 * one descent per read, and a single 1.1 MB sample here holds 447 indirect
 * calls.
 *
 * The build warns when a diagnose anchors on a common group.
 */

/*
 * ---- THE OTHER KIND OF SIGN: WHAT THE FILE IS ---------------------------
 *
 * A symbol name is a sign an object carries in a table. Some behaviours
 * leave no symbol at all - a msfvenom stager is a few hundred bytes of
 * shellcode with no imports - and for those the sign is what the loader was
 * handed: the file's own declarations about itself.
 *
 * WHY A SIGN HAS TO EXIST AT ALL. A diagnose with none is tried on every
 * object its route applies to, so one stager rule turned the analysis on
 * for every ELF in the scan: measured, 954 binaries from /usr/bin went from
 * 1.94 s to 3.45 s for a question none of them could have answered yes to.
 * The demand gate only bounds cost if the demand itself is cheap to answer,
 * and these are header fields the parser has already read.
 *
 *
 * ---- THE ENGINE SUPPLIES THE FACT, THE DIAGNOSE STATES THE CONDITION ----
 *
 * These were a set of named bits - ENTRY_WX, NO_SECTIONS, ONE_LOAD - and
 * each one's MEANING was a few lines of C inside the engine. That put the
 * condition in the wrong place twice over: a diagnose could only ask what
 * somebody had already implemented, and asking anything new meant editing
 * the scanner. Worse, a bit like ONE_LOAD was a whole compound predicate
 * under one name, so what it actually demanded could not be read off the
 * diagnose that used it - and when one of its clauses turned out to be a
 * build detail rather than a behaviour, nothing in the declaration showed
 * that.
 *
 * So the engine publishes FACTS, each one a single question with a single
 * answer, and a diagnose writes the CONDITION:
 *
 *     KOF_DIAG_HAS_ATTRB(KOF_FACT_MAP_PERM, KOF_PERM_W | KOF_PERM_X);
 *     KOF_DIAG_HAS_ATTRB(KOF_FACT_SECTIONS, 0);
 *
 * ALL OF THEM MUST HOLD. A diagnose names the shape it is worth running
 * on, and a shape is one statement rather than a menu.
 *
 * A FACT THIS BUILD DOES NOT KNOW IS A REFUSAL, not an ignored line: a
 * condition silently dropped is a diagnose that runs on files its author
 * excluded.
 */
enum kof_diag_fact {
	KOF_FACT_NONE = 0,
	/*
	 * THE MAPPING THAT HOLDS THE ENTRY POINT has all of these
	 * permissions - KOF_PERM_*, and KOF_PE_PERM_* on a PE, which is the
	 * same three bits under that format's own names.
	 */
	KOF_FACT_ENTRY_PERM,
	/*
	 * SOME MAPPING has all of them, whether or not the entry is in it.
	 *
	 * The broader question and usually the right one: a payload does not
	 * have to START in the region it will write code into - a loader can
	 * enter at an ordinary R+X segment and keep the writable-executable
	 * one for what it decrypts. Counted here: 0 of 1056 binaries under
	 * /usr/bin declare a W+X mapping of any kind; 9 of 254 malware
	 * objects do. On PE the mapping is a section, which is where that
	 * format puts the same fact.
	 */
	KOF_FACT_MAP_PERM,
	/*
	 * HOW MANY SECTION HEADERS THE FILE DECLARES, so zero means a file
	 * with no section table at all.
	 *
	 * It survives as a sign because the W+X population is the one that
	 * will grow: as more malware ships a writable-executable mapping that
	 * fact alone stops separating, and having stripped the section table
	 * as well is the half that still does.
	 */
	KOF_FACT_SECTIONS,
	/*
	 * WHAT KIND OF OBJECT IT IS - KOF_ELF_REL and the rest. On Linux a
	 * relocatable object is a loadable kernel module and nothing else
	 * that ships, and the walk takes an entirely different path through
	 * one, because it has no PT_LOAD.
	 */
	KOF_FACT_OBJ_KIND,
	/*
	 * THE FORMAT, as KOF_FMT_*. A route that exists for one format - the
	 * analysis that names what a PE resolves for itself - says so here rather
	 * than being started on every object and returning at once.
	 */
	KOF_FACT_FORMAT,
	/* THE FORMAT IS ONE OF A SET: a bit per KOF_FMT_* value. KOF_FACT_FORMAT is equality with one format; the reader used to OR several
	 * words' numbers into one value that names no format, so a diagnose for several formats has this fact (the reader writes it). */
	KOF_FACT_FORMAT_SET,
	/* THE OBJECT'S SIZE: at least this many bytes, or the comparison the condition names (KOF_FACT_OP_*, kofdiag.h kof_diag_op). */
	KOF_FACT_SIZE_MIN,
	/* THE ARCHITECTURE IS ONE OF A SET (KOF_TARGET_ARCH): a bit per KOF_ARCH_* value; one past bit 63 is in no set. */
	KOF_FACT_ARCH_SET,
	KOF_FACT_ANOMALY, KOF_FACT_NUCLEO,   /* THE GATE OF A SIGNATURE: YES, NO or UNKNOWN - scanners/objctx_diag_gate.c */
	KOF_FACT_SEGMENTS, KOF_FACT_IMPORTS, KOF_FACT_EXPORTS, KOF_FACT_ENTRY_POINT, KOF_FACT_COUNT   /* appended 2026-11-25: the file's metadata, equality like SECTIONS, valued by kof_diag_fact_value (detectors/linkage/kofdiag.h) */
};

/*
 * NODES ONE DIAGNOSE MAY HAVE - the ONE carrier of the number. The pack record holds
 * the count in sixteen bits and the matcher binds up to 255, so this is what the
 * loader's tables are sized for; the source reader (diagsrc.h) and the loader
 * (dbtables.h) both take it from here. It was 32 in the loader and 64 in the
 * reader: a diagnose of 33 to 64 nodes built, was written into a pack, and was
 * absent at run time with one line on stderr. A result reports the first
 * KOF_DIAG_REPORT_NODES of them (kofresult.h) - the match itself uses all.
 */
#define KOF_DIAG_MAX_NODE 64u

/* How many conditions one diagnose may state: sixteen, twice the eight it was. The
 * record carries them as a length in bytes (ten a condition), so the format holds
 * far more; the bound is the array in struct kof_diag. A record past it is
 * refused and COUNTED (kdb_diag_refused). */
#define KOF_DIAG_MAX_WHEN 16u

struct kof_diag_when {
	uint16_t fact;          /* enum kof_diag_fact */
	uint64_t val;
};

/*
 * HOW MANY SIGNS A DIAGNOSE MAY DECLARE, and how long one may be. A sign is
 * a symbol name; the kernel's own are well under this.
 */
#define KOF_DIAG_MAX_NEED  16u
#define KOF_DIAG_NEED_LEN 48u
/* A disease, without the terminator. */
#define KOF_DIAG_DISEASE_LEN 63u

struct kof_diag {
	uint32_t              id;       /* the name's hash - see kof_diag_id32_ */
	uint8_t               analysis; /* KOF_DIAG_ANALYSIS_*, KOF_DIAG_USES_EMU */
	uint8_t               n_node;
	const char           *name;     /* for a person, never matched on   */
	const struct kof_diag_node *node;

	/*
	 * ---- THE SIGN THAT SAYS THIS OBJECT IS WORTH THE ANALYSIS -------
	 *
	 * Capabilities the object must IMPORT before the analysis is run for
	 * this diagnose at all: a name the object imports counts when nucleo
	 * says that name is this capability (prepare_creds is
	 * KOF_NUCLEO_CRED_PREPARE, and so is prepare_kernel_cred). The names live
	 * in nucleo's one table, not in the diagnose. Not a verdict and not evidence: an
	 * ANCHOR, which is a place to start looking from. It does not need
	 * to be clean - a false one costs the analysis and nothing else -
	 * and demanding that it be clean is asking the cheap test to do the
	 * expensive test's job.
	 *
	 * DECLARED HERE RATHER THAN IN A HEURISTIC RULE. A heuristic naming
	 * the same symbols was the filter before, which meant two modules
	 * and two executions for one decision, and the decision belongs to
	 * whoever is going to use the answer.
	 *
	 * Empty means no sign: the diagnose is tried wherever its route can
	 * run, which is what every diagnose written before this did.
	 */
	uint8_t               n_needcap;
	uint16_t              needcap[KOF_DIAG_MAX_NEED];
	/*
	 * THE TWO CALLS THE HEAD IS BUILT FROM, when it is built and not found -
	 * see KOF_DIAG_DECLARE_SEQUENCE. Zero in both is "the head is a call
	 * of its own".
	 */
	uint16_t              seq_first;
	uint16_t              seq_then;

	/*
	 * THE CONDITIONS ON WHAT THE FILE IS - see enum kof_diag_fact. ANDED
	 * with the symbols above rather than ORed: both kinds of sign are
	 * necessary conditions for the analysis being worth its cost, and a
	 * diagnose that wanted either would be two diagnoses.
	 */
	uint8_t               n_when;
	struct kof_diag_when  when[KOF_DIAG_MAX_WHEN];
	/*
	 * HOW MANY RULES READ IT, when the build said - see KDIG_SEC_USERS.
	 * `users_known` distinguishes "none" from "nobody wrote it down".
	 */
	uint8_t               users_known;
	uint8_t               n_users;
	/* Where the names of those rules sit in the record that was read (the
	 * USERS section's body: a count, then a length and the name of each), or
	 * zero and zero. Valid only while that record is, so the loader reads them
	 * as the record is accepted. */
	uint32_t              users_off, users_len;
	/*
	 * SYMBOLS THE CODE MUST REFER INTO, at a non-zero offset - see
	 * KOF_DIAG_DECLARE_SYMBOL. Strings live in the same store as `need`.
	 */
	uint8_t               n_ref;
	const char           *ref[KOF_DIAG_MAX_NEED];
	/*
	 * WHAT THE MATCH FINDS - see KOF_DECLARE_DISEASE. Zero when the diagnose has none;
	 * `disease_type` is a kof_maltype and means nothing then.
	 */
	uint32_t              disease;
	uint8_t               disease_type;
	/*
	 * THE CATALOG FACTS - see KDIG_SEC_META. All zero when the record has no such
	 * section (an old pack, or a diagnose that declares none): `family_id` zero is
	 * "none", and `type` (a kof_maltype, where zero is Virus) means nothing then.
	 */
	uint64_t              family_id, variant_id, tag_id;
	uint8_t               type;
	/*
	 * THE DETECTION FORM - see KDIG_SEC_FORM. NULL for a graph diagnose. Owned by the engine's tables (kof_db_free
	 * gives it back); a caller of kof_diag_load that is handed one frees it with kof_diag_form_free.
	 */
	const struct kof_form *form;
};

/*
 * ---- WRITING ONE -----------------------------------------------------------
 *
 * A diagnose source is read as TEXT by the build, exactly as a signature's
 * declarations are. The macros expand to nothing: what they do is make the
 * declaration legal C so an editor and a compiler both accept the file,
 * while the thing that reads them is ksigbuilder.
 *
 *     KOF_DIAG_NAME(rwx_exec);
 *     KOF_DIAG_DECLARE_HEAD(KOF_NUCLEO_ALLOC_EXEC, KOF_FLOWF_WX);
 *     KOF_DIAG_DECLARE_TAIL(KOF_NUCLEO_MEM_READ);
 *     KOF_DIAG_DECLARE_TAIL(KOF_NUCLEO_EXEC_REG);
 *
 * THE CAPABILITY IS THE ENUMERATOR, never the display name in quotes.
 * KOF_NUCLEO_EXEC_REG is what kofcap.h declares and what the engine, the
 * modules and the graph records all carry; "exec-memory" is what a report
 * prints it as. Writing the rule in the display name made the vocabulary
 * two vocabularies, one per audience, and the build now refuses the quoted
 * form rather than keeping both readable.
 *
 * THE HEAD IS THE PARENT OF EVERY TAIL. A block is a star: one head and the
 * calls that receive what it produced, which is the provenance tree and not
 * the order they run in. Nothing is named, so there is nothing to misspell:
 * a tail is a capability, and the engine finds the argument that takes the
 * head's result (kof_diag_role_of_arg) rather than being told which.
 *
 * THERE IS NO KOF_DIAG_TOUCH. A diagnose does not declare where it may be
 * joined to another - see the note on kof_diag_node.bits.
 */
#define KOF_DIAG_NAME(id)
/*
 * THE DETECTION FORM, written as a signature wrote its declarations (KDIG_SEC_FORM; every rule is in databases/diagsrc_form.c),
 * one to a line: KOF_TARGET_RANGE(code, KOF_SCAN_ELF_CODE | ...); KOF_DEFINE_STR / _STR_WIDE / _HEXSTR / _REGEX (name, text,
 * case, word); KOF_MUTATION_BLOCK[_LIB](name, regions, hashes...); then what a kof_scan computed, as declarations:
 *
 *     KOF_DIAG_FIND(m0, KOF_FIND_ANY, code, s0, s1)     _ANY / _ALL / KOF_FIND_MULTI(n): kof_find_str_any / _all / _multi >= n
 *     KOF_DIAG_FIND(m1, KOF_FIND_AT(KOF_ANCHOR_ENTRY, 236), s3)     kof_find_str_at at BOF, the entry point or EOF, plus a step
 *     KOF_DIAG_SIMILAR(m2, 60, b0)                      kof_mutation_score >= 60 for every block it lists
 *     KOF_DIAG_EXPR(m0 && !m1 || (m2 && m0))            the old `if`; absent, every matcher anded
 *     KOF_DIAG_FACT(F1, KOF_FACT_SECTIONS | KOF_FACT_OP_GT, 3), KOF_DIAG_ANOMALY(A1, KOF_FMT_ELF, SECTAB_MISSING): gate conditions as leaves
 * TARGET_FORMAT/_SUBTYPE/HAS_ATTRB gate it; no head; a form with a block is asked at the similarity stage (strings too), else at detect. Empty macros.
 */
#define KOF_DIAG_FIND(...)
#define KOF_DIAG_SIMILAR(...)
#define KOF_DIAG_EXPR(...)
#define KOF_DIAG_FACT(...)
#define KOF_DIAG_ANOMALY(...)
/*
 * WHAT THE DIAGNOSE BELONGS TO, by NAME (a researcher reads the source; ksigbuilder resolves
 * the names to ids from the Pathogens and Syndromes catalogs). All four or none.
 *
 *     KOF_DIAG_FAMILY("Mirai");
 *     KOF_DIAG_VARIANT("A");                 the variant's letters only (the family is above), as KOF_MALWARE_VARIANT("A")
 *     KOF_DIAG_TYPE(KOF_MALTYPE_BOTNET);     ONE type, one of the variant's, never Packer
 *     KOF_DIAG_TAG("flood");
 */
#define KOF_DIAG_FAMILY(name)
#define KOF_DIAG_VARIANT(name)
#define KOF_DIAG_TYPE(type)
#define KOF_DIAG_TAG(name)
#define KOF_DIAG_ANALYSIS(mask)
/* KOF_DIAG_USE_EMU() - run the emulator for this diagnose: written, true; left out, false (there is one emulator). */
#define KOF_DIAG_USE_EMU()
#define KOF_DIAG_DECLARE_HEAD(cap, flags)
/*
 * KOF_DIAG_DECLARE_TAIL takes an OPTIONAL SECOND ARGUMENT, a kind:
 *
 *     KOF_DIAG_DECLARE_TAIL(KOF_NUCLEO_COPY_TO_USER, KOF_DIAG_B_SHARED);
 *
 * Left out, the edge may be either kind - which is what every diagnose
 * written before this meant and still means. The macro expands to nothing,
 * so both arities are legal C and ksigbuilder reads whichever is written.
 */
#define KOF_DIAG_DECLARE_TAIL(...)
/* A second KOF_DIAG_DECLARE_HEAD starts a second block (at most two); KOF_DIAG_DECLARE_JOIN(cap) names its node
 * of that capability that must reach a node the first block bound (kofdiag.c, KOF_DIAG_B_JOIN). */
#define KOF_DIAG_DECLARE_JOIN(cap)
/*
 * KOF_DIAG_DECLARE_SEQUENCE(KOF_NUCLEO_KPROBE_REG, KOF_NUCLEO_KPROBE_UNREG) -
 * the head is not a call of its own: it is what two calls are when one comes
 * after the other in the SAME FUNCTION.
 *
 *     KOF_DIAG_DECLARE_HEAD(KOF_NUCLEO_KSYM_LOOKUP, 0);
 *     KOF_DIAG_DECLARE_SEQUENCE(KOF_NUCLEO_KPROBE_REG, KOF_NUCLEO_KPROBE_UNREG);
 *
 * A RELATIONSHIP AND NOT TWO PRESENCES. Both being imported would be a gate;
 * this says how they stand to each other: first, then, in one function, with
 * whatever lies between them and NO LINK - the second call does not take the
 * first's result, and a diagnose that demanded it would miss the author who
 * takes the probe down before reading the address. The engine puts the head
 * at the function that holds the pair, which is the address a caller's call
 * names, so the caller learns it is getting a resolved symbol.
 *
 * THE GATE IS DERIVED FROM IT: an object must import both, and the head's own
 * capability is not what it imports, so it is not asked for.
 *
 * CAPABILITIES AND NOT NAMES, because the names are nucleo's: the table that
 * says register_kprobe is KOF_NUCLEO_KPROBE_REG is the one the analysis reads
 * the call with. A cap with no name in that table can never be imported, and
 * the build refuses it.
 */
#define KOF_DIAG_DECLARE_SEQUENCE(first, then)
/*
 * KOF_DIAG_DECLARE_SYMBOL(s, "__this_module") and
 * KOF_DIAG_HAS_FIELD(KOF_NUCLEO_LIST_HIDE, s) - an argument of that node is
 * the address of a FIELD of the symbol, not the symbol itself.
 *
 * THE SYMBOL IS A STRING AND THE ENGINE CANNOT KNOW IT BEFOREHAND, which is
 * why it alone is declared with a label and every capability is not: the
 * relation names the node by its capability and the symbol by its label.
 * Naming a capability twice in one diagnose makes the relation ambiguous and
 * the build refuses it.
 *
 * ONE DECLARATION IS BOTH THE MATCH AND THE GATE. The object's code must
 * contain an instruction whose operand is a relocation against the symbol at
 * an OFFSET OTHER THAN ZERO - the address of something INSIDE it - and that
 * is answered from a table, before the expensive analysis starts at all. A
 * reference at offset zero is the handle, and a module hands THIS_MODULE to
 * the kernel constantly, so it does not count.
 *
 * WHY THE GATE IS NOT SOMETHING THE ENGINE KNOWS. It has no idea that
 * __this_module matters; the diagnose says which symbol.
 */
#define KOF_DIAG_DECLARE_SYMBOL(label, name)
#define KOF_DIAG_HAS_FIELD(cap, label)
/*
 * KOF_DIAG_ACTION(KOF_NUCLEO_CRED_PREPARE, KOF_NUCLEO_ACTION_WRITE, 0) -
 * inside the block of that head, the action wrote this value.
 *
 * The first word restates the head so the line reads on its own; the build
 * refuses one that is not the head this diagnose declared. See
 * KOF_DIAG_B_VAL for why a value may be matched on at all, and for the one
 * kind that may: a value the operating system fixes the meaning of.
 */
#define KOF_DIAG_ACTION(head, action, value)
/*
 * WHAT KIND OF FILE IS DECLARED AS A SIGNATURE DECLARES IT:
 *
 *     KOF_TARGET_FORMAT(KOF_FMT_ELF);
 *     KOF_TARGET_SUBTYPE(KOF_ELF_REL);
 *
 * The same two words kofsig.h defines, read by the same build, so "what
 * kind of file is this for" has one spelling. KOF_DIAG_HAS_ATTRB below is for the
 * facts a signature's target has no word for yet: the permissions a region is
 * mapped with, whether there are sections, whether there is an interpreter.
 *
 * KOF_DIAG_HAS_ATTRB(KOF_FACT_SECTIONS, 0) - a condition on what the file IS,
 * which is what decides whether the analysis runs on it at all. The engine
 * publishes the facts - see enum kof_diag_fact - and this is where a
 * diagnose states what it wants them to be.
 *
 * ONE LINE PER CALL, and repeat the macro for more than one condition. The
 * build reads these declarations a LINE at a time, so a value wrapped onto
 * a second line loses everything after the break - silently, because what
 * is left is still legal. KOF_DIAG_DECLARE_SEQUENCE is written the same way for the
 * same reason.
 */
#define KOF_DIAG_HAS_ATTRB(fact, value)      /* a numeric fact may carry a comparison: KOF_FACT_SECTIONS | KOF_FACT_OP_GT */
#define KOF_DIAG_HAS_ANOMALY(format, name)   /* KOF_DIAG_HAS_ANOMALY(KOF_FMT_ELF, SECTAB_MISSING): the gate, objctx_diag_gate.c */
#define KOF_DIAG_HAS_NUCLEO(cap)             /* KOF_DIAG_HAS_NUCLEO(KOF_NUCLEO_ALLOC_EXEC): a form's only, objctx_diag_gate.c */

/*
 * A TAGGED TRAILING SECTION OF A .kdig, tag then one length byte.
 *
 * HERE BECAUSE THE BUILD AND THE ENGINE ARE THE TWO ENDS OF THIS FILE, and
 * this header is the one they both read - the same reason the graph record
 * offsets below are here rather than inside the engine.
 *
 * Everything before these is positional - the nodes, then the signs - which
 * is why anything added later carries a length: a reader built before the
 * section exists skips it instead of mistaking it for the next thing it
 * does know.
 */
#define KDIG_SEC_WHEN  2u      /* (fact u16, value u64) pairs */
/*
 * WHICH VERDICTS READ THIS DIAGNOSE. A count, then the names of the
 * signatures that call it (a length byte and the bytes, as many as fit).
 *
 * WRITTEN BY THE BUILD AND NEVER BY AN AUTHOR. A signature already says
 * which diagnose it reads, in the one place that cannot drift from what it
 * does - the call - so a second statement of it, in the verdict or beside the
 * diagnose, would be a fact with two carriers. The build reads the calls out
 * of the signature sources and records the result here.
 *
 * WHAT THE ENGINE DOES WITH IT: a diagnose no verdict reads is not run. It
 * still gates and still starts the analysis, otherwise - measured, three
 * diagnoses nothing called cost the kernel-module corpus 1.05 s on a
 * baseline of 1.48 s, to compute answers nobody asked for.
 *
 * ABSENT MEANS UNKNOWN, NOT NONE. A .kdig written before this existed has no
 * section and must keep running; only a count of ZERO says nobody reads it.
 */
#define KDIG_SEC_USERS 3u
/*
 * SYMBOLS THE OBJECT'S CODE MUST REFER INTO - a count, then each name as a
 * length byte and the bytes. See KOF_DIAG_DECLARE_SYMBOL.
 */
#define KDIG_SEC_REFS  4u
/* 5 was a diagnose serving the engine; that work moved out of the diagnose,
 * and a record that still carries the tag is skipped by its length. */
/* The capabilities the object must import: u16 each, little endian. They
 * replaced a list of symbol NAMES in the record's first byte, which an older
 * pack still writes and this build skips. */
#define KDIG_SEC_NEEDS  6u
/* The capabilities of a head the engine builds from two calls: first u16,
 * then u16, little endian. See KOF_DIAG_DECLARE_SEQUENCE. */
#define KDIG_SEC_SEQUENCE 7u
/* The disease: u32 id little endian, then the u8 maltype. See KOF_DECLARE_DISEASE. The
 * text is not in the record. */
#define KDIG_SEC_DISEASE 8u
/*
 * THE CATALOG FACTS OF THE DIAGNOSE (owner approved this tag number, 2026-10-28; no KDGP
 * version bump: a reader built before skips the section by its length, like tag 5).
 *
 * Fixed layout, length byte 25, all little endian:
 *   offset  size  field
 *        0     8  family id   (u64, made by the build from the family name: kof_catid_of, catstore.h)
 *        8     8  variant id  (u64, made by the build from family name and letters)
 *       16     8  tag id      (u64, made by the build from the tag name)
 *       24     1  type        (a kof_maltype value, never Packer; ONE type per diagnose)
 * The names are in the source and never in the record: ids are resolved at build time.
 * THE BUILD WRITES IT OR NOTHING: a diagnose without the four declarations has no section,
 * which a loader reads as ids 0 (an old pack). A record whose section is not 25 bytes, or
 * whose id is 0, or whose type is no maltype, is refused whole like every other section.
 * The legacy count byte before the sections is written whenever this section is, so an
 * old reader does not take its tag for a count.
 */
#define KDIG_SEC_META 9u
#define KDIG_META_LEN 25u

/*
 * THE DETECTION FORM OF THE DIAGNOSE (owner approved a section of the META kind, 2026-10-28; no KDGP version bump, no layout of an
 * existing section changed: a reader built before skips it by its length, like tag 5). A diagnose is a GRAPH (the nodes above) or a
 * FORM - what a signature declared (string markers, a named range, similarity blocks) and computed in its kof_scan (and / or / not
 * over the matchers) - answered by the engine with the functions it always used: the pattern matcher over the resolved extents
 * and kof_mutation_pct. A form has no nodes; a record with both is refused.
 *
 * THE BODY IS ONE STREAM cut into sections of at most 255 bytes: the loader concatenates the bodies of every section with this tag.
 * Layout: databases/pack/diagform.h (the one encoder and decoder); a stream that does not add up refuses the record whole.
 */
#define KDIG_SEC_FORM 10u

/*
 * AND A TAGGED ATTRIBUTE OF ONE NODE, inside that node's attr run: kind,
 * then one length byte, then the payload. Same shape and same reason as the
 * sections above.
 */
#define KDIG_ATTR_VALUE 1u      /* 8 bytes LE - the value the node wrote */
#define KDIG_ATTR_SYM   2u      /* a symbol name, not terminated         */

/*
 * ==== WHAT THE ANALYSIS PRODUCED, AS A RULE READS IT =======================
 *
 * Everything above declares what to LOOK FOR. What the analysis hands back is
 * a graph - nodes, and the relations between them - and a verdict is an
 * algorithm over that graph, written in a rule where the family name already
 * lives.
 *
 * ONE HEADER, because they are one subsystem seen from its two ends, and
 * because two headers meant two spellings of the same facts: the roles and
 * the kinds below were written twice, with a compile-time assert holding them
 * level. A fact kept in two places drifts, and the assert was the admission.
 *
 * A BLOCK OF RECORDS, NOT THE ENGINE'S STRUCT, for the reason kofsym.h gives
 * about symbols: handing a module an internal struct makes its layout an ABI
 * nobody declared. Byte offsets are declared, and a field added later does not
 * move the ones a shipped module already reads.
 */

/*
 * The block: one header, then `count` records of KOF_GR_RECLEN bytes.
 * Little endian, like every other number the pack writes.
 */
/*
 * WHAT ONE OBJECT'S GRAPH MAY TAKE. Nothing is pruned - a verdict reads
 * nodes no diagnose names, so there is no set to prune to - and the size is
 * therefore the OBJECT's: KOF_GR_HDRLEN + count * KOF_GR_RECLEN, where the count
 * is what the walk found (it scales with the object's code, kgenome_budget
 * max_nodes: max(4096, code / 8), at most 65534 - the 16-bit node index). It was
 * a constant block of 4096 records, and a graph past it was refused WHOLE. What
 * keeps a 40 MB binary from paying for this is not being asked about at all, see
 * the demand gate (oc_diag_demand).
 */

#define KOF_GR_HDRLEN   8u
#define KOF_GR_H_COUNT  0u      /* 4  how many records follow */
#define KOF_GR_H_RESV   4u      /* 4  zero                    */

/*
 * A NODE. `at` is an offset into the object, and KOF_DIAG_BROKEN_AT means the
 * site is not in the file at all - code the run produced.
 *
 * `attr` is a structure displacement. It used to be the offset of a name as
 * well, flagged by a bit in the byte below; names are kept in the engine now
 * and read through kof_diag_str, so the field means one thing.
 */
#define KOF_GR_RECLEN   32u
#define KOF_GR_R_AT      0u     /* 8  offset of the site                    */
#define KOF_GR_R_ATTR    8u     /* 8  displacement                          */
#define KOF_GR_R_CAP    16u     /* 2  enum kgenome_nucleo_cap               */
#define KOF_GR_R_FLAGS  18u     /* 2  KOF_FLOWF_* seen here                 */
#define KOF_GR_R_BITS   20u     /* 1  KOF_GR_B_*                            */
#define KOF_GR_R_NIN    21u     /* 1  how many links are used (<= KOF_GR_IN_FIT) */
/*
 * The links in, four bytes each: the parent's RECORD INDEX (two), then the
 * role, then the kind. A parent of 0xffff is none; 0xfffe is the stack region,
 * which is a place rather than a node.
 *
 * THE RECORD HOLDS TWO. Ten bytes remain after byte 22 and a link is four, so
 * KOF_GR_IN_FIT is two; a third would end at byte 33. KOF_GR_IN_MAX is four and
 * is what a NODE OF THE SCAN keeps (kgenome_diag_hit.in[4]) - the numbers were
 * once read as one, and the serialiser wrote links 2 and 3 past the record: over
 * the next record's `at` and, for the last node, past the block. Records and
 * offsets are the module ABI and do not move, so the block carries the first
 * KOF_GR_IN_FIT links of a node and the builder reports the rest as a cut
 * (kof_diag_graph_build: KGENOME_TRUNCATED on the scan). A rule that needs a
 * node's third and fourth input asks the scan, not this block.
 */
#define KOF_GR_R_IN     22u     /* KOF_GR_IN_FIT x (2 from, 1 role, 1 kind) */
#define KOF_GR_IN_STRIDE 4u
#define KOF_GR_IN_MAX    4u
#define KOF_GR_IN_FIT    ((KOF_GR_RECLEN - KOF_GR_R_IN) / KOF_GR_IN_STRIDE)
#define KOF_GR_FROM_NONE  0xffffu
#define KOF_GR_FROM_STACK 0xfffeu

/* The bits byte is reserved and zero. Bit 0 was KOF_GR_B_ATTR_STR; the
 * number is left unused so nothing built against it reads another meaning. */

static inline uint32_t kof_gr_count(const uint8_t *b, uint32_t n)
{
	if (!b || n < KOF_GR_HDRLEN)
		return 0;
	return (uint32_t)b[KOF_GR_H_COUNT] |
	       ((uint32_t)b[KOF_GR_H_COUNT + 1] << 8) |
	       ((uint32_t)b[KOF_GR_H_COUNT + 2] << 16) |
	       ((uint32_t)b[KOF_GR_H_COUNT + 3] << 24);
}

static inline const uint8_t *kof_gr_rec(const uint8_t *b, uint32_t n,
					uint32_t i)
{
	uint64_t at = (uint64_t)KOF_GR_HDRLEN + (uint64_t)i * KOF_GR_RECLEN;

	if (i >= kof_gr_count(b, n) || at + KOF_GR_RECLEN > (uint64_t)n)
		return 0;
	return b + at;
}

static inline uint64_t kof_gr_u64(const uint8_t *r, uint32_t at)
{
	uint64_t v = 0;
	unsigned i;

	for (i = 0; i < 8u; i++)
		v |= (uint64_t)r[at + i] << (i * 8u);
	return v;
}

static inline uint16_t kof_gr_u16(const uint8_t *r, uint32_t at)
{
	return (uint16_t)((uint16_t)r[at] | ((uint16_t)r[at + 1u] << 8));
}

/* One link of a node: its parent's index, the role it fills and which
 * relation it is. Answers KOF_GR_FROM_NONE past the last one, and for a NULL
 * record (what kof_gr_rec answers past the last record). */
static inline uint16_t kof_gr_in(const uint8_t *r, unsigned k,
				 uint8_t *role, uint8_t *kind)
{
	const uint8_t *p;

	if (!r || k >= KOF_GR_IN_FIT || k >= r[KOF_GR_R_NIN])
		return KOF_GR_FROM_NONE;
	p = r + KOF_GR_R_IN + k * KOF_GR_IN_STRIDE;
	if (role)
		*role = p[2];
	if (kind)
		*kind = p[3];
	return kof_gr_u16(p, 0);
}

/*
 * ---- ASKING THE GRAPH, ONCE -------------------------------------------
 *
 * Two rules walked these records by hand before this existed and both
 * wrote the same loop: step every record, read the capability, remember
 * what was seen. A third would have written it again, and the one that got
 * it subtly wrong would have been the one nobody noticed - which is what
 * the note on kof_sym_extents says happened to symbol lookups.
 *
 * WHAT A VERDICT ACTUALLY ASKS, from the two that exist:
 *
 *   IS IT THERE          a socket was opened; the write-protect bit came
 *                        down. Nodes that are nobody's child, which is
 *                        exactly what a diagnose tree cannot reach.
 *   HOW MANY DIFFERENT   three entries of one object written, not one
 *                        field of it written three times.
 *
 * Neither is a tree. Both are counting, and counting is why a verdict is
 * an algorithm rather than another declaration.
 */

/*
 * IS THERE AN EDGE: a node of `child_cap` whose parent is a node of
 * `parent_cap`, filling `role`.
 *
 * The question a verdict asks most, and the one it cannot ask by counting:
 * "the region that was jumped into is the region that was allocated" is an
 * edge, not a tally. `flags` must all be present on the PARENT - pass 0 to
 * ask about any - which is how a verdict says W+X without a second call.
 */
static inline int kof_gr_linked(const uint8_t *b, uint32_t n,
				uint16_t parent_cap, uint16_t child_cap,
				uint8_t role, uint16_t flags)
{
	const uint8_t *r;
	uint32_t i;

	for (i = 0; (r = kof_gr_rec(b, n, i)) != 0; i++) {
		unsigned k;

		if (kof_gr_u16(r, KOF_GR_R_CAP) != child_cap)
			continue;
		for (k = 0; k < KOF_GR_IN_FIT; k++) {
			uint8_t ro = 0, kind = 0;
			uint16_t from = kof_gr_in(r, k, &ro, &kind);
			const uint8_t *p;

			if (from >= KOF_GR_FROM_STACK || ro != role)
				continue;
			p = kof_gr_rec(b, n, from);
			if (!p || kof_gr_u16(p, KOF_GR_R_CAP) != parent_cap)
				continue;
			if ((kof_gr_u16(p, KOF_GR_R_FLAGS) & flags) != flags)
				continue;
			return 1;
		}
	}
	return 0;
}

/* Is there a node with this capability. */
static inline int kof_gr_has(const uint8_t *b, uint32_t n, uint16_t cap)
{
	const uint8_t *r;
	uint32_t i;

	for (i = 0; (r = kof_gr_rec(b, n, i)) != 0; i++)
		if (kof_gr_u16(r, KOF_GR_R_CAP) == cap)
			return 1;
	return 0;
}

/*
 * HOW MANY DISTINCT `attr` VALUES among nodes of `child_cap` whose parent
 * is a node of `parent_cap` in `role`.
 *
 * DISTINCT, because the question is how much of one object was touched:
 * three stores into one field is a module updating a counter, and three
 * stores into three entries is a table being rewritten. Only `attr` tells
 * them apart.
 *
 * `cap_max` bounds the answer, not the search - a caller asking "at least
 * three" does not need to know it was nine.
 */
static inline uint32_t kof_gr_entries(const uint8_t *b, uint32_t n,
				      uint16_t parent_cap, uint16_t child_cap,
				      uint8_t role, uint32_t cap_max)
{
	uint64_t seen[16];
	uint32_t n_seen = 0, i;
	const uint8_t *r;

	if (cap_max > (uint32_t)(sizeof seen / sizeof seen[0]))
		cap_max = (uint32_t)(sizeof seen / sizeof seen[0]);
	for (i = 0; (r = kof_gr_rec(b, n, i)) != 0 && n_seen < cap_max; i++) {
		uint64_t at;
		unsigned k;

		if (kof_gr_u16(r, KOF_GR_R_CAP) != child_cap)
			continue;
		at = kof_gr_u64(r, KOF_GR_R_ATTR);
		if (!at)
			continue;
		for (k = 0; k < KOF_GR_IN_FIT; k++) {
			uint8_t ro = 0, kind = 0;
			uint16_t from = kof_gr_in(r, k, &ro, &kind);
			const uint8_t *p;
			uint32_t t;

			if (from >= KOF_GR_FROM_STACK || ro != role)
				continue;
			p = kof_gr_rec(b, n, from);
			if (!p || kof_gr_u16(p, KOF_GR_R_CAP) != parent_cap)
				continue;
			for (t = 0; t < n_seen; t++)
				if (seen[t] == at)
					break;
			if (t == n_seen && n_seen < cap_max)
				seen[n_seen++] = at;
			break;
		}
	}
	return n_seen;
}

#endif /* KOFMOD_KOFDIAGTREE_H */
