/*
 * scan_state_life.h - the scanner's state that is wiped on a schedule: per object
 * (sc->obj, by sx_obj_begin) and per module (sc->mod, by sx_mod_begin).
 *
 * Part of struct kof_scanner (scan_state.h); include scan.h, not this file.
 */

#ifndef KOFENG_SCAN_STATE_LIFE_H
#define KOFENG_SCAN_STATE_LIFE_H

#include "scan_types.h"
#include "../detectors/linkage/kofmeta.h"
#include <celllysis/strings.h>
#include <celllysis/regions.h>
#include <celllysis/libcode.h>

/*
 * sc->obj.sym
 *
 * the symbol block of ONE object
 *
 * Owner: objctx_diag.c (built on first ask), scan.c (reset). Files that touch
 * it: objctx_diag.c, scan.c, objctx.c.
 */
struct kof_scan_obj_sym {
	/* A decrypt step added names to sym - see sym_declared. Per object. */
	int served;
	uint32_t n;
	/* The functions the same symbols name, built once beside the block - see
	 * oc_funcs. */
	struct kgenome_func_set funcs;
	/* A VIEW'S TABLE, read where the source holds it (kof_src_declare_funcs): v and n only, never freed from here. Empty (v NULL) for any other object. */
	struct kgenome_func_set view;
	/* A SCRIPT'S ISLANDS (celllysis/script_islands.h), built with its function table from the same one lex (funcs_of,
	 * kof_script_parts_build) and charged to the ledger for as long as the object lives (`isl_charged`). NULL for any other
	 * format, or when the ledger could not hold them (said: oc_scan_limit). */
	struct kgenome_script_islands *isl;
	uint64_t isl_charged;
	uint8_t bound;       /* bound to the block built for THIS object */
	uint8_t ext_done[2];
};

/*
 * sc->obj.diag
 *
 * the analysis products derived from ONE object
 *
 * Owner: objctx_diag.c builds them, objprod.c lends and takes them, scan.c
 * releases them. Files that touch it: objctx_diag.c, objctx.c, scan.c,
 * objprod.c, tests/unit/diag_ledger_e2e.c, scan_pipeline.c, scan_verdict.c,
 * scan_unpack.c, objctx_diag_gate.c.
 */
struct kof_scan_obj_diag {
	/* The scan's diagnose lines were said for this object (oc_diag_trace_scan). */
	uint8_t traced;
	/*
	 * THE OBJECT'S RELOCATIONS, derived once - see struct kgenome_elf_relocs. The
	 * gate reads them for KOF_DIAG_DECLARE_SYMBOL and the diag routes read the same table
	 * through kgenome_diag_scan_with_inputs; both used to walk the relocation
	 * sections themselves. Built on first need, freed with the object.
	 * `relocs` points at `relocs_tab` once made (NULL: not made); the header is the object's own member, so making the table
	 * allocates only its records (fix_pipe P5, owner 2026-12-06 alloc/free rule: no calloc/free of a header per object). Freed by
	 * kgenome_elf_reloc_table_free in sx_obj_begin and kof_scan_free, before the memset of sc->obj.
	 */
	struct kgenome_elf_relocs *relocs;
	struct kgenome_elf_relocs relocs_tab;
	/*
	 * WHAT THE PE RESOLVES FOR ITSELF - see struct kgenome_diag_apihash_set. An analysis
	 * result and not a diag-route detail: the graph reads it and so does the
	 * normaliser, and whichever asks first pays for it once. Freed with the
	 * object, like the relocations.
	 */
	struct kgenome_diag_apihash_set *apihash;
	/*
	 * THE PE'S IMPORT DIRECTORY, WALKED ONCE - see kgenome_pe_imptab. The symbol
	 * block spells it as records and the PE diagnose matches call sites
	 * against its slots; whichever asks first pays for the walk. Freed with
	 * the object.
	 */
	struct kgenome_pe_imptab pe_imp;
	/* see kof_scan_option.want_diag */
	/*
	 * THE GRAPH ITSELF, kept for as long as the object is.
	 *
	 * A diagnose is a definition of WHAT TO LOOK FOR; what the analysis
	 * produces is a graph of nodes and the relations between them, and
	 * that graph - not a yes or no - is what a verdict matches on. Freed
	 * the moment matching finished, every later reader would have to ask
	 * for the whole analysis again.
	 *
	 * It is pruned to the capabilities some loaded diagnose named before
	 * it gets here, so what is held is bounded by the DATABASE and not by
	 * the object: measured, a stager's six nodes become three.
	 *
	 * Per object, and released with the other per-object state - a graph
	 * that outlived its object would answer the next one's questions
	 * about the wrong bytes.
	 */
	struct kgenome_diag_scan *graph;
	/*
	 * WHETHER THE GRAPH IS WHOLE, read back from the lib after the scan (kgenome_diag_scan_status). What it holds is charged to this scanner's
	 * ceiling by the graph's own ledger as it takes it (kgenome_budget.led_account -> oc_ledger_account), and given back with it - see
	 * kof_scan_diag_drop - so a child scanned while the graph is held sees the room that is really left; there is no copy of the amount here
	 * (diag.charged, removed 2026-12-01: it was the ledger's `used` kept equal by hand). The status is KGENOME_OK or the worst limit a routine of
	 * the scan reached, the memory allowance included: see kof_scan_diag_status.
	 */
	enum kgenome_status status;
	uint32_t refused;          /* names the scan refused (kgenome_diag_scan_refused) */
	uint32_t gr_n;
	/* The data-address map saw less than all the code: the walk that feeds it was cut, or not made - see
	 * kof_data_xref. Per object, cleared in obj_begin. `use_arch`: the architecture the map was begun for
	 * (begun again when the walk is made again, scan_routine_elf.c use_reset). */
	uint8_t use_cut;
	uint8_t use_arch;
	uint8_t use_ask;        /* a module asked for the map before the walk was made: its observer is registered (scan_routine_elf.c elf_use_map) */
	/* THE HOST'S COLLECTOR OF THE WALK'S DECODE (kof_scan_option.on_insn): copied from the option at the start of the object (sx_begin) and cleared
	 * when the tree ends (kof_scan_walk), so a walk made after the scan call returns never reaches a host that has gone. The observer that
	 * forwards to it is registered where the walk is made (oc_walk, objctx_diag.c). */
	kof_on_insn host_insn;
	uint8_t host_arch;      /* the object's architecture, told with every instruction (set where the observer is registered) */
	kof_on_insn_reset host_reset;
	kof_on_insn_done host_done;
	void *host_user;
	/*
	 * DID ANYTHING ASK FOR THE DIAGNOSE ANALYSIS on this object - see
	 * oc_diag_demand. Per object and recomputed, like emu_stance: an
	 * ask that survived into the next object would be the leak the
	 * declaration exists to prevent.
	 */
	int ask;
	/*
	 * A TOOL ASKED ABOUT EVERY DIAGNOSE on this object, read by a verdict or
	 * not - see kof_scan_diag_report. Per object, like diag_ask: a scan
	 * normally runs only what a rule reads (KDIG_SEC_USERS), and a
	 * researcher looking at a file wants the answer for a diagnose nothing
	 * reads yet, which is exactly the one that is being written.
	 */
	int all;
	/*
	 * A SIGNATURE'S NUCLEO GATE ASKED FOR THE ANALYSIS on this object (objctx_diag_gate.c): the routes the format serves
	 * run, as for an author's explain, because the list the researcher picked the capability from was made by those
	 * routes (oc_diag_author_routes). And WHICH ROUTES THE ANALYSIS RAN (KGENOME_DIAG_RUN_*, 0 when it did not run): a
	 * capability that is not in the graph is a NO only when every route that list is made by ran. Per object.
	 */
	uint8_t author;
	unsigned run;
	/* The walk of the code, decoded once for whoever needs it: the entries the
	 * functions are cut from and the wrapper resolution's sites and trace.
	 * Filled by the first reader - see oc_walk. Per object. */
	struct kgenome_diag_walk *walk;
	/* THE WALK'S LEDGER, for its whole life in this object (T1-D1B, 2026-12-01; oc_walk): every change of it is charged to this scanner's ceiling as it
	 * happens (its `account`, D1B-N2), whoever reads the walk; its limit is what the walk may still take (oc_scan_room when it is asked, half of it
	 * while a diagnose scan that may build it runs: `walk_in_scan`). */
	struct kgenome_ledger walk_led;
	uint8_t walk_in_scan;
	uint8_t walk_reg;       /* the readers of the walk's decode are registered on it (oc_walk): the holder may be made before them, by the gate (oc_walk_holder) */
	/*
	 * WHAT THE CODE DOES WITH EACH DATA ADDRESS, made once, by an observer of
	 * the walk's one decode (E2, scan_routine_elf.c): registered when the walk
	 * is made, read by every module that asks (c_data_xref keeps the latch).
	 */
	struct kgenome_xref *use;
	/*
	 * THE STRINGS THE CODE NAMES, read by an observer of the walk's one decode (oc_walk registers it; celllysis/strings.h): its state and its
	 * callbacks, whose user is the object's context. A string it identifies is declared at once (sx_string_declare) and not kept: what lives
	 * here is the observer's own fixed state (one stack run's window), never a list of strings. Per object, wiped with it.
	 */
	struct kgenome_strings strs;
	struct kgenome_strings_cb strs_cb;
	/* the places the observer named and the sum of how each was used, until the walk is over (objctx_strings.c): an index of slots into a dense array, charged to the ledger */
	struct oc_pltab {
		struct oc_pl *v;
		uint32_t *idx;
		uint32_t n, cap;
		uint64_t held;
		int full;               /* the ledger refused a place: no more are recorded */
		/* the places made into datums, in the order of the function that names each first (strs_prepare); read by oc_strings_function, one function at a time, and by oc_strings_end */
		uint32_t *order;
		uint32_t n_live, next;
		int ready;
		void *rd;               /* the reader (struct strs_rd, objctx_strings.c): its buffer is reused by every datum and given back with the table */
	} strs_pl;
	/* THE STATIC LIBRARY'S CODE (celllysis/libcode.h; objctx_libcode.c): the case the object is (chosen when the walk is made, KGENOME_LIBCODE_*; one carrier, read by the
	 * declaration). It holds nothing else: the rule reads the walk's blocks, the entry routine's call and the section's alignment (2026-12-14). */
	struct oc_libcode {
		uint8_t cs;                     /* enum kgenome_libcode_case */
	} libcode;
	/* THE ENTROPY OF EACH OF THE OBJECT'S SECTIONS AND SEGMENTS, made the first time a metadata query asks for one and read by every
	 * query after (kof_meta_query, objctx_diag_form.c's meta_ask): once per object, wiped with it. */
	struct kof_meta_cache meta;
};

/*
 * sc->obj.emu
 *
 * what the interpreter was asked and has done for ONE object
 *
 * Owner: objctx_emu.c, scan_unpack.c (the stance). Files that touch it:
 * objctx_emu.c, objctx_child.c, scan_unpack.c, scan.c, scan_forms.c.
 */
struct kof_scan_obj_emu {
	/* THE BEHAVIOUR PROFILES OF THIS OBJECT'S FORCED RUNS (objctx_emu_obs.c), one a run in the order run: published in
	 * kof_result.emu_profile, freed by sx_obj_begin (oc_emu_obs_drop), charged to the ledger (`prof_held`). */
	struct kof_emu_profile *prof;
	uint32_t n_prof;
	uint64_t prof_held;
	/* Whether the emulator has produced a child from the object in hand.
	 * Cleared per object and published in kof_result.emu_unpacked. */
	uint8_t produced;
	/* How many bytes of the object's ciphertext (kof_src_cipher_of) went into a child DECRYPTED: an
	 * emulated image that changed them (THM-10). Non-zero: the object is not reported Encrypted -
	 * what is still ciphertext is said on the child that holds it (obj_encrypted). */
	uint64_t cipher_decrypted;
	/*
	 * HOW MANY INSTRUCTIONS A RUN MAY GO BEFORE HANDING CONTROL BACK.
	 *
	 * Zero means "as far as the host's ceiling allows", which is what
	 * every run did before. A module that sets it gets the machine back,
	 * alive and paused, every `emu_slice` instructions - so it can look at
	 * what has been decrypted SO FAR and stop as soon as that is enough.
	 *
	 * This is the primitive periodic scanning needs. Measured on a Sality
	 * sample: the data a cure needs is about 6 KB into a 65 KB body, so
	 * roughly a tenth of the decryption is worth 186 million instructions
	 * less than all of it.
	 */
	uint64_t slice;
	uint64_t full;   /* the host's real ceiling; per object */
	/*
	 * AND WHETHER THIS OBJECT HAS ALREADY HAD ITS RUN.
	 *
	 * The machine is released as soon as the module that asked for it
	 * returns - its regions point into the machine's memory and are not
	 * valid past that - so `emu_live` cannot double as "already run". This
	 * can. One interpretation per object: the modules after the one that
	 * drove are offered the object, not a second run of it, and a file that
	 * five modules all decline must not cost five runs.
	 *
	 * Per object, cleared beside packed_here.
	 */
	int ran;
	/* The tree's allowance of runs was spent when this object asked: said once
	 * for the object (oc_scan_limit), not once per module that asks after. */
	uint8_t refused;
	/* Instructions of this object's own unpack run already taken from the tree's
	 * allowance (oc_emu_charge): a paused run is charged for what it did since. */
	uint64_t spent;
	/*
	 * THE MODULE THAT RAN THE INTERPRETER ON THIS OBJECT, for its own turn.
	 * The one carrier for "a run produced what this module is about to push":
	 * kid_push marks such a child derived (a module is not offered its own
	 * output) and sets emu_produced, where it used to read emu_live for the
	 * second and the length of the region table for the first - two predicates
	 * for one fact, which disagreed after a resumed run. Cleared in mod_begin.
	 */
	const struct kof_module *run_by;
	/*
	 * WHAT THE INTERPRETER MAY DO ON THIS OBJECT, as ONE value.
	 *
	 * It was four ints - ask, banned, default_ok, only - every one of them
	 * recomputed per object in unpack_object and combined again in oc_emu_run,
	 * which is the same fact in two places and a way for the two to disagree.
	 * Set once by unpack_object, read by oc_emu_run, reset to BANNED by obj_begin
	 * so an object that never reached unpack_object cannot run on the previous
	 * one's answer. A module cannot see it: a module asks, the host answers.
	 */
	enum kof_emu_stance stance;
	uint8_t dumps;          /* kof_scan_option.emu_dumps, per object (scan_unpack.c): a snapshot at every layer of a forced run */
	uint8_t after_static;   /* kof_scan_option.emu_use == KOF_EMU_STATIC_FIRST (scan_unpack.c): a packer module that opened the object refuses the run */
	const struct kof_module *deferred;   /* STATIC_FIRST: the interpreter's receiver, put off to the end of the DECRYPT step (open_pass) */
	/*
	 * THE PE'S MACHINE, KEPT BETWEEN ITS TWO READERS (EA8). The API-resolution run (RECOVER, through
	 * oc_emu_apihash) starts the program at its entry and leaves the machine here; the unpack run
	 * (UNPACK, kof_scan_emu_unpack) carries it on instead of running the program again. Charged to
	 * the scanner's ledger like any machine (emu_account). Released by oc_emu_kept_drop: when the
	 * UNPACK row ends (scan_pipeline.c), at the next object, when the scanner is freed.
	 */
	struct kgenome_emu_unp_kept kept;
};

/*
 * sc->obj.text
 *
 * the scan of ONE script's text, made once and shared by the three stages that read it
 *
 * The symbol block (the names), the constants stage (oc_script_consts) and the diagnose stage (oc_diag_scan_text) all walk the object's text with the
 * TEXT route: one walk gives all three, so the first stage to ask makes it - telling the names and, at heuristic level 2, collecting the constants - and keeps
 * it here for the others; the diagnose stage takes the graph. What identifies the text is the buffer the
 * object is scanned from (the pointer, the length and the language): another buffer, or an object that is not the one this was made for, is not
 * this scan's text and gets a scan of its own. Per object; freed by sx_obj_begin and kof_scan_free (kof_scan_text_drop), and what it holds is
 * charged to this scanner's ceiling for as long as it is held.
 *
 * Owner: objctx_textscan.c. Files that touch it: objctx_script_consts.c (holds), objctx_diag_text.c (takes), scan.c (drops).
 */
struct oc_consts;
struct kgenome_diag_text_island_set;

struct kof_scan_obj_text {
	const uint8_t *base;
	uint64_t       n;
	uint32_t       lang;
	struct kgenome_diag_scan *s;        /* what it holds is charged to the scanner by its own ledger (oc_ledger_account) */
	/* the heuristic level asks for the constants of a script (set at object begin), so the scan that makes the names collects them too */
	uint8_t        deep;
	/* a bound of the constant evaluator fired during the scan (kgenome_diag_scan_eval_cut != 0): said by the stage that reads the constants (oc_script_consts) */
	uint8_t        eval_cut;
	/* the names the scan told, distinct, as the table spells them (static strings), in the order told; `names_lost` when memory was refused for the list */
	const char   **name;
	uint32_t       n_name, cap_name;
	uint8_t        names_lost;
	/* what the evaluator reported as constants, when the scan was asked for them */
	struct oc_consts *consts;
	/* every island the same walk resolved (diag_text_walk.c's layer_of_call), when the constants
	 * were asked for: malloc'ed alongside `consts`, freed with it. NULL when none was asked, or
	 * the small allocation for the set itself could not be made (oc_scan_limit says so). */
	struct kgenome_diag_text_island_set *islands;
	/* how many scans of the text were made for this object (one is the aim; a stage that finds the scan not what it needs makes its own: tests/unit/text_scan_hold.c reads it) */
	uint8_t        made;
};

/*
 * sc->store
 *
 * THE OBJECT'S STORE (owner, "Theo hướng A": "engine tạo data và cơ chế để module báo xem cái gì được collect, từ đó engine thu thập vào
 * một chỗ"): what a module or a stage submitted about the object, through ONE entry (oc_store_submit), one table per kind and every value
 * in one pool. A row is a place in the object (`off`, `len`; 0 for a kind with none) and its value (`n` bytes at `at` in `pool`).
 *
 *   KOF_STORE_PATCH   the `norm_patch` slot: a range's plaintext once a cipher is undone - declared as strings by the string pipeline
 *                     (objctx_strings.c, oc_strings_patches); increasing order, none overlapping; the rest of a range is zero
 *   KOF_STORE_IMPORT  the `sym_import` slot: an import a module reported, the value "dll\0fn\0"; merged into the symbol block
 *                     (objctx_diag.c, sym_declared); one (dll, fn) is kept once
 *
 * LIFETIME (owner 2026-12-06: "không free trong loop mà free tổng thể"; one owner, one free site, reset and free never mixed):
 *   the ROWS are the object's, the CAPACITY is the scanner's. So the store is a member of the scanner (sc->store), not of sc->obj,
 *   whose memset would lose the buffers.
 *   - allocated  only by oc_store_submit (store_grow: doubling from 64), charged to the engine's count as a kept buffer
 *                (oc_kept_grew, the syms.buf pattern) after the same room question as before (oc_scan_room), so what is refused is
 *                unchanged; `charged` is the sum of the capacities, the one number given back.
 *   - reset      only by oc_store_reset, at the one per-object reset site (sx_obj_begin): counts to 0, capacity and charge kept.
 *   - freed      only by oc_store_free, from kof_scan_free and kof_scan_trim (KOF_TRIM_CACHES): buffers freed, `charged` given back.
 *   - pointers   a row is found by index and a value by its offset `at` in the pool, never by a stored pointer. A pointer handed out by
 *                oc_store_row or oc_store_value is valid until the next oc_store_submit, oc_store_reset or oc_store_free (a submit may
 *                realloc either buffer), so no caller holds one across a submit (tests/unit/obj_store.c, t_grow_read).
 *
 * Owner: objctx_store.c. Readers: scan_norm_patch.c and scan_norm.c (PATCH), objctx_diag.c (IMPORT); scan.c resets and frees.
 */
enum kof_store_kind {
	KOF_STORE_PATCH,
	KOF_STORE_IMPORT,
	KOF_STORE_KINDS
};

struct kof_store_row {
	uint64_t off, len;      /* the object's range (0, 0 for a kind with no place) */
	uint64_t at;            /* where its value starts in `pool` */
	uint64_t n;             /* value bytes (64-bit: the row is 32 bytes either way, and no length a module hands in is refused for its width) */
};

struct kof_store_tab {
	struct kof_store_row *r;
	uint32_t n, cap;
};

struct kof_scan_store {
	struct kof_store_tab tab[KOF_STORE_KINDS];
	uint8_t *pool;
	uint64_t pool_n, pool_cap;
	uint64_t charged;       /* bytes of capacity charged to the engine (oc_kept_grew); given back only by oc_store_free */
};

/*
 * sc->obj.obf
 *
 * the obfuscation scores of ONE script object (kof_result.obf), made once by the SCORE stage and lent to the result until the object ends.
 * Per object; freed by sx_obj_begin and kof_scan_free (sx_script_score_drop), charged to this scanner's ceiling while held.
 *
 * Owner: scan_forms.c. Files that touch it: scan.c (drops), scan_pipeline.c (the stage).
 */
struct kof_obf_score;
struct kof_scan_obj_obf {
	struct kof_obf_score *v;
	uint32_t n;
	uint64_t charged;
};

/*
 * sc->obj.open
 *
 * how ONE object came to exist, and whether it ran out of room
 *
 * Owner: objctx_child.c, scan_walk.c, scan_unpack.c, scan_pipeline.c,
 * scan_facts.c. Files that touch it: objctx_child.c, objctx.c, scan_unpack.c,
 * scan_walk.c, scan_forms.c, scan_pipeline.c, objctx_emu.c, scan.c,
 * scan_facts.c.
 */
struct kof_scan_obj_open {
	/*
	 * A BOUND CUT THIS OBJECT'S EVIDENCE - see oc_scan_limit. Not `broken`: that
	 * one is read by the open stages, and an unpack loop stops on any value of it
	 * (a table that filled in the PARSE would have stopped the unpackers before
	 * they opened the members the table did hold - measured: two cabinets lost
	 * their children). This is the report and nothing else: it changes no control
	 * flow, and the verdict stage turns it into KOF_BROKEN_LIMIT on the result
	 * when no earlier reason is there. Per object, cleared in obj_begin.
	 */
	uint8_t cut;
	/*
	 * THE STRUCTURE OF THIS OBJECT DOES NOT HOLD TOGETHER (oc_scan_damaged): a member or a
	 * directory the parse found lies about where its bytes are. Same channel as `cut`, same
	 * reason it is not `broken`; the result reads KOF_BROKEN_DAMAGED and limit_hits does not
	 * move, because no bound fired. Per object, cleared in obj_begin.
	 */
	uint8_t damaged;
	/*
	 * THE PACKER OF THIS OBJECT, AS TWO VALUES AND NO TEXT - see kof_result.opened_by and
	 * kof_result.packer_build. `opened_by` is the module that opened the object (the first one
	 * to produce a child from it, set at the push): its NAME is what it declared with
	 * KOF_TARGET_CONTENT (kof_db_content), so the name is read from the module and not
	 * copied or composed. `packer_build` is the VERSION that module read out of the file,
	 * committed from `pend_build` at the same push, or empty. Cleared per object.
	 */
	const struct kof_module *opened_by;
	char packer_build[48];
	/*
	 * THE VERSION THE MODULE CURRENTLY RUNNING SAID (oc_rebuild_build), WAITING.
	 *
	 * Every unpacker in the database is offered every object, so several speak about one
	 * file and only one of them opens it: on 111.exe, which is MPRESS, VMProtect's module ran
	 * afterwards, found no props pair and would have overwritten MPRESS's version with its
	 * own. So a version waits here and is committed only where the module that said it
	 * produces a child. It is cleared at the end of every unpack module's turn
	 * (unpack_turn), which is what makes it the running module's and needs no owner beside it.
	 */
	char pend_build[48];
	/*
	 * THE ROW OF THIS OBJECT'S VIEW THAT A MODULE'S WALK HANDED OUT LAST (oc_view_next):
	 * the entry a module opens next, which is how the host knows what the container states
	 * about the child without the module saying it (oc_pend_crc). A pointer into the view's
	 * own table, valid for this object only; cleared in obj_begin.
	 */
	const void *view_row;
	/*
	 * WHETHER A MODULE SAID THIS OBJECT IS ONLY A WRAPPER - see `supersede`
	 * in kofsig.h. Per object, cleared in obj_begin; read where the walk
	 * reports an object, and ignored at the top level.
	 *
	 * SET ONLY WHEN A CHILD IS ACTUALLY PUSHED, from `pend_superseded` below:
	 * the module says "what I am about to produce is me", and a module whose
	 * child was then refused (the child cap, a failed close) produced nothing, so
	 * its object is still the thing to report.
	 */
	int superseded;
	/*
	 * Did a packer open THIS object.
	 *
	 * The fact belongs to the file that was packed, not to what came out of
	 * it - and that is the bug it exists to fix. "Packed" used to be derived
	 * from an object's depth, which credits it to the CHILD: the packed file
	 * itself, sitting at depth 0, was never scored for being packed, and the
	 * child that got the credit is by construction the clean-looking program
	 * the packer was hiding.
	 *
	 * Cleared per object in unpack_object, read by heur_object after it.
	 *
	 * THE ONE "PACKED" CARRIER (owner 2026-12-06): packed is decided by the packer - "pack được xác định bằng packer" - and a
	 * DECRYPT-step module that decrypts a payload is one - "à decrypt bước này thì tương đương với pack rồi" - so a child at level
	 * UNPACK (the UNPACK and the DECRYPT step, kof_level_of_step) sets it. No header rule, entropy rule (sx_dense_code_unread says
	 * UNSUPPORTED, not packed) or emulator gate (it decides whether to emulate) is a second carrier. String decryption is not
	 * packing ("decrypt string thuộc norm mà"): the one module that does it is defect PIPE-21, at kof_level_of_step.
	 */
	int packed_here;
	/*
	 * Why this object was not finished, or zero. The FIRST reason recorded is
	 * kept: whatever stopped things first is what explains everything after it,
	 * and a budget running out because a decoder had already given up is not
	 * news about the budget.
	 */
	uint32_t broken;
	/*
	 * Production has stopped, which only a LIMIT causes.
	 *
	 * Separate from `broken` because the two answer different questions: broken
	 * is what the caller is told about this object, stop is whether there is any
	 * point continuing. Damage is worth reporting and worth carrying on from.
	 */
	uint32_t stop;
};

/*
 * sc->obj: struct kof_scan_obj
 *
 * PER OBJECT: everything that must not outlive the object it was derived from.
 * sx_obj_begin (scan.c) is the ONE place it is cleared: the things the fields
 * own are released first, then the whole struct is wiped by one memset, so a
 * field added here is reset without anyone remembering to. A field belongs
 * here if a stale value from the last object would be a defect; what is
 * derived once per object and kept is in latch[], a field of its own because
 * its meaning is the same for every stage.
 *
 * Owner: sx_obj_begin (scan.c) clears it; the stage units named on each sub-
 * struct fill it. Files that touch it: objctx_diag.c, objprod.c, scan_feed.c,
 * scan.c, scan_verdict.c, objctx.c.
 */
struct kof_scan_obj {
	/* Value matchers selected for this object. Borrow only the pack's
	 * patterns. No pointer to a producer's temporary value survives. */
	struct {
		struct kof_obj_ctx *ctx;
		struct sx_value_marker *v;
		uint32_t n, cap;
		uint8_t ready, failed, similar, pix;
	} values;
	/* The scan's caller looks at the objects (kof_scan_option.reader): set for each object by sx_begin, after the wipe. */
	uint8_t reader;
	/* See enum kof_obj_latch. Cleared for every object, in obj_begin. */
	uint8_t latch[KOF_OL_COUNT];
	/* See enum kof_prodkind: how many times each product was made for this object. */
	uint8_t prod_runs[KOF_PROD_COUNT];
	/* THE OBJECT'S LEDGER FOR THE LIB'S TABLES (the PE import table, the relocation table: RP-L1, 2026-12-01): every change is charged to the
	 * scanner's ceiling as it happens (its `account`, oc_obj_led); the tables give their bytes back through it when freed (sx_obj_begin). */
	struct kgenome_ledger led;
	struct kof_scan_obj_sym sym;
	struct kof_scan_obj_diag diag;
	struct kof_scan_obj_text text;
	struct kof_scan_obj_emu emu;
	struct kof_scan_obj_open open;
	struct kof_scan_obj_obf obf;
	/* THE IMPORT SET (genotype/image/impsearch.h), made at the contents step after OPEN (oc_contents, the CONTENTS row; it was FACTS, before any decode
	 * (owner 2026-12-01: "bước tính này theo tôi là phải trước đoạn routine decode các thứ"); its bytes charged to the scanner's ceiling while it lives.
	 * A view adopts its parent's (oc_impsearch, the product): `impsearch` then points into the product and is not freed here (sc->cur.prod_borrowed).
	 * NULL until made. */
	struct kgenome_impsearch *impsearch;
	/* WHICH BYTES OF THE OBJECT HAVE BEEN DECIDED (celllysis/regions.h): the static library's, declared once by sx_lib_facts at step 2 (latch KOF_OL_LIB), and what
	 * the walk decoded. Charged to the scanner's ceiling through `led`; given back with the object (sx_obj_begin, the scanner's free). Zero = never made: it answers
	 * as an empty map. */
	struct kgenome_regions regions;
	/* THE OBJECT'S TABLES (fix_pipe package 8, PIPE-5): an ELF's symbol records parsed once (kgenome_elf_tables), gathered by oc_tables at
	 * step 2 after OPEN (oc_contents, the CONTENTS row) and handed to every reader on the object's descriptor (ctx->obj.tables). Charged to the scanner's ledger; freed with the
	 * object (oc_tables_drop). Made for every object, a view included (a view's tables are located through its own description). */
	struct kgenome_elf_tables *tables;
};

/*
 * sc->mod: struct kof_scan_mod
 *
 * PER MODULE, written while a module runs and wiped by sx_mod_begin (scan.c)
 * before the next one. A module reports nothing that names the object, so what is
 * left is where it said damage is and which module is running.
 *
 * Owner: objctx.c (what a module says through the ABI), scan.c (clears it).
 * Files that touch it: objctx.c, scan.c, objctx_child.c, scan_pipeline.c,
 * scan_unpack.c, objctx_diag.c, objctx_emu.c.
 */
struct kof_scan_mod {
	/* Where a module said the infection is - see struct kof_infected. */
	struct kof_infected infect[KOF_MAX_INFECTED];
	uint32_t n_infect;
	/* Set while a module runs: find_str is called from inside one, and the ids it
	 * passes are module local, so the host has to know whose they are. */
	const struct kof_module *cur;
};

#endif
