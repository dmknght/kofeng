# ------------------------------------------------------------------- testing
#
# Exhaustive differential checks over small inputs, for the routines where a
# corpus run would pass while the code is still wrong on an input the corpus does
# not happen to contain. Each is a standalone program that exits non-zero on
# failure, so this target is usable from CI. Not part of `all`.

# The binaries the collectors are tested against, built from source rather than
# committed. What each one is for is written in tests/fixtures/*.c; what the local
# toolchain could not build is printed, because a format silently absent from the
# fixture directory is a format silently untested - which is exactly how PE
# coverage reached zero here without anything failing.
FIXTURES := $(TEST)/fixtures

fixtures: | $(TEST)
	@$(MKFIXTURES) $(FIXTURES)

#
# A WILDCARD, MINUS THE TESTS THIS HOST CANNOT BUILD.
#
# The wildcard is right - a test added to tests/unit is a test that runs, with
# nothing to remember to edit - and it was picking up two that cannot compile
# here. antarc_fan drives fanotify and antarc_walk forks children and reads
# /proc; both link libkoforbit/antarc, which is the LINUX collector. On Windows they
# are not failing tests, they are tests for another platform, and `make unit`
# stopping on them is a gate that cannot pass rather than a finding.
#
# NAMED, NOT GUESSED FROM THE FILENAME. A prefix rule - "anything called
# antarc_* is Linux" - is the kind of convention that silently excludes the
# first test somebody names badly, and a test that never runs is worse than a
# test that fails. Adding a row here is the cost of that.
#
# The reverse list is empty today: every test that exercises the Windows
# collector does it through the parts with no Windows API in them - see
# tests/unit/grille_host.c - so it builds and runs on either host. When one
# genuinely needs Windows, it goes in UNIT_SKIP_POSIX.
#
# msf_xor IS HERE BECAUSE DEFENDER EATS IT, AND THAT IS NOT A BUILD FAILURE.
#
# The test builds the output of Metasploit's XOR shellcode encoder and scans it,
# which is the point of it. Defender watches the build directory, recognises
# what was just linked, and takes the binary away between the link and the run.
# make then stops at the first target it cannot run - and because that target is
# in the middle of the list, the forty-odd tests after it never ran either. A
# developer on a default Windows install saw the suite abort and no summary.
#
# SKIPPED EXPLICITLY RATHER THAN TOLERATED AT RUN TIME. The obvious fix - run it
# and forgive a failure that looks like a missing binary - was written, measured
# and thrown away: Defender blocks the EXECUTION before it removes the file, so
# "the binary is still there" is true at the moment of the check and false a
# moment later. Any rule built on that distinction is a coin flip, and the side
# it lands on when it is wrong is a REAL test failure reported as a skip. A
# suite that sometimes forgives a genuine failure is worse than one that stops.
#
# TO RUN IT: add build/test to Defender's exclusions and take this out of the
# list. The test is not broken and it passes on Linux, where nothing removes it.
#
# ko_anomalies IS SKIPPED FOR A DIFFERENT REASON FROM THE THREE ABOVE, and it
# is the ordinary one: there is nothing here for it to measure. It walks
# /lib/modules and reports which anomalies the ET_REL objects on THIS machine
# trip, so on Windows it would have no population to look at even if it built -
# and it does not build, because lstat is not a function mingw declares.
#
# It is not a test that could be made portable. A kernel module is a Linux
# object and the false positive it guards against is a Linux one.
#
# antarc_pev JOINS THE TWO ABOVE IT FOR THE SAME REASON, which is the ordinary
# one: it is a test of libkoforbit/antarc, the LINUX collector. It includes
# sys/wait.h and sys/uio.h and links aproc.c - none of which exist here - so it
# is not a test that could be made portable, any more than the fanotify one
# beside it is.
#
# chan_ring drives chan_posix.c - shm_open, fork and a SIGSEGV it expects to
# see. The Windows backend is the same contract over CreateFileMapping and
# is a test of its own to write, not a define away.
UNIT_SKIP_WINDOWS := antarc_fan antarc_walk antarc_pev antarc_spill msf_xor ko_anomalies ca_model ca_rules ca_lx ca_win ca_procscan ca_self ca_writer \
                     chan_ring
include mk/tests_orbit.mk
include mk/tests_kx.mk
#
# thread_region IS THE FIRST ENTRY IN THE REVERSE LIST, and the paragraph above
# that said the reverse list was empty was wrong rather than out of date. It
# links wwalk.c, wproc.c and wcmdline.c - libkofgrille, the WINDOWS collector -
# and its rule ends in -ladvapi32 -lpsapi. There is no Linux host it can link
# on, so on this side it is a test for another platform exactly as antarc_fan
# is on the other, and not a failing test.
#
# It went unnoticed because `make unit` aborted before reaching it: the fixture
# race at the bottom of this file stopped the suite in the b's, and this is a t.
UNIT_SKIP_POSIX   := hostile_mem reg_event thread_region ca_wwalk

ifeq ($(NATIVE_OS),windows)
UNIT_SKIP := $(UNIT_SKIP_WINDOWS)
else
UNIT_SKIP := $(UNIT_SKIP_POSIX)
endif

# DISABLED by the owner 2026-11-15 (CFG): tests that need the SCAN to sign function units (scan_feed.c mutation_feed_func, kofmutation.c
# kof_mutation_cfg_unit) and the Blocks table's CFG row (kv_mutation.c mtn_mark), which stay inside #if 0 (the viewer's CFG was reconnected
# 2026-11-17, the scan path was not: TODO(owner) at kgenome_mutation_signature). Their sources are inside #if 0 too. To re-enable: take the name
# out of this list when the scan signs function units again.
UNIT_CFG_DISABLED := cfg_sig_gen cfg_sig_threads

UNIT_SRC := $(filter-out $(addprefix tests/unit/,$(addsuffix .c,$(UNIT_SKIP) $(UNIT_CFG_DISABLED))),\
                         $(wildcard tests/unit/*.c))
UNIT_BIN := $(patsubst tests/unit/%.c,$(TEST)/unit_%$(EXE),$(UNIT_SRC))

#
# THE SANITISED BUILD'S NAMES, SET HERE AND NOT BESIDE THE TARGET THAT RUNS IT.
#
# They were set two hundred lines below the first test rule that names
# $(ASAN_LIB) in its PREREQUISITES, and a variable used before it is set expands
# to nothing: six asan binaries - proc_rule, out_clip, fridge, report_model,
# codec_forms, cond_expr - therefore did not depend on the sanitised library at
# all. Touching libkofeng-asan.a and asking for one of them answered "up to
# date", so `make unit-asan` could run a STALE binary against library code it
# had never linked and report it as passing. A sanitiser suite that can do that
# is worse than none, because it is believed.
#
# This is the third time this file has been caught by the same rule - see the
# note above the shared source lists - so the fix is the same one: the names go
# above every rule that uses them.
#
# -g here and not in CFLAGS: see the note beside the release CFLAGS. A report
# without file and line is a stack of addresses.
ASAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer \
              -fno-sanitize-recover=undefined -g
ASAN_BIN := $(patsubst tests/unit/%.c,$(TEST)/asan_%$(EXE),$(UNIT_SRC))
ASAN_LIB := $(TEST)/libkofeng-asan.a

# Linked against the library, so a unit test can exercise it rather than only
# whatever it can compile in on its own.
#
# UNIT_LIBS_<name> adds what one test needs. Only the differential decompressor
# test uses it: it links zlib as an ORACLE, to check our decoder against, which is
# the one thing the library must never do itself.
#
# Statically on Windows, for the reason winpthread is static above: a
# dynamically linked zlib1.dll is only ever on PATH inside an MSYS2 shell, and
# from anywhere else the test does not report an error - Windows refuses to
# start the process before main() runs, so there is nothing to print. It comes
# back as exit code 0xC0000135 and no output at all, which reads like a crash
# in the test rather than a missing DLL.
# parse_once counts calls into the lib by wrapping them at link time (see tests/unit/parse_once.c);
# the production code carries no counter for it.
UNIT_LIBS_parse_once := -Wl,--wrap=kgenome_elf_image_parse -Wl,--wrap=kgenome_pe_image_parse -Wl,--wrap=kgenome_true_find_object -Wl,--wrap=kof_exe_norm_masked -Wl,--wrap=kgenome_elf_symtab_of -Wl,--wrap=kofpix_sweep -Wl,--wrap=kof_exe_decode_ex -Wl,--wrap=kof_exe_decode_spans -Wl,--wrap=kof_exe_decode_would_change -Wl,--wrap=kof_script_sniff -Wl,--wrap=kof_script_sniff_keep -Wl,--wrap=kof_script_parse -Wl,--wrap=kof_script_parse_keep -Wl,--wrap=kgenome_pe_imptab_build -Wl,--wrap=kgenome_pe_imptab_build_led
# diag_graph_bin counts work and NULL arguments at link time, with no counter or hook in the production code:
# how many times the wrapper fixpoint asked whether a function could come out differently (C1), and every
# mem*/qsort call that was handed a NULL pointer, whatever the length (U1: memcmp(NULL, NULL, 0)).
# imptab_one_owner counts every build of a PE import table by wrapping the two builders (PIPE-2: no reader builds one of its own)
UNIT_LIBS_catalog_ids := -Wl,--wrap=readdir -Wl,--wrap=calloc -Wl,--wrap=realloc
UNIT_LIBS_subtype_one := -Wl,--wrap=kof_genome_obj
# walk_ep counts every instruction decode by wrapping the one decoder entry (the walk's entry phase and the walk decode a place once between them)
UNIT_LIBS_walk_ep := -Wl,--wrap=kgenome_cell_decode
# walk_ep_once counts every graph layout (the build, and the finish of a descent the phase opened) and every decode (EPWALK-GRAPH-REBUILD: one layout)
UNIT_LIBS_walk_ep_once := -Wl,--wrap=kgenome_cell_decode -Wl,--wrap=kgenome_cfg_obj_build -Wl,--wrap=kgenome_cfg_obj_finish
UNIT_LIBS_imptab_one_owner := -Wl,--wrap=kgenome_pe_imptab_build -Wl,--wrap=kgenome_pe_imptab_build_led
# tables_once counts every parse of an ELF symbol record by wrapping the record reader (PIPE-5: one parse per record, by the one walker)
UNIT_LIBS_tables_once := -Wl,--wrap=kgenome_elf_symbol_at
# step_order plays a step-2 reader at the first row of the unpack call (sx_open_step) and orders the import set against the walk (fix_pipe 8b)
UNIT_LIBS_step_order := -Wl,--wrap=sx_open_step -Wl,--wrap=kgenome_impsearch_make -Wl,--wrap=kgenome_diag_walk_new
UNIT_LIBS_string_declare := -Wl,--wrap=sx_string_declare
# Observe actual CFG work and filter batches without adding production counters.
UNIT_LIBS_mutation_demand := -Wl,--wrap=kof_cfgsign_function -Wl,--wrap=kof_fbank_pass_n
# walk_tables_demand makes the walk at DETECT, before the forms are answered (oc_diag_forms) and a diagnose is asked (E2b)
UNIT_LIBS_walk_tables_demand := -Wl,--wrap=oc_diag_forms -Wl,--wrap=oc_diag_tables_drop
# reltab_one_owner counts every build of an ELF relocation table by wrapping the two builders (PIPE-6: the diagnose scan builds no CODE table of its own)
UNIT_LIBS_reltab_one_owner := -Wl,--wrap=kgenome_elf_reloc_table -Wl,--wrap=kgenome_elf_reloc_table_led
UNIT_LIBS_codemap_decode_once := -Wl,--wrap=kgenome_cell_decode
# pe_run_once counts the machines a scan builds (EA8: one run of a PE object from its entry).
UNIT_LIBS_pe_run_once := -Wl,--wrap=kgenome_emu_new
# Fail the wide hex walk allocation inside a PIX sweep and compare the direct path.
UNIT_LIBS_match_contract := -Wl,--wrap=malloc
UNIT_LIBS_fntab_cov   := -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc
UNIT_LIBS_fntab_pe_oom := -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc
UNIT_LIBS_lineage_frame := -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=kgenome_cell_decode
UNIT_LIBS_diag_pe := -Wl,--wrap=kgenome_cell_decode
UNIT_LIBS_cfgsign_wk  := -Wl,--wrap=kgenome_cell_decode
# cfg_view_scene counts the walks one CFG view makes (E28: one)
UNIT_LIBS_cfg_view_scene := -Wl,--wrap=kgenome_diag_walk_new
# relcalls_shared counts the cursor steps of deriving the relocation sites once the walk is made (E20 item 5: none)
UNIT_LIBS_relcalls_shared := -Wl,--wrap=kgenome_cell_step
# walk_held_segs counts the trace reader's static segment lookup by instrumenting the one source it includes (WH-1: an ask looks only at the segments the trace keeps)
UNIT_LIBS_walk_held_segs := -finstrument-functions
# walk_observe counts every instruction a reader is handed after the walk by wrapping the shared reader (E2: the routes and the codemap read the walk's tables)
UNIT_LIBS_walk_observe := -Wl,--wrap=kgenome_diag_code_run
# wrapper_read_once counts the records read per offset, the decodes per offset (E28), and the blocks pass B enters (E3, E12, E22)
UNIT_LIBS_wrapper_read_once := -Wl,--wrap=kgenome_cell_decode -Wl,--wrap=kgenome_diag_wrapper_unit_at -Wl,--wrap=kgenome_diag_wrapper_trace_get -Wl,--wrap=kgenome_diag_wrapper_summarise -Wl,--wrap=kgenome_diag_wrapper_pass_b -Wl,--wrap=kgenome_diag_wrapper_pass_b_again -Wl,--wrap=kgenome_diag_wrapper_supersede
UNIT_LIBS_diag_graph_bin := -Wl,--wrap=kgenome_diag_wrapper_tseen_retry -Wl,--wrap=memcmp -Wl,--wrap=memcpy -Wl,--wrap=memmove -Wl,--wrap=memset -Wl,--wrap=qsort -Wl,--wrap=kgenome_cell_next -Wl,--wrap=kgenome_cell_fetch -Wl,--wrap=kgenome_diag_funcs
# The normalise-defect tests count work and inject faults at link time, with no counter or hook in the
# production code: norm_defect_image counts the bytes any compare is asked for (N2), norm_defect_plan the bytes
# memmove is asked to move (N4), norm_defect_engine makes the decode of one escape run fail (N8).
UNIT_LIBS_norm_defect_image := -Wl,--wrap=memcmp -Wl,--wrap=bcmp
UNIT_LIBS_norm_defect_plan := -Wl,--wrap=memmove
UNIT_LIBS_norm_defect_engine := -Wl,--wrap=kof_exe_decode_run
# diag_text_oom refuses every allocation of a scan in turn (G9: an allocation that fails must not leave a shorter graph with a clean status); -rdynamic so that the
# trace it prints for an allocation whose refusal was silent has the names of the functions that made it.
UNIT_LIBS_diag_text_oom := -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -rdynamic
# mem_oom_open refuses every allocation of an engine open / catalog load / scan / close in turn (audit_mem MEM-7) and asks that every block the engine made was freed:
# malloc, calloc, realloc and free are wrapped (what libc keeps for itself is not counted), -rdynamic for the names of the frames that asked for a block that was kept.
# OOM_WRAP is what a test that includes tests/unit/oom_harness.h is linked with (the harness defines the wrappers); the memory tests of the public APIs share it.
OOM_WRAP := -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free -rdynamic
UNIT_LIBS_mem_oom_open := $(OOM_WRAP)
# mem_api applies the same harness to every public API row (oom + flat + hostile packs); mem_oom_open keeps the open/scan/close path with its own match assertion.
UNIT_LIBS_mem_api := $(OOM_WRAP)
UNIT_LIBS_scan_walk_fail := -Wl,--wrap=malloc -Wl,--wrap=readdir
UNIT_LIBS_api_tables_hostile := $(OOM_WRAP)
UNIT_LIBS_api_kix_hostile := $(OOM_WRAP)
# diag_bin_oom does the same for the BINARY route (the sweep, symbol, emulate, API-hash and lineage routes, the function table, the code map): every allocation refused in turn,
# free wrapped as well so that an allocation left behind after a refused call is counted without a sanitiser.
UNIT_LIBS_diag_bin_oom := -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free -rdynamic
# diag_text_ops refuses every allocation of a scan over the list, cast and operator shapes in turn (the evaluator's lists: a refusal must be said, never a shorter set of constants with a clean
# status): malloc, calloc and realloc wrapped, armed only around the scan. text_scan_once counts, at the one call every stage makes, how many times the TEXT route scans a script through the
# whole pipeline (scans per distinct text: 1): kgenome_diag_scan_text wrapped, no counter in the engine.
UNIT_LIBS_diag_text_ops := -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc
UNIT_LIBS_text_scan_once := -Wl,--wrap=kgenome_diag_scan_text
# diag_text_nullargs counts the memory-function calls that are handed a NULL pointer (memcpy(d, NULL, 0) is undefined) over texts that make an empty value reach a copy
UNIT_LIBS_diag_text_nullargs := -Wl,--wrap=memcpy -Wl,--wrap=memmove -Wl,--wrap=memcmp -Wl,--wrap=memset
# diag_form_nullargs counts the same for the detection form (the record loader, the codec, the source reader): a section or a text with nothing in it
UNIT_LIBS_diag_form_nullargs := -Wl,--wrap=memcpy -Wl,--wrap=memmove -Wl,--wrap=memcmp -Wl,--wrap=memset
# diag_text_work counts the basic blocks the TEXT route executes on its hostile shapes (tests/lib/work_count.h). The route is in the archive, uninstrumented, so the test is
# built with the route's own sources compiled with the instrumentation and linked AHEAD of the archive (every symbol an archive member of them defines is defined by these
# objects, so the member is not pulled in). An explicit rule: the pattern rule above links the archive alone.
DTX_WORK_SRC := $(wildcard libgenome/phenotype/diag_text*.c)
$(TEST)/libtest_genome_diag_text_work$(EXE): tests/lib/genome/diag_text_work.c $(DTX_WORK_SRC) $(KGENOME_LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) -fsanitize-coverage=trace-pc $< $(DTX_WORK_SRC) $(KGENOME_LIB) -o $@ $(LDFLAGS)

# The lexer WORK tests (tests/lib/*/*_work_*.c, *_defect_work_*.c) count the basic blocks a lexer executes and assert a bound on them, not a time: gcc's
# trace-pc instrumentation calls __sanitizer_cov_trace_pc at every block of the test's own translation unit, and the test #includes the lexer under test (see
# tests/lib/genome/textual_work.h). A test that counts libc's memchr too wraps it.
LEXWORK_FLAGS := -fsanitize-coverage=trace-pc
UNIT_LIBS_textual_defect_work_sh_lex := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_vb := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_clike := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_perl_lex := $(LEXWORK_FLAGS) -Wl,--wrap=memchr
UNIT_LIBS_textual_defect_work_ruby := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_py := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_tcl := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_psh := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_cfm := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_lua := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_bat := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_php := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_ecma := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_page := $(LEXWORK_FLAGS)
UNIT_LIBS_textual_defect_work_jsp := $(LEXWORK_FLAGS)
UNIT_LIBS_strfn_defect_work := $(LEXWORK_FLAGS) -Wl,--wrap=memcmp -Wl,--wrap=memmem
UNIT_LIBS_textual_defect_work_form := $(LEXWORK_FLAGS) -Wl,--wrap=kgenome_textual_c_block_end
ifeq ($(NATIVE_OS),windows)
UNIT_LIBS_inflate_diff := -Wl,-Bstatic -lz -Wl,-Bdynamic
UNIT_LIBS_cab_mszip    := -Wl,-Bstatic -lz -Wl,-Bdynamic
UNIT_LIBS_script_decode_inflate := -Wl,-Bstatic -lz -Wl,-Bdynamic
else
UNIT_LIBS_inflate_diff := -lz
# The same oracle, used the other way round: cab_mszip COMPRESSES its fixture
# with zlib, so what the engine hands back is compared against the bytes that
# went in. Nothing else on this host writes a cabinet.
UNIT_LIBS_cab_mszip    := -lz
UNIT_LIBS_script_decode_inflate := -lz
endif

#
# $(EXE) AND NOT $(WIN_EXE). These two used to name the cross-built PE
# unconditionally, which on Linux meant `make kofwatchtower` demanded mingw and
# `make kofmontrace` was a Windows-only line in the help - both tools now build
# for the host, and the name has to follow the host or the native binary has no
# way to be asked for. On Windows $(EXE) IS .exe, so the cross build is
# unchanged.
kofwatchtower: $(OUT)/bin/kofwatchtower$(EXE)
	$(info $(SP)  $<)
	@$(NOOP)

kofmontrace: $(OUT)/bin/kofmontrace$(EXE)
	$(info $(SP)  $<)
	@$(NOOP)

#
# THE SAME TOOLS, BUILT NATIVELY, ON A HOST THAT HAS A COLLECTOR FOR ITSELF.
#
# ONE SOURCE FILE EACH, NOT TWO. kofwatchtower.c and kofmontrace.c each carry a
# single adapter block that names the host's collector and how a subject is
# started and contained; everything below it is the same code on both. What
# changes between these recipes is therefore the LIBRARY and the INCLUDES, not
# the file - which is the only arrangement in which a fix to the drain loop
# cannot land on one platform and miss the other.
ifneq ($(NATIVE_OS),windows)

POSIX_TOOL_INC = -Ilibkoforbit/antarc -Ilibkoforbit/evt -Ilibkoforbit/mon \
                 -Ilibkoforbit/chan

$(OUT)/bin/kofwatchtower$(EXE): kofwatcher/kofwatchtower.c $(ANTARC_SRC) \
                                libkoforbit/chan/chan_posix.c \
                                $(KOFEVT_SRC) $(STAMP)
	@$(call MKDIR,$(dir $@))
	$(CC) $(CFLAGS) $(DEPTO) $(POSIX_TOOL_INC) \
	      kofwatcher/kofwatchtower.c $(ANTARC_SRC) \
	      libkoforbit/chan/chan_posix.c $(KOFEVT_SRC) \
	      -o $@ $(LDFLAGS) -lrt

# Links the ENGINE for the same reason the Windows recipe below does: the
# report hashes what the traced program created and asks what those files are.
$(OUT)/bin/kofmontrace$(EXE): $(KOFMONTRACE_SRC) $(ANTARC_SRC) \
                              $(KOFREPORT_SRC) $(KOFEVT_SRC) $(LIB) $(STAMP)
	@$(call MKDIR,$(dir $@))
	$(CC) $(CFLAGS) $(DEPTO) $(POSIX_TOOL_INC) -Ilibkofeng \
	      -Ilibkofeng/kofcore -Ilibkoforbit/report -Ikofwatcher \
	      $(KOFMONTRACE_SRC) $(ANTARC_SRC) $(KOFREPORT_SRC) \
	      $(KOFEVT_SRC) $(LIB) -o $@ $(LDFLAGS)

endif

$(TEST)/unit_%$(EXE): tests/unit/%.c $(LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(LIB) -o $@ $(LDFLAGS) $(UNIT_LIBS_$*)

#
# ONE HARNESS PER LIB, linked against that lib's archive ALONE.
#
# tests/lib/genome/*.c is linked with libkgenome.a and nothing else, and
# tests/lib/uncoat/*.c with libkuncoat.a: a unit test of the engine could resolve
# a symbol of the lib through the engine's own archive and never say so, and these
# cannot. Neither lib may depend on the engine (CLAUDE.md section 12), and a link
# that has no engine to take a symbol from is the only test of that which a header
# check cannot fake. A test that belongs to ONE lib lives here and not in
# tests/unit/ (which links the whole engine): it is the lib's own proof, and it
# gets the lib's archive alone. UNIT_LIBS_<name> applies to these too (the zlib
# oracle of inflate_diff). Tests that need the engine - the object context, the
# parsers, a database - stay in tests/unit/.
LIBTEST_GENOME_SRC := $(wildcard tests/lib/genome/*.c)
LIBTEST_UNCOAT_SRC := $(wildcard tests/lib/uncoat/*.c)
LIBTEST_BIN := $(patsubst tests/lib/genome/%.c,$(TEST)/libtest_genome_%$(EXE),$(LIBTEST_GENOME_SRC)) \
               $(patsubst tests/lib/uncoat/%.c,$(TEST)/libtest_uncoat_%$(EXE),$(LIBTEST_UNCOAT_SRC))
LIBTEST_ASAN_BIN := $(patsubst tests/lib/genome/%.c,$(TEST)/asan_libtest_genome_%$(EXE),$(LIBTEST_GENOME_SRC)) \
                    $(patsubst tests/lib/uncoat/%.c,$(TEST)/asan_libtest_uncoat_%$(EXE),$(LIBTEST_UNCOAT_SRC))

$(TEST)/libtest_genome_%$(EXE): tests/lib/genome/%.c $(KGENOME_LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(KGENOME_LIB) -o $@ $(LDFLAGS) $(UNIT_LIBS_$*)

$(TEST)/libtest_uncoat_%$(EXE): tests/lib/uncoat/%.c $(KUNCOAT_LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(KUNCOAT_LIB) -o $@ $(LDFLAGS) $(UNIT_LIBS_$*)

# The Windows-only tests: explicit rules, because they differ in the libraries they
# link (advapi32, psapi, tdh), not in their shape.
#
# hostile_mem drives the WINDOWS memory comparison, so it compiles the collector
# alongside the engine the way kofscanner does - see SCANNER_EXTRA.
#
# Named in UNIT_SKIP_POSIX rather than guarded inside the file with an #ifdef,
# because a test that compiles to an empty main on the other platform is a test
# that LOOKS like it ran. A skipped one is visibly absent.
$(TEST)/unit_hostile_mem$(EXE): tests/unit/hostile_mem.c \
                                libkoforbit/grille/wdiff.c libkoforbit/grille/wproc.c \
                                libkoforbit/grille/wcmdline.c libkoforbit/grille/wtext.c \
                                $(KOFEVT_SRC) $(LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) -Ilibkoforbit/grille -Ilibkofeng \
	      -Ilibkoforbit/evt \
	      tests/unit/hostile_mem.c libkoforbit/grille/wdiff.c \
	      libkoforbit/grille/wproc.c libkoforbit/grille/wcmdline.c \
	      libkoforbit/grille/wtext.c $(KOFEVT_SRC) $(LIB) -o $@ \
	      $(LDFLAGS) -ladvapi32 -lpsapi

#
# THE THREAD CORRELATION, which needs the WALK and not just the collector.
#
# wwalk.c is the file under test here and it is not in libkofgrille.a - it
# calls kgenome_pe_unmap, so it is compiled into whoever needs it, exactly as the
# scanner does. That is why this is a rule rather than a line in the wildcard:
# the same sources the scanner links, minus the scanner.
#
$(TEST)/unit_thread_region$(EXE): tests/unit/thread_region.c \
                                  libkoforbit/grille/wwalk.c libkoforbit/grille/wdiff.c \
                                  libkoforbit/grille/wproc.c \
                                  libkoforbit/grille/wcmdline.c \
                                  libkoforbit/grille/wtext.c \
                                  $(KOFPROC_SRC) $(KOFEVT_SRC) $(LIB) \
                                  $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) -Ilibkoforbit/grille -Ilibkofeng \
	      -Ilibkoforbit/evt -Ilibkoforbit/proc \
	      -Ilibkoforbit/walk \
	      tests/unit/thread_region.c libkoforbit/grille/wwalk.c \
	      libkoforbit/grille/wdiff.c libkoforbit/grille/wproc.c \
	      libkoforbit/grille/wcmdline.c libkoforbit/grille/wtext.c \
	      $(KOFPROC_SRC) $(KOFEVT_SRC) $(LIB) -o $@ \
	      $(LDFLAGS) -ladvapi32 -lpsapi

#
# THE WINDOWS WALK OVER A FAKE COLLECTOR (CA-W1, and self left to kof_procscan_run): the test defines the kofw_plist /
# kofw_pmem / kofw_diff functions wwalk.c calls, so wproc.c and wdiff.c are NOT linked.
$(TEST)/unit_ca_wwalk$(EXE): tests/unit/ca_wwalk.c libkoforbit/grille/wwalk.c $(KOFPROC_SRC) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) -Ilibkoforbit/grille -Ilibkofeng -Ilibkoforbit/evt -Ilibkoforbit/proc \
	      -Ilibkoforbit/walk -Ilibkoforbit/fridge tests/unit/ca_wwalk.c libkoforbit/grille/wwalk.c $(KOFPROC_SRC) \
	      -o $@ $(LDFLAGS) -ladvapi32 -lpsapi

#
# THE REGISTRY DECODE, over records built by hand.
#
# -ltdh is the whole reason this is a rule of its own: the test hands a
# synthetic EVENT_RECORD to kofw_decode, which asks TdhGetEventInformation to
# describe it against the manifest Windows already has registered. That is the
# real learn path against the real template, which is what makes a hand-built
# record worth anything - a test that carried its own idea of the shape would
# agree with itself forever and say nothing about what the provider sends.
$(TEST)/unit_reg_event$(EXE): tests/unit/reg_event.c \
                              libkoforbit/grille/wevt_decode.c libkoforbit/grille/wtext.c \
                              $(KOFEVT_SRC) $(LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) -Ilibkoforbit/grille -Ilibkofeng \
	      -Ilibkoforbit/evt \
	      tests/unit/reg_event.c libkoforbit/grille/wevt_decode.c \
	      libkoforbit/grille/wtext.c $(KOFEVT_SRC) $(LIB) -o $@ \
	      $(LDFLAGS) -ltdh -ladvapi32

#
# THE TESTS THAT NEED MORE THAN THE ENGINE ARCHIVE: one table, one template.
#
# The generic unit_% and asan_% patterns link a test against the library and
# nothing else. A test that also compiles a tool or orbit source - the draft
# model, the verdict cache, the collector - is described here by what it adds:
#
#   UT_SRC_<name>   the extra sources, compiled into the test
#   UT_INC_<name>   the extra include paths
#   UT_LIB_<name>   `yes` when it links the engine archive (the sanitised twin
#                   links the sanitised archive); nothing when it must NOT -
#                   the collector and the channel are orbit, and linking the
#                   engine would hide a dependency creeping the other way
#   UT_DEP_<name>   what else it is rebuilt for (the staged SDK headers)
#   UT_LDX_<name>   what else it links (-lrt)
#
# and UNIT_EXTRA names the tests. The template gives each one its unit_ and its
# asan_ rule together, so a sanitised twin cannot be forgotten (they were: `make
# unit-asan` stopped at the first test that needed an extra source, and one twin
# named two variables that did not exist). The Windows-only rules above stay
# explicit: they differ in their libraries, not in their shape.
#
# The asan_ twin carries no $(DEPTO): it has no dependency file.
#
# The Linux collector's own tests. They fork, write files in a scratch directory
# and read the events back, so they need the collector's sources rather than the
# library - libkoforbit/antarc is not in $(LIB), for the same reason libkofgrille
# is not: a collector belongs to one platform and the engine belongs to neither.
# THEY RUN UNPRIVILEGED, AND THAT IS THE POINT. fanotify's unprivileged mode
# reports dirent events and hides the actor - see afan.h - which is useless as a
# sensor and exactly enough to exercise the event walk, the name assembly, the
# verb mapping and the record. A CI has no root and this still tests. antarc_pev
# tests the refusal rather than the stream: the connector needs CAP_NET_ADMIN and
# refuses SILENTLY, so what an unprivileged run checks is that kofa_pev_open
# discovers that by probing and hands back nothing; as root the same test drains
# a real exec. antarc_walk forks children into known shapes - a memfd exec, a
# socket on stdin, a deleted binary - and checks the /proc walk reports them.
UT_SRC_antarc_fan  := $(ANTARC_SRC) $(KOFEVT_SRC)
UT_SRC_antarc_pev  := $(UT_SRC_antarc_fan)
UT_SRC_antarc_walk := $(UT_SRC_antarc_fan)
UT_INC_antarc_fan  := $(ANTARC_INC)
UT_INC_antarc_pev  := $(ANTARC_INC)
UT_INC_antarc_walk := $(ANTARC_INC)
# the spill place alone (FIX-MEM 4): one source, the engine it hands its provider to is the unit's own
UT_SRC_antarc_spill := libkoforbit/antarc/aspill.c
UT_LIB_antarc_spill := yes

# The string codings are an API rather than a dialog - see kofinspect.h - and are
# linked against kofinspect.c and codec_ui.c alone: nothing in them touches the
# terminal, and a test that had to drag the panel in would be saying the opposite.
UT_SRC_codec_forms := $(KOFINSPECT_SRC) kofexamine/codec_ui.c $(KOFEVT_SRC)
UT_INC_codec_forms := -I$(SDK)/include
UT_LIB_codec_forms := yes
UT_INC_code_notes   := -Ilibkofeng -Ilibkofeng/kofcore -Ilibgenome
UT_LIB_code_notes   := yes
UT_INC_callnames    := -Ilibkofeng -Ilibkofeng/kofcore -Ilibgenome
UT_LIB_callnames    := yes
UT_DEP_codec_forms := $(SDK_HDR)

# scan_modctx also drives kof_inspect_identify (kofinspect.c) directly - the CFG-CRASH-1
# class regression needs the REAL tool-side sniff kofexamine/kofviewer use, not a hand-built
# ctx, so the function under test (kof_scan_of(ctx) answering NULL) is exercised honestly.
# Same KOFINSPECT_SRC codec_forms already links, plus the engine archive this test always needed.
UT_SRC_scan_modctx := $(KOFINSPECT_SRC) $(KOFEVT_SRC)
UT_INC_scan_modctx := -I$(SDK)/include
UT_LIB_scan_modctx := yes
UT_DEP_scan_modctx := $(SDK_HDR)

# The examiner's shellcode-loader finder is tool code, not library code, so the
# test over it compiles that source beside the engine.
UT_SRC_kofscfind := kofexamine/kofscfind.c
UT_INC_kofscfind := -I$(SDK)/include
UT_LIB_kofscfind := yes
UT_DEP_kofscfind := $(SDK_HDR)

# One test over the editor's model: the condition parser, the tabs and the tag.
UT_SRC_cond_expr      := $(EDITOR_SRC)
UT_INC_cond_expr      := -I$(SDK)/include
UT_LIB_cond_expr      := yes
UT_DEP_cond_expr      := $(SDK_HDR)

# The generator's writer (draft_generate) is in the editor's model too.
UT_SRC_diag_write      := $(EDITOR_SRC)
UT_INC_diag_write      := -I$(SDK)/include
UT_LIB_diag_write      := yes
UT_DEP_diag_write      := $(SDK_HDR)

# The Patterns tab's draft model attacked (names, files already there, expressions, removals, edits): the draft model is compiled in.
UT_SRC_pattern_audit   := $(EDITOR_SRC)
UT_INC_pattern_audit   := -I$(SDK)/include
UT_LIB_pattern_audit   := yes
UT_DEP_pattern_audit   := $(SDK_HDR)

# What the Save does about units that were added and units that were removed (the link, the plan, the failure paths).
UT_SRC_diag_save       := $(EDITOR_SRC)
UT_INC_diag_save       := -I$(SDK)/include
UT_LIB_diag_save       := yes
UT_DEP_diag_save       := $(SDK_HDR)

# The header comment of a diagnose (name, digest, dates, engine numbers): the printer, Save and the builder over it (the draft model is compiled in).
UT_SRC_diag_head      := $(EDITOR_SRC)
UT_INC_diag_head      := -I$(SDK)/include
UT_LIB_diag_head      := yes
UT_DEP_diag_head      := $(SDK_HDR)

# What Generate writes for the detection part of a unit, built, loaded and run (the draft model is compiled in, like diag_write).
UT_SRC_diag_form_generate := $(EDITOR_SRC)
UT_INC_diag_form_generate := -I$(SDK)/include
UT_LIB_diag_form_generate := yes
UT_DEP_diag_form_generate := $(SDK_HDR)

# A function row ticked into a draft: Generate, the builder, the verdict and Save (the draft model is compiled in, like diag_save).
UT_SRC_blk_table_grow := $(EDITOR_SRC)
UT_INC_blk_table_grow := -I$(SDK)/include
UT_LIB_blk_table_grow := yes
UT_DEP_blk_table_grow := $(SDK_HDR)
UT_LDX_blk_table_grow := $(OOM_WRAP)
UT_SRC_decl_table_grow := $(EDITOR_SRC)
UT_INC_decl_table_grow := -I$(SDK)/include
UT_LIB_decl_table_grow := yes
UT_DEP_decl_table_grow := $(SDK_HDR)
UT_LDX_decl_table_grow := $(OOM_WRAP)

UT_SRC_cfg_sig_gen := $(EDITOR_SRC)
UT_INC_cfg_sig_gen := -I$(SDK)/include
UT_LIB_cfg_sig_gen := yes
UT_DEP_cfg_sig_gen := $(SDK_HDR)

# The terminal writer is a tool source: kofview.c is the viewer's drawing layer, it
# lives beside the tool because nothing that scans needs it, so a test over it
# compiles that source the way the draft-model tests compile kofeditor.c.
UT_SRC_out_clip := kofexamine/kofview.c
UT_LIB_out_clip := yes

# The clean-file set is its own source beside the fridge - see fidset.h - and
# needs nothing of the engine.
UT_SRC_fidset := libkoforbit/fridge/fidset.c

# The verdict cache. $(KOFEVT_SRC) IS NOT OPTIONAL: koffridge_seen_evt takes a
# struct kof_evt and asks kof_evt_object for the name to key on, so the cache does
# not link without the event library.
UT_SRC_fridge := $(KOFRIDGE_SRC) $(KOFEVT_SRC)
UT_LIB_fridge := yes

# The process record builder is orbit's too, so the test that drives a process
# end to end compiles it.
UT_SRC_proc_rule := $(KOFPROC_SRC)
UT_INC_proc_rule := -Ilibkoforbit/proc -I$(SDK)/include
UT_LIB_proc_rule := yes
UT_DEP_proc_rule := $(SDK_HDR)

# The channel, both ends in one process: no engine, -lrt.
UT_SRC_chan_ring := $(CHAN_TEST_SRC)
UT_INC_chan_ring := -Ilibkoforbit/chan -Ilibkoforbit/evt
UT_LDX_chan_ring := -lrt

# The report, over synthetic records and NOT over a trace. kofmontrace needs an
# elevated prompt, a live sample and an ETW session, so the report cannot be
# exercised by running the tool - and the collector is not the half worth testing
# anyway. What this covers is everything that happens after an event arrives, and
# it covers it by writing struct kof_evt by hand: a rule that cannot be run
# against a recorded trace cannot be regression tested, and these records are a
# recorded trace that never needed a machine.
#
# NO -D_GNU_SOURCE HERE, and that is the fix rather than the omission:
# kofplatform.h reaches for memmem, lstat and realpath and this test calls rmdir;
# none of those is declared under a bare -std=c11. The declaration lives INSIDE the
# sources that need it, where it cannot be left off a new recipe.
UT_SRC_report_model := $(KOFREPORT_SRC) $(KOFEVT_SRC)
UT_INC_report_model := -Ilibkoforbit/report -Ilibkoforbit/evt -Ilibkofeng -Ilibkofeng/kofcore
UT_LIB_report_model := yes

# The module helper headers under kofmod/ and analyzers/diseases/ are tested through a fake host.
# msf_elf32.h includes <kofshared/msf_pe.h>, which is where the SDK stages the shared
# declarations (mk/sdk.mk), so the one test that includes it needs the staged include path -
# the same one codec_forms and kofscfind take. msf_elf64.h and msf_pe.h alone did not.
UT_INC_api_engine_modhelpers := -I$(SDK)/include
UT_LIB_api_engine_modhelpers := yes
UT_DEP_api_engine_modhelpers := $(SDK_HDR)

UT_SRC_grille_host := $(GRILLE_HOST_SRC)
UT_INC_grille_host := -Ilibkoforbit/grille -Ilibkoforbit/evt

# Compromise assessment (libkoforbit/ca and its antarc / grille halves). Linux tests: the collectors run on a fake tree
# made beside the build output, the Windows ones against a fake registry source; ca_procscan drives the shared process
# walk with a fake walk and the test database.
CA_TESTS    := ca_model ca_rules ca_lx ca_win ca_procscan ca_self ca_writer
CA_TEST_SRC := $(CA_SRC) $(CA_LX_SRC) $(CA_W_HOST_SRC) $(KOFPROCSCAN_SRC) $(KOFSELF_SRC) $(KOFPROC_SRC) $(ANTARC_SRC) \
               libkoforbit/antarc/awalk.c $(KOFEVT_SRC)
CA_TEST_INC := -Ilibkoforbit/ca -Ilibkoforbit/antarc -Ilibkoforbit/grille -Ilibkoforbit/evt -Ilibkoforbit/mon \
               -Ilibkoforbit/walk -Ilibkoforbit/proc -Ilibkoforbit/fridge -Ilibkofeng -I$(SDK)/include
$(foreach t,$(CA_TESTS),$(eval UT_SRC_$(t) := $$(CA_TEST_SRC)))
$(foreach t,$(CA_TESTS),$(eval UT_INC_$(t) := $$(CA_TEST_INC)))
$(foreach t,$(CA_TESTS),$(eval UT_LIB_$(t) := yes))
$(foreach t,$(CA_TESTS),$(eval UT_DEP_$(t) := $$(SDK_HDR)))

UNIT_EXTRA := antarc_fan antarc_pev antarc_walk antarc_spill codec_forms kofscfind cond_expr diag_write diag_save diag_form_generate diag_head cfg_sig_gen blk_table_grow decl_table_grow pattern_audit \
              out_clip fidset fridge proc_rule \
              chan_ring report_model grille_host api_engine_modhelpers code_notes callnames scan_modctx
UNIT_EXTRA += $(ORBIT_TESTS) $(KX_TESTS) $(CA_TESTS)

define UNIT_EXTRA_RULES
$$(TEST)/unit_$(1)$$(EXE): tests/unit/$(1).c $$(UT_SRC_$(1)) $$(if $$(UT_LIB_$(1)),$$(LIB)) \
                          $$(UT_DEP_$(1)) $$(STAMP) | $$(TEST)
	$$(CC) $$(CFLAGS) $$(DEPTO) $$(UT_INC_$(1)) tests/unit/$(1).c $$(UT_SRC_$(1)) \
	      $$(if $$(UT_LIB_$(1)),$$(LIB)) -o $$@ $$(LDFLAGS) $$(UT_LDX_$(1))

$$(TEST)/asan_$(1)$$(EXE): tests/unit/$(1).c $$(UT_SRC_$(1)) $$(if $$(UT_LIB_$(1)),$$(ASAN_LIB)) \
                          $$(UT_DEP_$(1)) $$(STAMP) | $$(TEST)
	@$$(CC) $$(CFLAGS) $$(ASAN_FLAGS) $$(UT_INC_$(1)) tests/unit/$(1).c $$(UT_SRC_$(1)) \
	       $$(if $$(UT_LIB_$(1)),$$(ASAN_LIB)) -o $$@ $$(LDFLAGS) $$(UT_LDX_$(1))
endef
$(foreach t,$(UNIT_EXTRA),$(eval $(call UNIT_EXTRA_RULES,$(t))))

# The engine's own signature set is BUILT here, not merely present.
#
# It is not part of `make db`, so nothing else compiles it - and a rename that
# missed it went unnoticed until somebody tried. A signature set that is never
# built is a signature set that has already rotted; building it with the tests is
# what keeps the module ABI's own examples honest about the ABI.
#
# AND A SECOND, tests/shape: the diagnoses whose own declaration ASKS for the
# interpreter on a stager's shape. They are kept out of tests/sigs because that shape is
# every synthetic stager's, and a database that asks about all of them moves every other
# test's counts (see tests/shape/diagnoses/stager_shape.c).
test-sigs:
	@$(MAKE) --no-print-directory databases BASEDIR=tests/sigs
	@$(MAKE) --no-print-directory databases BASEDIR=tests/shape
# tests/agree: the same sample named three other ways (tool_agree.c): other family, variant letter, tag and type; six diagnoses / three / none
	@$(MAKE) --no-print-directory databases BASEDIR=tests/agree/alt_a
	@$(MAKE) --no-print-directory databases BASEDIR=tests/agree/alt_b
	@$(MAKE) --no-print-directory databases BASEDIR=tests/agree/alt_none

#
# ONE TARGET PER TEST, rather than one recipe looping over all of them.
#
# The loop was sh - `for`, `if`, a shell variable holding the tally - and none
# of it survives a shell that is not sh. A target per binary is what make is
# for: it needs no shell control flow, it names the failing test in make's own
# error line, and `make -j` can run them at once.
#
# The one thing that changes is that the run now STOPS at the first failing
# test instead of running the rest and summarising. `make -k unit` restores
# the old behaviour where that is wanted, and a first failure is usually the
# one worth reading anyway.
UNIT_RUN := $(addprefix run-,$(UNIT_BIN)) $(addprefix run-,$(LIBTEST_BIN))

#
# A TEST BINARY THAT IS NOT THERE STOPS THE RUN, AND ON WINDOWS THAT IS NOT A
# BUILD FAILURE - IT IS DEFENDER.
#
# Some of these tests are ABOUT malware: msf_xor builds the Metasploit XOR
# shellcode encoder's output and scans it. Defender watches the build directory,
# recognises what was just linked and deletes the binary between the link and
# the run. make then stops at the first missing target, which is the FIRST test
# alphabetically that this happens to - so a developer on a default Windows
# install sees the suite abort a third of the way through and the remaining
# forty tests never run at all.
#
# That is what happens: a test binary that is missing stops the run, naming it.
# NOT reported-and-continued - nothing here implements that - and `make -k unit`
# is the way to run the rest. A test that did not run is not a test that passed,
# and the one thing worse than a suite that stops is a suite that says ok about
# work it did not do, so the stop is kept and the summary line only prints when
# every test ran.
#
# ORDER-ONLY ON THE FIXTURES, AND IT HAS TO BE HERE RATHER THAN ON `unit`.
#
# `unit: fixtures test-sigs $(UNIT_RUN)` names all three as prerequisites, and
# prerequisites of one target have NO order among themselves - so under -j a
# run-% starts while mkfixtures is still writing build/test/fixtures. The test
# then opens a file that is not there yet and reports the honest thing it sees:
# "the .bz2 was not scanned at all". It passes when run again, alone, which is
# the signature that made this look like flakiness rather than a missing edge.
#
# Order-only (|) and not ordinary: the fixtures are regenerated on every run, so
# an ordinary prerequisite would make every test look out of date every time.
$(UNIT_RUN): run-%: % | fixtures test-sigs
	$(info == $(notdir $*))
	@$(call EXEC,$*)

#
# THE LINEAGE GROUND TRUTH (tests/lineage_truth, lgfix1 2026-11-26): small C programs whose links are written above each case, built by gcc
# (and clang when the host has one) at -O0 and -O2 as PIE, .o and static, scanned through libkgenome.a, and every check held to
# tests/lineage_truth/expect.txt. A lineage change is judged against the links the programs declare - never against the engine's own
# output - and a check that moves either way stops `make unit` until expect.txt says why. A Linux step (sh, gcc, readelf, nm, python3).
ifeq ($(KOF_CMD_SHELL),yes)
lineage-truth:
	$(info lineage-truth: not run: the ground truth builds its programs with sh and gcc (run it on Linux))
else
lineage-truth: $(KGENOME_LIB)
	$(KOF_NEED_PYTHON)sh tests/lineage_truth/run.sh . $(BUILD)/lineage_truth
endif
.PHONY: lineage-truth

unit: fixtures test-sigs $(UNIT_RUN) lineage-truth
	$(info all $(words $(UNIT_BIN) $(LIBTEST_BIN)) test(s) passed)
	$(info $(SP)not built on this host: $(if $(UNIT_SKIP),$(UNIT_SKIP),none))
	@$(NOOP)


# last, because its prerequisite list is read when the file is read and names UNIT_EXTRA, which is set above
include mk/tests_cov.mk

# Static half of the "a tool shows what the engine answers" test (tests/tool_logic_check.py; the dynamic half is unit_tool_agree and tests/tui/t_agree.py).
# Not wired into `check-rules` (mk/checks.mk is not this work's): the coordinator decides; run it with `make check-tool-logic`.
check-tool-logic:
	@$(KOF_NEED_PYTHON)$(PYTHON) -I tests/tool_logic_check.py .

.PHONY: check-tool-logic

# THE ADVERSARIAL EMULATOR ROWS (tests/lib/genome/emu_adv/, tests/unit/emu_adv/; the owner's list of 2026-12-01, OWNER_EMU_LIST.md). Built and run only by
# their own targets, NOT by `make unit`: the owner said "chưa chạy. chỉ sinh test" - they join `make unit` (each file's known-failure list filled, as
# tests/lib/genome/adv_*.c do) once the owner has had them run. `make emu-adv` builds them; `make unit-emu-adv` builds and runs them (-k style: every
# binary runs, the target fails at the end when one failed). The lib files link libkgenome.a alone, the unit files the engine (kofeng/CLAUDE.md 12).
EMU_ADV_LIB_SRC  := $(wildcard tests/lib/genome/emu_adv/*.c)
EMU_ADV_UNIT_SRC := $(wildcard tests/unit/emu_adv/*.c)
EMU_ADV_BIN := $(patsubst tests/lib/genome/emu_adv/%.c,$(TEST)/emuadv_lib_%$(EXE),$(EMU_ADV_LIB_SRC)) \
               $(patsubst tests/unit/emu_adv/%.c,$(TEST)/emuadv_unit_%$(EXE),$(EMU_ADV_UNIT_SRC))

$(TEST)/emuadv_lib_%$(EXE): tests/lib/genome/emu_adv/%.c $(KGENOME_LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(KGENOME_LIB) -o $@ $(LDFLAGS)

$(TEST)/emuadv_unit_%$(EXE): tests/unit/emu_adv/%.c $(LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(LIB) -o $@ $(LDFLAGS)

EMU_ADV_RUN := $(addprefix run-,$(EMU_ADV_BIN))

$(EMU_ADV_RUN): run-%: % | test-sigs
	$(info == $(notdir $*))
	@$(call EXEC,$*)

emu-adv: $(EMU_ADV_BIN)

unit-emu-adv: test-sigs $(EMU_ADV_RUN)
	$(info all $(words $(EMU_ADV_BIN)) emulator adversarial test(s) passed)
	@$(NOOP)

.PHONY: emu-adv unit-emu-adv $(EMU_ADV_RUN)

# THE OWNER'S TEST PLAN ROWS (PLAN-<part>.<n>; /mnt/games/kofeng-test-plan-pipeline-uncoat-script.txt, 2026-12-01): only the rows no existing test asserts,
# in tests/lib/uncoat/plan/ (one lib: libkuncoat.a alone). Built and run by their own targets, NOT by `make unit` (the owner: "chưa chạy. chỉ sinh test").
# The rows that need kgenome alone are in tests/lib/genome/plan/, the ones that need the engine and the test database in tests/unit/plan/ (CLAUDE.md 12).
PLAN_UNCOAT_SRC := $(wildcard tests/lib/uncoat/plan/*.c)
PLAN_GENOME_SRC := $(wildcard tests/lib/genome/plan/*.c)
PLAN_UNIT_SRC   := $(wildcard tests/unit/plan/*.c)
PLAN_BIN := $(patsubst tests/lib/uncoat/plan/%.c,$(TEST)/plan_uncoat_%$(EXE),$(PLAN_UNCOAT_SRC)) \
            $(patsubst tests/lib/genome/plan/%.c,$(TEST)/plan_genome_%$(EXE),$(PLAN_GENOME_SRC)) \
            $(patsubst tests/unit/plan/%.c,$(TEST)/plan_unit_%$(EXE),$(PLAN_UNIT_SRC))
PLAN_RUN := $(addprefix run-,$(PLAN_BIN))

$(TEST)/plan_uncoat_%$(EXE): tests/lib/uncoat/plan/%.c $(KUNCOAT_LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(KUNCOAT_LIB) -o $@ $(LDFLAGS)

$(TEST)/plan_genome_%$(EXE): tests/lib/genome/plan/%.c $(KGENOME_LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(KGENOME_LIB) -o $@ $(LDFLAGS)

$(TEST)/plan_unit_%$(EXE): tests/unit/plan/%.c $(LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(LIB) -o $@ $(LDFLAGS)

$(PLAN_RUN): run-%: % | test-sigs
	$(info == $(notdir $*))
	@$(call EXEC,$*)

plan: $(PLAN_BIN)

unit-plan: $(PLAN_RUN)
	$(info all $(words $(PLAN_BIN)) plan test(s) passed)
	@$(NOOP)

.PHONY: plan unit-plan $(PLAN_RUN)

# THE SECOND PLAN'S ROWS (PLAN2-<part>.<n>; /mnt/games/kofeng-test-plan-phan-con-thieu.txt, 2026-12-01): the same shape and the same rule as PLAN above (only the
# rows no existing test asserts; built and run by their own targets, NOT by `make unit`). kgenome alone in tests/lib/genome/plan2/, the engine in tests/unit/plan2/.
PLAN2_GENOME_SRC := $(wildcard tests/lib/genome/plan2/*.c)
PLAN2_UNIT_SRC   := $(wildcard tests/unit/plan2/*.c)
PLAN2_BIN := $(patsubst tests/lib/genome/plan2/%.c,$(TEST)/plan2_genome_%$(EXE),$(PLAN2_GENOME_SRC)) \
             $(patsubst tests/unit/plan2/%.c,$(TEST)/plan2_unit_%$(EXE),$(PLAN2_UNIT_SRC))
PLAN2_RUN := $(addprefix run-,$(PLAN2_BIN))

$(TEST)/plan2_genome_%$(EXE): tests/lib/genome/plan2/%.c $(KGENOME_LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(KGENOME_LIB) -o $@ $(LDFLAGS)

$(TEST)/plan2_unit_%$(EXE): tests/unit/plan2/%.c $(LIB) $(STAMP) | $(TEST)
	$(CC) $(CFLAGS) $(DEPTO) $< $(LIB) -o $@ $(LDFLAGS)

$(PLAN2_RUN): run-%: % | test-sigs
	$(info == $(notdir $*))
	@$(call EXEC,$*)

plan2: $(PLAN2_BIN)

unit-plan2: $(PLAN2_RUN)
	$(info all $(words $(PLAN2_BIN)) plan2 test(s) passed)
	@$(NOOP)

.PHONY: plan2 unit-plan2 $(PLAN2_RUN)
