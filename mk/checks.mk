# THE RULES THAT A GREP CAN CHECK - see CLAUDE.md for the ones it cannot.
#
# They are PROGRAMS (tools/check_rules.py, tools/check_layers.py) and not shell
# pipelines: grep, backticks and `if [ ]; fi` do not exist under cmd or PowerShell, and
# the Makefile's rule is that a recipe names a program and nothing of any shell's dialect.
#
# A written rule is a hope; this one is a build failure. getenv() kept coming
# back - as a trace switch, as a limit, as a path - and each time it put an
# environment lookup on a hot path and let a shipped binary be talked into
# behaving differently. kofmontrace is the one stated exception: it reproduces
# execvp's search and has to look where the exec will look.
#
.PHONY: check-rules
check-rules:
	@$(KOF_NEED_PYTHON)$(PYTHON) tools/check_rules.py
	@$(PYTHON) tools/check_layers.py
	@$(MAKE) --no-print-directory check-catalog
# The merge gate's self-tests run sh, diff, cc, ar and nm (tools/merge_gate.sh, tests/gate/*.py),
# which a cmd.exe build does not have: there it is said and not run, and the gate is a Linux
# step (mk/misc.mk). It joined this list on the way to 2026-11-10 and `make` on Windows then
# failed in check-rules before it compiled anything.
ifeq ($(KOF_CMD_SHELL),yes)
	$(info check-rules: gate-test not run: the merge gate needs sh, diff, cc, ar and nm (run it on Linux))
else
	@$(MAKE) --no-print-directory gate-test
endif

# EVERY REFERENCE OF EVERY DIAGNOSE SOURCE against the two catalogs: a family, variant, type or tag
# that does not exist, a variant of another family, a type the variant does not declare, Packer,
# two diagnoses that collide. The builder's own mode, so the rule is one piece of code for this and
# for the pack (which runs it again); it needs the built ksigbuilder, hence its own target.
.PHONY: check-catalog
check-catalog: $(OUT)/bin/ksigbuilder$(EXE)
	@$(call EXEC,$(OUT)/bin/ksigbuilder$(EXE)) --catalog $(BASEDIR)/diagnoses \
	    --pathogens $(BASEDIR)/pathogens --syndromes $(BASEDIR)/syndromes

# ONE FACT IN TWO CARRIERS (owner rule 2026-12-01): tools/dupvar.py lists the places where a value another place already
# keeps is copied, derived, computed again or counted twice (its header says each kind and what it cannot see). A developer
# tool: not part of `make` and not part of check-rules; its rows are candidates to read, not failures. It needs gcc only.
#   make dupvar-dump    GIMPLE SSA dumps (-O0, no object kept) of the engine, the libs and the non-Windows tools into DUPVAR_OUT
#   make dupvar         the candidates of those dumps, $(DUPVAR_OUT)/report.tsv (run dupvar-dump first)
#   make dupvar-test    the tool's own self-test: each fixture of tests/dupvar/fixtures with the rows it must and must not give
# The dump of the whole tree is a heavy job: run it under the heavy lock.
DUPVAR_OUT ?= $(BUILD)/dupvar
DUPVAR_SRC := libkofeng libgenome libuncoat kofexamine ksigbuilder kofscanner libkoforbit kofwatcher
DUPVAR_INC := -Ilibkofeng -Ilibkofeng/kofcore -Ilibkofeng/analyzers -Ilibgenome -Ilibgenome/genotype -Ilibuncoat \
              -Ilibkoforbit/antarc -Ilibkoforbit/ca -Ilibkoforbit/chan -Ilibkoforbit/evt -Ilibkoforbit/fridge \
              -Ilibkoforbit/mon -Ilibkoforbit/proc -Ilibkoforbit/report -Ilibkoforbit/spill -Ilibkoforbit/walk \
              -Ikofwatcher -Ikofexamine -Iksigbuilder -Ikofscanner
DUPVAR_FLAGS := -std=c11 -DKOF_DEBUG=0 -DKOF_PACK_BUILD=$(KOF_BUILD_STAMP)u -DKOFENG_BUILD=$(KOF_BUILD_STAMP)u $(DUPVAR_INC)
.PHONY: dupvar-dump dupvar dupvar-test
dupvar-dump:
	$(KOF_NEED_PYTHON)$(PYTHON) tools/dupvar.py dump --cc "$(CC)" --out $(DUPVAR_OUT) -j 2 --flag "$(DUPVAR_FLAGS)" \
	    --exclude libkoforbit/grille/ --exclude _win.c . $(DUPVAR_SRC)
dupvar:
	$(KOF_NEED_PYTHON)$(PYTHON) tools/dupvar.py analyze $(DUPVAR_OUT) --out $(DUPVAR_OUT)/report.tsv
dupvar-test:
	$(KOF_NEED_PYTHON)$(PYTHON) tests/dupvar/test_dupvar.py --cc "$(CC)"
