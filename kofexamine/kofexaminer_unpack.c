#define _GNU_SOURCE

/*
 * kofexaminer_unpack.c - what the unpackers recover: the engine callbacks the
 * examiner registers, the verdict line and the unpack pass over one file. Split
 * from kofexaminer.c by stage, no logic changed.
 */

#include "kofexaminer_private.h"
#include "../libkofeng/analyzers/parsers/scripts/script_route.h"

int kex_g_emu;

/* ---- what the unpackers recover -------------------------------------------- */

/*
 * The one thing here that is not a parse.
 *
 * Everything else in this tool reads structure out of the file in front of it.
 * Whether a file is packed is not structure - it is a verdict, and verdicts come
 * from modules. So this runs the engine rather than answering on its own: a
 * database is loaded, its unpackers are given the object, and what they produced
 * is reported. A second implementation of "does this look like UPX" living in a
 * tool would be a thing to keep in step with the modules, and it would disagree
 * with them exactly when it mattered.
 *
 * It needs --db for that reason, and says so rather than guessing when it has none.
 */
/*
 * What a module worked out, on its way to working it out.
 *
 * Two audiences and they want it differently, so it goes to both.
 *
 * --debug prints it as it happens, because a note that arrives before the module
 * returns is a note about work in progress and buffering it would lose that
 * ordering.
 *
 * The unpack report keeps it instead. "recovered 90796 bytes" does not say WHAT
 * unpacked it, and that is not detail - a signature written against a recovered
 * object only ever runs when that same unpacker still claims the sample, so the
 * packer is part of what the object IS. The engine does not name the producing
 * module on the callback, but the module names itself here, and it does so while
 * running and therefore before the object it produces arrives. That ordering is
 * what makes the association sound rather than a guess.
 */
/* What the last unpacker said about itself, for the object it is about to
 * produce. See on_debug and on_unpacked. */
struct unp_run {
	uint32_t emu_lines, emu_run;
	const char *dump_dir;     /* NULL when not dumping */
	/*
	 * The producing module's name, and only that.
	 *
	 * A module reports "UPX.ELF.version 13", "UPX.ELF.method 14" - its own
	 * name, a field, a value. The name is what a recovered object needs
	 * beside it; the fields are detail and --debug already prints them as
	 * they happen. Sticky rather than cleared per object, because a zip
	 * opener says its piece once and then yields forty entries, and every
	 * one of them came from it.
	 */
	/* The engine, to turn the ids a verdict lists back into names. */
	const kof_engine *eng;
	uint32_t    produced;
	uint32_t    partial;
	struct kofscfind_xcol xcol;   /* the engine's walk, collected for --scfind (kofscfind_xmap) */
	uint32_t    verdicts;     /* objects that came back with a verdict: kex_unpack_pass explains them (print_why) */
	/*
	 * Whether the FILE ITSELF was finished, which is a different fact from
	 * `partial` and was the one missing.
	 *
	 * `partial` counts recovered children whose own scan broke. An unpack that
	 * stopped part way through is not that: the child it produced is intact and
	 * was scanned to the end - it is simply not all of the original. The reason
	 * for that lives on the parent's result, because the parent is the object
	 * the unpacker was working on.
	 *
	 * Without this a file cut in half reported "unpacked 1 object(s)" with
	 * nothing to say the recovery was a fragment, and the only clue was a
	 * shortfall printed under --debug.
	 */
	uint32_t    root_broken;
	int         err;
};

static int g_debug;


static void on_debug(uint32_t fact, const char *what, uint64_t value,
		     void *user)
{
	struct unp_run *u = user;

	(void)fact;             /* this one prints; it does not match */
	/* The fact takes the column, not the word "debug".
	 *
	 * Three facts printed three "debug"s and one of them was never the thing
	 * being read - the name a module chose IS the label, and it says which
	 * module said it. Same rule the scanner's result lines follow. */
	if (g_debug)
		printf("  %-24s %10llu\n", what, (unsigned long long)value);
	/*
	 * THE GUESS THIS USED TO MAKE IS GONE.
	 *
	 * It remembered the name in front of the last debug note anybody
	 * emitted and used it as "what opened this object". That is now a fact
	 * the engine reports - kof_result.opened_by and packer_build, the name
	 * and the version - so a debug note is a debug note again.
	 */
	(void)u;
}


/*
 * THE VERDICT THE ENGINE MADE OF AN OBJECT, and what it was made of: the diagnoses
 * that matched and the diseases, each named by the engine (kdb_diagnose_name,
 * kdb_disease_name) from the ids the verdict carries. Nothing is composed here.
 */
static void print_verdict(struct unp_run *u, const struct kof_result *res)
{
	const struct kof_finding *f = &res->verdict;
	struct kdet_info in;
	uint32_t i;

	if (!res->has_verdict)
		return;
	printf("  verdict   %s%s%s\n", kex_C_BAD, f->name, kex_C_OFF);
	u->verdicts++;
	kdet_info(u->eng, res, &in);
	if (in.level)
		printf("    family=%s variant=%s tag=%s\n", in.family, in.variant, in.tag);
	for (i = 0; i < f->n_diag; i++) {
		struct kdet_diag d;

		(void)kdet_diag_of(u->eng, f->diag[i], &d);
		printf("    diagnose %s\n", d.name ? d.name : "?");
	}
	if (f->diag_total > f->n_diag)
		printf("    diagnose (%u more not listed)\n",
		       (unsigned)(f->diag_total - f->n_diag));
	for (i = 0; i < f->n_disease; i++) {
		const char *nm = kdb_disease_name(u->eng, f->disease[i]);
		int ty = kdb_disease_type(u->eng, f->disease[i]);

		printf("    disease  %s (%s)\n", nm ? nm : "?",
		       ty >= 0 ? kof_maltype_name((uint32_t)ty) : "?");
	}
	if (f->disease_total > f->n_disease)
		printf("    disease  (%u more not listed)\n",
		       (unsigned)(f->disease_total - f->n_disease));
}

static int unpacked_one(const char *name, const void *bytes, uint64_t len,
			const struct kof_result *res, struct unp_run *u)
{
	const char *tail = strstr(name, KOF_OBJ_SEP);
	char tag[128], sub[KOF_DUMP_PATH_ROOM];

	/* The first object is the file itself, which the rest of this tool has
	 * already described in far more detail - except for one thing, which is
	 * only on this result: whether the engine got to the end of it. */
	if (!tail) {
		u->root_broken = res->broken;
		/*
		 * AND WHICH PACKER THE FILE ITSELF IS, which the description
		 * above cannot know: it comes from the module that recognised
		 * it, and the modules run after the parse. Printed here rather
		 * than remembered, because this is the only point that has it
		 * and the file's own block has already been written.
		 */
		if (res->opened_by && res->opened_by[0]) {
			/* The name and the version as the engine gave them, in the
			 * engine's one text for them (kof_packer_label). */
			char pk[96];

			kof_packer_label(res->opened_by, res->packer_build, pk, sizeof pk);
			printf("  packer    %s%s%s\n", kex_C_BAD, pk, kex_C_OFF);
			/* --emu: say which mechanism opened it, from the engine's own words: no product of a run (emu_unpacked)
			 * and no run at all (no profile, n_emu_profile) is a static unpacker that knew the packer. */
			if (kex_g_emu && !res->emu_unpacked && !res->n_emu_profile)
				printf("  unpacker  static: %s recognised and unpacked by its module; the emulator was not run\n", pk);
		}
		print_verdict(u, res);
		return 0;
	}

	u->produced++;
	if (res->broken)
		u->partial++;
	/*
	 * WHAT THE ENGINE SAYS, IN PLACE OF WHAT THIS GUESSED.
	 *
	 * See the note in on_debug: `via` was inferred from the prefix of the
	 * last debug note, which is wrong whenever the producer emits none or
	 * another module speaks after it. The engine now records the producing
	 * module where the child is pushed, so when it has an answer that is
	 * the answer. The guess is kept only for a module the engine could not
	 * name.
	 */
	/*
	 * THE ENGINE'S ANSWER, INCLUDING WHEN IT IS "NOBODY".
	 *
	 * Set AND cleared from it. Left sticky, an object nothing opened kept
	 * the previous one's name: on 111.exe the last child - the one with
	 * its strings already decrypted and no layer left on it - read
	 * "StrXor.tab", which is the thing that had just been taken OFF it.
	 */
	/*
	 * <number>.<name>, or <number> alone.
	 *
	 * The number is what makes it unique and is the whole identity; the name is
	 * there so a directory listing is readable, and it is the label the engine
	 * already reduced to a bare basename of printable ASCII.
	 *
	 * THE LAST COMPONENT'S LABEL, AND NOT THE FIRST COLON IN THE WHOLE PATH.
	 *
	 * A composed name is `parent//<i>:<label>` repeated once per layer, so a
	 * GRANDCHILD's tail carries its parent's label AND the separator after it.
	 * Read from the first colon, the tag became `3.EmbeddedFile//0` - a path
	 * with a directory component in it - and the write then failed. It said so
	 * rather than dropping the object quietly, which is the only reason this was
	 * ever visible; but a reported failure is still a recovered object that did
	 * not get written.
	 *
	 * It needed a NAMED PARENT to happen at all, which is why it survived: the
	 * label comes from a container that names its entries, and until the host
	 * began naming carried files from the entry table the layer above a
	 * grandchild was usually anonymous. It was never PDF-specific - a zip entry
	 * called "a.exe" that itself unpacks reaches the same line.
	 *
	 * So the separator IS decided about here, once, by walking to the last one.
	 * What still cannot have survived is a ".." or a path separator INSIDE a
	 * label - kof_src_label reduces those where the label is made - so an entry
	 * called "../" arrives with no label and gets the number by itself.
	 *
	 * snprintf into a buffer sized from KOF_SRC_LABEL_MAX is what bounds it. A
	 * name is attacker chosen and archives carry long ones; the label is capped
	 * when it is made, and this is capped again where it becomes a path, because
	 * the two caps protect different things and only one of them is here.
	 */
	{
		const char *last = tail, *p = tail, *lab;

		while ((p = strstr(p + KOF_OBJ_SEP_LEN, KOF_OBJ_SEP)) != NULL)
			last = p;
		lab = strchr(last, ':');

		if (lab)
			snprintf(tag, sizeof tag, "%u.%s", u->produced, lab + 1);
		else
			snprintf(tag, sizeof tag, "%u", u->produced);
	}
	printf("  recovered %s%-18s%s %s%10llu%s bytes", kex_C_ID, tag, kex_C_OFF,
	       kex_C_SIZE, (unsigned long long)len, kex_C_OFF);
	if (res->opened_by && res->opened_by[0]) {
		char pk[96];

		/* "is", not "via": the name says what this object IS - the
		 * layer still on it - and not what it came out of. See
		 * kof_result.opened_by. Red when the engine says a packer
		 * opened it (opened_by_packer), the engine's text for the two
		 * values (kof_packer_label). */
		kof_packer_label(res->opened_by, res->packer_build, pk, sizeof pk);
		printf("   is %s%s%s", res->opened_by_packer ? kex_C_BAD : kex_C_NOTE, pk,
		       kex_C_OFF);
	}
	if (res->broken)
		printf("   %s%s%s", kex_C_BAD, kverdict_broken_name(res->broken), kex_C_OFF);
	printf("\n");
	print_verdict(u, res);

	/*
	 * Writing is what needs a directory. Looking does not: a recovered
	 * object is examined whether or not it is dumped, with the regions, the
	 * symbols and the language the engine just handed over - see
	 * kof_result.region and .lang_known.
	 */
	kex_g_decl_syms = res->syms;
	kex_g_decl_syms_n = res->n_syms;
	kex_g_decl_fixed = res->fixed;
	kex_g_decl_fixed_n = res->n_fixed;
	/* KNOWN DEFECT DUP-4 (2026-12-01, R) [sev L]: on_unpacked copies kof_result.level into the writable global kex_g_decl_level (also against "no writable global state").
	 * Trigger: a second scan, or a reader of the global after the result changed. Effect: the tool reads a level the engine no longer holds for that object.
	 * Reproducer: tools/dupvar.py carriers kof_result.level (DUP_FINDINGS.md). Fix: pass the result (or its level) to the reader instead of a global */
	kex_g_decl_level = res->level;
	kex_g_decl_lang = res->lang_known;
	kex_g_decl_code = (uint8_t)kof_script_entry_is_code(res->entry_kind);
	kex_g_decl_subtype = res->subtype;
	kex_g_decl_subfam = res->subfamily;
	kex_g_decl_rgn_n = res->n_region < KOF_MAX_REGIONS ? res->n_region
						       : KOF_MAX_REGIONS;
	if (kex_g_decl_rgn_n)
		memcpy(kex_g_decl_rgn, res->region,
		       kex_g_decl_rgn_n * sizeof kex_g_decl_rgn[0]);

	if (!u->dump_dir) {
		if (kex_g_blocks || kex_g_scfind) {
			printf("\n");
			if (kex_examine_bytes(kof_buf_make(bytes, len), name, 0) < 0)
				u->err = 1;
		}
		kex_g_decl_syms = NULL;
		kex_g_decl_syms_n = 0;
		kex_g_decl_rgn_n = 0;
		kex_g_decl_lang = 0;
		kex_g_decl_level = KOF_LEVEL_NONE;
		return 0;
	}
	/*
	 * And then examine what came out, exactly as though it had been the file.
	 *
	 * Stopping at the raw bytes would leave the job half done for the one person
	 * this tool is for. A signature is written against a REGION - the author has
	 * to see what CODE and DATA are once the packer is off, and those are
	 * properties of the recovered object, not of the packed one. Writing the
	 * bytes and making somebody run the tool again on them would be handing over
	 * the input to the question rather than the answer.
	 *
	 * Recursion is the engine's job and it has already done it: an object nested
	 * two layers down arrives here as its own callback, so each one gets its own
	 * directory and nothing here has to walk anything.
	 */
	{
		char why[256];

		/*
		 * WHERE IT GOES IS THE ENGINE'S ANSWER, not a counter's.
		 *
		 * This wrote `unpacked.<tag>` in the dump root, with `tag`
		 * built from u->produced - so every object of a file landed as
		 * a sibling whatever its depth, and kofviewer's own loop did
		 * the same thing by a different name. One call now, and the
		 * placement comes from the name the engine gave the object.
		 * See kof_dump_walk.
		 */
		if (!kof_dump_walk(u->dump_dir, name,
				   kof_buf_make(bytes, len), NULL, NULL, NULL,
				   sub, sizeof sub, why, sizeof why)) {
			fprintf(stderr, "kofexaminer: %s\n", why);
			u->err = 1;
			return 0;
		}
	}
	printf("\n");
	if (kex_examine_bytes(kof_buf_make(bytes, len), name, sub) < 0)
		u->err = 1;
	kex_g_decl_syms = NULL;
	kex_g_decl_syms_n = 0;
	kex_g_decl_rgn_n = 0;
	kex_g_decl_lang = 0;
	kex_g_decl_level = KOF_LEVEL_NONE;
	return 0;
}

/* Colour the fields of a single live event. */
static const char *emu_field_colour(unsigned f)
{
	switch (f) {
	case KOF_INSPECT_F_SEQ:
	case KOF_INSPECT_F_MINOR:      return kex_C_DIM;
	case KOF_INSPECT_F_ADDR_IMAGE: return kex_C_ID;
	case KOF_INSPECT_F_ADDR_ALLOC: return kex_C_WARN;
	case KOF_INSPECT_F_ADDR_STACK:
	case KOF_INSPECT_F_PROT_WX:
	case KOF_INSPECT_F_FLAG:
	case KOF_INSPECT_F_BAD:        return kex_C_BAD;
	case KOF_INSPECT_F_PROT_X:     return kex_C_WARN;
	case KOF_INSPECT_F_PROT:       return kex_C_SIZE;
	case KOF_INSPECT_F_NAME:       return kex_C_NAME;
	case KOF_INSPECT_F_CAP:        return kex_C_NOTE;
	case KOF_INSPECT_F_KIND:       return kex_C_KIND;
	case KOF_INSPECT_F_STRING:     return kex_C_SIZE;
	default:                       return "";       /* ADDR: an address nobody placed stays plain */
	}
}

/* A line of the report: the role gives the colour of a whole line (a heading, a warning, a lead), a span the colour of its
 * field; every coloured run is closed where it ends, so no colour leaks into the next. The line is made whole here and handed
 * to kex_emu_line, which cuts it for the screen and gives the log all of it. */
struct emu_buf {
	char *s;
	size_t n, cap;
};

static void emu_add(struct emu_buf *b, const char *s, size_t n)
{
	if (b->n + n + 1u > b->cap) {
		size_t nc = b->cap ? b->cap : 256u;
		char *ns;

		while (nc < b->n + n + 1u)
			nc *= 2u;
		if (!(ns = realloc(b->s, nc)))
			return;
		b->s = ns;
		b->cap = nc;
	}
	memcpy(b->s + b->n, s, n);
	b->n += n;
}

static void emu_put(struct emu_buf *b, const char *colour, const char *s, size_t n)
{
	if (!n)
		return;
	emu_add(b, colour, strlen(colour));
	emu_add(b, s, n);
	if (*colour)
		emu_add(b, kex_C_OFF, strlen(kex_C_OFF));
}

static int emu_line(void *u, const struct kof_inspect_line *ln)
{
	const char *base = ln->role == KOF_INSPECT_EMU_RUN ? kex_C_NAME : ln->role == KOF_INSPECT_EMU_WARN ? kex_C_WARN :
			   ln->role == KOF_INSPECT_EMU_LEAD ? kex_C_BAD : "";
	const size_t len = strlen(ln->text);
	struct emu_buf b = { NULL, 0, 0 };
	size_t at = 0;
	unsigned i;

	(void)u;
	emu_add(&b, "      ", 6u);
	for (i = 0; i < ln->n_span; i++) {
		const struct kof_inspect_span *f = &ln->span[i];
		const char *c = emu_field_colour(f->field);

		if (f->off < at || f->off + f->len > len)
			continue;
		emu_put(&b, base, ln->text + at, f->off - at);
		emu_put(&b, *c ? c : base, ln->text + f->off, f->len);
		at = (size_t)f->off + f->len;
	}
	emu_put(&b, base, ln->text + at, len - at);     /* a cut before the line was made is said in it ("...", "[n of m bytes]") */
	kex_emu_line(b.s ? b.s : "", b.n);
	free(b.s);
	return 1;
}

/* Every event the engine delivers is printed: the stream is a log, not the profile's stored trace, so KOF_EMU_TRACE_MAX
 * (the size of that store) is no bound on it (owner, 2026-12-15: "output truncated after 2048 events" hid the run). A
 * flood is folded by the engine ("Event repeated n times"); the run's own instruction budget bounds the rest.
 * A new object can start at run 1 even if the previous run was cut short. */
static void on_emu(const char *object, uint32_t run, const struct kof_emu_obs_group *event, void *user)
{
	struct unp_run *u = user;
	const int end = event->kind == KOF_EMU_OBS_RUN_END;

	if (event->row == 1 || u->emu_run != run) {     /* the run's first line (kofemuprof.h `row`): the first event may be no line */
		u->emu_run = run;
		u->emu_lines = 0;
	}
	if (!u->emu_lines) {
		const char *tail = object ? strstr(object, KOF_OBJ_SEP) : NULL;

		char head[512];
		int n = snprintf(head, sizeof head, "  emulator  %s", tail ? tail : object ? "(the file)" : "(unnamed)");

		if (n > 0 && (size_t)n < sizeof head && run > 1)
			n += snprintf(head + n, sizeof head - (size_t)n, " (run %u)", run);
		kex_emu_line(head, n > 0 ? ((size_t)n < sizeof head ? (size_t)n : sizeof head - 1u) : 0u);
		kof_inspect_emu_event(NULL, emu_line, NULL);
	}
	kof_inspect_emu_event(event, emu_line, NULL);
	if (end)
		u->emu_lines = 0;
	else
		u->emu_lines++;
	fflush(stdout);
}

/* The object callback still owns the collected map and verdict. */
static int on_unpacked(const char *name, const void *bytes, uint64_t len,
		       const struct kof_result *res, void *user)
{
	struct unp_run *u = user;
	struct kofscfind_xmap xm = kofscfind_xcol_take(&u->xcol);
	int rc;

	u->emu_lines = 0;
	kex_g_xmap = &xm;
	rc = unpacked_one(name, bytes, len, res, u);
	kex_g_xmap = NULL;
	kofscfind_xmap_free(&xm);
	return rc;
}

/*
 * WHY EACH DIAGNOSE OF A VERDICT MATCHED, from the pull API: the file is scanned once more with the report on (kscan_explain) and, for
 * every object that has a verdict, each matched diagnose is listed with what decided it, in the engine's words (kdet_matcher_text).
 * Asked only when a verdict was printed, so a clean file costs nothing. Nothing is computed here.
 */
static void print_why(kof_engine *eng, const char *path)
{
	struct stat st;
	kof_scanner *sc;
	kdet_run *run;
	void *map;
	int fd;
	uint32_t i, k, m;

	if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0)
		return;                 /* a folder is not one object: nothing to explain as a whole */
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return;
	map = kof_map_file_ro(fd, (uint64_t)st.st_size);
	close(fd);
	if (!map)
		return;
	sc = kscan_new(eng);
	if (!sc) {
		kof_unmap_file(map, (uint64_t)st.st_size);
		return;
	}
	{
		struct kof_scan_option opt;

		memset(&opt, 0, sizeof opt);
		opt.heur_level = KOF_HEUR_LEVEL_MAX;
		run = kscan_explain(sc, map, (uint64_t)st.st_size, path, &opt);
	}
	for (i = 0; i < kdet_run_count(run); i++) {
		const struct kdet_object *o = kdet_run_at(run, i);
		int head = 0;

		if (!o->res.has_verdict)
			continue;
		for (k = 0; k < o->res.n_diag; k++) {
			const struct kof_diag_report *d = &o->res.diag[k];

			if (d->state != KOF_DIAG_ST_MATCH)
				continue;
			if (!head++)
				printf("  why       %s\n", o->name);
			printf("    %s  %s\n", d->name ? d->name : "?", d->form ? "form" : "graph");
			for (m = 0; d->form && m < d->n_match_total && m < KOF_DIAG_REPORT_MATCH; m++) {
				char t[96];

				(void)kdet_matcher_text(&d->match[m], t, sizeof t);
				printf("      matcher %u  %s\n", m, t);
			}
			for (m = 0; d->form && m < d->n_part; m++) {
				char t[240];

				(void)kdet_part_text(&d->part[m], t, sizeof t);
				printf("      part %u  %s\n", m, t);
			}
			if (!d->form && d->n_bound)
				printf("      lineage %u of %u node(s), head at %#llx\n", (unsigned)d->n_bound, (unsigned)d->n_node,
				       (unsigned long long)d->at[0]);
		}
	}
	if (kdet_run_status(run))
		printf("  why       incomplete (status %u)\n", (unsigned)kdet_run_status(run));
	kdet_run_free(run);
	kscan_free(sc);
	kof_unmap_file(map, (uint64_t)st.st_size);
}

/*
 * Run the database's unpackers over one file and report what came out.
 */
int kex_unpack_pass(kof_engine *eng, const char *path, const char *dump_dir,
		       int verbose)
{
	struct kof_scan_option opt;
	struct unp_run u;
	kof_scanner *sc;

	memset(&opt, 0, sizeof opt);
	memset(&u, 0, sizeof u);
	/*
	 * The most this build's heuristic can be asked for.
	 *
	 * A tool that examines one named file is not a scanner walking a
	 * filesystem: the reason a level is optional there - it costs a pass
	 * over every object - is not a reason here, where there is one object
	 * and somebody is sitting in front of it waiting to be told about it.
	 * Named rather than numbered so this keeps meaning "the most" as levels
	 * are added.
	 */
	opt.heur_level = KOF_HEUR_LEVEL_MAX;
	/* --blocks / --scfind list what the normalised view holds; a pack with no reader of it makes none unless the caller says it is looking (scan_norm.c). */
	opt.reader = kex_g_blocks || kex_g_scfind;
	/* --emu: a packer module that knows the object first, the forced run (ungated, observed) on what none opened -
	 * what the viewer's Unpack asks (kv_actions.c, emu_here) */
	if (kex_g_emu)
		opt.emu_use = KOF_EMU_STATIC_FIRST;
	u.dump_dir = dump_dir;
	u.eng = eng;
	if (kex_g_scfind) {
		opt.on_insn = kofscfind_xcol_insn;
		opt.on_insn_reset = kofscfind_xcol_reset;
		opt.on_insn_done = kofscfind_xcol_done;
		opt.insn_user = &u.xcol;
	}
	g_debug = verbose;
	kex_g_root_path = path;

	sc = kscan_new(eng);
	if (!sc) {
		fprintf(stderr, "kofexaminer: out of memory\n");
		return 0;
	}
	kscan_on_debug(sc, on_debug, &u);
	if (kex_g_emu)
		kscan_on_emu(sc, on_emu, &u);
	kscan_path(sc, path, &opt, on_unpacked, &u);
	kscan_free(sc);
	if (u.verdicts)
		print_why(eng, path);

	if (u.produced == 0 && !u.root_broken)
		printf("  unpacked  nothing - no unpacker in the database claimed it\n");
	else if (u.produced == 0)
		printf("  unpacked  nothing - %s\n", kverdict_broken_name(u.root_broken));
	else
		/*
		 * Three facts on one line, and each is only worth printing when it
		 * is true: how many objects came out, whether the original was
		 * fully recovered, and whether any of what came out was itself
		 * unfinished. The middle one is the file being short of bytes the
		 * unpacker needed; the last is a recovered object that broke on
		 * its own account.
		 */
		printf("  unpacked  %u object(s)%s%s%s\n", u.produced,
		       u.root_broken ? "  - not all of it: " : "",
		       u.root_broken ? kverdict_broken_name(u.root_broken) : "",
		       u.partial ? "  (some only in part)" : "");
	return !u.err;
}

