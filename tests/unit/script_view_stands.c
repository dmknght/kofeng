/*
 * script_view_stands - kof_result.stands_for_parent: the normalised view of a payload the script route
 * carved because it is executed (an island) stands for that payload in a tree a person reads, and no
 * other object does (owner, 2026-11-18: "chỉ cần hiển thị normalize của nó", "áp dụng cho mọi script",
 * "không phải là normalize của file thường mà chỉ là cái đoạn string lấy được kiểu payload được thực thi").
 *
 * PINNED, through the public scan API (kscan_bytes, what kofviewer calls):
 *   - php, an island WITH a view of its own (tests/unit/script_island_child.c's HOHO2): the island's view
 *     carries the mark; the island, the file and the FILE'S OWN view (//0) do not - the file's view is
 *     still a row of its own;
 *   - php, an island with NO view (HOHO: its body is already tight): nothing carries the mark, so the
 *     island keeps its row;
 *   - a second language (javascript inside html): the same, so the rule is not php's;
 *   - nothing else is changed by it: the island is still delivered (an embedded child scanned like any other
 *     since 2026-11-24, its verdict its own diseases'), and the verdicts of the file and its view are the same with and without the mark (read on
 *     the same scan: the mark is display only).
 * PE and ELF views carry no mark: tests/unit/normalizer_engine.c's layout matrix checks it on every view it makes.
 *
 * RED on the code before this change: struct kof_result had no stands_for_parent, so this file did not
 * compile, and the viewer showed both the island and its view (tests/tui/test_tui.py, script view rows).
 * WHY NO OLD TEST CAUGHT IT: there was nothing to catch - the fact is new (class (a), never executed).
 */

#include <stdio.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/kofcore/kofmod/kofsig.h"

static int failures;

#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

/* hoho.php's shape (script_island_child.c): the island's body is a flat chain, so it has a view of its own */
#define HOHO2 \
	"<?php\n" \
	"$l=str_replace('k','','ckrekatek_fuknkkction');" \
	"$a='$aa=11;$bb=22;$cc=33;';" \
	"$b='$dd=44;$ee=55;';" \
	"$U=$a.$b;" \
	"$s=$l('',$U);"

/* the same with a body that is already tight: an island and no view of it */
#define HOHO \
	"<?php\n" \
	"$l=str_replace('k','','ckrekatek_fuknkkction');" \
	"$a='function x($t,$k){return ';" \
	"$b='$t^$k;}';" \
	"$U=$a.$b;" \
	"$s=$l('',$U);"

/* javascript in a page: an eval of a joined string whose spacing the view removes */
#define PAGE_JS \
	"<script>\n" \
	"var a=\"var aa = 11;      var bb = 22;      var cc = 33;          \";" \
	"var b=\"var dd = 44;        var ee = 55;      var ff = 66;     \";" \
	"var u=a+b;eval(u);\n" \
	"</script>\n"

#define MAXO 16

struct obj {
	char     name[160];
	uint32_t kind, level;
	uint8_t  stands, verdict;
	char     vname[224];
};

struct tree {
	int        n;
	struct obj o[MAXO];
};

static int collect(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct tree *t = user;
	struct obj *o;

	(void)bytes;
	(void)len;
	if (t->n >= MAXO)
		return 0;
	o = &t->o[t->n++];
	snprintf(o->name, sizeof o->name, "%s", name ? name : "");
	o->kind = res->entry_kind;
	o->level = res->level;
	o->stands = res->stands_for_parent;
	o->verdict = res->has_verdict;
	snprintf(o->vname, sizeof o->vname, "%s", res->has_verdict ? res->verdict.name : "");
	return 0;
}

/* The depth of a name: the number of separators in it. */
static int depth_of(const char *name)
{
	int d = 0;
	const char *p;

	for (p = strstr(name, KOF_OBJ_SEP); p; p = strstr(p + KOF_OBJ_SEP_LEN, KOF_OBJ_SEP))
		d++;
	return d;
}

/* The object a child was produced by: the last one before it that is one level up. */
static const struct obj *parent_of(const struct tree *t, int i)
{
	int d = depth_of(t->o[i].name), k;

	for (k = i - 1; k >= 0; k--)
		if (depth_of(t->o[k].name) == d - 1)
			return &t->o[k];
	return NULL;
}

static void scan(kof_scanner *sc, const char *text, const char *name, struct tree *t)
{
	struct kof_scan_option opt;
	int rc;

	memset(&opt, 0, sizeof opt);
	opt.heur_level = KOF_HEUR_LEVEL_MAX;     /* islands are found at the deep level only (scan_forms.c) */
	memset(t, 0, sizeof *t);
	rc = kscan_bytes(sc, text, strlen(text), name, &opt, collect, t);
	CK(rc > 0, "%s: not scanned (rc=%d)", name, rc);
}

/*
 * One tree with an island that has a view: exactly that view stands for its parent, the parent is an
 * island, and the file's own view is there and does not.
 */
static void island_with_view(kof_scanner *sc, const char *text, const char *name)
{
	struct tree t;
	int i, n_stand = 0, n_island = 0, root_view = 0;

	scan(sc, text, name, &t);
	for (i = 0; i < t.n; i++) {
		const struct obj *o = &t.o[i];
		const struct obj *p = i ? parent_of(&t, i) : NULL;

		if (o->kind == KOF_ENT_SCRIPT && o->level == KOF_LEVEL_EMBEDDED) {
			n_island++;
			CK(!o->stands, "%s: the island %s itself carries the mark", name, o->name);
		}
		if (i && depth_of(o->name) == 1 && o->level == KOF_LEVEL_NORMALIZE) {
			root_view++;
			CK(!o->stands, "%s: the file's own view %s carries the mark (owner: the file's view stays)", name,
			   o->name);
		}
		if (o->stands) {
			n_stand++;
			CK(o->level == KOF_LEVEL_NORMALIZE, "%s: %s carries the mark and is level %u, not a view", name,
			   o->name, o->level);
			CK(p && p->kind == KOF_ENT_SCRIPT && p->level == KOF_LEVEL_EMBEDDED, "%s: %s carries the mark and its parent %s is "
			   "not an island", name, o->name, p ? p->name : "(none)");
		}
		/* every view of an island carries it */
		if (o->level == KOF_LEVEL_NORMALIZE && p && p->kind == KOF_ENT_SCRIPT && p->level == KOF_LEVEL_EMBEDDED)
			CK(o->stands, "%s: the view %s of the island %s does not carry the mark", name, o->name, p->name);
	}
	CK(n_island == 1, "%s: %d island(s), wanted 1", name, n_island);
	CK(root_view == 1, "%s: %d view(s) of the file, wanted 1 (it is still made and still delivered)", name,
	   root_view);
	CK(n_stand == 1, "%s: %d object(s) carry the mark, wanted 1 (the island's view)", name, n_stand);
	/* the verdict of the file and of its view are the same as each other: the mark moves nothing */
	if (t.n >= 2)
		CK(t.o[0].verdict == t.o[1].verdict && !strcmp(t.o[0].vname, t.o[1].vname),
		   "%s: the file and its view disagree on the verdict ('%s' / '%s')", name, t.o[0].vname, t.o[1].vname);
}

/* An island with no view of its own keeps its row: nothing stands for it. */
static void island_without_view(kof_scanner *sc)
{
	struct tree t;
	int i, n_island = 0, n_stand = 0;

	scan(sc, HOHO, "hoho_tight.php", &t);
	for (i = 0; i < t.n; i++) {
		n_island += t.o[i].kind == KOF_ENT_SCRIPT && t.o[i].level == KOF_LEVEL_EMBEDDED;
		n_stand += t.o[i].stands;
	}
	CK(n_island == 1, "hoho_tight.php: %d island(s), wanted 1", n_island);
	CK(n_stand == 0, "hoho_tight.php: %d object(s) carry the mark with no island view to carry it", n_stand);
}

/* A file with no island: its own view never carries the mark. */
static void file_view_only(kof_scanner *sc)
{
	static const char sh[] = "#!/bin/sh\n# a comment the view removes, long enough to be worth a view of its own\n"
				 "echo      one    ;     echo       two   ;    echo      three   \n"
				 "echo      four   ;     echo       five  ;    echo      six     \n";
	struct tree t;
	int i, n_view = 0;

	scan(sc, sh, "plain.sh", &t);
	for (i = 0; i < t.n; i++) {
		n_view += t.o[i].level == KOF_LEVEL_NORMALIZE;
		CK(!t.o[i].stands, "plain.sh: %s carries the mark", t.o[i].name);
	}
	CK(n_view == 1, "plain.sh: %d view(s), wanted 1 - the case would test nothing", n_view);
}

int main(void)
{
	static const char *db = "build/release/databases";
	struct kof_engine *eng = keng_open(db);
	kof_scanner *sc;

	if (!eng) {
		printf("script view stands: no database at %s - nothing tested\n", db);
		return 0;
	}
	sc = kscan_new(eng);
	if (!sc) {
		keng_close(eng);
		printf("script view stands: could not make a scanner\n");
		return 1;
	}
	island_with_view(sc, HOHO2, "hoho_flat.php");
	island_with_view(sc, PAGE_JS, "page.html");
	island_without_view(sc);
	file_view_only(sc);
	kscan_free(sc);
	keng_close(eng);
	if (failures) {
		printf("script view stands: %d failure(s)\n", failures);
		return 1;
	}
	printf("script view stands: ok\n");
	return 0;
}
