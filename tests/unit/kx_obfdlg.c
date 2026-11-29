/*
 * kx_obfdlg - the small dialog of an obfuscation algorithm (kv_obfdlg.c, owner 2026-11-23): a press on "MaLeWo" or "Jen-Shannon", a head of
 * the obfuscation score table on a script's dashboard, opens it, and it holds the full name, "Works well against", "Weak against", how it works and "Input" - the rows kv_dashdata.c's one
 * table lays out. The page is a recorded one (what the props page leaves in dlg_line, dlg_bx, dlg_src: kv_dlgsel.c's own recording, included), the
 * press is obfd_press as kv_click.c calls it, the table's head hit is kv_props_table.c's prop_cell_at (linked). The rest of the viewer is not linked
 * (never reached by these paths); the object in hand is the view's first.
 *
 * RED on the code before it: obfd_press, obfd_open, dash_obf_info and the dialog state did not exist (a build failure).
 */
#define _GNU_SOURCE
#include "../../kofexamine/kv_dlgsel.c"
#include "../../kofexamine/kv_obfdlg.c"

struct object *cur_obj(struct view *v)
{
	return &v->obj[0];
}

static struct view *V;
static int fails, checks;

#define CK(cond, what) do { checks++; if (!(cond)) { printf("  FAIL %s\n", what); fails++; } } while (0)

/* Record row `r` of the page as plain ASCII text (a byte is a column), page line `src`. */
static void row(int r, const char *text, int src)
{
	int n = (int)strlen(text), c;

	memcpy(V->dlg_line[r], text, (size_t)n + 1u);
	for (c = 0; c <= n; c++)
		V->dlg_bx[r][c] = (uint16_t)c;
	V->dlg_cols[r] = (uint16_t)n;
	V->dlg_src[r] = src;
	if (r + 1 > V->dlg_rows)
		V->dlg_rows = r + 1;
}

/* Press column `c` of recorded row `r` (screen = recording + origin). */
static int press(int r, int c)
{
	if (V->obfd)
		V->obfd->open = 0;
	return obfd_press(V, V->dlg_y0 + r, V->dlg_x0 + c, r, c);
}

static int has_row(const char *want)
{
	uint32_t i;

	for (i = 0; V->obfd && i < V->obfd->info.n; i++)
		if (!strcmp(V->obfd->info.row[i], want))
			return 1;
	return 0;
}

int main(void)
{
	uint32_t i;
	int heads_at[4] = { 2, 10, 17, 25 };

	V = calloc(1, sizeof *V);
	if (!V)
		return 1;
	V->obj[0].ctx.format = KOF_FMT_SCRIPT;
	V->dlg_y0 = 5;
	V->dlg_x0 = 3;
	V->prop_pg = PROP_PG_OVERVIEW;
	/* the page as the Overview draws it (owner 2026-11-23): the block's heading (dash_islands' own, the one carrier), then ONE table - its head, the
	 * file's row, an island's row - and a line of the file's own text that holds a name */
	{
		static struct dash_block hb;
		static struct object o;

		/* no record reported: the heading and its one row (the scores are the engine's, kof_result.obf) */
		dash_islands(NULL, &o, &hb);
		row(0, hb.head, 0);
	}
	row(1, "  offset  bytes  MaLeWo  Jen-Shannon", 1);
	row(2, "  0x0     544800 10.22  0.90", 2);
	row(3, "  0x5     544764 13.76  2.38+", 3);
	row(4, "  name        MaLeWo.php", 4);
	row(5, "  MaLeWo      10.22", 5);       /* the old block row's shape: no longer a place a name opens from */
	/* the score table: its head is page line 1, four columns, two rows */
	V->prop_n_tab = 1;
	V->prop_tab[0].abs_head = 1;
	V->prop_tab[0].abs_row = 2;
	V->prop_tab[0].geo.has_head = 1;
	V->prop_tab[0].geo.n_line = 3;
	V->prop_tab[0].geo.shown = 2;
	V->prop_tab[0].geo.width = 60;
	V->prop_tab[0].geo.n_col = 4;
	for (i = 0; i < 4u; i++) {
		V->prop_tab[0].geo.cx[i] = heads_at[i];
		V->prop_tab[0].geo.cw[i] = i == 3u ? 15 : 7;
	}

	/* the table's heads open the dialog (prop_cell_at answers a head), on every column of the name; nothing else does */
	CK(press(1, 17) && V->obfd->info.alg == 0u, "the MaLeWo head's first column");
	CK(press(1, 22) && V->obfd->info.alg == 0u, "the MaLeWo head's last column");
	CK(press(1, 25) && V->obfd->info.alg == 1u, "the Jen-Shannon head's first column");
	CK(press(1, 35) && V->obfd->info.alg == 1u, "the Jen-Shannon head's last column");
	CK(!press(1, 36), "past the Jen-Shannon head (the old label's last column)");
	CK(!press(1, 3), "the offset head");
	CK(!press(0, 2), "the heading");
	CK(!press(2, 17), "the file's score");
	CK(!press(3, 17), "an island's score");
	CK(!press(5, 2), "a label row's name");
	/* the name inside a file's own text is no head */
	CK(!press(4, 14), "a file named MaLeWo.php");
	/* only on the Overview, and only for a script */
	V->prop_pg = PROP_PG_OVERVIEW + 1;
	CK(!press(1, 17), "another page of the dashboard");
	V->prop_pg = PROP_PG_OVERVIEW;
	V->obj[0].ctx.format = KOF_FMT_ELF;
	CK(!press(1, 17), "a binary");
	V->obj[0].ctx.format = KOF_FMT_SCRIPT;

	/* the rows, in the owner's order and nothing else: the full name, the two lists, how it works, the input */
	CK(press(1, 17), "MaLeWo again");
	CK(V->obfd->open && !strcmp(V->obfd->info.row[0], "Mahalanobis distance with a Ledoit-Wolf covariance"), "MaLeWo's full name first");
	CK(has_row("Works well against") && has_row("Weak against") && has_row("Input"), "MaLeWo's three headings");
	{
		const struct dash_obf_info *d = &V->obfd->info;
		int seen = 0, heads = 0, blanks = 0;

		for (i = 0; i < d->n; i++) {
			CK(strlen(d->row[i]) <= DASH_OBF_W, "a row wider than the dialog");
			if (!strcmp(d->row[i], "Works well against"))
				CK(seen++ == 0 && i == 2u, "Works well against third");
			if (!strcmp(d->row[i], "Weak against"))
				CK(seen++ == 1, "Weak against after it");
			if (!strcmp(d->row[i], "Input"))
				CK(seen++ == 2 && i + 1u < d->n, "Input last, with its text");
			heads += d->tone[i] == DT_NAME;
			blanks += !d->row[i][0];
		}
		CK(heads == 3 && blanks == 4, "three headings and four blank rows, nothing more");
		CK(strstr(d->row[3], "Dead code") == d->row[3], "MaLeWo works well against dead code first");
	}
	CK(press(1, 25), "Jen-Shannon again");
	CK(!strcmp(V->obfd->info.row[0], "Jensen-Shannon divergence of character 3-grams") && has_row("Input"), "Jen-Shannon's full name first");
	/* the text wraps at spaces: no row begins or ends with a blank, and no word is cut */
	for (i = 0; i < V->obfd->info.n; i++) {
		const char *t = V->obfd->info.row[i];
		size_t n = strlen(t);

		CK(!n || (t[0] != ' ' && t[n - 1u] != ' '), "a row starting or ending in a blank");
	}
	/* a narrow dialog wraps every row inside it */
	{
		static struct dash_obf_info d;

		dash_obf_info(1u, 30u, &d);
		for (i = 0; i < d.n; i++)
			CK(strlen(d.row[i]) <= 30u || i == 0u, "a row wider than 30 columns");
		dash_obf_info(9u, 60u, &d);
		CK(d.n == 0u, "no such algorithm: nothing");
	}
	obfd_free(V);
	CK(!V->obfd, "freed");
	free(V);
	printf("kx_obfdlg: %d check(s), %d failure(s)\n", checks, fails);
	return fails != 0;
}
