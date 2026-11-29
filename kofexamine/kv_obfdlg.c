#define _GNU_SOURCE
#include "kv.h"
#include "kv_props_private.h"

/*
 * kv_obfdlg.c - THE SMALL DIALOG OF AN OBFUSCATION ALGORITHM (owner 2026-11-23: a press on "MaLeWo" or "Jen-Shannon" in a script's dashboard
 * opens it): the rows dash_obf_info lays out (kv_dashdata.c, beside the colour cuts: the one table of the two algorithms), in the frame the Syndromes,
 * Pathogens and CFG dialogs use - a body of rows (kv_main_body), dragged by its title, the wheel scrolls it, [ Close ] closes it. No key is bound:
 * while it is up it takes every key and does nothing with any but the frame's own (kv_main_key).
 */

struct kv_obf_ui {
	int open;
	struct kv_main m;
	struct kv_cover cv;
	struct dash_obf_info info;
};

int obfd_up(const struct view *v)
{
	return v->obfd && v->obfd->open;
}

void obfd_open(struct view *v, uint32_t alg)
{
	struct kv_obf_ui *u = v->obfd;

	if (!u) {
		u = calloc(1, sizeof *u);
		if (!u)
			return;
		v->obfd = u;
	}
	dash_obf_info(alg, DASH_OBF_W, &u->info);
	u->m.move.dx = u->m.move.dy = 0;        /* a dialog opens centred */
	u->m.off = 0;
	u->m.hoff = 0;
	u->open = u->info.n != 0;
}

/*
 * A PRESS ON AN ALGORITHM'S NAME (screen y, x; `rw` the recorded row, `c` the column of the page under it): the name a head of the obfuscation
 * score table draws, recognised - like the dashboard's Copy-path button - by the text the page recorded on that row, on the Overview of a script or
 * of its normalised view (which shows its parent's rows). Opens the dialog and answers 1; 0 when the press is on no name.
 */
int obfd_press(struct view *v, int y, int x, int rw, int c)
{
	uint32_t slot, row, b;
	const char *l;
	int k, alg;

	if (rw < 0 || rw >= v->dlg_rows || v->prop_pg != PROP_PG_OVERVIEW || !dash_is_script(dash_scored(v, cur_obj(v))))
		return 0;
	l = v->dlg_line[rw];
	for (b = 0; l[b] && dlg_col_of_byte(v, rw, b) < c; b++)
		;
	if (!l[b] || dlg_col_of_byte(v, rw, b) != c || (alg = dash_obf_alg_at(l, b)) < 0)
		return 0;
	/* only the score table's head names an algorithm (not the name where a file's own text holds it) */
	if (prop_cell_at(v, y, x, &slot, &row, &k) != 1)
		return 0;
	obfd_open(v, (uint32_t)alg);
	return obfd_up(v);
}

void obfd_free(struct view *v)
{
	free(v->obfd);
	v->obfd = NULL;
}

/* Row `row` of the body from column `hoff`: the margin column, then the row in its tone. */
static void info_row(const void *user, uint32_t row, uint32_t hoff, uint32_t ncols, char *out, size_t cap)
{
	const struct dash_obf_info *d = user;
	const char *t = row < d->n ? d->row[row] : "";

	if (hoff >= strlen(t))
		t = "";
	else
		t += hoff;
	snprintf(out, cap, " %s%.*s" A_OFF, row < d->n ? prop_tone_sgr(d->tone[row]) : "", (int)(ncols ? ncols - 1u : 0u), t);
}

void draw_obfd(struct out *o, struct view *v)
{
	struct kv_obf_ui *u = v->obfd;
	struct kv_main_body body;
	struct kv_main_in in;

	if (!u || !u->open)
		return;
	memset(&body, 0, sizeof body);
	body.n_row = u->info.n;
	body.n_col = u->info.width + 1u;
	body.row = info_row;
	body.user = &u->info;
	memset(&in, 0, sizeof in);
	in.body = &body;
	in.title = dash_obf_alg_name(u->info.alg);
	in.want_w = (int)u->info.width + 5;
	in.want_h = (int)u->info.n + 2;
	kv_cover_begin(&u->cv);
	(void)kv_main_draw(o, v, &u->m, &in);
	kv_form_cover_main(&u->cv, &u->m);
}

int obfd_uncovered(struct view *v)
{
	return obfd_up(v) && kv_cover_uncovered(&v->obfd->cv);
}

/* A press while it is up: it is modal, every press is its own. */
int obfd_click(struct view *v, int rclick)
{
	struct kv_obf_ui *u = v->obfd;

	if (!u || !u->open)
		return 0;
	if (!rclick && kv_main_press(v, &u->m) == KV_MAIN_CLOSE) {
		u->open = 0;
		v->dlg_move = NULL;
	}
	return 1;
}

/* -1: not mine (no dialog, or a mouse event: the click path takes it). The frame's own (drag, release, wheel) are answered by the prologue the form
 * dialogs share; every other key is taken and does nothing. */
int handle_obfd_key(struct view *v, int k)
{
	int menu = 0;

	if (!obfd_up(v))
		return -1;
	return kv_form_key_prologue(v, &v->obfd->m, k, 0, &menu) < 0 ? -1 : 1;
}
