#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kofview.h"
#include "kv_cfgbody.h"        /* kv_cfgbody_style/_mark_attr/_edge_attr: the same palette, reused */
#include "kv_lineagebody.h"

/*
 * The BODY of the Lineage tab (kv_cfgdlg.c): the function's slice of the object's value-flow
 * graph (kof_lineageview_build) in two panes - the drawing (kv_graph*.c, the same module the
 * Graph tab uses) and what it left out, then the engine's rows of the links, each with a tick
 * box whose press lights its edge. Nothing here decides a thing of the graph or composes a
 * word of a link: the rows are the engine's (gv.note), the places kv_graph's.
 */

#define LGV_MAX_COLS 1600u
#define LGV_MAX_ROWS 2400u
#define LGV_INDEX_ENT 8u
#define LGV_WHEEL_ROWS 3u
#define LGV_WHEEL_COLS 8u

static void list_add(char ***l, uint32_t *n, const char *fmt, ...)
{
	char line[512], **nx;
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);
	nx = realloc(*l, ((size_t)*n + 1u) * sizeof *nx);
	if (!nx)
		return;
	*l = nx;
	(*l)[*n] = strdup(line);
	if ((*l)[*n])
		(*n)++;
}

static void list_free(char ***l, uint32_t *n)
{
	uint32_t i;

	for (i = 0; i < *n; i++)
		free((*l)[i]);
	free(*l);
	*l = NULL;
	*n = 0;
}

void kv_lineagebody_free(struct kv_lineage_body *b)
{
	kv_graph_free(&b->g);
	kgenome_gv_free(&b->gv, NULL);
	list_free(&b->xl, &b->n_xl);
	free(b->tl);
	free(b->tick);
	free(b->lit);
	memset(b, 0, sizeof *b);
}

static const char *box_text(void *user, uint32_t node, uint32_t i)
{
	struct kv_lineage_body *u = user;

	return kgenome_gv_box_line(&u->gv, node, i, u->scratch, sizeof u->scratch);
}

/* the engine's id of the node, which the drawing writes on the box's top border */
static const char *box_id(void *user, uint32_t node)
{
	const struct kv_lineage_body *u = user;

	return node < u->gv.n_node && u->gv.node[node].id[0] ? u->gv.node[node].id : NULL;
}

static uint8_t box_mark(void *user, uint32_t node, int32_t line)
{
	const struct kv_lineage_body *u = user;

	if (line < 0)
		return node == u->gv.entry ? KV_CFG_MK_ENTRY : KV_CFG_MK_NONE;
	return KV_CFG_MK_NONE;
}

static struct kv_graph_edge *graph_edges(const struct kgenome_gv *gv)
{
	struct kv_graph_edge *e = calloc(gv->n_edge ? gv->n_edge : 1u, sizeof *e);
	uint32_t i;

	for (i = 0; e && i < gv->n_edge; i++) {
		e[i].from = gv->edge[i].from;
		e[i].to = gv->edge[i].to;
		e[i].cond = gv->edge[i].cond;
		e[i].loop = gv->edge[i].loop;
		e[i].sure = gv->edge[i].sure;
		e[i].carry = gv->edge[i].carry;
		e[i].label = gv->edge[i].label;        /* the engine's word: the same one as the link's row */
	}
	return e;
}

/* What the drawing could not hold (as kv_cfgbody.c's own note_left_out): said under the drawing, in its pane. */
static void note_left_out(struct kv_lineage_body *u)
{
	const struct kv_graph *g = &u->g;
	const struct kgenome_gv *gv = &u->gv;
	char line[256];
	size_t w = 0;
	uint32_t i, ent = 0;

	/* a drawing the layout refused is said: the head's counts (on the Overview) would otherwise stand over an empty page (2026-11-14) */
	if (g->status == KV_GS_BAD_INPUT || g->status == KV_GS_NOMEM)
		list_add(&u->xl, &u->n_xl, "the graph was not drawn: %s", g->status == KV_GS_NOMEM ? "no memory for the drawing" : "the layout refused its edges");
	if (gv->status != KGENOME_OK)                   /* the engine's own refusal: its last head line says why */
		list_add(&u->xl, &u->n_xl, "%s", gv->n_head ? gv->head[gv->n_head - 1u] : "the graph was not made");
	if (g->n_not_drawn) {
		list_add(&u->xl, &u->n_xl, "... %u more node(s) not drawn; index (id @ offset):", (unsigned)g->n_not_drawn);
		line[0] = 0;
		for (i = 0; i < g->n_rest; i++) {
			const uint32_t n = g->rest[i];

			w += (size_t)snprintf(line + w, sizeof line - w, "  %c%u@0x%llx", gv->id_prefix, (unsigned)n, (unsigned long long)gv->node[n].off);
			if (++ent == LGV_INDEX_ENT || i + 1u == g->n_rest) {
				list_add(&u->xl, &u->n_xl, "%s", line);
				line[0] = 0;
				w = 0;
				ent = 0;
			}
		}
		if (g->n_not_drawn > g->n_rest)
			list_add(&u->xl, &u->n_xl, "  ... %u more not indexed", (unsigned)(g->n_not_drawn - g->n_rest));
	}
	if (g->n_label_cut)
		list_add(&u->xl, &u->n_xl, "... %u link label(s) not drawn (no room beside the arrowhead): the rows below name every link", (unsigned)g->n_label_cut);
	if (g->n_edge_not_drawn) {
		list_add(&u->xl, &u->n_xl, "... %u link(s) not drawn:", (unsigned)g->n_edge_not_drawn);
		for (i = 0; i < g->n_skipped; i++) {
			const struct kgenome_gv_edge *e = &gv->edge[g->skip[i].edge];
			const char *why = g->skip[i].why == KV_GW_END ? "an end is not drawn" : g->skip[i].why == KV_GW_CAP ? "past the edge cap" : "no lane left";

			list_add(&u->xl, &u->n_xl, "  %c%u -> %c%u (%s)", gv->id_prefix, (unsigned)e->from, gv->id_prefix, (unsigned)e->to, why);
		}
		if (g->n_edge_not_drawn > g->n_skipped)
			list_add(&u->xl, &u->n_xl, "  ... %u more not listed", (unsigned)(g->n_edge_not_drawn - g->n_skipped));
	}
}

/* A row of the table: the tick box (a link drawn as an edge has one; a link with no edge - its producer is outside the function, or the stack - has
 * nothing to light), then the engine's cells of the link, as they are. */
static void tab_cell(void *user, uint32_t row, const char **out)
{
	const struct kv_lineage_body *u = user;
	uint32_t c;

	out[0] = u->gv.note[row].link ? (u->tick[row] ? "[x]" : "[ ]") : " - ";
	for (c = 0; c < u->gv.n_note_col && c < KGENOME_GV_COLS && 1u + c < KV_TAB_COLS; c++)
		out[1u + c] = u->gv.note[row].cell[c];
}

/* The table's spec: the tick column (sticky: it stays while the engine's columns slide), the engine's columns, the natural widths. */
static void tab_spec(struct kv_lineage_body *u)
{
	struct kv_tab_spec *t = &u->spec;
	uint32_t c;

	memset(t, 0, sizeof *t);
	t->n_col = 1u;
	t->col[0] = "";
	for (c = 0; c < u->gv.n_note_col && c < KGENOME_GV_COLS && 1u + c < KV_TAB_COLS; c++)
		t->col[t->n_col++] = u->gv.note_col[c];
	t->n_row = u->gv.n_note;
	t->n_sticky = 1u;
	t->flex = -1;
	t->cell = tab_cell;
	t->user = u;
	kv_tab_measure(t);
	for (c = 0, u->t_nat = 0; c < t->n_col; c++)
		u->t_nat += (uint32_t)t->width[c] + 1u;
}

void kv_lineagebody_make(struct kv_lineage_body *u, const struct kof_lineageview_req *rq)
{
	struct kv_graph_in in;
	struct kv_graph_edge *e;

	memset(u, 0, sizeof *u);
	/* KNOWN DEFECT VIEWER-LINEAGEVIEW (2026-12-10, R) [sev L]: the lineage dialog builds its graph with the engine's unit (kof_lineageview_build) on the viewer's context: the viewer builds its own kof_obj_ctx (kofinspect.c identify) and calls an engine unit on it, so the object is analysed a second time outside the scan.
	 * Trigger: opening a lineage view. Effect: the lineage is solved again for the view (see AUD-LIN-STATE-PER-BLOCK for its cost).
	 * Reproducer: none (read). Fix: an on-request engine product keyed by the scan's object; the dialog draws what it returns. */
	(void)kof_lineageview_build(rq, &u->gv);
	u->tick = calloc(u->gv.n_note + 1u, 1);
	u->lit = calloc(u->gv.n_edge + 1u, 1);
	e = graph_edges(&u->gv);
	memset(&in, 0, sizeof in);
	in.n_node = u->gv.n_node;
	in.entry = u->gv.entry;
	in.n_edge = u->gv.n_edge;
	in.edge = e;
	in.text = box_text;
	in.mark = box_mark;
	in.id = box_id;
	in.user = u;
	/* KNOWN DEFECT LV-D1 (2026-11-17, M) [sev M]: kv_lineagebody_make lays every unlinked node in one rank and caps the canvas at LGV_MAX_COLS (1600), so kv_graph_layout
	 * shrinks the prefix and drops boxes (counted, index of the first 64). Trigger: a function with more than about 70 unlinked nodes. Effect: 54 of 19,673 set356 functions;
	 * 094_4c38 fcn at 0x6b5b2: 12,723 of 12,793 nodes not drawn. Reproducer: /mnt/games/normtest/lin_truth/drv/lgf check DB FILE -v (D_counted_not_drawn).
	 * Fix: list the unlinked nodes as rows instead of boxes (owner decision, followups FU-9). */
	in.max_cols = LGV_MAX_COLS;
	in.max_rows = LGV_MAX_ROWS;
	in.sources_first = 1;          /* a value flow has no one entry: every producer nothing feeds is a start */
	in.ordered = u->gv.ordered;    /* the engine's: the nodes are in program order */
	if (e || !in.n_edge)
		(void)kv_graph_layout(&in, &u->g);
	free(e);
	note_left_out(u);
	tab_spec(u);
}

/* The rows of the top pane's content (the drawing, then what it left out) and of the table (the links). */
static uint32_t pane_rows(const struct kv_lineage_body *u)
{
	return u->g.height + u->n_xl;
}

/* The table's own rows: the heading (the engine's names of the columns), then one row per link. */
static uint32_t table_rows(const struct kv_lineage_body *u)
{
	return 1u + u->gv.n_note;
}

/*
 * THE SPLIT of a room of `room` rows: one rule row between the panes; each pane gets what it holds when both fit, the table at most half when
 * the drawing needs more and the drawing at most half when the table does; when both need more than half, halves (the owner's layout).
 */
/* This frame's window of the table, rendered by the one table renderer into the lines the rows copy: the heading (held while the rows scroll), then
 * the rows from t_off, sideways from t_hoff (clamped by the renderer and kept as it clamped it). `cols` is the pane's width, the margin included. */
static void tab_window(struct kv_lineage_body *u, uint32_t lines, uint32_t cols)
{
	struct kv_tab_in in;

	u->n_tl = 0;
	memset(&u->tg, 0, sizeof u->tg);
	if (!lines || cols < 2u)
		return;
	if (lines > u->cap_tl) {
		char (*nl)[KV_TAB_LINE] = realloc(u->tl, (size_t)lines * sizeof *nl);

		if (!nl)
			return;                 /* no lines: the pane shows nothing, a press finds no row */
		u->tl = nl;
		u->cap_tl = lines;
	}
	memset(&in, 0, sizeof in);
	in.row0 = u->t_off;
	in.rows = lines - 1u;          /* (the heading is one of the `lines`: kv_tab_render stops at that count either way) */
	in.hoff = u->t_hoff;
	in.width = (int)cols - 1;
	in.margin = 0;
	in.heading = 1;
	u->n_tl = kv_tab_render(&u->spec, &in, u->tl, lines, &u->tg, NULL);
	u->t_hoff = u->tg.hoff;
}

void kv_lineagebody_size(struct kv_lineage_body *u, uint32_t room, uint32_t cols, uint32_t *n_row, uint32_t *n_col)
{
	const uint32_t want_t = pane_rows(u), want_b = table_rows(u);
	const uint32_t avail = room > 1u ? room - 1u : 0u, half = avail / 2u;
	uint32_t top;

	if (want_t + want_b <= avail)
		top = want_t;
	else if (want_b <= half)
		top = avail - want_b;
	else if (want_t <= half)
		top = want_t;
	else
		top = avail - half;
	u->room = room;
	u->top = top;
	if (u->g_off + top > want_t)
		u->g_off = want_t > top ? want_t - top : 0u;
	if (u->t_off + (avail - top) > want_b)
		u->t_off = want_b > avail - top ? want_b - (avail - top) : 0u;
	tab_window(u, avail - top, cols);
	*n_row = room;
	*n_col = 0;
}

/* `t` from its `hoff`-th column, `ncols` wide. */
static void put_text(const char *t, uint32_t hoff, uint32_t ncols, char *out, size_t cap)
{
	if (t && hoff < strlen(t))
		snprintf(out, cap, "%.*s", (int)ncols, t + hoff);
}

void kv_lineagebody_row(const void *user, uint32_t row, uint32_t hoff, uint32_t ncols, char *out, size_t cap)
{
	const struct kv_lineage_body *u = user;
	const uint32_t gh = u->g.height;

	(void)hoff;
	if (cap < 2 || !ncols)
		return;
	out[0] = ' ';
	out[1] = 0;
	if (row < u->top) {
		const uint32_t r = u->g_off + row;

		if (r < gh) {
			struct kv_graph_style st = kv_cfgbody_style();

			st.lit = u->lit;
			st.n_lit = u->gv.n_edge;
			st.lit_attr = A_SEL;
			kv_graph_window(&u->g, r, u->g_hoff, ncols - 1u, &st, out + 1, cap - 1u);
		} else if (r - gh < u->n_xl) {
			put_text(u->xl[r - gh], u->g_hoff, ncols - 1u, out + 1, cap - 1u);
		}
	} else if (row == u->top) {
		/* the rule between the panes: one border across the pane (owner 2026-11-26: a long border, not a title in dashes) */
		uint32_t c, w = ncols - 1u < cap - 2u ? ncols - 1u : (uint32_t)cap - 2u;

		for (c = 0; c < w; c++)
			out[1u + c] = '-';
		out[1u + w] = 0;
	} else if (row - u->top - 1u < u->n_tl) {
		/* the table: the line kv_tab_render made for this row of the pane (the heading first) */
		snprintf(out + 1, cap - 1u, "%s", u->tl[row - u->top - 1u]);
	}
}

void kv_lineagebody_wheel(struct kv_lineage_body *u, uint32_t row, int up, int side)
{
	const uint32_t d = side ? LGV_WHEEL_COLS : LGV_WHEEL_ROWS;
	uint32_t *at;

	if (row < u->top)
		at = side ? &u->g_hoff : &u->g_off;
	else if (row > u->top)
		at = side ? &u->t_hoff : &u->t_off;
	else
		return;
	*at = up ? (*at > d ? *at - d : 0u) : *at + d;   /* down: clamped by kv_lineagebody_size; the table sideways by its renderer (geo.hmax) */
	if (side && row < u->top && u->g_hoff > (u->g.width > 8u ? u->g.width - 8u : 0u))
		u->g_hoff = u->g.width > 8u ? u->g.width - 8u : 0u;
}

int kv_lineagebody_press(struct kv_lineage_body *u, uint32_t row, int col)
{
	uint32_t r;
	int k;

	/* read against the geometry the table was rendered with (kv_tab_hit): a row's tick column (column 0, sticky: there at every sideways offset);
	 * the heading, a gap, a margin or another column is no press on a box */
	if (row <= u->top || kv_tab_hit(&u->tg, (int)(row - u->top - 1u), col - 1, &r, &k) != 2 || k != 0)
		return 0;
	r += u->tg.row0;
	if (!u->gv.note[r].link || u->gv.note[r].link > u->gv.n_edge)      /* (r is a row the renderer produced: below n_note) */
		return 0;
	u->tick[r] = (uint8_t)!u->tick[r];
	u->lit[u->gv.note[r].link - 1u] = u->tick[r];
	return 1;
}
