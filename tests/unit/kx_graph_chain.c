/*
 * kx_graph_chain - the picture of a function made from REAL BYTES: a function whose control flow is that of attack_kill_all (the Mirai function the owner's picture is of: a jump
 * into a loop head B2, a conditional exit B1 and B3, a conditional call in B3) is assembled for x86-64 by the cfg kit, decoded by the lib's decoder, turned into the engine's graph
 * (kof_cfgview_build: blocks, edges with cond and loop, loop head, calls) and drawn by the viewer's kv_graph module. Held: the engine's edges equal the hand-built graph's (the
 * same cond and loop on every edge, F before T), and the picture is frozen. Nothing stored: the bytes are assembled at run time.
 */
#include "../lib/genome/cfg_kit.h"
#include "../../libkofeng/analyzers/cfgview.h"
#include "../../libkofeng/analyzers/lineageview.h"
#include "../../libkofeng/analyzers/genome_obj.h"
#include "../../kofexamine/kofview.h"
#include "../../kofexamine/kv_graph.h"
#include "../../kofexamine/kv_graph_rank.c"
#include "../../kofexamine/kv_graph_route.c"
#include "../../kofexamine/kv_graph_paint.c"
#include "../../kofexamine/kv_graph.c"
#include "../../kofexamine/kv_table.c"
#include "../../kofexamine/kv_lineagebody.c"

/* the Lineage tab's palette is the Graph tab's (kv_cfgbody.c, not linked here): the default style stands for it */
struct kv_graph_style kv_cfgbody_style(void)
{
	return kv_graph_style_default();
}

#define BASE_OFF 0x40u

struct scene {
	uint8_t *obj;
	uint64_t n;
	struct kof_obj_ctx ctx;
	struct kgenome_elf_info ei;
	struct kgenome_func_set fs;
};

static const char *chain_box_text(void *user, uint32_t node, uint32_t i)
{
	static char buf[64];

	return kgenome_gv_box_line((const struct kgenome_gv *)user, node, i, buf, sizeof buf);
}

#include "kx_graph_chain_gold.h"

/*
 * A LINEAGE IS DRAWN, ITS LINKS DOWNWARD (2026-11-14: the Lineage tab said "nodes=6 must-links=3" over an empty page). The engine's graph of a value flow
 * (kof_lineageview_build) has no one entry: every producer nothing feeds is a start. Simulated records: L0 and L1 are sources, L1 feeds L2 and L3, L0
 * feeds L3 (a link into a part another source reached first), L4 stands alone. Laid out as a lineage (sources_first) every box is drawn and no link is
 * routed as one that goes back; laid out as a CFG from node 0, the link from L1 into L0's part is (what the tab drew before).
 */
static void lineage_drawn(void)
{
	struct kof_diag_lineage_rec lin[5];
	struct kof_lineageview_req rq;
	struct kgenome_gv gv;
	struct kv_graph_in in;
	struct kv_graph kg;
	struct kv_graph_edge *e;
	uint32_t i, back = 0, x0 = 0, x1 = 0;
	int k;

	memset(lin, 0, sizeof lin);
	for (i = 0; i < 5u; i++) {
		lin[i].at = 0x100u + 0x10u * i;
		lin[i].cap = (uint16_t)(51u + i);
	}
	lin[2].in[0].from = 1; lin[2].in[0].how = KGENOME_DIAG_LINK_PROVEN; lin[2].n_in = 1;
	lin[3].in[0].from = 0; lin[3].in[0].how = KGENOME_DIAG_LINK_PROVEN;
	lin[3].in[1].from = 1; lin[3].in[1].how = KGENOME_DIAG_LINK_PROVEN; lin[3].n_in = 2;
	memset(&rq, 0, sizeof rq);
	rq.lin = lin;
	rq.n_lin = 5;
	rq.off = 0x100;
	rq.len = 0x100;
	CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK && gv.n_node == 5 && gv.n_edge == 3);
	e = calloc(gv.n_edge ? gv.n_edge : 1u, sizeof *e);
	for (i = 0; i < gv.n_edge; i++) {
		e[i].from = gv.edge[i].from;
		e[i].to = gv.edge[i].to;
	}
	for (k = 1; k >= 0; k--) {
		memset(&in, 0, sizeof in);
		in.n_node = gv.n_node;
		in.n_edge = gv.n_edge;
		in.edge = e;
		in.text = chain_box_text;
		in.user = &gv;
		in.sources_first = (uint8_t)k;
		CK(kv_graph_layout(&in, &kg) == KV_GS_OK && kg.n_box == 5u && kg.n_wire == 3u);
		for (i = 0, back = 0; i < kg.n_wire; i++)
			back += kg.wire[i].back;
		for (i = 0; i < kg.n_box; i++) {
			if (kg.box[i].node == 0u)
				x0 = (uint32_t)kg.box[i].x;
			if (kg.box[i].node == 1u)
				x1 = (uint32_t)kg.box[i].x;
		}
		if (k) {
			CKM(back == 0u, "a lineage: %u link(s) routed as going back", back);
			CK(x0 < x1);            /* the sources stand in address order */
		} else {
			CKM(back > 0u, "as a CFG the link into the other source's part goes back: %u", back);
		}
		kv_graph_free(&kg);
	}
	free(e);
	kgenome_gv_free(&gv, NULL);
}

/*
 * THE LINEAGE TAB'S TABLE AND BOXES (kv_lineagebody.c; lgdraw, then lgdraw2 2026-11-26: "bảng chưa support scroll ngang dọc à? dme mày lại tự
 * viết bảng thay vì dùng lại API à"). The table is the viewer's one table (kv_table: kv_tab_render, kv_tab_hit). Every branch present and
 * absent: the drawing carries the engine's id on each box's top border (box_id: an id, and a node with none); under it ONE long border row;
 * then the table's heading (the engine's column names after the tick column), held when the rows scroll; then a row per link, a tick box on a
 * drawn link and " - " on a link with no edge. Rows wider and taller than the pane: the wheel scrolls them down and sideways, the tick column
 * stays (sticky), and a press on a tick box after scrolling ticks THAT row's link and lights its edge. A press on the heading, on another
 * column, on a row with no edge or past the rows does nothing. Why the lgdraw tests missed the missing scroll: (b) every table they drew fit
 * its pane, and the sideways press was refused outright (t_hoff != 0).
 */
static uint32_t lt_find(const struct kv_lineage_body *u, const char *s)
{
	uint32_t r;

	for (r = 0; r < u->n_tl; r++)
		if (strstr(u->tl[r], s))
			return r;
	return 0xffffffffu;
}

static void lineage_table(void)
{
	static const char *const nm[10] = { "socket", "connect_with_a_name_long_enough_to_make_the_table_wider_than_its_pane", "c2", "c3", "c4", "c5",
					    "c6", "c7", "c8", "c9" };
	struct kof_diag_lineage_rec lin[10];
	struct kof_lineageview_req rq;
	struct kv_lineage_body u;
	uint32_t r, i, nr, nc, top, found_id = 0, plain = 0, pane;
	char row[1024];

	memset(lin, 0, sizeof lin);
	for (i = 0; i < 10u; i++) {
		lin[i].at = 0x100u + 0x10u * i;
		lin[i].cap = (uint16_t)(51u + i);
		lin[i].call = nm[i];
	}
	lin[1].in[0].from = 0; lin[1].in[0].role = KGENOME_DIAG_ROLE_FD; lin[1].in[0].how = KGENOME_DIAG_LINK_PROVEN; lin[1].in[0].param = 0;
	lin[1].in[1].from = KGENOME_DIAG_FROM_STACK; lin[1].in[1].role = KGENOME_DIAG_ROLE_BUFFER; lin[1].in[1].how = KGENOME_DIAG_LINK_MAY;
	lin[1].in[1].param = 1;
	lin[1].n_in = 2;
	for (i = 2; i < 10u; i++) {
		lin[i].in[0].from = 0; lin[i].in[0].role = KGENOME_DIAG_ROLE_FD; lin[i].in[0].how = KGENOME_DIAG_LINK_PROVEN; lin[i].in[0].param = 0;
		lin[i].n_in = 1;
	}
	lin[9].call = NULL;                     /* a node with no call: its To cell is "L9 (fd_0)" */
	memset(&rq, 0, sizeof rq);
	rq.lin = lin;
	rq.n_lin = 10;
	rq.off = 0x100;
	rq.len = 0x100;
	kv_lineagebody_make(&u, &rq);
	CK(u.gv.n_note == 10 && u.gv.n_edge == 9 && u.spec.n_col == 3u && u.spec.n_sticky == 1u);
	CK(box_id(&u, 0) && !strcmp(box_id(&u, 0), "L0") && box_id(&u, 10) == NULL);
	u.gv.node[2].id[0] = 0;                 /* an empty id is a plain border */
	CK(box_id(&u, 2) == NULL);
	CK(u.t_nat > 70u);                      /* the long name makes the table wider than the pane below */
	{
		/* the natural width: every column as wide as its widest cell or heading, one blank after each (the dialog's width asks it) */
		size_t wf = strlen("From"), wt = strlen("To");

		for (i = 0; i < u.gv.n_note; i++) {
			wf = strlen(u.gv.note[i].cell[0]) > wf ? strlen(u.gv.note[i].cell[0]) : wf;
			wt = strlen(u.gv.note[i].cell[1]) > wt ? strlen(u.gv.note[i].cell[1]) : wt;
		}
		CK(u.t_nat == 3u + 1u + (uint32_t)wf + 1u + (uint32_t)wt + 1u);
	}

	/* A ROOM THAT HOLDS IT ALL (200 x 200): heading and ten rows, no pan */
	kv_lineagebody_size(&u, 200, 200, &nr, &nc);
	top = u.top;
	CK(nr == 200 && top == u.g.height + u.n_xl && u.n_tl == 11u && u.tg.hmax == 0u && u.tg.has_head);
	for (r = 0; r < top; r++) {
		kv_lineagebody_row(&u, r, 0, 200, row, sizeof row);
		found_id += strstr(row, "L0") != NULL && strstr(row, "L1") == NULL;
		plain += strstr(row, "0x100 socket") != NULL;
	}
	CK(found_id >= 1u && plain == 1u);
	kv_lineagebody_row(&u, top, 0, 80, row, sizeof row);
	CK(row[0] == ' ' && strlen(row) == 80u && strspn(row + 1, "-") == 79u);         /* the rule: one border, nothing written in it */
	kv_lineagebody_row(&u, top + 1u, 0, 200, row, sizeof row);
	CK(row[0] == ' ' && strstr(row, "From") && strstr(row, "To") && !strstr(row, "Certainty") && !strstr(row, "Kind") && !strstr(row, "Parameter"));
	kv_lineagebody_row(&u, top + 2u, 0, 200, row, sizeof row);
	CK(!strncmp(row, " [ ] L0 socket", 14) && strstr(row, " L1 connect_with_") && strstr(row, "~(fd_0)") && !strstr(row, "proven"));
	kv_lineagebody_row(&u, top + 3u, 0, 200, row, sizeof row);
	CK(!strncmp(row, "  -  the stack", 14) && strstr(row, "(buffer_1)") && !strstr(row, "may"));
	CK(lt_find(&u, "L9 (fd_0)") != 0xffffffffu);
	kv_lineagebody_row(&u, top + 13u, 0, 200, row, sizeof row);
	CK(!strcmp(row, " "));                  /* past the rows */
	/* presses: the rule, the heading, a To cell, a row with no edge, past the rows: nothing; a tick box: ticks it, again: out */
	CK(kv_lineagebody_press(&u, top, 1 + u.tg.cx[0]) == 0);
	CK(kv_lineagebody_press(&u, top + 1u, 1 + u.tg.cx[0]) == 0);
	CK(kv_lineagebody_press(&u, top + 2u, 1 + u.tg.cx[2] + 1) == 0);
	CK(kv_lineagebody_press(&u, top + 3u, 1 + u.tg.cx[0]) == 0);
	CK(kv_lineagebody_press(&u, top + 20u, 1 + u.tg.cx[0]) == 0);
	CK(kv_lineagebody_press(&u, top + 2u, 0) == 0);      /* the margin */
	CK(kv_lineagebody_press(&u, top + 2u, 1 + u.tg.cx[0]) == 1 && u.tick[0] == 1 && u.lit[u.gv.note[0].link - 1u] == 1);
	kv_lineagebody_size(&u, 200, 200, &nr, &nc);
	kv_lineagebody_row(&u, top + 2u, 0, 200, row, sizeof row);
	CK(!strncmp(row, " [x] ", 5));
	CK(kv_lineagebody_press(&u, top + 2u, 1 + u.tg.cx[0]) == 1 && u.tick[0] == 0 && u.lit[u.gv.note[0].link - 1u] == 0);

	/* A ROOM SMALLER BOTH WAYS (10 rows x 40 columns): the table pans and scrolls under a heading that stays, the tick column stays */
	CK(u.g.height >= 6u);
	kv_lineagebody_size(&u, 10, 40, &nr, &nc);
	pane = 10u - 1u - u.top;               /* the table's lines: the heading and pane - 1 rows */
	CK(pane >= 3u && pane < 11u && u.n_tl == pane && u.tg.hmax > 0u && u.t_off == 0u);
	kv_lineagebody_wheel(&u, u.top + 2u, 0, 0);       /* down */
	kv_lineagebody_wheel(&u, u.top + 2u, 0, 1);       /* sideways */
	kv_lineagebody_size(&u, 10, 40, &nr, &nc);
	CK(u.t_off == 3u && u.t_hoff == 8u && u.tg.row0 == 3u);
	kv_lineagebody_row(&u, u.top + 1u, 0, 40, row, sizeof row);
	CK(strstr(row, "rom") != NULL || strstr(row, "To") != NULL);         /* the heading, held (slid with its columns) */
	kv_lineagebody_row(&u, u.top + 2u, 0, 40, row, sizeof row);
	CK(!strncmp(row, " [ ] ", 5) && !strstr(row, "L0 socket") && strlen(row) == 40u);   /* the margin and the pane's 39 columns, no more */            /* the tick column stays; "L0 socket" slid 8 columns out */
	/* the first row shown is link 3 (L3 c3's input); its box ticks link 3, not link 0 */
	CK(kv_lineagebody_press(&u, u.top + 2u, 1 + u.tg.cx[0]) == 1 && u.tick[3] == 1 && u.tick[0] == 0 &&
	   u.lit[u.gv.note[3].link - 1u] == 1);
	/* sideways to the end: clamped by the renderer at hmax, the tick column still there */
	for (i = 0; i < 40u; i++)
		kv_lineagebody_wheel(&u, u.top + 2u, 0, 1);
	kv_lineagebody_size(&u, 10, 40, &nr, &nc);
	CK(u.t_hoff == u.tg.hmax);
	kv_lineagebody_row(&u, u.top + 2u, 0, 40, row, sizeof row);
	CK(!strncmp(row, " [x] ", 5));
	/* down to the end: the last row shown is link 9, its To cell L9 (fd_0) */
	for (i = 0; i < 10u; i++)
		kv_lineagebody_wheel(&u, u.top + 2u, 0, 0);
	for (i = 0; i < 40u; i++)
		kv_lineagebody_wheel(&u, u.top + 2u, 1, 1);
	kv_lineagebody_size(&u, 10, 40, &nr, &nc);
	CK(u.t_off == 10u - (pane - 1u) && u.t_hoff == 0u);
	kv_lineagebody_row(&u, u.top + pane, 0, 40, row, sizeof row);
	CK(strstr(row, "L9 (fd_0)") != NULL);
	CK(kv_lineagebody_press(&u, u.top + pane, 1 + u.tg.cx[0]) == 1 && u.tick[9] == 1);
	kv_lineagebody_wheel(&u, u.top, 0, 0);             /* the rule: nothing scrolls */
	kv_lineagebody_wheel(&u, 0, 1, 0);                 /* the drawing up from its top: stays at 0 */
	CK(u.g_off == 0u);
	/* a pane too narrow for any column (cols 1) and no room: no lines, no press */
	kv_lineagebody_size(&u, 10, 1, &nr, &nc);
	CK(u.n_tl == 0u && kv_lineagebody_press(&u, u.top + 2u, 1) == 0);
	kv_lineagebody_size(&u, 0, 40, &nr, &nc);
	CK(u.n_tl == 0u);
	kv_lineagebody_free(&u);
}

int main(void)
{
	struct gspec g;
	struct prog p;
	struct blob x;
	struct scene s;
	struct kof_cfgview_req rq;
	struct kof_cfgview v;
	struct kv_graph_in in;
	struct kv_graph kg;
	struct kv_graph_edge *e;
	struct kv_graph_style st = kv_graph_style_default();
	uint32_t i, r;
	static const struct { uint32_t f, t; uint8_t cond, loop; } want[] = {
		{ 0, 2, 0, 0 }, { 1, 2, 2, 1 }, { 1, 4, 1, 0 }, { 2, 3, 2, 0 }, { 2, 1, 1, 0 }, { 3, 4, 2, 0 }, { 3, 2, 1, 1 } };

	memset(&g, 0, sizeof g);
	g.nb = 5;
	g.kind[0] = G_JUMP; g.t[0] = 2;
	g.kind[1] = G_COND; g.t[1] = 4;
	g.kind[2] = G_COND; g.t[2] = 1;
	g.kind[3] = G_COND; g.t[3] = 2; g.calls[3] = 1;
	g.kind[4] = G_EXIT;
	gspec_prog(&g, &p, NULL);
	CK(blob_make(&ISAS[0], &p, BASE_OFF, &x));
	memset(&s, 0, sizeof s);
	s.n = (uint64_t)BASE_OFF + x.len + 0x30u;
	s.obj = calloc((size_t)s.n, 1);
	memcpy(s.obj + BASE_OFF, x.b, x.len);
	s.ei.elf_data = 1;
	s.ctx.format = KOF_FMT_ELF;
	s.ctx.arch = (uint8_t)ISAS[0].arch;
	s.ctx.obj_size = s.n;
	s.ctx.file_header = &s.ei;
	s.fs.v = calloc(2, sizeof *s.fs.v);
	s.fs.v[0].off = BASE_OFF;
	s.fs.v[0].len = x.len;
	s.fs.n = 1;
	memset(&rq, 0, sizeof rq);
	rq.ctx = &s.ctx;
	rq.data = kof_buf_make(s.obj, s.n);
	rq.func_off = BASE_OFF;
	rq.func_len = x.len;
	rq.funcs = &s.fs;
	CK(kof_cfgview_build(&rq, &v) == 1 && v.gv.n_node == 5 && v.gv.n_edge == 7);
	for (i = 0; i < 7 && i < v.gv.n_edge; i++)
		CKM(v.gv.edge[i].from == want[i].f && v.gv.edge[i].to == want[i].t && v.gv.edge[i].cond == want[i].cond && v.gv.edge[i].loop == want[i].loop,
		    "edge %u is B%u -> B%u cond %u loop %u, want B%u -> B%u cond %u loop %u", i, v.gv.edge[i].from, v.gv.edge[i].to, v.gv.edge[i].cond, v.gv.edge[i].loop,
		    want[i].f, want[i].t, want[i].cond, want[i].loop);
	CK((v.gv.node[2].flags & KGENOME_GV_NF_LOOP_HEAD) && strstr(v.gv.node[2].line[0], "B2 @ ") != NULL);
	e = calloc(v.gv.n_edge, sizeof *e);
	for (i = 0; i < v.gv.n_edge; i++) {
		e[i].from = v.gv.edge[i].from;
		e[i].to = v.gv.edge[i].to;
		e[i].cond = v.gv.edge[i].cond;
		e[i].loop = v.gv.edge[i].loop;
	}
	memset(&in, 0, sizeof in);
	in.n_node = v.gv.n_node;
	in.n_edge = v.gv.n_edge;
	in.edge = e;
	in.text = chain_box_text;
	in.user = &v.gv;
	CK(kv_graph_layout(&in, &kg) == KV_GS_OK && kg.n_box == 5 && kg.n_wire == 7);
	st.ascii = 1;
	{
		char row[2048], *pic = calloc(1, 16384);

		for (r = 0; r < kg.height; r++) {
			size_t n = kv_graph_window(&kg, r, 0, kg.width, &st, row, sizeof row);

			while (n && row[n - 1u] == ' ')
				n--;
			row[n] = 0;
			strcat(pic, row);
			strcat(pic, "\n");
		}
		CKM(!strcmp(pic, GOLD_KILL), "the picture of the function made from bytes changed:\n%s", pic);
		free(pic);
	}
	kv_graph_free(&kg);
	free(e);
	kof_cfgview_free(&v);
	free(s.obj);
	free(s.fs.v);
	blob_free(&x);
	prog_free(&p);
	lineage_drawn();
	lineage_table();
	if (fails) {
		printf("kx_graph_chain: %d failure(s)\n", fails);
		return 1;
	}
	printf("kx_graph_chain: ok\n");
	return 0;
}
