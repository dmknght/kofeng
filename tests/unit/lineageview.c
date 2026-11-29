/*
 * lineageview - kof_lineageview_build (analyzers/lineageview.c): one function's slice of an
 * object's whole value-flow graph (kof_result.lineage) as a generic graph (struct kgenome_gv).
 *
 * NEW CODE, NEW COVERAGE (owner, 2026-11-11: new features need test cases). What this pins:
 *
 *   EXTENT FILTER   a record is a node of the graph exactly when its `at` falls inside
 *                   [off, off+len); local indices are DENSE (no gaps) even when an excluded
 *                   record sits between two kept ones in the global array.
 *   EVERY KIND      every link is an edge, whatever its `how`: PROVEN, MAY, UNKNOWN and BROKEN
 *                   each carry their own `sure` (owner, 2026-11-14: the tab drew PROVEN only,
 *                   which was the viewer deciding what a reader may see).
 *   EVERY INPUT     a node's inputs are kof_result.lineage_in's (the request's lin_in), not its
 *                   four-input view in[]: a system call's NUMBER is only there (cleartext's
 *                   connect -> read at 0xf1 was not drawn). Without lin_in, the view, and the
 *                   head says so.
 *   ONE ROW A LINK  every input of a node inside is one row (gv.note): From, and To with the
 *                   consumer's input (2026-11-26: no how, no kind); a row drawn as an edge names it (note.link,
 *                   right after the edges are sorted). A link whose producer is outside the
 *                   extent or the stack has no edge and still a row that says where it came
 *                   from - the cap bounding cost must never delete evidence (CLAUDE.md rule 4);
 *                   there is no aside list beside the rows.
 *   HOSTILE `from`   a `from` the upstream scan never produces (past n_lin, not the stack
 *                   sentinel) is read defensively: no edge, no crash, and a row that says so.
 *   HOSTILE RANGE   a record whose [in_first, in_first + n_all) is not inside lin_in is read
 *                   from its view, never past the array.
 *   NULL/EMPTY      out=NULL is refused without touching memory; a request with n_lin=0 (or
 *                   NULL) answers an empty, OK graph with a head line saying so.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/analyzers/lineageview.h"
#include <phenotype/diag_scan.h>
#include <phenotype/diag_vocab.h>
#include <celllysis/nucleo.h>

static int fails;
#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static struct kof_diag_lineage_rec rec(uint64_t at, uint16_t cap)
{
	struct kof_diag_lineage_rec r;

	memset(&r, 0, sizeof r);
	r.at = at;
	r.cap = cap;
	return r;
}

static void add_in(struct kof_diag_lineage_rec *r, uint16_t from, uint8_t how)
{
	r->in[r->n_in].from = from;
	r->in[r->n_in].role = KGENOME_DIAG_ROLE_BUFFER;
	r->in[r->n_in].how = how;
	r->in[r->n_in].kind = KGENOME_DIAG_KIND_PRODUCED;
	r->n_in++;
}

static void add_in_kind(struct kof_diag_lineage_rec *r, uint16_t from, uint8_t how, uint8_t kind)
{
	add_in(r, from, how);
	r->in[r->n_in - 1u].kind = kind;
}

/* The box's own extra lines of `node` (kgenome_gv_box_line's rows past the fixed two), joined with
 * '|' for an easy substring check - empty when the node has none. */
static void xtext(const struct kgenome_gv *gv, uint32_t node, char *out, size_t cap)
{
	char buf[KGENOME_GV_LINE];
	uint32_t i;
	size_t n = 0;

	out[0] = 0;
	for (i = 2; ; i++) {
		const char *s = kgenome_gv_box_line(gv, node, i, buf, sizeof buf);

		if (!s)
			break;
		if (n && n + 1u < cap)
			out[n++] = '|', out[n] = 0;
		n += (size_t)snprintf(out + n, n < cap ? cap - n : 0, "%s", s);
	}
}

static int32_t find_node(const struct kgenome_gv *gv, uint64_t at)
{
	uint32_t i;

	for (i = 0; i < gv->n_node; i++)
		if (gv->node[i].off == at)
			return (int32_t)i;
	return -1;
}

static int has_edge(const struct kgenome_gv *gv, uint32_t from, uint32_t to)
{
	uint32_t i;

	for (i = 0; i < gv->n_edge; i++)
		if (gv->edge[i].from == from && gv->edge[i].to == to)
			return 1;
	return 0;
}

/*
 * LGDRAW (owner 2026-11-26) and LGDRAW2 (owner 2026-11-26: "prepare cred làm gì có parameter là buffer? mới lại proven với produced đâu có ý nghĩa
 * gì trong bảng?"): the box, the consumer's input of a link, the table of links. Every branch, each present and absent:
 *   BOX      id on the top border (node.id "L<n>"); row 1 the site and the ORIGINAL call (rec.call) - a node with no call shows the site
 *            alone, the viewer invents nothing (call NULL and call ""); row 2 the nucleo.
 *   LABEL    one rule, the edge's and the To cell's the same word: <role>_<i> (param 0..7), <role>_? (PARAM_UNKNOWN), arg_<i> for an input
 *            whose role the engine did not resolve (role NONE), arg_? for role NONE and no index, role-<n>_<i> for a role past the
 *            vocabulary; an input that is NO parameter (PARAM_NONE) says what it is: address (a store's or a read's BUFFER / SOURCE), target,
 *            number, content, arg (role NONE), and the role word for any other (fd).
 *   TABLE    the notes are a table of two columns (gv.n_note_col, note_col "From" "To", note.cell): From is "L<n> <call>" / "L<n>" / "outside
 *            0x<at> <call or nucleo>" / "the stack"; To is the consumer and its input: "L<n> <call>(<input>)" for a named call, "L<n> (<input>)"
 *            otherwise. No note has a text (one carrier); no cell says how sure or what kind (the drawing's and the record's).
 * Why the old tests missed it: (c) the lgdraw rows were checked word by word against the format the coordinator read, not against what a
 * reader takes a column to mean (the input under its own column next to From read as From's parameter).
 */
static void lgdraw(void)
{
	static const char *const call[4] = { "prepare_creds", NULL, "", "commit_creds" };
	struct kof_diag_lineage_rec lin[5];
	struct kof_diag_lineage_in all[20];
	struct kof_lineageview_req rq;
	struct kgenome_gv gv;
	uint32_t k, n3;
	static const struct { uint8_t role, param; const char *word; } lab[] = {
		{ KGENOME_DIAG_ROLE_BUFFER, 0, "buffer_0" },
		{ KGENOME_DIAG_ROLE_FD, 1, "fd_1" },
		{ KGENOME_DIAG_ROLE_SOURCE, 7, "source_7" },
		{ KGENOME_DIAG_ROLE_TARGET, 0, "target_0" },
		{ KGENOME_DIAG_ROLE_BUFFER, KOF_LINEAGE_PARAM_UNKNOWN, "buffer_?" },
		{ KGENOME_DIAG_ROLE_NONE, 2, "arg_2" },
		{ KGENOME_DIAG_ROLE_NONE, KOF_LINEAGE_PARAM_UNKNOWN, "arg_?" },
		{ 200, 3, "role-200_3" },
		{ KGENOME_DIAG_ROLE_NUMBER, KOF_LINEAGE_PARAM_NONE, "number" },
		{ KGENOME_DIAG_ROLE_CONTENT, KOF_LINEAGE_PARAM_NONE, "content" },
		{ KGENOME_DIAG_ROLE_TARGET, KOF_LINEAGE_PARAM_NONE, "target" },
		{ KGENOME_DIAG_ROLE_BUFFER, KOF_LINEAGE_PARAM_NONE, "address" },
		{ KGENOME_DIAG_ROLE_SOURCE, KOF_LINEAGE_PARAM_NONE, "address" },
		{ KGENOME_DIAG_ROLE_FD, KOF_LINEAGE_PARAM_NONE, "fd" },
		{ KGENOME_DIAG_ROLE_NONE, KOF_LINEAGE_PARAM_NONE, "arg" },
	};
	const uint32_t nlab = (uint32_t)(sizeof lab / sizeof lab[0]);

	/* four nodes inside (0x100.. with the calls above), one producer outside (0x5000) */
	for (k = 0; k < 4u; k++) {
		lin[k] = rec(0x100u + 0x10u * k, (uint16_t)(258u + k));
		lin[k].call = call[k];
	}
	lin[4] = rec(0x5000, 258);
	lin[4].call = "outside_fn";
	/* node 1 (no call) takes a store's address from node 0, node 2 (call "") the content of node 1; node 3 (commit_creds) one input from node 0
	 * per label, and one from the outside producer */
	all[0] = (struct kof_diag_lineage_in){ .from = 0, .role = KGENOME_DIAG_ROLE_BUFFER, .how = KGENOME_DIAG_LINK_PROVEN, .param = KOF_LINEAGE_PARAM_NONE };
	all[1] = (struct kof_diag_lineage_in){ .from = 1, .role = KGENOME_DIAG_ROLE_CONTENT, .how = KGENOME_DIAG_LINK_PROVEN, .param = KOF_LINEAGE_PARAM_NONE };
	for (k = 0; k < nlab; k++)
		all[2u + k] = (struct kof_diag_lineage_in){ .from = 0, .role = lab[k].role, .how = KGENOME_DIAG_LINK_PROVEN,
							   .kind = KGENOME_DIAG_KIND_PRODUCED, .param = lab[k].param };
	all[2u + nlab] = (struct kof_diag_lineage_in){ .from = 4, .role = KGENOME_DIAG_ROLE_FD, .how = KGENOME_DIAG_LINK_MAY, .kind = KGENOME_DIAG_KIND_SHARED,
						      .param = 0 };
	n3 = nlab + 1u;
	lin[1].in_first = 0; lin[1].n_all = 1;
	lin[2].in_first = 1; lin[2].n_all = 1;
	lin[3].in_first = 2; lin[3].n_all = n3;
	memset(&rq, 0, sizeof rq);
	rq.lin = lin;
	rq.n_lin = 5;
	rq.off = 0x100;
	rq.len = 0x100;
	rq.lin_in = all;
	rq.n_lin_in = 2u + n3;
	CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
	CK(gv.n_node == 4 && gv.n_note == 2u + n3 && gv.n_edge == 2u + nlab);
	if (gv.n_node == 4) {
		/* BOX */
		CK(!strcmp(gv.node[0].id, "L0") && !strcmp(gv.node[3].id, "L3"));
		CK(!strcmp(gv.node[0].line[0], "0x100 prepare_creds"));
		CK(!strcmp(gv.node[1].line[0], "0x110"));               /* call NULL: the site alone */
		CK(!strcmp(gv.node[2].line[0], "0x120"));               /* call "": the same */
		CK(!strcmp(gv.node[3].line[0], "0x130 commit_creds"));
		CK(!strcmp(gv.node[0].line[1], kgenome_nucleo_cap_name(258)));
		CK(strstr(gv.node[0].line[0], "L0") == NULL && strstr(gv.node[0].line[1], "L0") == NULL);   /* the id is on the border only */
	}
	/* TABLE: two columns, their headings; every note is cells, no text */
	CK(gv.n_note_col == 2u && !strcmp(gv.note_col[0], "From") && !strcmp(gv.note_col[1], "To") && gv.note_title[0] == 0);
	if (gv.n_note == 2u + n3) {
		for (k = 0; k < gv.n_note; k++) {
			CK(gv.note[k].text[0] == 0);
			CK(!strstr(gv.note[k].cell[0], "proven") && !strstr(gv.note[k].cell[1], "proven") && !strstr(gv.note[k].cell[1], "produced") &&
			   !strstr(gv.note[k].cell[1], "shared") && !strstr(gv.note[k].cell[1], " may"));
		}
		/* the To cell of a node with no call: its id and its input; From: the producer alone, never its "parameter" */
		CK(!strcmp(gv.note[0].cell[0], "L0 prepare_creds") && !strcmp(gv.note[0].cell[1], "L1 (address)"));
		CK(!strcmp(gv.note[1].cell[0], "L1") && !strcmp(gv.note[1].cell[1], "L2 (content)"));
		CK(gv.note[0].link >= 1u && !strcmp(gv.edge[gv.note[0].link - 1u].label, "address"));
		for (k = 0; k < nlab; k++) {
			const struct kgenome_gv_note *nt = &gv.note[2u + k];
			char want[96];

			snprintf(want, sizeof want, "L3 commit_creds(%s)", lab[k].word);
			CK(!strcmp(nt->cell[0], "L0 prepare_creds"));
			CK(!strcmp(nt->cell[1], want));
			if (strcmp(nt->cell[1], want))
				printf("    label %u: %s, want %s\n", (unsigned)k, nt->cell[1], want);
			CK(nt->link >= 1u && nt->link <= gv.n_edge && !strcmp(gv.edge[nt->link - 1u].label, lab[k].word));
		}
		CK(!strcmp(gv.note[2u + nlab].cell[0], "outside 0x5000 outside_fn") && !strcmp(gv.note[2u + nlab].cell[1], "L3 commit_creds(fd_0)") &&
		   gv.note[2u + nlab].link == 0u);
	}
	kgenome_gv_free(&gv, NULL);
	/* From of a node inside with no name: its id alone; of a node outside with no name: the nucleo */
	lin[0].call = NULL;
	lin[4].call = NULL;
	CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
	if (gv.n_note == 2u + n3) {
		char want[96];

		snprintf(want, sizeof want, "outside 0x5000 %s", kgenome_nucleo_cap_name(258));
		CK(!strcmp(gv.note[2].cell[0], "L0"));
		CK(!strcmp(gv.note[2u + nlab].cell[0], want));
	}
	kgenome_gv_free(&gv, NULL);
	/* a name longer than the To cell is cut, never the input: "L3 <name...>~(fd_0)" */
	lin[3].call = "a_name_of_one_hundred_characters_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
	if (gv.n_note == 2u + n3) {
		const char *t = gv.note[2u + nlab].cell[1];
		const size_t n = strlen(t);

		CK(n == KGENOME_GV_CELL - 1u && !strncmp(t, "L3 a_name_of_one_hundred", 24) && n > 7u && !strcmp(t + n - 7u, "~(fd_0)"));
		CK(!strcmp(gv.edge[gv.note[2].link - 1u].label, "buffer_0"));
	}
	kgenome_gv_free(&gv, NULL);
	lin[3].call = "commit_creds";
	lin[4].call = "";                       /* an empty name is no name: the nucleo again */
	CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
	CK(gv.n_note == 2u + n3 && !strncmp(gv.note[2u + nlab].cell[0], "outside 0x5000 ", 15) &&
	   !strcmp(gv.note[2u + nlab].cell[0] + 15, kgenome_nucleo_cap_name(258)));
	kgenome_gv_free(&gv, NULL);
}

int main(void)
{
	/* NULL out: refused, nothing touched. */
	CK(kof_lineageview_build(NULL, NULL) == KGENOME_BAD_INPUT);
	{
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;

		memset(&rq, 0, sizeof rq);
		CK(kof_lineageview_build(NULL, &gv) == KGENOME_BAD_INPUT);
		/* n_lin set but lin NULL: bad input, out zeroed rather than left stack garbage */
		rq.n_lin = 3;
		rq.lin = NULL;
		memset(&gv, 0xAA, sizeof gv);
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_BAD_INPUT);
		CK(gv.n_node == 0 && gv.n_edge == 0);
	}

	/* Empty request: an empty, OK graph with a head line. */
	{
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;

		memset(&rq, 0, sizeof rq);
		rq.off = 0;
		rq.len = 0x1000;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_node == 0 && gv.n_edge == 0 && gv.n_aside == 0);
		CK(gv.n_head >= 1);
		kgenome_gv_free(&gv, NULL);
	}

	/* EXTENT FILTER + EVERY KIND: 4 records - [0] producer kept, [1] a decoy OUTSIDE the
	 * extent sitting between the two kept records in the array (so local indices must
	 * compact), [2] consumer kept with a MUST link from [0], [3] consumer kept with a MAY
	 * link from [0] (an edge too, drawn MAY). */
	{
		struct kof_diag_lineage_rec lin[4];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		int32_t n0, n2, n3;

		lin[0] = rec(0x100, 10);                                  /* kept: inside [0x100, 0x200) */
		lin[1] = rec(0x5000, 11);                                 /* decoy: outside the extent */
		lin[2] = rec(0x110, 12);
		add_in(&lin[2], 0, KGENOME_DIAG_LINK_PROVEN);              /* MUST, from a kept node */
		lin[3] = rec(0x120, 13);
		add_in(&lin[3], 0, KGENOME_DIAG_LINK_MAY);                 /* MAY: an edge of its own kind */

		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 4;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_node == 3);         /* the decoy at 0x5000 is not a node at all */
		n0 = find_node(&gv, 0x100);
		n2 = find_node(&gv, 0x110);
		n3 = find_node(&gv, 0x120);
		CK(n0 >= 0 && n2 >= 0 && n3 >= 0);
		CK(find_node(&gv, 0x5000) < 0);
		CK(gv.n_edge == 2 && gv.n_note == 2);
		if (n0 >= 0 && n2 >= 0)
			CK(has_edge(&gv, (uint32_t)n0, (uint32_t)n2));
		if (n0 >= 0 && n3 >= 0)
			CK(has_edge(&gv, (uint32_t)n0, (uint32_t)n3));     /* the MAY link is drawn (base: it drew nothing) */
		CK(gv.n_edge == 2 && gv.edge[0].sure == KGENOME_GV_SURE && gv.edge[1].sure == KGENOME_GV_SURE_MAY);
		CK(gv.n_aside == 0);
		kgenome_gv_free(&gv, NULL);
	}

	/* NOT LOST: a MUST link whose producer is outside the extent is a row, not dropped, and
	 * the row names it; a second MUST link from the stack sentinel is its own row. Neither has
	 * an edge to light. */
	{
		struct kof_diag_lineage_rec lin[2];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;

		lin[0] = rec(0x5000, 20);                                 /* the producer, outside the extent */
		lin[1] = rec(0x110, 21);
		add_in(&lin[1], 0, KGENOME_DIAG_LINK_PROVEN);              /* MUST, but [0] is outside */
		add_in(&lin[1], KGENOME_DIAG_FROM_STACK, KGENOME_DIAG_LINK_PROVEN);

		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 2;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_node == 1);                 /* only the consumer is inside the extent */
		CK(gv.n_edge == 0);                 /* neither input had a kept producer */
		CK(gv.n_note == 2 && gv.n_aside == 0);
		CK(gv.n_note == 2 && strstr(gv.note[0].cell[0], "outside 0x5000 ") && gv.note[0].link == 0);   /* lgdraw: no name, so the nucleo */
		CK(gv.n_note == 2 && strstr(gv.note[1].cell[0], "the stack") && gv.note[1].link == 0);
		kgenome_gv_free(&gv, NULL);
	}

	/* HOSTILE `from`: a value the upstream scan never produces (past n_lin, and not the
	 * stack sentinel) is neither an edge nor a crash - read defensively, bounds-checked. */
	{
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;

		lin[0] = rec(0x110, 30);
		add_in(&lin[0], 0xdeadu, KGENOME_DIAG_LINK_PROVEN);        /* no record 0xdead exists, not the stack sentinel either */

		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_node == 1 && gv.n_edge == 0 && gv.n_aside == 0);   /* out of range: not drawn */
		CK(gv.n_note == 1 && strstr(gv.note[0].cell[0], "none such") && !gv.note[0].link);    /* and said (base: dropped without a word) */
		kgenome_gv_free(&gv, NULL);
	}

	/* VAL: a node that wrote a constant shows it in its box, only when the bit says the field
	 * is valid - the owner's own "does action-write keep the value" question. attr==0: no
	 * struct-offset to name, just the constant. */
	{
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		char xl[128];

		lin[0] = rec(0x110, 40);
		lin[0].bits |= KGENOME_DIAG_H_VAL;
		lin[0].val = 0;
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_node == 1 && gv.node[0].xtotal == 1);
		xtext(&gv, 0, xl, sizeof xl);
		CK(strstr(xl, "wrote = 0x0") != NULL);
		kgenome_gv_free(&gv, NULL);
	}

	/* VAL + ATTR: the struct offset goes with the constant ("wrote +0x4 = 0x0" - give_root's
	 * own shape: a uid field zeroed). */
	{
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		char xl[128];

		lin[0] = rec(0x110, 40);
		lin[0].bits |= KGENOME_DIAG_H_VAL;
		lin[0].attr = 4;
		lin[0].val = 0;
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		xtext(&gv, 0, xl, sizeof xl);
		CK(strstr(xl, "wrote +0x4 = 0x0") != NULL);
		kgenome_gv_free(&gv, NULL);
	}

	/* VAL FIELDS SET BUT THE BIT IS NOT: a mutant of the real bug this pins - printing val=0
	 * just because the field happens to be zero would be indistinguishable from "wrote 0" on
	 * a node that never wrote anything. No bit, no line. */
	{
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		char xl[128];

		lin[0] = rec(0x110, 40);
		lin[0].attr = 4;          /* set, but bits has neither flag */
		lin[0].val = 0x1234;
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.node[0].xtotal == 0);
		xtext(&gv, 0, xl, sizeof xl);
		CK(xl[0] == 0);
		kgenome_gv_free(&gv, NULL);
	}

	/* SYMREF, resolvable: the object's own bytes are handed in, and the name is read out of
	 * them - a .ko's operand is a hole, the relocation table is the only place its name lives
	 * (diag_sym.c's note_symref), and this is that name reaching the display at last. */
	{
		static const uint8_t SYMBUF[] = "XXXXcommit_creds";    /* symref=4, NUL from the literal */
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		char xl[128];

		lin[0] = rec(0x110, 40);
		lin[0].bits |= KGENOME_DIAG_H_SYMREF;
		lin[0].symref = 4;
		lin[0].symadd = 0;
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		rq.base = SYMBUF;
		rq.size = sizeof SYMBUF;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		xtext(&gv, 0, xl, sizeof xl);
		CK(strstr(xl, "@commit_creds+0") != NULL);
		kgenome_gv_free(&gv, NULL);
	}

	/* SYMREF with a nonzero offset into the symbol (symadd): "+5" and not "+05" or "-5". */
	{
		static const uint8_t SYMBUF[] = "XXXXcommit_creds";
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		char xl[128];

		lin[0] = rec(0x110, 40);
		lin[0].bits |= KGENOME_DIAG_H_SYMREF;
		lin[0].symref = 4;
		lin[0].symadd = 5;
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		rq.base = SYMBUF;
		rq.size = sizeof SYMBUF;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		xtext(&gv, 0, xl, sizeof xl);
		CK(strstr(xl, "@commit_creds+5") != NULL);
		kgenome_gv_free(&gv, NULL);
	}

	/* SYMREF, NOT resolvable three ways: no object bytes handed in; symref at or past size;
	 * and a run with no terminator before the end - none of the three may read past `size`
	 * (asan/valgrind would say so on the gate build) and all three fall back to the bare
	 * offset rather than showing nothing. */
	{
		static const uint8_t SYMBUF[] = "XXXXcommit_creds";
		static const uint8_t NOTERM[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };   /* no zero byte anywhere */
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		char xl[128];

		lin[0] = rec(0x110, 40);
		lin[0].bits |= KGENOME_DIAG_H_SYMREF;
		lin[0].symref = 4;

		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		rq.base = NULL;                 /* no object bytes at all */
		rq.size = sizeof SYMBUF;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		xtext(&gv, 0, xl, sizeof xl);
		CK(strstr(xl, "@0x4+0") != NULL);
		kgenome_gv_free(&gv, NULL);

		rq.base = SYMBUF;
		rq.size = 4;                     /* symref == size: out of range, not a lucky in-bounds read */
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		xtext(&gv, 0, xl, sizeof xl);
		CK(strstr(xl, "@0x4+0") != NULL);
		kgenome_gv_free(&gv, NULL);

		rq.base = NOTERM;
		rq.size = sizeof NOTERM;
		lin[0].symref = 0;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		xtext(&gv, 0, xl, sizeof xl);
		CK(strstr(xl, "@0x0+0") != NULL);  /* unterminated: not a name, the offset stands */
		kgenome_gv_free(&gv, NULL);
	}

	/* VAL AND SYMREF TOGETHER: two xlines, in a fixed order (wrote, then symbol), xtotal==2 -
	 * the one shape that would show a stale line from the wrong field if the two were ever
	 * confused (a node that both wrote a value and named a symbol: diag_sym.c's own object can
	 * do both on one instruction, e.g. `mov [rax+N], &a_symbol`). */
	{
		static const uint8_t SYMBUF[] = "XXXXcommit_creds";
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		char xl[160];

		lin[0] = rec(0x110, 40);
		lin[0].bits |= (uint8_t)(KGENOME_DIAG_H_VAL | KGENOME_DIAG_H_SYMREF);
		lin[0].val = 7;
		lin[0].symref = 4;
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		rq.base = SYMBUF;
		rq.size = sizeof SYMBUF;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.node[0].xtotal == 2);
		xtext(&gv, 0, xl, sizeof xl);
		CK(strstr(xl, "wrote = 0x7|@commit_creds+0") != NULL);   /* fixed order, not swapped */
		kgenome_gv_free(&gv, NULL);
	}

	/* TWO NODES, EACH WITH XLINES: node 1's box must not show node 0's line and vice versa -
	 * xline[] is one flat array shared by every node, and an off-by-one here leaks across
	 * boxes instead of crashing, which is the kind of bug a human reading one box at a time
	 * would not catch. */
	{
		struct kof_diag_lineage_rec lin[2];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		char xl0[128], xl1[128];
		int32_t n0, n1;

		lin[0] = rec(0x110, 40);
		lin[0].bits |= KGENOME_DIAG_H_VAL;
		lin[0].val = 1;
		lin[1] = rec(0x120, 41);
		lin[1].bits |= KGENOME_DIAG_H_VAL;
		lin[1].val = 2;
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 2;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		n0 = find_node(&gv, 0x110);
		n1 = find_node(&gv, 0x120);
		CK(n0 >= 0 && n1 >= 0);
		if (n0 >= 0 && n1 >= 0) {
			xtext(&gv, (uint32_t)n0, xl0, sizeof xl0);
			xtext(&gv, (uint32_t)n1, xl1, sizeof xl1);
			CK(strstr(xl0, "= 0x1") != NULL && strstr(xl0, "= 0x2") == NULL);
			CK(strstr(xl1, "= 0x2") != NULL && strstr(xl1, "= 0x1") == NULL);
		}
		kgenome_gv_free(&gv, NULL);
	}

	/* KIND: SHARED vs PRODUCED on a row with no edge (the stack sentinel, and a producer outside
	 * the extent). Until 2026-11-26 the row said which; the owner took the word out of the table
	 * ("proven với produced đâu có ý nghĩa gì trong bảng?"): the kind stays in the record
	 * (kof_diag_lineage_in.kind) and the row says neither, whatever the kind - pinned both ways. */
	{
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;

		lin[0] = rec(0x110, 50);
		add_in_kind(&lin[0], KGENOME_DIAG_FROM_STACK, KGENOME_DIAG_LINK_PROVEN, KGENOME_DIAG_KIND_PRODUCED);
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_note == 1);
		CK(gv.n_note == 1 && !strstr(gv.note[0].cell[1], "shared") && !strstr(gv.note[0].cell[1], "produced") && !strcmp(gv.note[0].cell[0], "the stack"));
		kgenome_gv_free(&gv, NULL);
	}
	{
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;

		lin[0] = rec(0x110, 50);
		add_in_kind(&lin[0], KGENOME_DIAG_FROM_STACK, KGENOME_DIAG_LINK_PROVEN, KGENOME_DIAG_KIND_SHARED);
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_note == 1);
		CK(gv.n_note == 1 && !strstr(gv.note[0].cell[1], "shared") && !strstr(gv.note[0].cell[1], "produced") && !strcmp(gv.note[0].cell[0], "the stack"));
		kgenome_gv_free(&gv, NULL);
	}
	{
		struct kof_diag_lineage_rec lin[2];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;

		lin[0] = rec(0x5000, 51);                 /* producer, outside the extent */
		lin[1] = rec(0x110, 52);
		add_in_kind(&lin[1], 0, KGENOME_DIAG_LINK_PROVEN, KGENOME_DIAG_KIND_SHARED);
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 2;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_note == 1);
		CK(gv.n_note == 1 && !strstr(gv.note[0].cell[1], "shared") && !strstr(gv.note[0].cell[0], "shared"));
		CK(gv.n_note == 1 && strstr(gv.note[0].cell[0], "outside") != NULL);
		kgenome_gv_free(&gv, NULL);
	}

	/*
	 * EDGES SORTED BY `from` (gview.h's contract, which the drawing reads: kv_graph_walk_make refuses a list that is not, and the Lineage tab then drew
	 * nothing at all). Links are found per CONSUMER, so a consumer whose producer comes later in the array put a larger `from` first: here 2->1 before
	 * 0->2, 0->3 and 1->3. Every link must still be there, once.
	 */
	{
		struct kof_diag_lineage_rec lin[4];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		/* PROGRAM ORDER (LGC-9, lgfix1): record 2 feeds record 1 by a link that is no loop, so it stands first - L0 rec0, L1 rec2, L2 rec1,
		 * L3 rec3; the links 0->2, 0->3, 1->3, 2->1 of the records are L0->L1, L0->L3, L2->L3, L1->L2 (address order drew 2->1 as a loop) */
		static const uint32_t want[4][2] = { { 0, 1 }, { 0, 3 }, { 2, 3 }, { 1, 2 } };
		uint32_t i, k, sorted = 1, found = 0;

		lin[0] = rec(0x100, 51);
		lin[1] = rec(0x110, 52);
		add_in(&lin[1], 2, KGENOME_DIAG_LINK_PROVEN);
		lin[2] = rec(0x120, 53);
		add_in(&lin[2], 0, KGENOME_DIAG_LINK_PROVEN);
		lin[3] = rec(0x130, 54);
		add_in(&lin[3], 0, KGENOME_DIAG_LINK_PROVEN);
		add_in(&lin[3], 1, KGENOME_DIAG_LINK_PROVEN);
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 4;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_node == 4 && gv.n_edge == 4);
		for (i = 1; i < gv.n_edge; i++)
			sorted &= gv.edge[i - 1u].from <= gv.edge[i].from;
		CK(sorted);
		for (k = 0; k < 4u; k++)
			for (i = 0; i < gv.n_edge; i++)
				found += gv.edge[i].from == want[k][0] && gv.edge[i].to == want[k][1];
		CK(found == 4u);
		for (i = 0; i < gv.n_edge; i++)
			CK(gv.edge[i].loop == KGENOME_GV_LOOP_NONE);    /* no link comes round a loop: every one is drawn forward */
		kgenome_gv_free(&gv, NULL);
	}

	/*
	 * EVERY INPUT (cleartext's shape, 2026-11-14): L0 mmap, L1 socket, L2 connect (fd <- L1), L3 read whose view in[] holds buffer <- L0 and fd <- L1
	 * and whose NUMBER <- L2 is only in lin_in. With lin_in: three edges into L3, the number among them, and four rows; without: the view's two, and the
	 * head says the links were read from the view. The rows are in node order, each names the edge it is drawn as, and that edge goes into its node.
	 */
	{
		struct kof_diag_lineage_rec lin[4];
		struct kof_diag_lineage_in all[4];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		uint32_t i, ok = 1, view_said = 0;

		lin[0] = rec(0x8d, 258);
		lin[1] = rec(0xa3, 769);
		lin[2] = rec(0xc0, 771);
		add_in(&lin[2], 1, KGENOME_DIAG_LINK_PROVEN);
		lin[2].in[0].role = KGENOME_DIAG_ROLE_FD;
		lin[3] = rec(0xf1, 4097);
		add_in(&lin[3], 0, KGENOME_DIAG_LINK_PROVEN);
		add_in(&lin[3], 1, KGENOME_DIAG_LINK_PROVEN);
		lin[3].in[1].role = KGENOME_DIAG_ROLE_FD;
		all[0] = lin[2].in[0];
		all[1] = lin[3].in[0];
		all[2] = lin[3].in[1];
		all[3] = (struct kof_diag_lineage_in){ .from = 2, .role = KGENOME_DIAG_ROLE_NUMBER, .how = KGENOME_DIAG_LINK_PROVEN, .kind = KGENOME_DIAG_KIND_PRODUCED,
						      .param = KOF_LINEAGE_PARAM_NONE };   /* the engine: a number is no parameter */
		lin[2].in_first = 0;
		lin[2].n_all = 1;
		lin[3].in_first = 1;
		lin[3].n_all = 3;
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 4;
		rq.off = 0x78;
		rq.len = 130;
		rq.lin_in = all;
		rq.n_lin_in = 4;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_node == 4 && gv.n_edge == 4 && gv.n_note == 4);
		CK(has_edge(&gv, 2, 3));                                     /* connect -> read: the NUMBER (base: not drawn) */
		/* lgdraw (2026-11-26): the row is columns (From To Parameter Certainty Kind); a node with no name is its id; the number is no parameter */
		CK(gv.n_note == 4 && !strcmp(gv.note[3].cell[0], "L2") && !strcmp(gv.note[3].cell[1], "L3 (number)"));
		for (i = 0; i < gv.n_note; i++)
			ok &= gv.note[i].link >= 1u && gv.note[i].link <= gv.n_edge && gv.edge[gv.note[i].link - 1u].to == gv.note[i].node;
		CK(ok);
		for (i = 0; i < gv.n_head; i++)
			view_said |= strstr(gv.head[i], "four-input view") != NULL;
		CK(!view_said);
		kgenome_gv_free(&gv, NULL);
		rq.lin_in = NULL;
		rq.n_lin_in = 0;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_edge == 3 && !has_edge(&gv, 2, 3) && gv.n_note == 3);
		for (i = 0; i < gv.n_head; i++)
			view_said |= strstr(gv.head[i], "four-input view") != NULL;
		CK(view_said);
		kgenome_gv_free(&gv, NULL);
		/* HOSTILE RANGE: in_first + n_all past lin_in: the view is read, nothing past the array (a bounds error under ASan otherwise) */
		lin[3].in_first = 3;
		lin[3].n_all = 0xffffffffu;
		rq.lin_in = all;
		rq.n_lin_in = 4;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_edge == 3 && gv.n_note == 3);
		kgenome_gv_free(&gv, NULL);
	}

	/* THE FOUR KINDS, each its own `sure` on the edge (the drawing's line style), and the head counts them; the row does not say it (owner
	 * 2026-11-26: the table had "proven"/"may" in a column of its own). */
	{
		static const uint8_t how[4] = { KGENOME_DIAG_LINK_PROVEN, KGENOME_DIAG_LINK_MAY, KGENOME_DIAG_LINK_UNKNOWN, KGENOME_DIAG_LINK_BROKEN };
		static const uint8_t sure[4] = { KGENOME_GV_SURE, KGENOME_GV_SURE_MAY, KGENOME_GV_SURE_UNKNOWN, KGENOME_GV_SURE_BROKEN };
		static const char *const word[4] = { "proven", "may", "unknown", "broken" };
		struct kof_diag_lineage_rec lin[5];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		uint32_t k, counted = 0;

		lin[0] = rec(0x100, 10);
		for (k = 0; k < 4u; k++) {
			lin[1u + k] = rec(0x110u + 0x10u * k, 11);
			add_in(&lin[1u + k], 0, how[k]);
		}
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 5;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_edge == 4 && gv.n_note == 4);
		for (k = 0; k < 4u && gv.n_edge == 4; k++) {
			CK(gv.edge[k].from == 0 && gv.edge[k].to == 1u + k && gv.edge[k].sure == sure[k]);
			CK(!strstr(gv.note[k].cell[0], word[k]) && !strstr(gv.note[k].cell[1], word[k]) && gv.note[k].text[0] == 0);
		}
		for (k = 0; k < gv.n_head; k++)
			counted |= strstr(gv.head[k], "links=4  proven=1 may=1 unknown=1 broken=1") != NULL;
		CK(counted);
		kgenome_gv_free(&gv, NULL);
	}

	/* THE HEAD'S from-outside (lin_truth audit, 2026-11-17): a node with ONE input, from the stack, and no producer outside the function.
	 * The head (the Overview's only row) says from-outside=1: the stack and a record that does not exist are counted as "outside". Why the
	 * old tests missed it: (c) the rows with the stack sentinel checked the row's words, never the head's count. */
	{
		struct kof_diag_lineage_rec lin[1];
		struct kof_lineageview_req rq;
		struct kgenome_gv gv;
		uint32_t k;
		int said = 0;

		lin[0] = rec(0x110, 52);
		add_in(&lin[0], KGENOME_DIAG_FROM_STACK, KGENOME_DIAG_LINK_PROVEN);
		memset(&rq, 0, sizeof rq);
		rq.lin = lin;
		rq.n_lin = 1;
		rq.off = 0x100;
		rq.len = 0x100;
		CK(kof_lineageview_build(&rq, &gv) == KGENOME_OK);
		CK(gv.n_note == 1 && strstr(gv.note[0].cell[0], "the stack") != NULL);
		for (k = 0; k < gv.n_head; k++)
			said |= strstr(gv.head[k], "from-outside=1") != NULL;
		/* KNOWN DEFECT LV-D2 (2026-11-17, M): this row pins it, green until fixed (flip to from-outside=0 and the stack said apart). */
		CK(said);
		kgenome_gv_free(&gv, NULL);
	}

	lgdraw();
	printf("lineageview: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
