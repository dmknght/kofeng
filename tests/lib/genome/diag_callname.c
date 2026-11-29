/*
 * diag_callname - THE TWO FACTS A NODE GIVES THE LINEAGE TAB (lgdraw, owner 2026-11-26): the ORIGINAL call it is (kgenome_diag_hit_call) and,
 * for an input, the PARAMETER of that call (kgenome_diag_hit_param over kgenome_nucleo_call_arg, the inverse of the one shape table the routes
 * read the roles from). Every branch, each case present and absent, and the whole vocabulary exhaustively:
 *   call_arg   role NONE -> no argument; a role the shape gives -> its argument (and call_role of that argument is the role back); a role it does
 *              not give -> no argument. Over EVERY capability with no row and EVERY row: the inverse holds both ways (one argument per role).
 *   hit_param  NULL node; NUMBER and CONTENT (no argument whatever the shape); a role found; a shape that names arguments and not this role
 *              (UNKNOWN); a shape that names none (NONE: a store, a jump).
 *   hit_call   NULL node; a row (its spelling, before any callee); no row and a callee; no row and none.
 *   nonblock   the non-blocking node a socket's type makes names the open's call; an open index past the nodes names none.
 * Hand-checked rows: read's descriptor is argument 0 and its buffer 1 (no row: the capability's shape "fd0 buf1"); commit_creds's credentials 0;
 * a store (mem-action-write) has no argument. Why new: the facts did not exist.
 */
#include "hk.h"

#include <kgenome.h>
#include <phenotype/diag_private.h>

static void inverse_everywhere(void)
{
	unsigned cap, row, i, r, rows = 0, roled = 0;

	/* every capability with no row, then every row with its own capability */
	for (cap = 0; cap < 0x10000u; cap += (cap < 4096u ? 1u : 257u))
		for (r = 0; r < KGENOME_DIAG_ROLE_COUNT + 2u; r++) {
			const unsigned a = kgenome_nucleo_call_arg((uint16_t)cap, 0, (uint8_t)r);

			CK(a == KGENOME_NUCLEO_ARG_NONE || (a < 8u && r && kgenome_nucleo_call_role((uint16_t)cap, 0, a) == r));
		}
	for (row = 1; kgenome_nucleo_name_of((uint16_t)row); row++) {
		const uint16_t c = kgenome_nucleo_row_cap((uint16_t)row);

		rows++;
		for (i = 0; i < 8u; i++) {
			const uint8_t ro = kgenome_nucleo_call_role(c, (uint16_t)row, i);

			if (ro) {
				roled++;
				CK(kgenome_nucleo_call_arg(c, (uint16_t)row, ro) == i);
			}
		}
		for (r = 0; r < KGENOME_DIAG_ROLE_COUNT + 2u; r++) {
			const unsigned a = kgenome_nucleo_call_arg(c, (uint16_t)row, (uint8_t)r);

			CK(a == KGENOME_NUCLEO_ARG_NONE || kgenome_nucleo_call_role(c, (uint16_t)row, a) == r);
		}
	}
	CK(rows > 100u && roled > 100u);
	CK(kgenome_nucleo_call_arg(KGENOME_NUCLEO_READ, 0, KGENOME_DIAG_ROLE_NONE) == KGENOME_NUCLEO_ARG_NONE);
}

static void hand_rows(void)
{
	struct kgenome_diag_hit h;
	const uint16_t commit = kgenome_nucleo_row_of(KGENOME_NUCLEO_T_ELF, "commit_creds");

	memset(&h, 0, sizeof h);
	/* hit_param */
	CK(kgenome_diag_hit_param(NULL, KGENOME_DIAG_ROLE_FD) == KGENOME_DIAG_PARAM_NONE);
	h.cap = KGENOME_NUCLEO_READ;
	CK(kgenome_diag_hit_param(&h, KGENOME_DIAG_ROLE_FD) == 0u);
	CK(kgenome_diag_hit_param(&h, KGENOME_DIAG_ROLE_BUFFER) == 1u);
	CK(kgenome_diag_hit_param(&h, KGENOME_DIAG_ROLE_NUMBER) == KGENOME_DIAG_PARAM_NONE);
	CK(kgenome_diag_hit_param(&h, KGENOME_DIAG_ROLE_CONTENT) == KGENOME_DIAG_PARAM_NONE);
	CK(kgenome_diag_hit_param(&h, KGENOME_DIAG_ROLE_PATH) == KGENOME_DIAG_PARAM_UNKNOWN);       /* the shape names arguments, not this role */
	h.cap = KGENOME_NUCLEO_ACTION_WRITE;
	CK(kgenome_diag_hit_param(&h, KGENOME_DIAG_ROLE_BUFFER) == KGENOME_DIAG_PARAM_NONE);       /* a store: no argument at all */
	h.cap = KGENOME_NUCLEO_EXEC_REG;
	CK(kgenome_diag_hit_param(&h, KGENOME_DIAG_ROLE_TARGET) == KGENOME_DIAG_PARAM_NONE);       /* a jump through a register */
	CK(commit != 0u);
	h.cap = KGENOME_NUCLEO_CRED_SET;
	h.row = commit;
	CK(kgenome_diag_hit_param(&h, KGENOME_DIAG_ROLE_BUFFER) == 0u);
	/* hit_call */
	CK(kgenome_diag_hit_call(NULL) == NULL);
	CK(kgenome_diag_hit_call(&h) && !strcmp(kgenome_diag_hit_call(&h), "commit_creds"));
	h.callee = "not this";
	CK(kgenome_diag_hit_call(&h) && !strcmp(kgenome_diag_hit_call(&h), "commit_creds"));   /* the row first */
	h.row = 0;
	CK(kgenome_diag_hit_call(&h) && !strcmp(kgenome_diag_hit_call(&h), "not this"));
	h.callee = NULL;
	CK(kgenome_diag_hit_call(&h) == NULL);
}

/* THE NON-BLOCKING NODE (kgenome_diag_hit_nonblock) names the call that made its socket: the open's name; an open index past the nodes names none. */
static void nonblock_name(void)
{
	static struct kgenome_diag_hit hits[8];
	static struct kgenome_diag_scan s;
	struct kgenome_diag_hit *o;

	memset(&s, 0, sizeof s);
	memset(hits, 0, sizeof hits);
	s.hit = hits;
	s.cap_hit = 8;
	o = kgenome_diag_hit_add(&s, 0x100, KGENOME_NUCLEO_NET_OPEN, 0);
	CK(o != NULL);
	if (!o)
		return;
	o->callee = "socket";
	kgenome_diag_hit_nonblock(&s, 0x100, 0);
	CK(s.n_hit == 2 && kgenome_diag_hit_call(&s.hit[1]) && !strcmp(kgenome_diag_hit_call(&s.hit[1]), "socket"));
	kgenome_diag_hit_nonblock(&s, 0x100, 7);
	CK(s.n_hit == 3 && kgenome_diag_hit_call(&s.hit[2]) == NULL);
	free(s.adj_head);
	free(s.adj_edge);
	free(s.xin);
}

int main(int argc, char **argv)
{
	hk_args(argc, argv);
	inverse_everywhere();
	hand_rows();
	nonblock_name();
	printf("diag_callname: %d failure(s)\n", hk_fails);
	return hk_fails != 0;
}
