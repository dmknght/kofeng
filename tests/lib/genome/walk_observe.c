/*
 * walk_observe - after the walk, no reader of the symbol routes or of the codemap reads the code again (E2, 2026-12-07; owner: "tại sao lại có thể loại
 * walk code đoc rồi code map đọc lần nữa rồi call name, xref feed dọc lần nữa?" / "thế mày làm gì với cơ chế tạo API, báo với engine và dùng lại kết quả?").
 *
 * THE DEFECT (M, one/e2/s0_hist.txt, corp300 with the sigs database): the walk decodes each instruction once (31.8 M), and then the codemap read
 * 20.3 M of them again, the PE import route 13.5 M, the ELF import route 2 x 4.2 M (stubs, then sites), each through kgenome_diag_code_run.
 *
 * WHAT IS HELD TO. kgenome_diag_code_run is wrapped at link time (UNIT_LIBS_walk_observe) and counts every instruction it hands an observer. Over
 *   - a scan that runs the symbol route (KGENOME_DIAG_RUN_SYMBOL) of a dynamic x86-64 ELF (callnames_img.h's, its imports renamed read / send /
 *     socket so the vocabulary names them) and of the x64 and x86 PE of hk.h with calls through its IAT, the scan making its own walk;
 *   - kgenome_codemap_build handed the object's walk, made first (as the lineage hands it the scan's);
 * the count is 0: what the routes and the map need comes from the walk's one decode (its tables, kgenome_diag_walk_xfers / _cmrefs). And the answers
 * are the ones the routes and the map gave before: the ELF nodes (read at the call of its PLT stub 0x500 and at the tail jump through its slot 0x510,
 * send at the call through its slot 0x505, socket at the call of the IBT stub's endbr 0x50b), the PE nodes, the codemap's references with their
 * targets, and a syscall's number read over its straight run (the run is the walk's blocks since E2: one ELF whose entry makes two syscalls in a row).
 *
 * WHY THE OLD TESTS MISSED IT: (c) the route and codemap tests checked the answers, never the reads they cost; cfgsign_wk and codemap_decode_once
 * count decodes (kgenome_cell_decode), and a read of the walk's trace is no decode - the trace turned a second decode into a second read that
 * every decode gate passed (coordinator, 2026-12-07).
 *
 * Fixtures are bytes built here (no sample).
 */
#define _GNU_SOURCE     /* memmem */
#include <kgenome.h>
#include <phenotype/diag_scan.h>
#include <phenotype/codemap.h>
#include <phenotype/diag_private.h>      /* kgenome_diag_walk_ensure */

#include <stdio.h>
#include <string.h>

#include "hk.h"
#include "callnames_img.h"
#include "../../info_itab.h"


/* ---- the count: every instruction kgenome_diag_code_run hands an observer ---- */

static unsigned long long n_read;

struct fwd { kgenome_cell_insn_fn fn; void *user; };

static void count_fn(void *user, const struct kgenome_cell_insn *in)
{
	const struct fwd *f = user;

	if (in)
		n_read++;
	f->fn(f->user, in);
}

void __real_kgenome_diag_code_run(const struct kgenome_diag_code_req *rq);
void __wrap_kgenome_diag_code_run(const struct kgenome_diag_code_req *rq);
void __wrap_kgenome_diag_code_run(const struct kgenome_diag_code_req *rq)
{
	struct kgenome_diag_code_req q = *rq;
	struct fwd f = { rq->fn, rq->user };

	q.fn = count_fn;
	q.user = &f;
	__real_kgenome_diag_code_run(&q);
}

/* ---- the images ---- */

static uint8_t E[CI_ELF_SIZE];

/* callnames_img.h's ELF with the imports read, send, socket (st_name 1, 6, 11 as before; .dynstr two bytes longer) */
static void elf_named(uint8_t *b)
{
	static const char str[] = "\0read\0send\0socket";

	ci_elf(b);
	memcpy(b + CI_DYNSTR, str, sizeof str);
	ci_w(b + CI_SHDR + 64u * 2u + 32u, sizeof str, 8);
}

/* the same, entered at 0x520: mov eax, 0x29; syscall; syscall; mov eax, 0x2a; syscall; call 0x500; ret. The second syscall's straight run begins after
 * the first (a syscall returns in the number register): no number, though the model would carry 0x29 if the run began at 0x520. */
static void elf_sys(uint8_t *b)
{
	static const uint8_t code[] = { 0xb8, 0x29, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x05, 0xb8, 0x2a, 0, 0, 0, 0x0f, 0x05, 0xe8, 0xcb, 0xff, 0xff, 0xff, 0xc3 };

	elf_named(b);
	memcpy(b + 0x520, code, sizeof code);
	ci_w(b + 24, 0x520, 8);
}

static int parse_elf(const uint8_t *b, uint32_t n, struct kgenome_elf_info *ei, struct kgenome_obj *o)
{
	memset(ei, 0, sizeof *ei);
	if (!kgenome_elf_image_parse(kof_buf_make(b, n), itab_elf(ei), o))
		return 0;
	o->file_header = ei;
	return 1;
}

/* A walk made over the object for its first reader (the function table, as the engine's is), with the tables the readers after it read registered
 * first where the walk has them (E2). */
static struct kgenome_diag_walk *walk_of(const struct kgenome_obj *o, const uint8_t *b, uint32_t n)
{
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
	struct kgenome_func_set fs;

#ifdef KGENOME_DIAG_WALK_T_CODEMAP
	(void)kgenome_diag_walk_want(wk, KGENOME_DIAG_WALK_T_CODEMAP | KGENOME_DIAG_WALK_T_XFER);
#endif
	memset(&fs, 0, sizeof fs);
	kgenome_diag_funcs_with_walk(o, b, n, wk, &fs);
	kgenome_funcs_free(&fs);
	return wk;
}

static uint32_t rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static const struct kgenome_diag_hit *hit_at(const struct kgenome_diag_scan *s, uint64_t at)
{
	uint32_t i;

	for (i = 0; i < kgenome_diag_scan_count(s); i++)
		if (kgenome_diag_scan_at(s, i)->at == at)
			return kgenome_diag_scan_at(s, i);
	return NULL;
}

/* ---- the ELF import route ---- */

static void elf_route(void)
{
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_diag_inputs in;
	struct kgenome_diag_scan *s;
	const struct kgenome_diag_hit *h;

	elf_named(E);
	CK(parse_elf(E, CI_ELF_SIZE, &ei, &o));
	memset(&in, 0, sizeof in);
	n_read = 0;
	s = kgenome_diag_scan_with_inputs(&o, E, CI_ELF_SIZE, KGENOME_DIAG_RUN_SYMBOL, &in);
	CK(s != NULL);
	if (!s)
		return;
	printf("  elf route: %llu instructions read again, %u nodes\n", n_read, kgenome_diag_scan_count(s));
	CK(n_read == 0);
	CK(kgenome_diag_scan_count(s) == 4u);
	CK((h = hit_at(s, 0x500)) != NULL && h->cap == KGENOME_NUCLEO_MEM_READ);    /* call 0x310: the lazy PLT entry of read */
	CK((h = hit_at(s, 0x505)) != NULL && h->cap == KGENOME_NUCLEO_NET_WRITE);   /* call [send slot] */
	CK((h = hit_at(s, 0x50b)) != NULL && h->cap == KGENOME_NUCLEO_NET_OPEN);    /* call 0x400: the endbr64 of the IBT stub of socket */
	CK((h = hit_at(s, 0x510)) != NULL && h->cap == KGENOME_NUCLEO_MEM_READ);    /* jmp [read slot]: a tail call */
#ifdef KGENOME_DIAG_WALK_T_XFER
	{
		/* the walk's call table: every call and jmp it reached, once, in address order - 0x310 0x404 (the stubs' jumps), 0x500 0x505 0x50b 0x510 */
		static const uint64_t want_at[6] = { 0x310, 0x404, 0x500, 0x505, 0x50b, 0x510 };
		enum kgenome_status st;
		uint32_t nx, i;
		const struct kgenome_cell_xfer *xf = kgenome_diag_walk_xfers(kgenome_diag_scan_walk(s), &nx, &st);

		CK(xf != NULL && st == KGENOME_OK && nx == 6u);
		for (i = 0; xf && i < nx && i < 6u; i++)
			CK(xf[i].at == want_at[i]);
	}
#endif
	kgenome_diag_scan_free(s);
}

/* ---- the PE import route ---- */

static void pe_route(int plus, int at_stub_call)
{
	static struct hk_pe P;
	struct kgenome_pe_info pi;
	struct kgenome_obj o;
	struct kgenome_pe_imptab t;
	struct kgenome_diag_inputs in;
	struct kgenome_diag_scan *s;

	hk_pe(&P, plus);
	ci_pe_code(&P);
	/* imports the vocabulary names: ExitProcess -> CreateFileA, MessageBoxA -> WinExec (same hint/name places, the names no longer) */
	{
		uint8_t *p = memmem(P.b, P.n, "ExitProcess", 12);
		uint8_t *q = memmem(P.b, P.n, "MessageBoxA", 12);

		CK(p && q);
		if (p)
			memcpy(p, "CreateFileA", 12);
		if (q)
			memcpy(q, "WinExec\0\0\0\0\0", 12);
	}
	if (at_stub_call)       /* entered at +0x12, the `call +6`: a call to the stub `jmp [iat WinExec]` is a call to WinExec */
		ci_w(P.b + P.opt + 16u, rd32(P.b + P.opt + 16u) + 0x12u, 4);
	memset(&pi, 0, sizeof pi);
	CK(kgenome_pe_image_parse(kof_buf_make(P.b, P.n), itab_pe(&pi), &o));
	o.file_header = &pi;
	memset(&t, 0, sizeof t);
	kgenome_pe_imptab_build(kof_buf_make(P.b, P.n), &pi, &t);
	memset(&in, 0, sizeof in);
	in.imports = &t;
	n_read = 0;
	s = kgenome_diag_scan_with_inputs(&o, P.b, P.n, KGENOME_DIAG_RUN_SYMBOL, &in);
	CK(s != NULL);
	if (s) {
		printf("  pe%s route: %llu instructions read again, %u nodes\n", plus ? "64" : "32", n_read, kgenome_diag_scan_count(s));
		CK(n_read == 0);
		/* from the text's start: call [CreateFileA] is a node, jmp [WinExec] after it a stub nothing calls (the `call +6` below is not reached);
		 * from +0x12: the call of the stub is the node, and +0 is not reached */
		CK(kgenome_diag_scan_count(s) == 1u);
		if (!at_stub_call)
			CK(hit_at(s, P.text_off) != NULL && hit_at(s, P.text_off)->cap == KGENOME_NUCLEO_FILE_OPEN);
		else
			CK(hit_at(s, P.text_off + 0x12u) != NULL && hit_at(s, P.text_off + 0x12u)->cap == KGENOME_NUCLEO_EXEC_IMAGE);
		kgenome_diag_scan_free(s);
	}
	kgenome_pe_imptab_free(&t);
}

/* ---- the codemap ---- */

static const struct kgenome_codemap_ref *ref(const struct kgenome_codemap *m, uint64_t at, unsigned kind, uint64_t to)
{
	const struct kgenome_codemap_ref *r = kgenome_codemap_at(m, at);

	return r && r->kind == kind && r->to == to ? r : NULL;
}

static void codemap(void)
{
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk;
	struct kgenome_codemap m;
	const struct kgenome_codemap_ref *r;

	elf_sys(E);
	CK(parse_elf(E, CI_ELF_SIZE, &ei, &o));
	wk = walk_of(&o, E, CI_ELF_SIZE);
	n_read = 0;
	CK(kgenome_codemap_build(&o, E, CI_ELF_SIZE, NULL, wk, NULL, &m) == 1);
	printf("  codemap: %llu instructions read again, %u references, status %d\n", n_read, m.n, (int)m.status);
	CK(n_read == 0);
	CK(m.status == KGENOME_OK);
	CK(ref(&m, 0x500, KGENOME_CM_CALL, 0x310) != NULL);
	CK((r = ref(&m, 0x505, KGENOME_CM_CALL, KGENOME_BROKEN)) != NULL && (r->flags & KGENOME_CMF_INDIRECT));
	CK(ref(&m, 0x50b, KGENOME_CM_CALL, 0x400) != NULL);
	CK((r = ref(&m, 0x510, KGENOME_CM_JMP, KGENOME_BROKEN)) != NULL && (r->flags & KGENOME_CMF_INDIRECT));
	CK((r = ref(&m, 0x525, KGENOME_CM_SYSCALL, KGENOME_BROKEN)) != NULL && (r->flags & KGENOME_CMF_NR) && r->nr == 0x29u);
	CK((r = ref(&m, 0x527, KGENOME_CM_SYSCALL, KGENOME_BROKEN)) != NULL && !(r->flags & KGENOME_CMF_NR));
	CK((r = ref(&m, 0x52e, KGENOME_CM_SYSCALL, KGENOME_BROKEN)) != NULL && (r->flags & KGENOME_CMF_NR) && r->nr == 0x2au);
	CK((r = ref(&m, 0x530, KGENOME_CM_CALL, 0x500)) != NULL && (r->flags & KGENOME_CMF_BACK));
	CK(kgenome_codemap_at(&m, 0x516) == NULL);     /* the ret after `jmp [read slot]`: no path reaches it, no instruction (owner decision D3) */
	kgenome_codemap_free(&m);
	kgenome_diag_walk_free(wk);
}

#ifdef KGENOME_DIAG_WALK_T_CODEMAP
/* A table not registered before the walk was made is a missing product, said - not a second read (E2, rule 10: no fallback path). An observer
 * registered before is handed every instruction the walk decodes, once; one registered after is refused. */
struct obs_n { unsigned n, starts; };

static void obs_count(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct obs_n *a = user;

	a->n += in != NULL;
	a->starts += path_start != 0;
}

static unsigned resets;

static void obs_reset(void *user)
{
	struct obs_n *a = user;

	a->n = a->starts = 0;
	resets++;
}

static void missing(void)
{
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
	struct kgenome_func_set fs;
	struct kgenome_codemap m;
	struct obs_n a = { 0, 0 };

	elf_sys(E);
	CK(parse_elf(E, CI_ELF_SIZE, &ei, &o));
	CK(kgenome_diag_walk_observe(wk, &(const struct kgenome_diag_walk_obs){ obs_count, NULL, &a }) == 1);
	memset(&fs, 0, sizeof fs);
	kgenome_diag_funcs_with_walk(&o, E, CI_ELF_SIZE, wk, &fs);
	kgenome_funcs_free(&fs);
	/* 0x520..0x535 (7), 0x500..0x510 (4), the lazy entry 0x310 (1), the IBT stub 0x400 and its jmp (2): every reached instruction, once */
	printf("  observer: %u instructions, %u paths\n", a.n, a.starts);
	CK(a.n == 14u && a.starts >= 1u);
	CK(kgenome_diag_walk_observe(wk, &(const struct kgenome_diag_walk_obs){ obs_count, NULL, &a }) == 0);
	CK(kgenome_diag_walk_want(wk, KGENOME_DIAG_WALK_T_CODEMAP) == 0);
	n_read = 0;
	CK(kgenome_codemap_build(&o, E, CI_ELF_SIZE, NULL, wk, NULL, &m) == 0 && m.status == KGENOME_BAD_INPUT && m.n == 0);
	CK(n_read == 0);
	kgenome_codemap_free(&m);
	kgenome_diag_walk_free(wk);
	/* FLIPPED E25 (REV-WALK-RETRACE fixed; runs 1 -> 2, resets 0 -> 1 before): a walk made without its trace, then asked with it, is NOT made again - the
	 * registrations and the tables are the one making's, the observer is not told to start over, the late ask is counted */
	wk = kgenome_diag_walk_new();
	a.n = a.starts = 0;
	resets = 0;
	CK(kgenome_diag_walk_want(wk, KGENOME_DIAG_WALK_T_CODEMAP) == 1);
	CK(kgenome_diag_walk_observe(wk, &(const struct kgenome_diag_walk_obs){ obs_count, obs_reset, &a }) == 1);
	CK(kgenome_diag_walk_ensure(wk, &o, E, CI_ELF_SIZE, 0) == 1 && a.n == 14u && resets == 0);
	CK(kgenome_diag_walk_ensure(wk, &o, E, CI_ELF_SIZE, 1) == 1 && kgenome_diag_walk_runs(wk) == 1u && resets == 0 && a.n == 14u);
	n_read = 0;
	CK(kgenome_codemap_build(&o, E, CI_ELF_SIZE, NULL, wk, NULL, &m) == 1 && m.n == 11u && n_read == 0);
	kgenome_codemap_free(&m);
	kgenome_diag_walk_free(wk);
	CK(resets == 0);        /* freed: not told to start over */
}
#endif

int main(void)
{
	printf("walk_observe: the routes and the codemap read the walk's tables, not the code again\n");
	elf_route();
	pe_route(1, 0);
	pe_route(0, 0);
	pe_route(1, 1);
	pe_route(0, 1);
	codemap();
#ifdef KGENOME_DIAG_WALK_T_CODEMAP
	missing();
#endif
	if (hk_fails) {
		printf("walk_observe: %d FAILED\n", hk_fails);
		return 1;
	}
	printf("walk_observe: all passed\n");
	return 0;
}
