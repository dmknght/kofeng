/*
 * adv_build.c - SECTION G OF THE OWNER'S LIST (2026-12-01, "G. Khác biệt giữa các bản build (ảnh hưởng tới độ bền chữ ký, không phải gãy)"): the same
 * function built two ways, each object written from bytes (adv_kit.h) and read through the lib's walk, function table, frame and CFG signature
 * (kgenome_frame_make, kgenome_cfg_sign). Every row asserts the CORRECT outcome of the owner's "Kế tiếp"; a row today's engine does not meet stays
 * FAILING under its id (ADV-G<n>). x86 rows run in i386 AND x86-64.
 *
 * ROWS
 *   ADV-G1   static vs dynamic: function M calls connect and write through PLT stubs (jmp [GOT], an interpreter) in one build and calls the embedded
 *            library bodies directly in the other (no interpreter): M has the same length and the same CFG signature in both (the call to an outside
 *            function is one symbol whatever it lands on)
 *   ADV-G2a  a cold part reached by a conditional branch, placed after another function, jumping back: it is a range of its parent, not a function
 *   ADV-G2b  a cold part that ends in a noreturn call (fn.cold calling abort): the same
 *   ADV-G2c  a cold part reached by an unconditional jmp across another function and jumping back: the same
 * NOT BUILT: "Compiler hoặc ISA khác" (G3) - the owner's message ended at its title; nothing of the row is known, so no case was written for it.
 * Why the old tests missed these: (b) no row built one function twice (static and dynamic) and compared what the engine signs, and the function-table
 * tests' cold parts are PE .pdata chains (fntab_pe.c), never an ELF cold part found by the walk.
 */
#include "adv_kit.h"
#include <phenotype/frame.h>

#define DATA_VA (ADV_BASE + 0x2000u)

static void done(struct wres *r)
{
	if (g_row && g_row->fail)
		w_dump(r);
	w_free(r);
}

/* ---- G1 ---- */
struct gm { uint64_t off, len; struct kgenome_cfg_sign sig; int ok; };

static void sign_fn(struct wres *r, uint64_t off, struct gm *out)
{
	const struct kgenome_func *f = fn_start(r, off);
	struct kgenome_frame_src fsrc;
	struct kgenome_frame fr;
	struct kgenome_cfg_sign_req rq;

	memset(out, 0, sizeof *out);
	if (!f)
		return;
	out->off = f->off;
	out->len = f->len;
	memset(&fsrc, 0, sizeof fsrc);
	fsrc.obj = &r->o;
	fsrc.base = r->img;
	fsrc.size = r->n;
	fsrc.fs = &r->fs;
	fsrc.wk = r->wk;
	if (kgenome_frame_make(&fsrc, f->off, f->len, 0, &fr) == KGENOME_FRAME_OK) {
		memset(&rq, 0, sizeof rq);
		rq.g = &fr.cfg;
		out->ok = kgenome_cfg_sign(&rq, &out->sig) == KGENOME_OK;
	}
	kgenome_frame_release(&fr, NULL);
}

/* M: push ebp; mov ebp,esp; call connect; test eax,eax; jz L; call write; L: pop ebp; ret */
static void g1_build(int c64, int dyn, struct gm *m)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t got[16];
	enum { M = 1, LZ, CON, WR };

	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	CALL32(&a, M);
	RET(&a);
	as_fill(&a, 10, 0xcc);
	L(&a, M);
	E(&a, 3, 0x55, 0x89, 0xe5);
	CALL32(&a, CON);
	E(&a, 2, 0x85, 0xc0);
	J8(&a, 0x74, LZ);
	CALL32(&a, WR);
	L(&a, LZ);
	E(&a, 2, 0x5d, 0xc3);
	as_fill(&a, 16 - (a.n % 16), 0xcc);
	L(&a, CON);
	if (dyn) {
		E(&a, 3, 0xff, 0x24, 0x25);                     /* jmp [GOT+0] */
		as_u32(&a, (uint32_t)DATA_VA);
		as_fill(&a, 9, 0xcc);
	} else {
		E(&a, 5, 0xb8, 42, 0, 0, 0);                    /* the library's connect: mov eax,42; syscall-ish; ret */
		if (c64)
			E(&a, 2, 0x0f, 0x05);
		else
			E(&a, 2, 0xcd, 0x80);
		RET(&a);
		as_fill(&a, 8, 0xcc);
	}
	L(&a, WR);
	if (dyn) {
		E(&a, 3, 0xff, 0x24, 0x25);                     /* jmp [GOT+8] */
		as_u32(&a, (uint32_t)DATA_VA + 8u);
	} else {
		E(&a, 5, 0xb8, 1, 0, 0, 0);
		if (c64)
			E(&a, 2, 0x0f, 0x05);
		else
			E(&a, 2, 0xcd, 0x80);
		RET(&a);
	}
	CKR(as_done(&a), "%s assemble", mname(c64));
	memset(got, 0, sizeof got);
	x86_spec(&s, c64, &a);
	s.static_exe = !dyn;
	s.data = got;
	s.data_n = sizeof got;
	w_elf(&r, &s);
	sign_fn(&r, TOFF(&a, M), m);
	CKR(m->ok, "%s %s: M is %s / not signed", mname(c64), dyn ? "dynamic" : "static", fn_start(&r, TOFF(&a, M)) ? "a function" : "no function");
	done(&r);
	as_free(&a);
}

static void g1(int c64)
{
	struct gm d, st;

	ROW_BEGIN("ADV-G1", "static vs dynamic: the same function has the same length and the same CFG signature");
	g1_build(c64, 1, &d);
	g1_build(c64, 0, &st);
	CKR(d.len == st.len, "%s M's length differs: dynamic %llu static %llu", mname(c64), (unsigned long long)d.len, (unsigned long long)st.len);
	CKR(d.ok && st.ok && d.sig.canon == st.sig.canon && d.sig.n_key == st.sig.n_key && !memcmp(d.sig.key, st.sig.key, d.sig.n_key * sizeof *d.sig.key),
	    "%s M's signature differs: canon %#llx vs %#llx, keys %u vs %u", mname(c64), (unsigned long long)d.sig.canon, (unsigned long long)st.sig.canon,
	    d.sig.n_key, st.sig.n_key);
	ROW_END();
}

/* ---- G2 ---- */
static void g2(int c64, int kind)
{
	static const char *id[] = { "ADV-G2a", "ADV-G2b", "ADV-G2c" };
	static const char *what[] = { "cold part by jcc, jumping back: a range of its parent", "cold part ending in a noreturn call: a range of its parent",
				      "cold part by jmp across another function: a range of its parent" };
	struct as a;
	struct elf_spec s;
	struct wres r;
	enum { F = 1, G, COLD, BACK, ABRT, HOT };

	ROW_BEGIN(id[kind], what[kind]);
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	CALL32(&a, F);
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, F);
	E(&a, 2, 0x85, 0xc9);                                   /* test ecx,ecx */
	if (kind == 2) {
		JCC32(&a, 0x5, HOT);                            /* jnz HOT */
		JMP32(&a, COLD);                                /* the cold path, unconditional */
		L(&a, HOT);
	} else {
		JCC32(&a, 0x4, COLD);                           /* jz COLD (unlikely) */
	}
	E(&a, 2, 0x31, 0xc0);
	L(&a, BACK);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	as_fill(&a, 7, 0xcc);
	L(&a, COLD);                                            /* no prologue */
	E(&a, 2, 0xff, 0xc0);                                   /* inc eax */
	if (kind == 1)
		CALL32(&a, ABRT);
	else
		JMP32(&a, BACK);
	as_fill(&a, 3, 0xcc);
	L(&a, ABRT);
	if (c64)
		E(&a, 11, 0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05, 0xeb, 0xfe);
	else
		E(&a, 11, 0xb8, 0x01, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80, 0xeb, 0xfe);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, F)) != NULL && fn_start(&r, TOFF(&a, G)) != NULL, "%s F %d G %d", mname(c64), fn_start(&r, TOFF(&a, F)) != NULL,
	    fn_start(&r, TOFF(&a, G)) != NULL);
	CKR(fn_start(&r, TOFF(&a, COLD)) == NULL, "%s the cold part became a function of its own", mname(c64));
	CKR(fn_holds(&r, TOFF(&a, F), TOFF(&a, COLD)), "%s the cold part is not a range of F", mname(c64));
	CKR(!fn_holds(&r, TOFF(&a, F), TOFF(&a, G)), "%s F holds G (the function between F and its cold part)", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of the sink it pins (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT ADV-COLDJMP (2026-12-01, M): row ADV-G2c pins it */
	{ "ADV-G2c", "ADV-COLDJMP" },
};

int main(void)
{
	int c64, k;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	for (c64 = 0; c64 < 2; c64++) {
		g1(c64);
		for (k = 0; k < 3; k++)
			g2(c64, k);
	}
	return adv_summary("adv_build");
}
