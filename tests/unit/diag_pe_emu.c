/*
 * diag_pe_emu - a PE that finds its own APIs: the graph the emulator's run
 * gives it.
 *
 * WHY A TEST AND NOT A CORPUS RUN. The fault this guards is silent: a stager
 * whose resolver could not find a library produced the first node and no
 * more, and a count of nodes looks fine. What has to hold is the SHAPE - the
 * socket that WSASocket returned is the descriptor of the connect and of the
 * read; the pointer VirtualAlloc returned is that read's buffer and the target
 * of the jump that ends the run - because that shape is what a verdict asks.
 *
 * THE PROGRAM IS HAND ASSEMBLED, x86 stdcall, and calls the environment's stubs
 * by address. Nothing in it resolves anything: the point of the test is the
 * environment (the ws2_32 module, the scripted peer, the call record, the last
 * branch) and the route that reads it, and the resolver half is measured on the
 * real stagers in the notes beside kgenome_diag_run_pe_symbol.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/kofcore/kofmod/kofsig.h"
#include "../../libkofeng/kofcore/kofmod/kofcap.h"
#include "../../libkofeng/analyzers/parsers/kofformat.h"
#include "../../libkofeng/detectors/linkage/kofdiag.h"
#include <celllysis/nucleo.h>
#include <phenotype/emu.h>
#include "../../libkofeng/kofcore/kofmod/kofsym.h"
#include "../../libkofeng/analyzers/parsers/binaries/pe/pe_parse.h"
#include "../../libkofeng/analyzers/parsers/binaries/pe/pe_sym.h"
#include "../../libkofeng/analyzers/parsers/binaries/sym_pool.h"
#include "../../libkofeng/kofcore/kofmod/pe.h"
#include "../../libkofeng/analyzers/genome_obj.h"
#include "asking_db.h"
#include "view_rel.h"
#include "../imptab_hold.h"

static int fails;

#define CK(cond) do { \
	if (!(cond)) { \
		printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
		fails++; \
	} \
} while (0)

static void put64(uint8_t *b, unsigned at, uint64_t v)
{
	unsigned i;

	for (i = 0; i < 8u; i++)
		b[at + i] = (uint8_t)(v >> (8u * i));
}
static void put32(uint8_t *b, unsigned at, uint32_t v)
{
	unsigned i;

	for (i = 0; i < 4u; i++)
		b[at + i] = (uint8_t)(v >> (8u * i));
}
static void put16(uint8_t *b, unsigned at, uint16_t v)
{
	b[at] = (uint8_t)v;
	b[at + 1u] = (uint8_t)(v >> 8);
}
static unsigned char view[1u << 21];
/* the view of the last parse stays valid until the next one: the callers read it after the scan (kof_pe(&ctx)), so it is given back here */
static int held;
static uint8_t held_fmt;



#define TEXT_RVA   0x1000u
#define IDATA_OFF  0x100u       /* inside the one section, to keep the file small */

/* The one section holds code at the front and an import directory behind it.
 * kernel32.dll!VirtualAlloc, one thunk, FirstThunk at +0x160 and the name at
 * +0x190. `wide` selects PE32+ (8-byte thunks) or PE32 (4-byte). */
static uint64_t pe_with_import(uint8_t *b, uint64_t cap, int wide,
			       const uint8_t *code, uint64_t n, int with_import)
{
	const unsigned hdr = 0x400, fa = 0x200, o = 0x80 + 24;
	const unsigned sec = o + 0xf0;
	const unsigned id = hdr + IDATA_OFF;
	const unsigned rva_id = TEXT_RVA + IDATA_OFF;
	const unsigned w = wide ? 8u : 4u;

	memset(b, 0, (size_t)cap);
	b[0] = 'M'; b[1] = 'Z';
	put32(b, 0x3c, 0x80);
	memcpy(b + 0x80, "PE\0\0", 4);
	put16(b, 0x84, wide ? 0x8664u : 0x014cu);
	put16(b, 0x86, 1);
	put16(b, 0x94, 0xf0);
	put16(b, 0x96, 0x22);
	put16(b, o, wide ? 0x20bu : 0x10bu);
	b[o + 2] = 14;
	put32(b, o + 4, (uint32_t)n);
	put32(b, o + 16, TEXT_RVA);
	put32(b, o + 20, TEXT_RVA);
	if (wide) {
		put64(b, o + 24, 0x140000000ull);
		put32(b, o + 32, 0x1000);
		put32(b, o + 36, fa);
		put16(b, o + 40, 6);
		put16(b, o + 48, 6);
		put32(b, o + 56, 0x2000);
		put32(b, o + 60, hdr);
		put16(b, o + 68, 3);
		put32(b, o + 108, 16);
		if (with_import) {
			put32(b, o + 112 + 8, rva_id);
			put32(b, o + 112 + 12, 40);
		}
	} else {
		put32(b, o + 24, 0x1000);
		put32(b, o + 28, 0x400000);
		put32(b, o + 32, 0x1000);
		put32(b, o + 36, fa);
		put16(b, o + 40, 6);
		put16(b, o + 48, 6);
		put32(b, o + 56, 0x2000);
		put32(b, o + 60, hdr);
		put16(b, o + 68, 3);
		put32(b, o + 92, 16);
		if (with_import) {
			put32(b, o + 96 + 8, rva_id);
			put32(b, o + 96 + 12, 40);
		}
	}
	memcpy(b + sec, ".text\0\0\0", 8);
	put32(b, sec + 8, 0x1000);
	put32(b, sec + 12, TEXT_RVA);
	put32(b, sec + 16, fa);
	put32(b, sec + 20, hdr);
	put32(b, sec + 36, 0xe0000020u);        /* CODE|EXEC|READ|WRITE */
	memcpy(b + hdr, code, (size_t)n);
	if (with_import) {
		/* descriptor: OriginalFirstThunk, 0, 0, Name, FirstThunk */
		put32(b, id + 0, rva_id + 0x40);
		put32(b, id + 12, rva_id + 0x80);
		put32(b, id + 16, rva_id + 0x60);
		/* both thunk tables hold the RVA of the hint/name entry */
		put32(b, id + 0x40, rva_id + 0x90);
		put32(b, id + 0x60, rva_id + 0x90);
		(void)w;
		memcpy(b + id + 0x80, "kernel32.dll", 13);
		memcpy(b + id + 0x92, "VirtualAlloc", 13);   /* after the 2-byte hint */
	}
	return hdr + fa;
}


static struct kgenome_diag_scan *scan(const uint8_t *b, uint64_t n,
				  struct kof_obj_ctx *ctx, const char *what,
				  unsigned run)
{
	const struct kof_parser *pl;
	uint32_t np, i;
	kof_buf buf;

	buf.p = b;
	buf.n = n;
	if (held) {
		const struct kof_view_ops *o = kof_view_ops_of(held_fmt);

		if (o)
			o->release(view);
		held = 0;
	}
	memset(ctx, 0, sizeof *ctx);
	memset(view, 0, sizeof view);
	pl = kof_parser_list(&np);
	for (i = 0; i < np; i++)
		if (pl[i].sniff && pl[i].sniff(buf) &&
		    pl[i].parse && pl[i].parse(buf, view, ctx)) {
			const struct kgenome_obj *gobj;

			struct kgenome_diag_inputs in;

			gobj = &(ctx)->obj;
			held = 1;
			held_fmt = ctx->format;
			memset(&in, 0, sizeof in);
			in.imports = imptab_hold(gobj, b, n);  /* the PE's one import table, as the engine hands it (PIPE-2) */
			return kgenome_diag_scan_with_inputs(gobj, b, n, run, &in);
		}
	printf("  FAIL %s: the engine did not parse it\n", what);
	fails++;
	return NULL;
}

/* The address of an API's stub in the environment, which is where a program
 * that found it would be calling. */
static uint32_t stub_of(const char *name)
{
	unsigned i, n = kgenome_emu_win_api_count();

	for (i = 0; i < n; i++)
		if (!strcmp(kgenome_emu_win_api_name(i), name))
			return (uint32_t)(kgenome_emu_win_mod_base(kgenome_emu_win_api_mod(i), 32) +
					  KGENOME_EMU_WIN_STUB_RVA +
					  (uint64_t)kgenome_emu_win_api_slot(i) * KGENOME_EMU_WIN_STUB);
	return 0;
}

static uint8_t *emit(uint8_t *p, const uint8_t *q, unsigned n)
{
	memcpy(p, q, n);
	return p + n;
}

static uint8_t *push_imm(uint8_t *p, uint32_t v)
{
	*p++ = 0x68;
	put32(p, 0, v);
	return p + 4;
}

static uint8_t *call_stub(uint8_t *p, const char *name)
{
	*p++ = 0xb8;                    /* mov eax, stub */
	put32(p, 0, stub_of(name));
	p += 4;
	*p++ = 0xff;
	*p++ = 0xd0;                    /* call eax */
	return p;
}

static const struct kgenome_diag_hit *find(struct kgenome_diag_scan *s, uint16_t cap,
				       uint32_t *idx, uint32_t from)
{
	uint32_t i;

	for (i = from; s && i < kgenome_diag_scan_count(s); i++) {
		const struct kgenome_diag_hit *h = kgenome_diag_scan_at(s, i);

		if (h->cap == cap) {
			*idx = i;
			return h;
		}
	}
	return NULL;
}

static int linked(const struct kgenome_diag_hit *h, uint32_t from, uint8_t role)
{
	unsigned k;

	for (k = 0; k < h->n_in; k++)
		if (h->in[k].from == from && h->in[k].role == role)
			return 1;
	return 0;
}

/* What the engine said the NORMALISED VIEW's symbols are - see kof_result.syms. */
struct seen_syms {
	const uint8_t *blk;
	uint32_t       n;
	uint8_t        copy[KOF_SYM_MAX_BYTES];
	int            views;
	int            convicted;       /* objects that came back with a verdict */
};

static int on_object(const char *name, const void *bytes, uint64_t len,
		     const struct kof_result *res, void *user)
{
	struct seen_syms *k = user;

	(void)bytes;
	(void)len;
	if (res->has_verdict)
		k->convicted++;
	if (strstr(name, ":norm") && res->syms && res->n_syms &&
	    res->n_syms <= sizeof k->copy) {
		memcpy(k->copy, res->syms, res->n_syms);
		k->blk = k->copy;
		k->n = res->n_syms;
		k->views++;
	}
	return 0;
}

static int has_sym(const struct seen_syms *k, const char *want)
{
	uint32_t i, c = kof_sym_count(k->blk, k->n);

	for (i = 0; k->blk && i < c; i++) {
		const uint8_t *r = kof_sym_rec(k->blk, k->n, i);

		if (r && !strcmp(kof_sym_name(k->blk, k->n, r, NULL), want))
			return 1;
	}
	return 0;
}

/*
 * What the scanner does with a module's report of the APIs the program
 * resolves (oc_api_resolved, then oc_sym_import, merged by sym_declared):
 * the distinct APIs of the product as imports of the block, and the block's
 * truncation byte when the run was stopped while still going. The pieces are
 * the production ones; the full path is checked through the scanner below.
 */
static uint32_t add_resolved(const struct kgenome_diag_apihash_set *a, uint8_t *blk,
			     uint32_t n_bytes, uint32_t cap)
{
	const char *dll[64], *name[64];
	uint32_t n;

	if (!a || !a->n_call || a->n_call > 64u)
		return n_bytes;
	n = kgenome_diag_apihash_distinct(a, dll, name);
	n_bytes = kof_pe_syms_add_imports(blk, n_bytes, cap, dll, name, n);
	if (a->status != KGENOME_OK && n_bytes >= KOF_SYM_HDRLEN)
		blk[KOF_SYM_H_TRUNC] = 1;
	return n_bytes;
}

int main(int argc, char **argv)
{
	static uint8_t b[0x1000], code[0x200];
	/* the PEB pointer, then the loader data through it: the shape of a program
	 * that means to walk the module list, which is what the run is gated on - a
	 * bare read of the PEB (the image base, BeingDebugged) is not enough */
	static const uint8_t peb[] = { 0x64, 0x8b, 0x15, 0x30, 0, 0, 0,       /* mov edx,fs:[0x30] */
				       0x8b, 0x52, 0x0c };                   /* mov edx,[edx+0xc] */
	static const uint8_t mov_esi_eax[] = { 0x89, 0xc6 };
	static const uint8_t mov_ebx_eax[] = { 0x89, 0xc3 };
	static const uint8_t push_esi[] = { 0x56 };
	static const uint8_t push_ebx[] = { 0x53 };
	/* the four bytes the first read writes go to the stack, as a stager's do:
	 * a buffer in the code page would be a write to a page about to run, which
	 * the emulator rightly takes for a handover */
	static const uint8_t room[] = { 0x83, 0xec, 0x10, 0x89, 0xe7 };  /* sub esp,16 ; mov edi,esp */
	static const uint8_t push_edi[] = { 0x57 };
	static const uint8_t jmp_ebx[] = { 0xff, 0xe3 };
	struct kof_obj_ctx ctx;
	struct kgenome_diag_scan *s;
	const struct kgenome_diag_hit *open, *conn, *rd1, *alloc, *rd2, *jump;
	uint32_t i_open = 0, i_conn = 0, i_rd1 = 0, i_alloc = 0, i_rd2 = 0, i_jmp = 0;
	uint8_t *p = code;
	uint64_t n;

	CK(stub_of("socket") != 0 && stub_of("VirtualAlloc") != 0);

	p = emit(p, peb, sizeof peb);                     /* the loader data is read */
	/* s = socket(AF_INET, SOCK_STREAM, 0) */
	p = push_imm(p, 0); p = push_imm(p, 1); p = push_imm(p, 2);
	p = call_stub(p, "socket");
	p = emit(p, mov_esi_eax, sizeof mov_esi_eax);
	/* connect(s, name, 16) */
	p = push_imm(p, 16); p = push_imm(p, 0x401300u);
	p = emit(p, push_esi, 1);
	p = call_stub(p, "connect");
	/* recv(s, scratch, 4, 0): the length */
	p = emit(p, room, sizeof room);
	p = push_imm(p, 0); p = push_imm(p, 4); p = emit(p, push_edi, 1);
	p = emit(p, push_esi, 1);
	p = call_stub(p, "recv");
	/*
	 * EVERYTHING AFTER THE LENGTH IS READ IS GATED ON THE READ HAVING
	 * ANSWERED, as a stager's is (`cmp eax,0 ; jle fail`). The scripted peer's
	 * contract is part of what is tested: a recv that returned nothing would
	 * send the program to its failure path and none of the nodes below would
	 * exist.
	 */
	{
		static const uint8_t test_eax[] = { 0x85, 0xc0 };      /* test eax,eax */
		static const uint8_t ret1[] = { 0xc3 };
		uint8_t tail[128], *q = tail;

		/* buf = VirtualAlloc(0, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE) */
		q = push_imm(q, 0x40); q = push_imm(q, 0x1000); q = push_imm(q, 0x1000);
		q = push_imm(q, 0);
		q = call_stub(q, "VirtualAlloc");
		q = emit(q, mov_ebx_eax, sizeof mov_ebx_eax);
		/* recv(s, buf, 0x1000, 0): the stage */
		q = push_imm(q, 0); q = push_imm(q, 0x1000);
		q = emit(q, push_ebx, 1);
		q = emit(q, push_esi, 1);
		q = call_stub(q, "recv");
		q = emit(q, jmp_ebx, sizeof jmp_ebx);             /* and into it */
		CK((size_t)(q - tail) < 0x70u);
		p = emit(p, test_eax, sizeof test_eax);
		*p++ = 0x7e;                                      /* jle past the rest */
		*p++ = (uint8_t)(q - tail);
		p = emit(p, tail, (unsigned)(q - tail));
		p = emit(p, ret1, 1);
	}
	n = pe_with_import(b, sizeof b, 0, code, (uint64_t)(p - code), 0);
	s = scan(b, n, &ctx, "emulated stager", KGENOME_DIAG_RUN_APIHASH);

	open  = find(s, KGENOME_NUCLEO_NET_OPEN, &i_open, 0);
	conn  = find(s, KGENOME_NUCLEO_NET_CONNECT, &i_conn, 0);
	rd1   = find(s, KGENOME_NUCLEO_NET_READ, &i_rd1, 0);
	alloc = find(s, KGENOME_NUCLEO_ALLOC_EXEC, &i_alloc, 0);
	rd2   = rd1 ? find(s, KGENOME_NUCLEO_NET_READ, &i_rd2, i_rd1 + 1u) : NULL;
	jump  = find(s, KGENOME_NUCLEO_EXEC_REG, &i_jmp, 0);

	{ uint32_t i_peb = 0;

		CK(find(s, KGENOME_NUCLEO_SELF_RESOLVE, &i_peb, 0) != NULL); }   /* the gate: the read is a node */
	CK(open && conn && rd1 && alloc && rd2 && jump);
	if (!(open && conn && rd1 && alloc && rd2 && jump)) {
		uint32_t q;

		/* say what WAS found, because "a node is missing" is not a lead */
		for (q = 0; s && q < kgenome_diag_scan_count(s); q++)
			printf("    node %u: %s at %#llx\n", q,
			       kgenome_nucleo_cap_name(kgenome_diag_scan_at(s, q)->cap),
			       (unsigned long long)kgenome_diag_scan_at(s, q)->at);
	}
	if (open && conn && rd1 && alloc && rd2 && jump) {
		/* the socket is the descriptor of the connect and of both reads */
		CK(linked(conn, i_open, KGENOME_DIAG_ROLE_FD));
		CK(linked(rd1, i_open, KGENOME_DIAG_ROLE_FD));
		CK(linked(rd2, i_open, KGENOME_DIAG_ROLE_FD));
		/* the allocation is the SECOND read's buffer and not the first's */
		CK(linked(rd2, i_alloc, KGENOME_DIAG_ROLE_BUFFER));
		CK(!linked(rd1, i_alloc, KGENOME_DIAG_ROLE_BUFFER));
		/* PAGE_EXECUTE_READWRITE is W+X, which is a different statement from X */
		CK(alloc->flags & KGENOME_NUCLEO_F_WX);
		/* and the run ends by jumping into it */
		CK(linked(jump, i_alloc, KGENOME_DIAG_ROLE_TARGET));
		/* each node of a resolved API carries the row of its spelling (kgenome_diag_hit.row: which argument is which input is
		 * the row's, fix_linrow); the jump is no call of an API and has none */
		CK(conn->row && conn->row == kgenome_nucleo_row_of(KGENOME_NUCLEO_T_PE, "connect"));
		CK(alloc->row && alloc->row == kgenome_nucleo_row_of(KGENOME_NUCLEO_T_PE, "VirtualAlloc"));
		CK(open->row && kgenome_nucleo_row_cap(open->row) == KGENOME_NUCLEO_NET_OPEN);
		CK(jump->row == 0u);
	}
	kgenome_diag_scan_free(s);

	/*
	 * THE ROUTES ARE SEPARATE. The import walk alone must not run the
	 * program, so a database that asked for it and not for the analysis
	 * pays no emulation - and has no node the analysis would have made.
	 */
	s = scan(b, n, &ctx, "import walk only", KGENOME_DIAG_RUN_SYMBOL);
	if (s) {
		uint32_t z;

		CK(!find(s, KGENOME_NUCLEO_NET_CONNECT, &z, 0));
		CK(!find(s, KGENOME_NUCLEO_EXEC_REG, &z, 0));
		kgenome_diag_scan_free(s);
	}

	/*
	 * A BYTE THAT IS NOT AN INSTRUCTION BOUNDARY is not a read of the PEB. The
	 * 0x64 of `jne +0x64` starts a decode - `mov eax, fs:[ecx+0x30]` - that
	 * is a read of the PEB pointer and was found in 57 of 300 real PE; and a read of
	 * the PEB that is not followed by a load of PEB.Ldr is every C runtime. Neither
	 * is a loader walk, and no run is made.
	 */
	{
		/* mov eax, fs:[0x30] ; ret - a REAL read of the PEB that goes
		 * nowhere (the shape of a C runtime's), then the misaligned
		 * `jne +0x64 / mov eax, fs:[ecx+0x30]` bytes. */
		static const uint8_t mis[] = { 0x64, 0xa1, 0x30, 0x00, 0x00, 0x00,
					       0xc3,
					       0x75, 0x64, 0x8b, 0x41, 0x30,
					       0xc3 };
		uint8_t bm[8192];
		uint64_t nm = pe_with_import(bm, sizeof bm, 0, mis, sizeof mis, 0);
		struct kof_obj_ctx cm;
		struct kgenome_diag_scan *sm = scan(bm, nm, &cm, "misaligned override",
						KGENOME_DIAG_RUN_APIHASH);
		const struct kgenome_obj *gm;
		struct kgenome_diag_apihash_set *am;
		uint32_t z;

		gm = &(&cm)->obj;
		am = kgenome_diag_apihash_run(gm, bm, nm, imptab_hold(gm, bm, nm), NULL);

		CK(am && am->n_ldr == 0u && am->n_call == 0u);
		CK(sm && !find(sm, KGENOME_NUCLEO_SELF_RESOLVE, &z, 0));
		kgenome_diag_apihash_free(am);
		kgenome_diag_scan_free(sm);
	}

	/*
	 * THE SAME PRODUCT SERVES THE SYMBOLS: the names the program resolved
	 * become imports of its symbol block, once each, among the imports and
	 * ahead of the exports.
	 */
	{
		const struct kgenome_obj *gobj;
		struct kgenome_diag_apihash_set *a;

		static uint8_t blk[KOF_SYM_MAX_BYTES];
		kof_buf fb;
		uint32_t len, cnt, r, first_def = 0xffffffffu, last_imp = 0;
		int have_connect = 0, once = 0;

		gobj = &(&ctx)->obj;
		/* NO TABLE HANDED OVER where the resolver's gate opens (the loader data is read): the run builds none of its own (PIPE-2,
		 * 2026-12-06: it built one and resolved) and says the input is missing, BAD_INPUT, with nothing resolved */
		a = kgenome_diag_apihash_run(gobj, b, n, NULL, NULL);
		CK(a && a->n_ldr > 0u && a->n_call == 0u && a->status == KGENOME_BAD_INPUT);
		kgenome_diag_apihash_free(a);
		/* the object's one table handed over: the same run resolves */
		a = kgenome_diag_apihash_run(gobj, b, n, imptab_hold(gobj, b, n), NULL);
		CK(a != NULL);
		if (a) {
			CK(a->n_ldr > 0u && a->n_call > 0u);
			fb.p = b;
			fb.n = n;
			len = kof_pe_syms(fb, kof_pe(&ctx), blk, sizeof blk);
			len = add_resolved(a, blk, len, sizeof blk);
			cnt = kof_sym_count(blk, len);
			for (r = 0; r < cnt; r++) {
				const uint8_t *rec = kof_sym_rec(blk, len, r);

				if (!rec)
					continue;
				if (rec[KOF_SYM_R_FLAGS] & KOF_SYM_F_UNDEFINED)
					last_imp = r;
				else if (first_def == 0xffffffffu)
					first_def = r;
				if (!strcmp(kof_sym_name(blk, len, rec, NULL),
					    "ws2_32.dll!connect"))
					have_connect++;
				if (!strncmp(kof_sym_name(blk, len, rec, NULL),
					     "kernel32.dll!VirtualAlloc", 25))
					once++;
			}
			CK(have_connect == 1);
			/* imported AND resolved, and listed once */
			CK(once == 1);
			CK(first_def == 0xffffffffu || last_imp < first_def);
			CK(blk[KOF_SYM_H_ORIGIN] == KOF_SYM_ORIGIN_PE_RESOLVED);
			/* A block that already holds an EXPORT: the new import goes
			 * ahead of it, and the export is still there after. */
			{
				static uint8_t b2[KOF_SYM_MAX_BYTES];
				kof_buf none = { NULL, 0 };
				uint32_t l2 = kof_pe_syms(none, NULL, b2, sizeof b2);
				const uint8_t *r0, *r1;

				struct kof_symw w;
				struct kof_symrec ex;

				/* A block that holds one export, made by the one writer. */
				memset(&ex, 0, sizeof ex);
				ex.flags = KOF_SYM_F_DEFINED;
				ex.name = "an_export";
				ex.name_len = 9;
				kof_symw_begin(&w, b2, sizeof b2, 0, 0);
				CK(kof_symw_put(&w, &ex));
				l2 = kof_symw_end(&w);
				l2 = add_resolved(a, b2, l2, sizeof b2);
				CK(kof_sym_count(b2, l2) >= 2u);
				r0 = kof_sym_rec(b2, l2, 0);
				r1 = kof_sym_rec(b2, l2, kof_sym_count(b2, l2) - 1u);
				CK(r0 && (r0[KOF_SYM_R_FLAGS] & KOF_SYM_F_UNDEFINED));
				CK(r1 && !strcmp(kof_sym_name(b2, l2, r1, NULL),
						 "an_export"));
			}
			/* a second application changes nothing */
			CK(add_resolved(a, blk, len, sizeof blk) == len);
			kgenome_diag_apihash_free(a);
		}
	}


	/*
	 * ---- THROUGH THE SCANNER: the normalised view carries the names ----
	 *
	 * The same stager with a data section holding a wide string, which is
	 * what makes the normaliser rewrite something and hand over a view. The
	 * view's headers describe the file before the transform, so its symbols
	 * are not rebuildable from it and are DECLARED by the engine - and for a
	 * stager the directory lists nothing the program calls. With the PE
	 * diagnose in the database, the view says what the resolver found; with
	 * a database that lacks it the view says what the directory says and
	 * nothing more.
	 */
	{
		const char *db = argc > 1 ? argv[1] : ad_db_asking();
		static uint8_t b2[0x2000];
		const unsigned o = 0x80 + 24, sec2 = o + 0xf0 + 40;
		static struct seen_syms seen;
		struct kof_scan_option opt;
		struct kof_engine *eng = keng_open(db);
		struct kof_scanner *sc = eng ? kscan_new(eng) : NULL;
		unsigned i;

		memcpy(b2, b, n);
		put16(b2, 0x86, 2);                          /* two sections */

		put32(b2, o + 56, 0x3000);                   /* SizeOfImage  */
		memcpy(b2 + sec2, ".data\0\0\0", 8);
		put32(b2, sec2 + 8, 0x1000);
		put32(b2, sec2 + 12, 0x2000);
		/* mostly zeros: a run the normaliser collapses is what makes it
		 * hand over a view at all */
		put32(b2, sec2 + 16, 0x1000);
		put32(b2, sec2 + 20, 0x600);
		put32(b2, sec2 + 36, 0xc0000040u);           /* INITIALISED|READ|WRITE */
		for (i = 0; i < 0x80; i++)
			b2[0x600 + 2u * i] = (uint8_t)('A' + i % 26u);
		CK(sc != NULL);
		if (sc) {
			memset(&opt, 0, sizeof opt);
			opt.heur_level = 2;
			/* the stager has a verdict from the graph (the fixture diagnose
			 * rwx_exec_pe declares the disease); this asks about the view */
			{
				/* a scan needs a path to give a view its name */
				FILE *tf = fopen("build/test/pe_serves.tmp", "wb");

				CK(tf != NULL);
				if (tf) {
					fwrite(b2, 1, 0x1600, tf);
					fclose(tf);
					kscan_path(sc, "build/test/pe_serves.tmp", &opt,
						   on_object, &seen);
					remove("build/test/pe_serves.tmp");
				}
			}
			/* THE VERDICT: the stager is read off the graph - the synthetic
			 * code contains no byte any byte rule knows. */
			CK(seen.convicted >= 1);
			/* The module that put the resolver's names into the symbols (apihash_pe_00) is disabled since 2026-12-01
			 * (docs/disabled/unp/, owner: "có thể cần khi deep scan"): the release database's scan imports none of them and
			 * hands over no view for this stager. Copy the module back to bases/unp/ and this row is views >= 1, both names. */
			CK(seen.views == 0);
			CK(!has_sym(&seen, "ws2_32.dll!connect"));
			CK(!has_sym(&seen, "kernel32.dll!VirtualAlloc"));
			kscan_free(sc);
		}
		if (eng)
			keng_close(eng);
	}

	printf("diag pe emu: the loader read, socket/connect/read, the W+X buffer and the jump into it%s\n",
	       fails ? " - FAILED" : " - ok");
	return fails != 0;
}
