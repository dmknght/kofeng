/*
 * emu_themida_env - what a protector's loader does to the ENVIRONMENT is not the program.
 *
 * A Themida/WinLicense loader resolves its API set itself and patches the first bytes of
 * hundreds of library exports (measured: 217 VirtualProtect calls on vdr, 405 on update_v101),
 * each followed by VirtualProtect(stub page, 5, PAGE_EXECUTE_READWRITE). The stub pages are
 * the emulator's own kernel32 image. Taken as snapshots they were handed to the harvest as
 * the program's memory: 212 of vdr's 222 snapshots, folded into the child as junk regions,
 * 141 dropped with a Limit report that was then read as the tree's budget.
 *
 * Hand-built PE32+, one RWX section. The guest patches a byte of kernel32's stub page and
 * marks it executable through VirtualProtect, then writes a byte of its own section and
 * marks THAT executable. The second is a payload saying so about itself and must be kept;
 * the first is the environment and must not be.
 *
 * The loader also rewrites the program's own PE header in memory: on a .NET sample (vdr)
 * it restores the CLR directory (14: 0x2000/0x48) the file hides and clears the import
 * directory. The image the run is rebuilt into must carry those directories - a header
 * written from scratch with sixteen empty ones turned the decrypted assembly into a PE
 * nothing reads as .NET (header_dirs_from_memory, THM-4).
 *
 * MUTATION CHECK: with the environment test in kgenome_emu_snap_take removed, the
 * "no snapshot of the environment" check fails (measured on the base tree: RED).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <kgenome.h>
#include "../../info_itab.h"

#define BASE   0x0000000140000000ull
#define SEC    0x1000u
#define SECLEN 0x4000u
#define HDR    0x400u

static int failures;

static void ck(int ok, const char *what)
{
	printf("  %s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		failures++;
}

static void w16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v & 0xffffu); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

/* mov rax, imm64 */
static unsigned mov_rax(uint8_t *c, uint64_t v) { c[0] = 0x48; c[1] = 0xB8; w64(c + 2, v); return 10; }
/* mov rcx, imm64 */
static unsigned mov_rcx(uint8_t *c, uint64_t v) { c[0] = 0x48; c[1] = 0xB9; w64(c + 2, v); return 10; }

/* VirtualProtect(at, len, prot, rsp+0x20), called through rax. */
static unsigned vprot(uint8_t *c, uint64_t vp, uint64_t at, uint32_t len, uint32_t prot)
{
	unsigned i = 0;

	i += mov_rcx(c + i, at);
	c[i++] = 0xBA; w32(c + i, len); i += 4;                       /* mov edx, len   */
	c[i++] = 0x41; c[i++] = 0xB8; w32(c + i, prot); i += 4;       /* mov r8d, prot  */
	c[i++] = 0x4C; c[i++] = 0x8D; c[i++] = 0x4C; c[i++] = 0x24; c[i++] = 0x20; /* lea r9,[rsp+0x20] */
	i += mov_rax(c + i, vp);
	c[i++] = 0xFF; c[i++] = 0xD0;                                 /* call rax       */
	return i;
}

static uint64_t vp_addr(void);

static uint8_t *build(size_t *n, uint64_t vp, uint64_t k32_page, int clr)
{
	size_t len = HDR + SECLEN;
	uint8_t *f = calloc(1, len), *nt, *o, *s, *c;
	unsigned i = 0;

	if (!f)
		return NULL;
	f[0] = 'M'; f[1] = 'Z'; w32(f + 0x3c, 0x40);
	nt = f + 0x40; nt[0] = 'P'; nt[1] = 'E';
	w16(nt + 4, 0x8664); w16(nt + 6, 1); w16(nt + 20, 0xF0); w16(nt + 22, 0x0022);
	o = nt + 24;
	w16(o, 0x20b); w32(o + 16, SEC); w64(o + 24, BASE); w32(o + 32, 0x1000); w32(o + 36, 0x200);
	w32(o + 56, SEC + SECLEN); w32(o + 60, HDR); w16(o + 68, 3); w32(o + 108, 16);
	s = o + 0xF0;
	memcpy(s, ".text\0\0", 8); w32(s + 8, SECLEN); w32(s + 12, SEC); w32(s + 16, SECLEN);
	w32(s + 20, HDR); w32(s + 36, 0xE0000020u);
	c = f + HDR;
	if (clr) {
		/* the header is READONLY: a loader makes it writable before it writes a directory into it */
		c[i++] = 0x48; c[i++] = 0x83; c[i++] = 0xEC; c[i++] = 0x28;       /* sub rsp, 0x28 */
		i += vprot(c + i, vp_addr(), BASE, 0x1000, 0x04);
	}
	if (clr == 2) {
		/* hostile: a CLR directory past the image, a security directory (a file offset), and
		 * the MZ of the header clobbered last - none of it may be carried */
		i += mov_rax(c + i, BASE + 0x40u + 24u + 112u + 4u * 8u);
		c[i++] = 0xC7; c[i++] = 0x00; w32(c + i, 0x100u); i += 4;
		c[i++] = 0xC7; c[i++] = 0x40; c[i++] = 0x04; w32(c + i, 0x10u); i += 4;
		i += mov_rax(c + i, BASE + 0x40u + 24u + 112u + 14u * 8u);
		c[i++] = 0xC7; c[i++] = 0x00; w32(c + i, 0x7ffff000u); i += 4;
		c[i++] = 0xC7; c[i++] = 0x40; c[i++] = 0x04; w32(c + i, 0x48u); i += 4;
	}
	if (clr == 3) {
		/* a good CLR directory, then the header's MZ overwritten: not this image's header any more */
		i += mov_rax(c + i, BASE + 0x40u + 24u + 112u + 14u * 8u);
		c[i++] = 0xC7; c[i++] = 0x00; w32(c + i, 0x2000u); i += 4;
		c[i++] = 0xC7; c[i++] = 0x40; c[i++] = 0x04; w32(c + i, 0x48u); i += 4;
		i += mov_rax(c + i, BASE);
		c[i++] = 0xC6; c[i++] = 0x00; c[i++] = 0x00;                     /* mov byte [rax], 0 */
	}
	if (clr) {
		if (clr == 1) {
		/* the loader puts a CLR directory into the header in memory: 0x2000/0x48 */
		i += mov_rax(c + i, BASE + 0x40u + 24u + 112u + 14u * 8u);
		c[i++] = 0xC7; c[i++] = 0x00; w32(c + i, 0x2000u); i += 4;     /* mov dword [rax], 0x2000 */
		c[i++] = 0xC7; c[i++] = 0x40; c[i++] = 0x04; w32(c + i, 0x48u); i += 4; /* mov dword [rax+4], 0x48 */
		}
		/* and rewrites its program section, as a decrypting loader does */
		c[i++] = 0x48; c[i++] = 0xBF; w64(c + i, BASE + SEC + 0x1000u); i += 8;  /* mov rdi */
		c[i++] = 0xB9; w32(c + i, 0x2000u); i += 4;
		c[i++] = 0xB0; c[i++] = 0xAA;
		c[i++] = 0xF3; c[i++] = 0xAA;                                   /* rep stosb */
	}
	if (vp) {
		/* make the environment's stub page writable, patch it, then say it is code */
		c[i++] = 0x48; c[i++] = 0x83; c[i++] = 0xEC; c[i++] = 0x28;   /* sub rsp, 0x28 */
		i += vprot(c + i, vp, k32_page, 5, 0x40);
		i += mov_rax(c + i, k32_page);
		c[i++] = 0xC6; c[i++] = 0x00; c[i++] = 0x90;                  /* mov byte [rax], 0x90 */
		i += vprot(c + i, vp, k32_page, 5, 0x40);
		/* write the program's own page, then say it is code */
		i += mov_rax(c + i, BASE + SEC + 0x2000u);
		c[i++] = 0xC6; c[i++] = 0x00; c[i++] = 0xC3;
		i += vprot(c + i, vp, BASE + SEC + 0x2000u, 0x1000, 0x20);
	}
	c[i++] = 0xEB; c[i++] = 0xFE;                                         /* spin */
	*n = len;
	return f;
}

static struct kgenome_emu *run(uint8_t *f, size_t n, struct kgenome_pe_info *pi, uint64_t insn)
{
	struct kgenome_obj o;
	struct kgenome_emu_unp_report rep;
	struct kgenome_budget bud;
	struct kgenome_pe_imptab it;
	struct kgenome_emu *e;

	memset(&o, 0, sizeof o);
	memset(&bud, 0, sizeof bud);
	bud.max_insn = insn;
	if (!kgenome_pe_image_parse(kof_buf_make(f, n), itab_pe(pi), &o) || !pi->valid)
		return NULL;
	/* the object's one import table, made once by the builder the engine uses and handed over (PIPE-2: the run builds none) */
	kgenome_pe_imptab_build_led(kof_buf_make(f, n), pi, &it, NULL);
	e = kgenome_emu_unp_run_pe(&(const struct kgenome_emu_unp_pe_req){
		.file = f, .n = n, .info = pi, .imports = &it, .bud = &bud, .rep = &rep });
	kgenome_pe_imptab_free(&it);
	return e;
}

/* Where the environment's VirtualProtect is: a run of ten instructions of an empty image is enough to resolve it. */
static uint64_t vp_addr(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	size_t n = 0;
	uint8_t *f = build(&n, 0, 0, 0);
	struct kgenome_emu *e = f ? run(f, n, &pi, 10) : NULL;
	uint64_t vp = e ? kgenome_emu_win_addr_of(e, "VirtualProtect") : 0;

	if (e)
		kgenome_emu_free(e);
	free(f);
	return vp;
}

/* THM-1: the environment's library pages are not snapshots of the program. */
static void env_pages_are_not_payload(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	size_t n = 0;
	uint8_t *f = build(&n, 0, 0, 0);
	struct kgenome_emu *e = f ? run(f, n, &pi, 10) : NULL;
	uint64_t vp = e ? kgenome_emu_win_addr_of(e, "VirtualProtect") : 0;
	uint64_t k32 = kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_K32, 64);
	uint64_t page = vp & ~0xfffull, va, len;
	const uint8_t *b;
	uint32_t it;
	int env = 0, own = 0, env_written = 0;

	if (e)
		kgenome_emu_free(e);
	free(f);
	ck(vp && k32 && vp >= k32 && vp < k32 + KGENOME_EMU_WIN_MOD_SPAN, "fixture: VirtualProtect has a stub in kernel32's image");
	f = build(&n, vp, page, 0);
	e = f ? run(f, n, &pi, 20000) : NULL;
	ck(e != NULL, "fixture: the run was made");
	if (e) {
		for (it = 0; kgenome_emu_next_snapshot(e, &it, &va, &b, &len); ) {
			if (va < k32 + KGENOME_EMU_WIN_MOD_SPAN && va + len > k32)
				env = 1;
			if (va <= BASE + SEC + 0x2000u && va + len > BASE + SEC + 0x2000u)
				own = 1;
		}
		for (it = 0; kgenome_emu_next_written(e, &it, &va, &b, &len); )
			if (va < k32 + KGENOME_EMU_WIN_MOD_SPAN && va + len > k32)
				env_written = 1;
		ck(own, "the program's own page made executable is a snapshot");
		ck(!env, "no snapshot of the environment's library image");
		ck(!env_written, "and the written-memory walk does not offer it either");
		kgenome_emu_free(e);
	}
	free(f);
}


/* THM-4: the rebuilt image keeps the data directories the run left in the program's header. */
static uint32_t dir_of(const uint8_t *out, uint64_t olen, unsigned d, uint32_t *sz)
{
	uint32_t lf = (uint32_t)out[0x3c] | (uint32_t)out[0x3d] << 8;
	const uint8_t *p = out + lf + 24u + 112u + 8u * d;

	*sz = 0;
	if (lf + 24u + 112u + 16u * 8u > olen)
		return 0xffffffffu;
	*sz = (uint32_t)p[4] | (uint32_t)p[5] << 8 | (uint32_t)p[6] << 16 | (uint32_t)p[7] << 24;
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* The hostile shapes: nothing that is not this image's own directory is carried. */
static void header_dirs_hostile(int how, const char *what)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	size_t n = 0;
	uint8_t *f = build(&n, 0, 0, how), *out = NULL;
	struct kgenome_emu *e = f ? run(f, n, &pi, 100000) : NULL;
	uint64_t olen = 0;
	uint32_t sz4 = 0, sz14 = 0;

	if (e && kgenome_emu_unp_pe_image(e, &pi, BASE, 64u << 20, &out, &olen) && out) {
		uint32_t r4 = dir_of(out, olen, 4, &sz4), r14 = dir_of(out, olen, 14, &sz14);

		ck(r4 == 0 && sz4 == 0 && r14 == 0 && sz14 == 0, what);
	} else {
		ck(0, what);
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

static void header_dirs_from_memory(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	size_t n = 0;
	uint8_t *f = build(&n, 0, 0, 1), *out = NULL;
	struct kgenome_emu *e = f ? run(f, n, &pi, 100000) : NULL;
	uint64_t olen = 0;
	int ok;

	ck(e != NULL, "header: the run was made");
	if (e) {
		ok = kgenome_emu_unp_pe_image(e, &pi, BASE, 64u << 20, &out, &olen);
		ck(ok && out && olen > 0x200u, "header: an image was rebuilt");
		if (ok && out && olen > 0x200u) {
			uint32_t lf = (uint32_t)out[0x3c] | (uint32_t)out[0x3d] << 8;
			const uint8_t *d = out + lf + 24u + 112u + 14u * 8u;
			uint32_t rva = (uint32_t)d[0] | (uint32_t)d[1] << 8 | (uint32_t)d[2] << 16 | (uint32_t)d[3] << 24;
			uint32_t sz = (uint32_t)d[4] | (uint32_t)d[5] << 8;

			ck(lf + 24u + 112u + 16u * 8u <= olen && rva == 0x2000u && sz == 0x48u,
			   "header: the CLR directory the loader wrote in memory is in the rebuilt header");
		}
		free(out);
		kgenome_emu_free(e);
	}
	free(f);
}

/*
 * SILENT-2 (was THM-5): a call to a listed export with no model is answered 0 - and said, by name, in the
 * same event log as a modelled call, its id past kgenome_emu_win_api_count() and named by
 * kgenome_emu_win_export_at. It was counted and nameless: 39-55 calls of every Themida run
 * (FindWindowA, ZwQueryInformationProcess, CheckRemoteDebuggerPresent ...) were in no trace.
 */
static void unmodelled_call_is_named(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	size_t n = 0;
	uint8_t *f = build(&n, 0, 0, 0);
	struct kgenome_emu *e = f ? run(f, n, &pi, 10) : NULL;
	uint64_t fw = e ? kgenome_emu_win_addr_of(e, "FindWindowA") : 0;
	uint32_t i, k;
	int named = 0;

	if (e)
		kgenome_emu_free(e);
	ck(fw != 0, "unmodelled: fixture: FindWindowA has a stub");
	if (f && fw) {
		uint8_t *c = f + HDR;

		k = 0;
		c[k++] = 0x48; c[k++] = 0x83; c[k++] = 0xEC; c[k++] = 0x28;   /* sub rsp, 0x28 */
		c[k++] = 0x31; c[k++] = 0xC9;                                 /* xor ecx, ecx */
		c[k++] = 0x31; c[k++] = 0xD2;                                 /* xor edx, edx */
		k += mov_rax(c + k, fw);
		c[k++] = 0xFF; c[k++] = 0xD0;                                 /* call rax */
		c[k++] = 0xEB; c[k++] = 0xFE;
		e = run(f, n, &pi, 1000);
		for (i = 0; e && i < kgenome_emu_win_event_count(e); i++) {
			struct kgenome_emu_win_event ev;
			const char *nm, *mod;

			if (!kgenome_emu_win_event_at(e, i, &ev))
				continue;
			if (ev.api < kgenome_emu_win_api_count()) {
				nm = kgenome_emu_win_api_name(ev.api);
				mod = kgenome_emu_win_mod_name(kgenome_emu_win_api_mod(ev.api));
			} else {
				unsigned m = ~0u;
				const struct kgenome_emu_win_name *w =
					kgenome_emu_win_export_at(ev.api - kgenome_emu_win_api_count(), &m);

				nm = w ? w->name : NULL;
				mod = kgenome_emu_win_mod_name(m);
			}
			if (nm && !strcmp(nm, "FindWindowA") && mod && !strcmp(mod, "user32.dll") && ev.ret == 0)
				named = 1;
		}
		ck(named, "unmodelled: the call is in the event log by name and module, answered 0");
		if (e)
			kgenome_emu_free(e);
	}
	free(f);
}

int main(void);
int main(void)
{
	unmodelled_call_is_named();
	env_pages_are_not_payload();
	header_dirs_from_memory();
	header_dirs_hostile(2, "header: a directory past the image and the security directory are not carried");
	header_dirs_hostile(3, "header: a header whose MZ the run destroyed lends no directory");
	printf("emu themida env: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
