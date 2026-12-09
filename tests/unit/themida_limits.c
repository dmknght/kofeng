/*
 * themida_limits - an entry's own bound cuts THAT entry; it does not end the object's walk.
 *
 * Measured on a Themida sample (fis_0D43BB34): the run reached the program and decrypted it,
 * and the harvest declared the image (16.7 MB) plus what the loader allocated (4 MB) as ONE
 * child. The object cap (16 MiB) refused the declaration, and the refusal was the TREE's
 * sticky stop: nothing else could be produced, the decrypted program was dropped, and the
 * general pass then stopped with "the tree's budget is gone" although no tree budget was
 * spent. kofeng/CLAUDE.md rule 4 names both as the defect: a bound of ONE entry cuts that
 * entry and the loop goes on; only a bound of the whole tree is sticky.
 *
 *   image_retry    a module's first layout is over the object cap; it is told so, and its
 *                  smaller second layout must be accepted (THM-2, oc_rebuild_image).
 *   image_alone    a run that leaves an image and more surplus than the object cap holds:
 *                  the image must still come out, the surplus said and dropped
 *                  (THM-2, emu_harvest.h eh_fold asks again with the image alone).
 *   short_run_said a run the module asked for that ends at a bound of the machine (the
 *                  instruction budget, the idle ceiling) and not at an end of the program
 *                  must say so: it was silent, and on telvm (Themida, x86) the stall was the
 *                  whole answer (SILENT-1).
 *   loop_goes_on   a module meets a bound of its own (the import declaration table's cap);
 *                  the next module of the same pass must still get its turn (THM-3,
 *                  open_pass).
 *
 * The modules are C functions in a kof_module, as in tests/unit/budget.c: the real
 * kof_scan_walk over a real file, no database.
 *
 * MUTATION CHECK: on the base tree both cases fail (RED, measured); reverting either fix
 * alone fails its own case.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../libkofeng/kofcore/kofplatform.h"
#include "../../libkofeng/scanners/scan.h"
#include <kofmod/emu_harvest.h>
#include <phenotype/emu_unpack.h>
#include "../info_itab.h"

static int failures;
static char root[256];
static char obj_path[512];

#define CAP (1u << 20)

static int image_second_ok, image_first_refused, b_ran, imports_refused;

static void ck(int ok, const char *what)
{
	printf("  %s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		failures++;
}

struct seen {
	uint64_t objects, incomplete;
};

static int on_object(const char *name, const void *bytes, uint64_t len,
		     const struct kof_result *res, void *user)
{
	struct seen *s = user;

	(void)name; (void)bytes; (void)len;
	s->objects++;
	s->incomplete += res->broken ? 1u : 0u;
	return 0;
}

/* First layout over the object cap, then one that fits. */
static void mod_image_retry(const struct kof_obj_ctx *ctx)
{
	static const uint8_t payload[64] = "a payload the second layout carries";

	static int once;

	if (once++)
		return;         /* the root only; the child it makes is scanned too */
	if (kof_rebuild_section(&(struct kof_rebuild_section_req){ "", 0, (uint64_t)CAP * 4u, KOF_REBUILD_PERM_R, KOF_SECF_DATA }) < 0)
		return;
	image_first_refused = !kof_rebuild_image();
	if (!image_first_refused)
		return;
	kof_rebuild_reset();
	/* An ELF the engine writes the header of, as emu_harvest.h lays out a formatless page. */
	if (kof_rebuild_section(&(struct kof_rebuild_section_req){ ".text", KOF_REBUILD_HDR_ELF64, 0x1000, KOF_REBUILD_PERM_R | KOF_REBUILD_PERM_X,
				  KOF_SECF_CODE | KOF_SECF_REBUILT }) < 0)
		return;
	kof_rebuild_as(KOF_FMT_ELF, KGENOME_ARCH_X86_64, 0x400000u);
	if (!kof_rebuild_image())
		return;
	kof_rebuild_entry_point(KOF_REBUILD_HDR_ELF64);
	if (!kof_rebuild_at(KOF_REBUILD_HDR_ELF64) || !kof_rebuild_write(payload, sizeof payload))
		return;
	image_second_ok = 1;
	kof_rebuild_done();
}

/* A bound of this module's own: one import more than the declaration table holds. */
static void mod_imports_over(const struct kof_obj_ctx *ctx)
{
	static int once;
	unsigned k;

	if (once++)
		return;
	for (k = 0; k < 4096u; k++)
		if (!kof_rebuild_import(&(struct kof_rebuild_import_req){ "kernel32.dll", NULL, k + 1u, 0x1000u + 8u * k })) {
			imports_refused = 1;
			break;
		}
	kof_rebuild_reset();
}

static void mod_b(const struct kof_obj_ctx *ctx)
{
	(void)ctx;
	b_ran = 1;
}


/* ---- image_alone: a constructed PE whose run writes its own section and a big heap block ---- */

#define PE_BASE 0x0000000140000000ull
#define PE_SEC  0x1000u
#define PE_LEN  0x3000u
#define PE_HDR  0x400u
#define SURPLUS 0x200000u
#define BIG_LEN 0x50000u   /* 320 KiB: 512 x 0x50400 bytes = 161 Mi instructions, over the 128 Mi idle ceiling */

static void w16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v & 0xffffu); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

static size_t pe_build(uint8_t *f, uint64_t va_alloc, uint64_t va_prot, int pages)
{
	uint8_t *nt, *o, *s, *c;
	unsigned i = 0;

	memset(f, 0, PE_HDR + PE_LEN);
	f[0] = 'M'; f[1] = 'Z'; w32(f + 0x3c, 0x40);
	nt = f + 0x40; nt[0] = 'P'; nt[1] = 'E';
	w16(nt + 4, 0x8664); w16(nt + 6, 1); w16(nt + 20, 0xF0); w16(nt + 22, 0x0022);
	o = nt + 24;
	w16(o, 0x20b); w32(o + 16, PE_SEC); w64(o + 24, PE_BASE); w32(o + 32, 0x1000); w32(o + 36, 0x200);
	w32(o + 56, PE_SEC + PE_LEN); w32(o + 60, PE_HDR); w16(o + 68, 3); w32(o + 108, 16);
	s = o + 0xF0;
	memcpy(s, ".text\0\0", 8); w32(s + 8, PE_LEN); w32(s + 12, PE_SEC); w32(s + 16, PE_LEN);
	w32(s + 20, PE_HDR); w32(s + 36, 0xE0000020u);
	c = f + PE_HDR;
	if (pages) {
		/* write the first byte of `pages` pages of its own section, then spin: the run produces,
		 * then stops producing, and only a bound of the machine ends it */
		c[i++] = 0x48; c[i++] = 0xBF; w64(c + i, PE_BASE + PE_SEC + 0x1000u); i += 8;  /* mov rdi */
		c[i++] = 0xB9; w32(c + i, (uint32_t)pages); i += 4;                         /* mov ecx */
		c[i++] = 0xC6; c[i++] = 0x07; c[i++] = 0x5A;                                /* L: mov byte [rdi], 0x5a */
		c[i++] = 0x48; c[i++] = 0x81; c[i++] = 0xC7; w32(c + i, 0x1000u); i += 4;   /* add rdi, 0x1000 */
		c[i++] = 0xFF; c[i++] = 0xC9;                                               /* dec ecx */
		c[i++] = 0x75; c[i++] = 0xF2;                                               /* jnz L */
	}
	if (va_alloc) {
		c[i++] = 0x48; c[i++] = 0x83; c[i++] = 0xEC; c[i++] = 0x28;       /* sub rsp, 0x28 */
		/* the program's own section: 0x2000 bytes rewritten */
		c[i++] = 0x48; c[i++] = 0xBF; w64(c + i, PE_BASE + PE_SEC + 0x1000u); i += 8; /* mov rdi, dst */
		c[i++] = 0xB9; w32(c + i, 0x2000u); i += 4;                       /* mov ecx, n */
		c[i++] = 0xB0; c[i++] = 0xAA;                                     /* mov al, 0xAA */
		c[i++] = 0xF3; c[i++] = 0xAA;                                     /* rep stosb */
		/* VirtualAlloc(0, SURPLUS, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE) */
		c[i++] = 0x31; c[i++] = 0xC9;                                     /* xor ecx, ecx */
		c[i++] = 0xBA; w32(c + i, SURPLUS); i += 4;                       /* mov edx, len */
		c[i++] = 0x41; c[i++] = 0xB8; w32(c + i, 0x3000u); i += 4;        /* mov r8d */
		c[i++] = 0x41; c[i++] = 0xB9; w32(c + i, 0x04u); i += 4;          /* mov r9d */
		c[i++] = 0x48; c[i++] = 0xB8; w64(c + i, va_alloc); i += 8;
		c[i++] = 0xFF; c[i++] = 0xD0;                                     /* call rax */
		c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0xC3;                      /* mov rbx, rax */
		c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0xC7;                      /* mov rdi, rax */
		c[i++] = 0xB9; w32(c + i, SURPLUS); i += 4;
		c[i++] = 0xB0; c[i++] = 0x55;
		c[i++] = 0xF3; c[i++] = 0xAA;                                     /* fill it */
		/* VirtualProtect(rbx, SURPLUS, PAGE_EXECUTE_READ, rsp+0x20) */
		c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0xD9;                      /* mov rcx, rbx */
		c[i++] = 0xBA; w32(c + i, SURPLUS); i += 4;
		c[i++] = 0x41; c[i++] = 0xB8; w32(c + i, 0x20u); i += 4;
		c[i++] = 0x4C; c[i++] = 0x8D; c[i++] = 0x4C; c[i++] = 0x24; c[i++] = 0x20;
		c[i++] = 0x48; c[i++] = 0xB8; w64(c + i, va_prot); i += 8;
		c[i++] = 0xFF; c[i++] = 0xD0;
	}
	c[i++] = 0xEB; c[i++] = 0xFE;                                             /* spin */
	return PE_HDR + PE_LEN;
}

static int stubs_of(uint64_t *va_alloc, uint64_t *va_prot)
{
	static uint8_t f[PE_HDR + PE_LEN];
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	struct kgenome_obj o;
	struct kgenome_budget bud;
	struct kgenome_emu_unp_report rep;
	struct kgenome_emu *e;
	struct kgenome_pe_imptab imp;
	size_t n = pe_build(f, 0, 0, 0);

	memset(&o, 0, sizeof o);
	memset(&bud, 0, sizeof bud);
	bud.max_insn = 10;
	if (!kgenome_pe_image_parse(kof_buf_make(f, n), itab_pe(&pi), &o))
		return 0;
	/* the object's one import table, made once by the builder the engine uses and handed over (PIPE-2: the run builds none) */
	kgenome_pe_imptab_build_led(kof_buf_make(f, n), &pi, &imp, NULL);
	e = kgenome_emu_unp_run_pe(&(const struct kgenome_emu_unp_pe_req){
		.file = f, .n = n, .info = &pi, .imports = &imp, .bud = &bud, .rep = &rep });
	kgenome_pe_imptab_free(&imp);
	if (!e)
		return 0;
	*va_alloc = kgenome_emu_win_addr_of(e, "VirtualAlloc");
	*va_prot = kgenome_emu_win_addr_of(e, "VirtualProtect");
	kgenome_emu_free(e);
	return *va_alloc && *va_prot;
}

static int harvest_made, harvest_ran;

static void mod_harvest(const struct kof_obj_ctx *ctx)
{
	if (harvest_ran++)
		return;         /* the root only */
	harvest_made = (int)eh_fold(ctx, kgenome_emu_ask_run(1));
}

static void run(kof_scan_fn *fns, unsigned n, const struct kof_scan_option *opt, struct seen *out)
{
	struct kof_engine eng;
	struct kof_module m[4];
	struct kof_scanner *sc;
	unsigned i;

	memset(&eng, 0, sizeof eng);
	memset(m, 0, sizeof m);
	memset(out, 0, sizeof *out);
	for (i = 0; i < n && i < 4u; i++)
		m[i].fn = fns[i];
	eng.unp = m;
	eng.n_unp = n;
	sc = kof_scan_new(&eng);
	if (!sc) {
		ck(0, "scanner made");
		return;
	}
	kof_scan_walk(sc, obj_path, opt, on_object, out);
	kof_scan_free(sc);
}

int main(void);
int main(void)
{
	struct kof_scan_option opt;
	struct seen s;
	FILE *f;
	static uint8_t body[8192];

	snprintf(root, sizeof root, "build/kof_thmlim_XXXXXX");
	if (!mkdtemp(root)) {
		printf("themida_limits: cannot make a work directory\n");
		return 1;
	}
	snprintf(obj_path, sizeof obj_path, "%s/obj", root);
	f = fopen(obj_path, "wb");
	if (!f) {
		rmdir(root);
		return 1;
	}
	memset(body, 'T', sizeof body);
	fwrite(body, 1, sizeof body, f);
	fclose(f);

	{
		kof_scan_fn fns[1] = { mod_image_retry };

		memset(&opt, 0, sizeof opt);
		opt.max_object_bytes = CAP;
		run(fns, 1, &opt, &s);
		ck(image_first_refused, "image_retry: a layout over the object cap is refused");
		ck(image_second_ok, "image_retry: and a layout that fits is then accepted");
		ck(s.objects == 2u, "image_retry: the child is produced (2 objects)");
		ck(s.incomplete >= 1u, "image_retry: and the refusal is said (an incomplete object)");
	}
	{
		kof_scan_fn fns[2] = { mod_imports_over, mod_b };

		memset(&opt, 0, sizeof opt);
		run(fns, 2, &opt, &s);
		ck(imports_refused, "loop_goes_on: the import table's own cap refused an entry");
		ck(b_ran, "loop_goes_on: the next module of the pass still ran");
		ck(s.incomplete >= 1u, "loop_goes_on: and the cap is said");
	}

	{
		kof_scan_fn fns[1] = { mod_harvest };
		static uint8_t pe[PE_HDR + PE_LEN];
		uint64_t va_alloc = 0, va_prot = 0;
		size_t n;

		ck(stubs_of(&va_alloc, &va_prot), "image_alone: fixture: VirtualAlloc and VirtualProtect have stubs");
		n = pe_build(pe, va_alloc, va_prot, 0);
		f = fopen(obj_path, "wb");
		if (f) {
			fwrite(pe, 1, n, f);
			fclose(f);
		}
		memset(&opt, 0, sizeof opt);
		opt.max_object_bytes = CAP;
		opt.heur_level = 2;
		run(fns, 1, &opt, &s);
		ck(harvest_made >= 1, "image_alone: the image is handed over though image + surplus is over the cap");
		ck(s.objects >= 2u, "image_alone: and it is an object");
		ck(s.incomplete >= 1u, "image_alone: and the dropped surplus is said");
	}

	{
		kof_scan_fn fns[1] = { mod_harvest };
		static uint8_t pe[PE_HDR + PE_LEN];
		size_t n = pe_build(pe, 0, 0, 2);

		f = fopen(obj_path, "wb");
		if (f) {
			fwrite(pe, 1, n, f);
			fclose(f);
		}
		memset(&opt, 0, sizeof opt);
		opt.heur_level = 2;
		harvest_ran = 0;
		run(fns, 1, &opt, &s);
		ck(harvest_ran, "short_run_said: the run was asked for");
		ck(s.incomplete >= 1u, "short_run_said: a run ended by a bound of the machine is said (incomplete)");
	}

	{
		/*
		 * The same program in a file large enough that the run's instruction budget (512 per byte)
		 * is above the idle ceiling of an asked-for run (128 Mi): it writes two pages, spins, and
		 * the idle ceiling - not the budget - ends it.
		 */
		kof_scan_fn fns[1] = { mod_harvest };
		static uint8_t big[PE_HDR + BIG_LEN];
		uint8_t *nt = big + 0x40, *sec = nt + 24 + 0xF0;

		pe_build(big, 0, 0, 2);
		w32(nt + 24 + 56, PE_SEC + BIG_LEN);   /* SizeOfImage */
		w32(sec + 8, BIG_LEN);                 /* VirtualSize */
		w32(sec + 16, BIG_LEN);                /* SizeOfRawData */
		f = fopen(obj_path, "wb");
		if (f) {
			fwrite(big, 1, sizeof big, f);
			fclose(f);
		}
		memset(&opt, 0, sizeof opt);
		opt.heur_level = 2;
		harvest_ran = 0;
		run(fns, 1, &opt, &s);
		ck(s.incomplete >= 1u, "short_run_said: a run the idle ceiling ended is said (incomplete)");
	}

	unlink(obj_path);
	rmdir(root);
	printf("themida limits: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
