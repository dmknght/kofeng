/*
 * emu_adv_loader.c - SECTION H OF THE OWNER'S EMULATOR LIST (2026-12-01, "H. Loader và ảnh nạp"), ELF and PE images written from bytes and loaded and
 * run by the lib's loaders (kgenome_emu_unp_run, kgenome_emu_unp_run_pe), and G8's vDSO row (it needs the ELF loader).
 *
 * ROWS
 *   EMU-H1   PE32 base relocations with malformed blocks (size 0, an odd size, a page outside the image) beside a valid one: the image runs, the
 *            malformed blocks write nothing (the pointer in .data and the bytes around it unchanged). PARTIAL / NOT BUILDABLE: "ImageBase taken, so the
 *            loader relocates" - the API gives no way to occupy the preferred base
 *   EMU-H2   a PE TLS callback writes a marker that the entry point checks: the callback ran first
 *   EMU-H3   ELF: an .init_array function writes a marker that _start checks (run first); a static-PIE (ET_DYN, no interpreter) that relocates itself runs
 *   EMU-H4   the initial stack: argc, argv and envp NULL-terminated, auxv with AT_PAGESZ = 4096 and AT_RANDOM pointing at 16 readable bytes (x86-64, i386)
 *   EMU-H5   malformed headers: a PE section with VirtualSize 0, one with RawSize > VirtualSize; an ELF segment with p_filesz > p_memsz: loaded as the
 *            OS loader would and run, or refused with the anomaly said; never a read outside the file (run under ASAN for that half)
 *   EMU-G8   (vDSO) i386 `call *%gs:0x10` with eax = getpid: the call reaches the kernel entry and getpid is logged
 */
#include "emu_adv_kit.h"
#include "../../../info_itab.h"

#define D(off) ((uint32_t)(EIB + P_DATA_OFF + (off)))

static void h1(void)
{
	struct as a;
	struct pe_spec s;
	struct prun p;
	uint8_t rdata[0x40], data[0x1000];

	ROW_BEGIN("EMU-H1", "malformed relocation blocks: skipped, nothing written outside, the image runs");
	as_init(&a, 0x200, EIB + PE_TEXT_RVA);
	E(&a, 1, 0xa1); as_u32(&a, D(0));                       /* mov eax, [D(0)] (a pointer the valid block names) */
	ST_REG(&a, 0, 0, D(0x10));
	MOV_R32(&a, 0, 0x600d);
	ST_REG(&a, 0, 0, D(0x14));
	PE_EXIT(&a, 0);
	(void)as_done(&a);
	memset(data, 0, sizeof data);
	le(data, EIB + PE_TEXT_RVA, 4);
	memset(data + 0x20, 0x5a, 0x20);                        /* bytes around the target page offsets the bad blocks name */
	memset(rdata, 0, sizeof rdata);
	/* block 1: the valid one, data page, one HIGHLOW at +0 */
	le(rdata + 0, P_DATA_OFF, 4); le(rdata + 4, 10, 4); le(rdata + 8, 0x3000u | 0u, 2);
	/* block 2: size 0 */
	le(rdata + 12, P_DATA_OFF, 4); le(rdata + 16, 0, 4);
	/* (a size-0 block would loop for ever in a careless walker; what follows it is unreachable by size, so the odd and the outside blocks are put
	 * behind it on purpose: a walker that skips the zero block must still stay inside the directory) */
	le(rdata + 20, P_DATA_OFF, 4); le(rdata + 24, 11, 4); le(rdata + 28, 0x3020u, 2); le(rdata + 30, 0x3024u, 2);
	le(rdata + 32, 0x900000u, 4); le(rdata + 36, 12, 4);
	pe_simple(&s, 0, &a, 0x1000);
	s.data = data;
	s.rdata = rdata;
	s.rdata_n = sizeof rdata;
	s.dir_rva[5] = PE_RDATA_RVA;
	s.dir_size[5] = 0x30;
	pe_run(&p, &s, 200000);
	CKR(p.e && rd32(p.e, D(0x14)) == 0x600d, "the image did not run to its end (stop %s)", p.e ? kgenome_emu_stop_name(p.stop) : "-");
	CKR(p.e && rd32(p.e, D(0)) == (uint32_t)(EIB + PE_TEXT_RVA) && rd32(p.e, D(0x20)) == 0x5a5a5a5au && rd32(p.e, D(0x24)) == 0x5a5a5a5au,
	    "the pointer %#x / bytes %#x %#x changed (a block applied at the preferred base, or a malformed one written)", p.e ? rd32(p.e, D(0)) : 0u,
	    p.e ? rd32(p.e, D(0x20)) : 0u, p.e ? rd32(p.e, D(0x24)) : 0u);
	PARTIAL("relocation applied when the preferred ImageBase is taken: the API cannot occupy it");
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void h2(int c64)
{
	struct as a;
	struct pe_spec s;
	struct prun p;
	uint8_t rdata[0x40], data[0x1000];
	enum { CB = 1 };

	ROW_BEGIN("EMU-H2", "a TLS callback runs before the entry point");
	as_init(&a, 0x200, EIB + PE_TEXT_RVA);
	E(&a, 3, 0x8b, 0x04, 0x25); as_u32(&a, D(0));           /* mov eax, [D(0)] */
	E(&a, 5, 0x3d, 0x11, 0, 0, 0);                          /* cmp eax, 0x11 */
	E(&a, 2, 0x75, 0x0b);                                   /* jne +11 (skip the store) */
	E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, D(4)); as_u32(&a, 0x22);
	PE_EXIT(&a, c64);
	L(&a, CB);
	E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, D(0)); as_u32(&a, 0x11);
	if (c64)
		RET(&a);
	else
		E(&a, 3, 0xc2, 0x0c, 0x00);                     /* ret 12 (stdcall PIMAGE_TLS_CALLBACK) */
	CKR(as_done(&a), "assemble");
	memset(rdata, 0, sizeof rdata);
	memset(data, 0, sizeof data);
	if (c64) {
		le(rdata + 16, EIB + P_DATA_OFF + 0x20u, 8);
		le(rdata + 24, EIB + P_DATA_OFF + 0x40u, 8);
		le(data + 0x40, EIB + PE_TEXT_RVA + LOFF(&a, CB), 8);
	} else {
		le(rdata + 8, EIB + P_DATA_OFF + 0x20u, 4);
		le(rdata + 12, EIB + P_DATA_OFF + 0x40u, 4);
		le(data + 0x40, EIB + PE_TEXT_RVA + LOFF(&a, CB), 4);
	}
	pe_simple(&s, c64, &a, 0x1000);
	s.data = data;
	s.rdata = rdata;
	s.rdata_n = sizeof rdata;
	s.dir_rva[9] = PE_RDATA_RVA;
	s.dir_size[9] = c64 ? 40u : 24u;
	pe_run(&p, &s, 200000);
	CKR(p.e && rd32(p.e, D(0)) == 0x11u && rd32(p.e, D(4)) == 0x22u, "%s TLS marker %#x, entry saw it %#x (want 0x11, 0x22)", mname(c64),
	    p.e ? rd32(p.e, D(0)) : 0u, p.e ? rd32(p.e, D(4)) : 0u);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* ELF helpers: the data segment of an elf_write image whose text is under 0x1000 bytes and has no .rodata */
#define ED (ADV_BASE + 0x2000u)

static void h3_init(int c64)
{
	struct as a;
	struct elf_spec s;
	struct erun r;
	uint8_t data[0x400];
	enum { INIT = 1 };

	ROW_BEGIN("EMU-H3", "ELF .init_array runs before _start; a static-PIE relocates itself and runs");
	as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
	E(&a, 3, 0x8b, 0x04, 0x25); as_u32(&a, (uint32_t)ED + 0x100u);
	E(&a, 5, 0x3d, 0x11, 0, 0, 0);
	E(&a, 2, 0x75, 0x0b);
	E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, (uint32_t)ED + 0x104u); as_u32(&a, 0x22);
	EXIT(&a, c64);
	L(&a, INIT);
	E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, (uint32_t)ED + 0x100u); as_u32(&a, 0x11);
	RET(&a);
	CKR(as_done(&a), "assemble");
	memset(data, 0, sizeof data);
	le(data, ADV_BASE + ADV_TEXT + LOFF(&a, INIT), c64 ? 8u : 4u);
	x86_spec(&s, c64, &a);
	s.data = data;
	s.data_n = sizeof data;
	s.init_array_at = 0;
	s.init_array_n = 1;
	elf_run(&r, &s, 200000);
	CKR(r.e && rd32(r.e, ED + 0x100u) == 0x11u && rd32(r.e, ED + 0x104u) == 0x22u, "%s init marker %#x, _start saw it %#x (stop %s)", mname(c64),
	    r.e ? rd32(r.e, ED + 0x100u) : 0u, r.e ? rd32(r.e, ED + 0x104u) : 0u, r.e ? kgenome_emu_stop_name(r.stop) : "-");
	elf_free(&r);
	as_free(&a);
	ROW_END();
}

static void h3_pie(int c64)
{
	struct as a;
	struct elf_spec s;
	struct erun r;
	uint8_t data[0x400];
	uint8_t *img;
	uint32_t n;
	enum { HERE = 1 };

	ROW_BEGIN("EMU-H3", "");
	/* call HERE; HERE: pop ebx; sub ebx, HERE - 0 (ebx = the load address of the text's first byte); mov dword [ebx + (0x2000 - 0x1000) + 0x200], 0x33 */
	as_init(&a, 0x200, 0);
	E(&a, 5, 0xe8, 0, 0, 0, 0);
	L(&a, HERE);
	E(&a, 1, 0x5b);
	if (c64)
		E(&a, 1, 0x48);
	E(&a, 2, 0x81, 0xeb); as_u32(&a, LOFF(&a, HERE));      /* sub ebx/rbx, HERE */
	E(&a, 2, 0xc7, 0x83); as_u32(&a, 0x1000u + 0x200u); as_u32(&a, 0x4549505fu);  /* mov dword [ebx + data - text + 0x200], '_PIE' */
	EXIT(&a, c64);
	(void)as_done(&a);
	memset(data, 0, sizeof data);
	x86_spec(&s, c64, &a);
	s.static_exe = 1;
	s.data = data;
	s.data_n = sizeof data;
	img = elf_write(&s, &n);
	img[16] = 3;                                            /* ET_DYN: a static-PIE */
	memset(&r, 0, sizeof r);
	r.img = img;
	r.n = n;
	if (kgenome_elf_image_parse(kof_buf_make(img, n), itab_elf(&r.info), &r.obj)) {
		struct kgenome_budget bud;

		r.obj.file_header = &r.info;
		r.obj.obj_size = n;
		memset(&bud, 0, sizeof bud);
		bud.obj_size = n;
		bud.max_insn = 100000;
		r.e = kgenome_emu_unp_run(img, n, &r.info, &bud, &r.rep);
		r.stop = r.e ? kgenome_emu_last_stop(r.e) : r.rep.stop;
	}
	CKR(r.e && mem_has(r.e, (const uint8_t *)"_PIE", 4, 0), "%s static-PIE: its self-relocated store is in no written run (base %#llx, stop %s)", mname(c64),
	    (unsigned long long)r.rep.base, r.e ? kgenome_emu_stop_name(r.stop) : "-");
	elf_free(&r);
	as_free(&a);
	ROW_END();
}

static void h4(int c64)
{
	struct as a;
	struct elf_spec s;
	struct erun r;
	uint8_t data[0x100];
	const unsigned w = c64 ? 8u : 4u;
	enum { ENV = 1, ENVD, AUX, N1, N2, DONE };

	ROW_BEGIN("EMU-H4", "initial stack: argc/argv/envp NULL-terminated, AT_PAGESZ 4096, AT_RANDOM -> 16 readable bytes");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (c64) E(&a, 3, 0x48, 0x89, 0xe6); else E(&a, 2, 0x89, 0xe6);        /* mov esi, esp */
	if (c64) E(&a, 3, 0x48, 0x8b, 0x06); else E(&a, 2, 0x8b, 0x06);        /* mov eax, [esi] (argc) */
	ST_REG(&a, 0, 0, (uint32_t)ED);
	/* esi += w * (argc + 2): past argc, argv and its NULL */
	if (c64) E(&a, 5, 0x48, 0x8d, 0x74, 0xc6, 0x10); else E(&a, 4, 0x8d, 0x74, 0x86, 0x08);        /* lea esi, [esi + eax*w + 2w] */
	L(&a, ENV);
	if (c64) E(&a, 4, 0x48, 0x83, 0x3e, 0x00); else E(&a, 3, 0x83, 0x3e, 0x00);      /* cmp [esi], 0 */
	J8(&a, 0x74, ENVD);
	if (c64) E(&a, 4, 0x48, 0x83, 0xc6, 0x08); else E(&a, 3, 0x83, 0xc6, 0x04);
	J8(&a, 0xeb, ENV);
	L(&a, ENVD);
	if (c64) E(&a, 4, 0x48, 0x83, 0xc6, 0x08); else E(&a, 3, 0x83, 0xc6, 0x04);      /* past envp's NULL: auxv */
	L(&a, AUX);
	if (c64) E(&a, 3, 0x48, 0x8b, 0x06); else E(&a, 2, 0x8b, 0x06);        /* mov eax, [esi] (type) */
	if (c64) E(&a, 3, 0x48, 0x85, 0xc0); else E(&a, 2, 0x85, 0xc0);
	J8(&a, 0x74, DONE);
	E(&a, 3, 0x83, 0xf8, 6); J8(&a, 0x75, N1);              /* AT_PAGESZ */
	if (c64) E(&a, 4, 0x48, 0x8b, 0x56, 0x08); else E(&a, 3, 0x8b, 0x56, 0x04);      /* mov edx, [esi + w] */
	ST_REG(&a, 0, 2, (uint32_t)ED + 8u);
	L(&a, N1);
	E(&a, 3, 0x83, 0xf8, 25); J8(&a, 0x75, N2);             /* AT_RANDOM */
	if (c64) E(&a, 4, 0x48, 0x8b, 0x56, 0x08); else E(&a, 3, 0x8b, 0x56, 0x04);
	E(&a, 2, 0x8b, 0x0a); E(&a, 3, 0x8b, 0x4a, 0x0c);       /* read [edx] and [edx+12]: the 16 bytes are readable */
	MOV_R32(&a, 1, 1);
	ST_REG(&a, 0, 1, (uint32_t)ED + 16u);
	L(&a, N2);
	if (c64) E(&a, 4, 0x48, 0x83, 0xc6, 0x10); else E(&a, 3, 0x83, 0xc6, 0x08);
	J8(&a, 0xeb, AUX);
	L(&a, DONE);
	MOV_R32(&a, 1, 0x600d);
	ST_REG(&a, 0, 1, (uint32_t)ED + 24u);
	EXIT(&a, c64);
	CKR(as_done(&a), "assemble");
	memset(data, 0, sizeof data);
	x86_spec(&s, c64, &a);
	s.data = data;
	s.data_n = sizeof data;
	elf_run(&r, &s, 200000);
	CKR(r.e && rd32(r.e, ED + 24u) == 0x600d, "%s the walk of the stack did not end (stop %s)", mname(c64), r.e ? kgenome_emu_stop_name(r.stop) : "-");
	CKR(r.e && rd32(r.e, ED) < 1000u, "%s argc %u", mname(c64), r.e ? rd32(r.e, ED) : 0u);
	CKR(r.e && rd32(r.e, ED + 8u) == 4096u, "%s AT_PAGESZ %u (want 4096)", mname(c64), r.e ? rd32(r.e, ED + 8u) : 0u);
	CKR(r.e && rd32(r.e, ED + 16u) == 1u, "%s AT_RANDOM missing or unreadable", mname(c64));
	(void)w;
	elf_free(&r);
	as_free(&a);
	ROW_END();
}

static void h5(int c64)
{
	int k;

	ROW_BEGIN("EMU-H5", "malformed sections and segments: loaded as the OS would and run, or refused with the anomaly said");
	for (k = 0; k < 2; k++) {
		struct as a;
		struct pe_spec s;
		struct prun p;
		uint8_t *img;

		as_init(&a, 0x200, EIB + PE_TEXT_RVA);
		MOV_R32(&a, 0, 0x600d);
		ST_REG(&a, 0, 0, D(0));
		PE_EXIT(&a, c64);
		(void)as_done(&a);
		pe_simple(&s, c64, &a, 0x1000);
		/* write, then patch the section header: k 0: .text VirtualSize 0; k 1: .data VirtualSize 0x10 under its RawSize */
		memset(&p, 0, sizeof p);
		img = pe_write(&s, &p.n);
		if (c64)
			le(img + 0x80u + 24u + 24u, EIB, 8);
		le(img + 0x80u + 24u + (c64 ? 240u : 224u) + (k ? 80u : 0u) + 8u, k ? 0x10u : 0u, 4);
		p.img = img;
		p.ib = EIB;
		p.parsed = kgenome_pe_image_parse(kof_buf_make(img, p.n), itab_pe(&p.info), &p.obj);
		p.obj.file_header = &p.info;
		p.obj.obj_size = p.n;
		if (p.parsed) {
			struct kgenome_emu_unp_pe_req rq;
			struct kgenome_budget bud;

			memset(&bud, 0, sizeof bud);
			bud.obj_size = p.n;
			bud.max_insn = 100000;
			memset(&rq, 0, sizeof rq);
			rq.file = img;
			rq.n = p.n;
			rq.info = &p.info;
			rq.bud = &bud;
			rq.rep = &p.rep;
			{
				struct kgenome_pe_imptab imp;

				/* the object's one import table, made once by the builder the engine uses and handed over (PIPE-2: the run builds none) */
				kgenome_pe_imptab_build_led(kof_buf_make(rq.file, rq.n), rq.info, &imp, NULL);
				rq.imports = &imp;
				p.e = kgenome_emu_unp_run_pe(&rq);
				kgenome_pe_imptab_free(&imp);
			}
			p.stop = p.e ? kgenome_emu_last_stop(p.e) : p.rep.stop;
		}
		CKR(p.e && rd32(p.e, D(0)) == 0x600d, "%s PE %s: not loaded and run as Windows would (machine %d, stop %s)", mname(c64),
		    k ? ".data RawSize > VirtualSize" : ".text VirtualSize 0", p.e != NULL, p.e ? kgenome_emu_stop_name(p.stop) : "-");
		pe_free(&p);
		as_free(&a);
	}
	{
		struct as a;
		struct elf_spec s;
		struct erun r;
		uint8_t *img;
		const uint32_t ph1 = c64 ? 64u + 56u : 52u + 32u;       /* the code segment (after PT_INTERP) */

		as_init(&a, 0x100, ADV_BASE + ADV_TEXT);
		MOV_R32(&a, 0, 0x600d);
		ST_REG(&a, 0, 0, (uint32_t)(ADV_BASE + 0x2000u));
		EXIT(&a, c64);
		(void)as_done(&a);
		x86_spec(&s, c64, &a);
		s.data = (const uint8_t *)"\0\0\0\0\0\0\0\0";
		s.data_n = 8;
		memset(&r, 0, sizeof r);
		img = elf_write(&s, &r.n);
		le(img + ph1 + (c64 ? 40u : 20u), ADV_TEXT + 4u, c64 ? 8u : 4u);    /* p_memsz under p_filesz */
		r.img = img;
		if (kgenome_elf_image_parse(kof_buf_make(img, r.n), itab_elf(&r.info), &r.obj)) {
			struct kgenome_budget bud;

			r.obj.file_header = &r.info;
			r.obj.obj_size = r.n;
			memset(&bud, 0, sizeof bud);
			bud.obj_size = r.n;
			bud.max_insn = 100000;
			r.e = kgenome_emu_unp_run(img, r.n, &r.info, &bud, &r.rep);
			r.stop = r.e ? kgenome_emu_last_stop(r.e) : r.rep.stop;
		}
		CKR((r.e && rd32(r.e, ADV_BASE + 0x2000u) == 0x600d) || (r.info.anomalies & KGENOME_ELF_ANOM_SEG_FILESZ_GT_MEM),
		    "%s ELF p_filesz > p_memsz: neither run (machine %d) nor the anomaly said (%#llx)", mname(c64), r.e != NULL,
		    (unsigned long long)r.info.anomalies);
		elf_free(&r);
		as_free(&a);
	}
	ROW_END();
}

static void g8_vdso(void)
{
	struct as a;
	struct elf_spec s;
	struct erun r;
	struct kgenome_emu_syscall l[KGENOME_EMU_SYSLOG];
	unsigned n, i, hit = 0;

	ROW_BEGIN("EMU-G8", "");
	as_init(&a, 0x100, ADV_BASE + ADV_TEXT);
	MOV_R32(&a, 0, 20);
	E(&a, 7, 0x65, 0xff, 0x15, 0x10, 0, 0, 0);              /* call *%gs:0x10 */
	EXIT(&a, 0);
	(void)as_done(&a);
	x86_spec(&s, 0, &a);
	elf_run(&r, &s, 100000);
	n = r.e ? kgenome_emu_syscall_log(r.e, l, KGENOME_EMU_SYSLOG) : 0u;
	for (i = 0; i < n; i++)
		hit |= l[i].nr == 20u;
	CKR(hit, "i386 call *%%gs:0x10 (vDSO): getpid not logged (stop %s, %u syscalls)", r.e ? kgenome_emu_stop_name(r.stop) : "-", n);
	elf_free(&r);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of its sink (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT EMU-TLSRUN (2026-12-01, M): row EMU-H2 pins it */
	{ "EMU-H2", "EMU-TLSRUN" },
	/* KNOWN DEFECT EMU-INITARRAY (2026-12-01, M): row EMU-H3 pins it */
	{ "EMU-H3", "EMU-INITARRAY" },
	/* KNOWN DEFECT EMU-AUXV (2026-12-01, M): row EMU-H4 pins it */
	{ "EMU-H4", "EMU-AUXV" },
	/* KNOWN DEFECT EMU-AUXV (2026-12-01, M): row EMU-G8 pins it */
	{ "EMU-G8", "EMU-AUXV" },
};

int main(void)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	h1();
	for (c64 = 0; c64 < 2; c64++) {
		h2(c64);
		h3_init(c64);
		h3_pie(c64);
		h4(c64);
		h5(c64);
	}
	g8_vdso();
	return adv_summary("emu_adv_loader");
}
