#define _GNU_SOURCE   /* kof_memmem's POSIX branch calls the real memmem */
/*
 * emu_unpack_pe.c - the PE run: patches to the image, then the run itself.
 * Part of the emulated unpack; see emu_unpack.h for what it is for and emu_unpack_private.h for what the
 * files share.
 */
#include "emu_unpack_private.h"
#include "emu_private.h"      /* kgenome_emu_libcmp_arm: the library-base compare is armed with the handover */

/*
 * The image with the declared patches applied, as a private copy - or NULL when
 * there is nothing to apply or no memory for a copy, in which case the run goes
 * ahead on the unpatched bytes rather than not at all. Every occurrence inside
 * a section's file bytes is replaced (a pattern that matches twice is two
 * places the same check lives), in section order, and a pattern is looked for
 * only INSIDE a section: a match straddling two is not code.
 */
static uint8_t *apply_patches(const uint8_t *file, uint64_t n,
			      const struct kgenome_pe_info *info,
			      const struct kgenome_emu_decl *decl)
{
	uint8_t *c = malloc((size_t)n);
	uint32_t k, i;
	int hit = 0;

	if (!c)
		return NULL;
	memcpy(c, file, (size_t)n);
	for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
		const struct kgenome_pe_sec *s = &info->sec[i];
		uint64_t off = s->file_off, len = s->file_size, at;

		if (off >= n)
			continue;
		if (len > n - off)
			len = n - off;
		for (k = 0; k < decl->n_patch && k < KGENOME_EMU_PATCH_MAX; k++) {
			const struct kgenome_emu_patch *p = &decl->patch[k];

			if (!p->n || p->n > KGENOME_EMU_PATCH_LEN || len < p->n)
				continue;
			for (at = 0; at + p->n <= len; at++)
				if (c[off + at] == p->find[0] &&
				    !memcmp(c + off + at, p->find, p->n)) {
					memcpy(c + off + at, p->rep, p->n);
					at += p->n - 1u;
					hit = 1;
				}
		}
	}
	if (!hit) {
		free(c);
		return NULL;
	}
	return c;
}

/*
 * THE STEPS OF kgenome_emu_unp_run_pe, in the order it takes them. Each is the
 * statements that used to sit inline, moved whole: nothing here is asked twice
 * and the order is the order the run depends on (the stack before the thread
 * block before the libraries before the import table; the watches before the
 * seeding; what a module asked to be paused on, last).
 */

/* Step 1: the headers and the sections, or the flat map when none could be. 0: nothing mapped. */
static int pe_map_image(struct kgenome_emu *e, const uint8_t *img, uint64_t n,
			const struct kgenome_pe_info *info, uint64_t base,
			struct kgenome_emu_unp_map *m)
{
	uint32_t i;

	/*
	 * THE HEADERS ARE MAPPED, and that is not tidiness.
	 *
	 * A PE is mapped from its first byte: the MZ header, the NT headers
	 * and the section table are all readable at ImageBase in a real
	 * process, and stubs read them. The ones that matter here walk their
	 * own section table to find the compressed stream - the PE analogue of
	 * the AT_PHDR trick the ELF path had to be taught - and a stub that
	 * finds zeros where its section table should be unpacks nothing, with
	 * no fault and no message.
	 */
	if (info->size_of_headers && info->size_of_headers <= n) {
		struct kgenome_emu_unp_extent x;

		memset(&x, 0, sizeof x);
		x.va = base;
		x.file_size = x.mem_size = info->size_of_headers;
		x.perm = KGENOME_EMU_R;
		(void)kgenome_emu_unp_map_extent(e, m, img, n, &x);
	}

	for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
		const struct kgenome_pe_sec *s = &info->sec[i];
		struct kgenome_emu_unp_extent x;

		if (!s->mem_rva && !s->file_size)
			continue;
		memset(&x, 0, sizeof x);
		x.va = base + s->mem_rva;
		x.off = s->file_off;
		x.file_size = s->file_size;
		x.code = kgenome_pe_sec_is_code(info, s);
		/*
		 * VirtualSize governs the MAPPING and SizeOfRawData the
		 * CONTENT, and a packer's output is where they differ most:
		 * the section its payload decompresses into has a large
		 * VirtualSize and no file bytes at all. Mapping only the raw
		 * size would leave the stub writing into nothing.
		 */
		x.mem_size = s->mem_size;
		/*
		 * EXECUTABLE WHATEVER THE SECTION SAYS.
		 *
		 * A section's characteristics describe what the LOADER sets,
		 * and a packed image's stub changes it the moment it runs -
		 * every one of them calls VirtualProtect on the section it
		 * decompresses into. Enforcing the file's word about it buys
		 * nothing and costs runs: measured, a VMProtect stub jumps
		 * from its entry point into a section this engine had
		 * reconstructed as data, and the run ended there after 22
		 * instructions. The section flags of a REBUILT image are a
		 * reconstruction anyway - they are this engine's guess about
		 * content, not the original loader's word about permission.
		 *
		 * The execute check in the interpreter is still worth having,
		 * and still fires where it was written for: the fabricated
		 * library images, whose headers a guest reaches only by
		 * resolving an export this build does not have.
		 */
		x.perm = kgenome_emu_unp_perm_of_pe(s->perm) | KGENOME_EMU_X;
		(void)kgenome_emu_unp_map_extent(e, m, img, n, &x);
	}

	/*
	 * THE FAIL-SAFE, and the reasoning is the ELF one unchanged - see
	 * kgenome_emu_unp_map_flat.
	 */
	if (!m->mapped && !kgenome_emu_unp_map_flat(e, m, base, img, n))
		return 0;
	return 1;
}

/* Step 2: the entry point, or the reason there is none (rep->refused). 0: refuse. */
static int pe_entry_point(const struct kgenome_pe_info *info, uint64_t base,
			  struct kgenome_emu_unp_map *m, struct kgenome_emu_unp_report *rep,
			  uint64_t *out)
{
	/* The rules are the ELF image's word for word - see
	 * kgenome_emu_unp_map_entry; a PE's flat map is held to the range it
	 * mapped, which an ELF's is not. Where: the image's first start point
	 * (info->starts, pe_kind.c: the entry, else a TLS callback). */
	return kgenome_emu_unp_map_entry(m, info->starts.n ? base + info->starts.v[0].at : 0, 0, rep, out);
}

/* Where a TLS thunk goes: the page after the image, when nothing is mapped there (else the callbacks are not run, and the run starts at the entry). */
enum { PE_THUNK_MAX = 0x400 };

/* The loader runs every TLS callback (DLL_PROCESS_ATTACH) before the entry, and so does the run: a small guest routine calls each one
 * with (base, 1, 0), restores the stack a cdecl callback left behind, and jumps to the entry. Not with an OEP declared: a protector's
 * callbacks are what the OEP gate looks past (pe_tls_skip). */
static void pe_tls_thunk(struct kgenome_emu *e, const struct kgenome_pe_info *info, uint64_t base, unsigned bits,
			 uint64_t entry)
{
	static const uint8_t pro32[] = { 0x55, 0x89, 0xe5 }, pro64[] = { 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xf0, 0x48, 0x83, 0xec, 0x20 };
	static const uint8_t epi32[] = { 0x89, 0xec, 0x5d, 0xb8 }, epi64[] = { 0x48, 0x89, 0xec, 0x5d, 0x48, 0xb8 };
	const int w = bits == 64;
	const uint64_t at = base + ((info->size_of_image + KGENOME_EMU_PAGE - 1u) & ~(uint64_t)(KGENOME_EMU_PAGE - 1u));
	uint8_t c[PE_THUNK_MAX];
	unsigned o = 0, k, calls = 0;

	if (!info->starts.n || info->starts.v[0].src != KGENOME_START_ENTRY || (!w && at + KGENOME_EMU_PAGE > 0xffffffffull))
		return;
	memcpy(c, w ? pro64 : pro32, w ? sizeof pro64 : sizeof pro32);
	o = w ? sizeof pro64 : sizeof pro32;
	for (k = 1; k < info->starts.n; k++) {
		if (info->starts.v[k].src != KGENOME_START_TLS)
			continue;
		if (w) {
			c[o++] = 0x48; c[o++] = 0xb9; o = kgenome_emu_unp_thunk_put(c, o, base, 8);                 /* mov rcx, base */
			c[o++] = 0xba; o = kgenome_emu_unp_thunk_put(c, o, 1, 4);                                   /* mov edx, 1 */
			c[o++] = 0x45; c[o++] = 0x31; c[o++] = 0xc0;                                   /* xor r8d, r8d */
			c[o++] = 0x48; c[o++] = 0xb8; o = kgenome_emu_unp_thunk_put(c, o, base + info->starts.v[k].at, 8);
		} else {
			c[o++] = 0x6a; c[o++] = 0x00; c[o++] = 0x6a; c[o++] = 0x01;                    /* push 0; push 1 */
			c[o++] = 0x68; o = kgenome_emu_unp_thunk_put(c, o, base, 4);                                /* push base */
			c[o++] = 0xb8; o = kgenome_emu_unp_thunk_put(c, o, base + info->starts.v[k].at, 4);
		}
		c[o++] = 0xff; c[o++] = 0xd0;                                                          /* call eax / rax */
		calls++;
	}
	if (!calls)
		return;
	memcpy(c + o, w ? epi64 : epi32, w ? sizeof epi64 : sizeof epi32);
	o += w ? (unsigned)sizeof epi64 : (unsigned)sizeof epi32;
	o = kgenome_emu_unp_thunk_put(c, o, entry, w ? 8u : 4u);
	c[o++] = 0xff; c[o++] = 0xe0;                                                                  /* jmp eax / rax */
	if (kgenome_emu_map(e, at, c, o, KGENOME_EMU_PAGE, KGENOME_EMU_R | KGENOME_EMU_X))
		kgenome_emu_set_rip(e, at);
}

/* Step 3: the stack, the thread block, the libraries and the import table. 0: the run is not worth starting. */
static int pe_build_guest(struct kgenome_emu *e, const uint8_t *file, uint64_t n,
			  const struct kgenome_pe_info *info,
			  const struct kgenome_pe_imptab *imports,
			  uint64_t base, unsigned bits)
{

	if (!kgenome_emu_unp_build_stack_pe(e, bits)) {
		return 0;
	}
	/*
	 * AND THE THREAD BLOCK, which the stack alone is not. See kgenome_emu_unp_build_teb_pe
	 * for the measurement that says this belongs here; a failure to map it
	 * is a failure of the run, because a guest that reads gs:[0x30] against
	 * a base of zero faults on data the host chose not to provide rather
	 * than on anything the file did.
	 */
	if (!kgenome_emu_unp_build_teb_pe(e, bits, base,
			  (bits == 32 ? KGENOME_EMU_UNP_STACK_TOP_32 : KGENOME_EMU_UNP_STACK_TOP) -
			  (uint64_t)KGENOME_EMU_UNP_STACK_PAGES * KGENOME_EMU_PAGE,
			  bits == 32 ? KGENOME_EMU_UNP_STACK_TOP_32 : KGENOME_EMU_UNP_STACK_TOP)) {
		return 0;
	}
	/*
	 * AND THE ONE LIBRARY, AND THE THUNKS THAT POINT INTO IT.
	 *
	 * In that order, because the thunks are filled with addresses inside
	 * the image the line above maps. Neither is fatal to skip - a guest
	 * that never asks for kernel32 never notices either - but a failure
	 * here means the host could not map two pages, and a run under that
	 * much memory pressure is not one worth starting.
	 */
	{
		unsigned mi;

		kgenome_emu_win_setup(e, base);
		/*
		 * kernel32 must map or the run is pointless - it is what every
		 * stub asks for. The rest are best effort: a library that
		 * could not be mapped is one the guest is told it does not
		 * have, which is a true answer and a visible one.
		 */
		for (mi = 0; mi < kgenome_emu_win_mod_count(); mi++)
			if (!kgenome_emu_unp_build_module_pe(e, bits, mi) &&
			    mi == KGENOME_EMU_WIN_MOD_K32) {
				return 0;
			}
		{
			unsigned nf;

			/* the object's table, checked of these bytes before the machine was made (kgenome_emu_unp_run_pe) */
			nf = kgenome_emu_unp_fill_iat_pe(e, imports, kof_buf_make(file, n),
					 info, base, bits);

			KOF_TRACE("[emu] iat filled=%u dir=%#llx\n", nf,
					(unsigned long long)
					info->dir[KGENOME_PE_DIR_IMPORT].rva);
		}
	}
	return 1;
}

/* Step 4: where the program will be when the loader is done: the watches. */
void kgenome_emu_unp_pe_oep_file(const struct kgenome_pe_info *info, struct kgenome_emu_oep_file *out)
{
	const uint32_t sc = info ? info->sec_count : 0u;

	memset(out, 0, sizeof *out);
	if (!sc)
		return;
	out->sec0_mem = info->sec[0].mem_size;
	out->sec0_raw = info->sec[0].file_size;
	/* the dumper's FThemidaV2BySections */
	out->v2_by_sections = sc >= 2u && sc <= KGENOME_PE_MAX_SECTIONS && info->sec[sc - 1u].mem_size == 0x1000u &&
			      info->sec[sc - 1u].file_size == 0x1000u && info->sec[sc - 2u].mem_size == 0x1000u;
}

/* PE32's BaseOfData (the optional header's eighth dword), 0 when the header does not hold one: the end of the i386
 * dumper's code guard (InstallCodeSectionGuard: section 0 to BaseOfData). */
static uint64_t pe32_base_of_data(const uint8_t *file, uint64_t n)
{
	uint64_t lf;

	if (n < 0x40u)
		return 0;
	lf = kof_ld_le32(file + 0x3cu);
	if (lf > n || n - lf < 24u + 28u || kof_ld_le16(file + lf + 24u) != 0x10bu)
		return 0;
	return kof_ld_le32(file + lf + 24u + 24u);
}

static void pe_watch_handover(struct kgenome_emu *e, const struct kgenome_pe_info *info,
			      uint64_t base, const struct kgenome_emu_oep *oep,
			      unsigned n_oep, const struct kgenome_emu_oep_file *oep_file, uint64_t bod)
{
	uint32_t i;

	/*
	 * AND WHERE THE PROGRAM WILL BE WHEN THE LOADER IS DONE.
	 *
	 * A section with a VirtualSize and no SizeOfRawData is a region the
	 * file declares and does not supply - so nothing but the run can put
	 * code in it, and a fetch from one is the loader handing over. See
	 * kgenome_emu_watch_exec, which carries the argument and the attribution
	 * for where the idea came from.
	 *
	 * NOT THE SECTION THE ENTRY POINT IS IN, even when that one is hollow
	 * too: the run starts there, so watching it would stop on the first
	 * instruction.
	 */
	/*
	 * ONLY WHEN THE HOLLOW SECTIONS ARE THE PROGRAM, which is not every
	 * file that has one.
	 *
	 * The shape this is for puts the whole image inside the section the
	 * entry point is in and leaves the originals with a size and no bytes:
	 * then a fetch from one of them is the loader handing over. The other
	 * shape - SecureEngine's - is the reverse. Its `.themida` is the
	 * hollow one and it holds the LOADER, while the program sits in the
	 * sections that do have bytes, encrypted. Watching hollow sections
	 * there stops the run on the loader's first instruction, which is the
	 * opposite of the intent.
	 *
	 * The discriminator is where the file's raw bytes are: in the first
	 * shape the entry section holds almost all of them, in the second it
	 * does not. That is the same test bases/unp/hollow_pe.c is built on.
	 */
	/*
	 * WHAT THE MODULE SAID, FIRST, because it knows the container and this
	 * file does not. The structural rule below is the fallback for an
	 * object no module spoke for.
	 */
	for (i = 0; i < n_oep; i++)
		if (oep[i].len) {
			kgenome_emu_watch_exec(e, base + oep[i].rva,
					   base + oep[i].rva + oep[i].len);
			/*
			 * AND THE SAME RANGES WATCHED FOR WRITES.
			 *
			 * A module naming these is saying "the program will be
			 * here", and for a protector that means two different
			 * things at two different times: the loader DECRYPTS
			 * into them and only then JUMPS into them. The exec
			 * watch catches the jump; this catches the decryption,
			 * which happens first and happens even when the jump
			 * never does. See kgenome_emu_watch_write.
			 */
			kgenome_emu_watch_write(e, base + oep[i].rva,
					    base + oep[i].rva + oep[i].len);
		}
	/*
	 * AND THE LOADER'S LIBRARY-BASE COMPARE, ANSWERED (emu_libcmp.c): only where a module said what the program
	 * is, so that what is not the program - where the compare lives - is known; only i386, the one width the
	 * dumper's compare patterns exist for. The sections handed over are the image's sections outside every
	 * declared range.
	 */
	/*
	 * AND, FOR AN amd64 PROGRAM, A GUARD OVER ITS CODE: the last two data accesses the protector makes into it,
	 * which is how a dumper finds a start that is virtualised and stolen (it read the `jmp` the VM replaced) -
	 * see pe_oep_repair. The range is the dumper's: section 0 to its size of code.
	 */
	if (n_oep && info->pe32_plus && info->sec_count) {
		e->gd.on = 1;
		e->gd.lo = base + info->sec[0].mem_rva;
		e->gd.hi = e->gd.lo + (info->size_of_code ? info->size_of_code : info->sec[0].mem_size);
		e->gd.img_hi = base + info->size_of_image;
	}
	/*
	 * AND FOR AN i386 PROGRAM THE SAME GUARD, ITS ACCESSES KEPT (THM7): section 0 to BaseOfData, every access the
	 * protector makes into it once the dumper's guard would be installed (kgenome_emu_libcmp_guarded) - the call
	 * sites it writes (FixupAPICallSites) and the first of them (DetermineIATAddress's ScanData).
	 */
	if (n_oep && !info->pe32_plus && info->sec_count && bod > info->sec[0].mem_rva) {
		e->gd.on = 1;
		e->gd.list = 1;
		e->gd.lo = base + info->sec[0].mem_rva;
		e->gd.hi = base + bod;
		e->gd.img_hi = base + info->size_of_image;
	}
	if (n_oep && !info->pe32_plus) {
		uint64_t sec[KGENOME_PE_MAX_SECTIONS][2];
		uint8_t nm[KGENOME_PE_MAX_SECTIONS][8];
		unsigned ns = 0, k;
		/* what the protected file's header says (see struct kgenome_emu_oep_file): the ranges' own file when the
		 * caller carried it, else this one */
		struct kgenome_emu_oep_file ff;

		if (oep_file)
			ff = *oep_file;
		else
			kgenome_emu_unp_pe_oep_file(info, &ff);

		for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
			const struct kgenome_pe_sec *s = &info->sec[i];
			int prog = 0;

			if (!s->mem_size)
				continue;
			for (k = 0; k < n_oep; k++)
				if (oep[k].len && oep[k].rva < s->mem_rva + s->mem_size && oep[k].rva + oep[k].len > s->mem_rva)
					prog = 1;
			if (prog)
				continue;
			sec[ns][0] = base + s->mem_rva;
			sec[ns][1] = base + s->mem_rva + s->mem_size;
			memcpy(nm[ns], s->name, 8u);
			ns++;
		}
		(void)kgenome_emu_libcmp_arm(e, &(const struct kgenome_emu_libcmp_req){ .img_lo = base,
					     .img_hi = base + info->size_of_image,
					     .compressed = ff.sec0_mem != ff.sec0_raw,
					     .sec = (const uint64_t (*)[2])sec, .name = (const uint8_t (*)[8])nm, .n_sec = ns,
					     .base1 = ff.sec0_mem, .v2_by_sections = ff.v2_by_sections });
	}

	if (!n_oep)
	{
		uint64_t raw_other = 0, raw_entry = 0;

		for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
			if (i == info->entry_sec)
				raw_entry = info->sec[i].file_size;
			else
				raw_other += info->sec[i].file_size;
		}
		if (raw_entry && raw_other * 20u <= raw_entry)
			for (i = 0; i < info->sec_count &&
				    i < KGENOME_PE_MAX_SECTIONS; i++) {
				const struct kgenome_pe_sec *s = &info->sec[i];

				if (i == info->entry_sec || s->file_size ||
				    !s->mem_size)
					continue;
				kgenome_emu_watch_exec(e, base + s->mem_rva,
						   base + s->mem_rva +
						   s->mem_size);
			}
	}
}

/*
 * Step 4b: THE PE-HEADER ANTI-DUMP, answered as the dumper's TMInit answers it, for a program a module declared: the
 * second character of the third section's name in the image's header becomes 'p' before the first instruction -
 * on i386 always, on amd64 only when it is an 'i' (".idata" read as ".pdata"). The header the run maps is the file's,
 * so the byte is found there and written into the guest; the image rebuild writes a header of its own.
 */
static void pe_antidump(struct kgenome_emu *e, const uint8_t *file, uint64_t n, uint64_t base,
			const struct kgenome_pe_info *info)
{
	static const uint8_t p = 'p';
	uint64_t lf, at;

	if (n < 0x40u || info->sec_count < 3u)
		return;
	lf = kof_ld_le32(file + 0x3cu);
	if (lf > n || n - lf < 24u)
		return;
	at = lf + 24u + kof_ld_le16(file + lf + 20u) + 2u * 40u + 1u;
	if (at >= n || at >= info->header_end)
		return;
	if (info->pe32_plus && file[at] != 'i')
		return;
	if (kgenome_emu_write(e, base + at, &p, 1u))
		KOF_TRACE("[oep] the header's anti-dump byte at %#llx is 'p' (was %#x)\n", (unsigned long long)(base + at),
			  (unsigned)file[at]);
}

/* Step 5: the run's own state: the image, the stack range, the stages, rip and the seeds. */
/* What step 5 needs, as one request: the image, where it is and how wide, where to start, and whether a
 * module declared the program's ranges (then the generic handover test is off: the module knows). */
struct pe_run_req {
	const uint8_t                *file;
	uint64_t                      n;
	const struct kgenome_pe_info *info;
	uint64_t                      base, idle, entry;
	unsigned                      bits, n_oep;
};

static void pe_set_run_state(struct kgenome_emu *e, const struct pe_run_req *rq)
{
	const uint8_t *file = rq->file;
	const uint64_t n = rq->n, base = rq->base, idle = rq->idle, entry = rq->entry;
	const struct kgenome_pe_info *info = rq->info;
	const unsigned bits = rq->bits, n_oep = rq->n_oep;
	uint32_t i;

	kgenome_emu_set_self(e, file, n);
	if (idle)
		kgenome_emu_set_idle(e, idle);
	kgenome_emu_count_mod_reads(e, 1);
	/* The stub's own section, so a jump it makes inside itself is not read
	 * as a handover - see kgenome_emu_set_stub_range. */
	if (info->entry_sec < info->sec_count) {
		const struct kgenome_pe_sec *es = &info->sec[info->entry_sec];

		kgenome_emu_set_stub_range(e, base + es->mem_rva,
				       base + es->mem_rva + es->mem_size);
	}
	/* And the image itself, so the run can dump it at the handover rather
	 * than at its end - see the write-then-execute snapshot in emu_run_private.h. */
	{
		uint64_t hi = 0;
		uint32_t si;

		for (si = 0; si < info->sec_count &&
			     si < KGENOME_PE_MAX_SECTIONS; si++) {
			uint64_t end = info->sec[si].mem_rva +
				       info->sec[si].mem_size;

			if (end > hi)
				hi = end;
		}
		if (hi) {
			kgenome_emu_set_image_range(e, base, base + hi);
			/* And the handover test, which needs that range - see
			 * kgenome_emu_set_oep_watch. */
			/* A module that declared where the program is ends the run there and nowhere else: the generic
			 * test (a balanced jump into written code) fires on the loader's own stage transfers - measured on
			 * five Themida samples, at 22-72 million instructions, every time inside the loader. */
			kgenome_emu_set_oep_watch(e, n_oep ? 0 : 1);
		}
	}
	{
		uint64_t top = bits == 32 ? KGENOME_EMU_UNP_STACK_TOP_32 : KGENOME_EMU_UNP_STACK_TOP;

		kgenome_emu_set_stack_range(e,
			top - (uint64_t)KGENOME_EMU_UNP_STACK_PAGES * KGENOME_EMU_PAGE, top);
	}
	/*
	 * EVERY SECTION IS A STAGE TO WATCH, and the entry point's is marked
	 * as already seen because the run begins in it. See kgenome_emu_hop_add.
	 */
	for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
		const struct kgenome_pe_sec *hs = &info->sec[i];

		if (!hs->mem_size)
			continue;
		kgenome_emu_hop_add(e, base + hs->mem_rva,
				base + hs->mem_rva + hs->mem_size,
				i == info->entry_sec);
	}
	kgenome_emu_set_rip(e, entry);

	/*
	 * The same seeding as the ELF path and for the same family of decoders
	 * that index off whatever register the caller left pointing at them.
	 * RSP and RBP are excluded: kgenome_emu_unp_build_stack_pe just set them.
	 */
	{
		static const unsigned seed[] = {
			KGENOME_EMU_RAX, KGENOME_EMU_RCX, KGENOME_EMU_RDX, KGENOME_EMU_RBX,
			KGENOME_EMU_RSI, KGENOME_EMU_RDI
		};
		unsigned k;

		for (k = 0; k < sizeof seed / sizeof seed[0]; k++)
			kgenome_emu_set_reg(e, seed[k], entry);
	}
	/*
	 * A DLL'S ENTRY IS DllMain(hinstDLL, DLL_PROCESS_ATTACH, lpReserved), and the loader calls it so: the
	 * image base, 1, 0 - in rcx, rdx, r8 on amd64 and above the return address on i386 (stdcall). It was
	 * started like an EXE's entry, with the seed above in every register, and a protector's DLL stub that
	 * reads its own module handle from the first argument (a dumper stages exactly this call before it runs a
	 * protected DLL: "newer ones crash without it") read the entry address instead. IMAGE_FILE_DLL (0x2000).
	 */
	if (info->characteristics & 0x2000u) {
		if (bits == 64) {
			kgenome_emu_set_reg(e, KGENOME_EMU_RCX, base);
			kgenome_emu_set_reg(e, KGENOME_EMU_RDX, 1u);
			kgenome_emu_set_reg(e, KGENOME_EMU_R8, 0u);
		} else {
			const uint64_t sp = kgenome_emu_get_reg(e, KGENOME_EMU_RSP);
			const uint32_t a[3] = { (uint32_t)base, 1u, 0u };

			(void)kgenome_emu_write(e, sp + 4u, a, (unsigned)sizeof a);
		}
	}
}

/* Step 6: what a module asked to be paused on, set last. */
static void pe_declare_watches(struct kgenome_emu *e, const struct kgenome_emu_decl *decl,
			       struct kgenome_emu_unp_report *rep)
{
	unsigned k;
	uint32_t n_iw, n_shim;

	/*
	 * AND WHAT A MODULE ASKED TO BE PAUSED ON, set last so that everything
	 * the setup does is behind it - see kgenome_emu_watch_insn.
	 */
	if (!decl)
		return;
	/* The counts are the caller's and the arrays are not: read no further than they go,
	 * and say how many declarations that left out. */
	n_iw = decl->n_iw < KGENOME_EMU_INSN_WATCH_MAX ? decl->n_iw : KGENOME_EMU_INSN_WATCH_MAX;
	n_shim = decl->n_shim < KGENOME_EMU_SHIM_MAX ? decl->n_shim : KGENOME_EMU_SHIM_MAX;
	if (rep)
		rep->decl_cut += (decl->n_iw - n_iw) + (decl->n_shim - n_shim) +
				 (decl->n_patch > KGENOME_EMU_PATCH_MAX ? decl->n_patch - KGENOME_EMU_PATCH_MAX : 0u);
	for (k = 0; k < n_iw; k++)
		kgenome_emu_watch_insn(e, decl->iw[k].b, decl->iw[k].n);
	if (n_iw)
		kgenome_emu_watch_insn_len(e, decl->iw_len);
	for (k = 0; k < n_shim; k++)
		(void)kgenome_emu_shim_api(e, decl->shim[k].name, decl->shim[k].ret);
}

/* Step 7 is the run (kgenome_emu_unp_emu_run_while_producing); step 8: what it says about itself. */
static void pe_report(struct kgenome_emu *e, struct kgenome_emu_unp_report *rep,
		      enum kgenome_emu_stop st, uint64_t entry, int improvised)
{
	uint64_t xl = 0, xb = kgenome_emu_exc_scratch(e, &xl);
	uint32_t it = 0, k = 0;
	uint64_t va, len;
	const uint8_t *bytes;

	if (rep) {
		rep->stop = st;
		/* Where the host wrote the exception records, so the
		 * harvest can skip them. See kgenome_emu_unp_report. */
		rep->exc_lo = xb;
		rep->exc_hi = xb ? xb + xl : 0;
		rep->insn = kgenome_emu_insn_count(e);
		rep->entry = entry;
		rep->improvised = improvised;
		rep->detail = kgenome_emu_stop_detail(e);
		rep->unmodelled = kgenome_emu_unmodelled_calls(e);
		/*
		 * A fault at the sentinel is the stub RETURNING, which
		 * is how a PE entry point finishes - see
		 * kgenome_emu_unp_report.returned. Read off rip rather
		 * than out of `detail`, because a number is a fact and
		 * a message is a sentence somebody may reword.
		 */
		rep->returned = st == KGENOME_EMU_STOP_FAULT &&
				kgenome_emu_rip(e) == KGENOME_EMU_UNP_PE_RET_MAGIC;
		for (it = 0; kgenome_emu_next_snapshot(e, &it, &va, &bytes,
						   &len); )
			k++;
		rep->images = k;
		for (it = 0, k = 0;
		     kgenome_emu_next_written(e, &it, &va, &bytes, &len); )
			k++;
		rep->written = k;
	}
}

/*
 * Step 0 (EA8): THE MACHINE THE OBJECT ALREADY HAS, carried on - or NULL, and then it has been freed
 * and the caller builds one. It is carried on only when nothing this request declares would have
 * changed it before its first instruction (a patch is applied to the image, a watch and a shim are
 * armed before the run, a program range turns the generic handover test off), and only when it was
 * built from these bytes. The new owner's ceiling is the whole run's, counted from the entry, so a
 * carried run stops where a machine built for this request would have stopped.
 */
static struct kgenome_emu *pe_resume(const struct kgenome_emu_unp_pe_req *rq, const struct kgenome_emu_cfg *cfg)
{
	struct kgenome_emu_unp_kept *k = rq->resume;
	const struct kgenome_emu_decl *decl = rq->decl;
	struct kgenome_emu_unp_report *rep = rq->rep;
	struct kgenome_emu *e = k->em;
	enum kgenome_emu_stop st;
	int go;

	k->em = NULL;
	if (!e)
		return NULL;
	if (k->file != rq->file || k->n != rq->n || rq->n_oep ||
	    (decl && (decl->n_patch || decl->n_iw || decl->n_shim))) {
		KOF_TRACE("[emu] the object's machine is not carried on: %s\n",
			  rq->n_oep || decl ? "the request declares what the machine was built without" : "other bytes");
		kgenome_emu_free(e);
		return NULL;
	}
	go = kgenome_emu_adopt(e, cfg);
	if (go < 0) {
		kgenome_emu_free(e);
		return NULL;
	}
	if (rq->idle)
		kgenome_emu_set_idle(e, rq->idle);
	if (rq->events) {                       /* from here on: what the resolution run wrote carries no mark */
		struct kgenome_emu_events ev = *rq->events;

		ev.base = k->rep.base;
		kgenome_emu_set_events(e, &ev);
	}
	st = go ? kgenome_emu_unp_emu_run_while_producing(e, cfg->max_insn, rq->hand_back, rq->extensions)
		: kgenome_emu_last_stop(e);
	pe_report(e, rep, st, k->rep.entry, k->rep.improvised);
	if (rep)
		rep->base = k->rep.base;      /* a forced run's region base */
	if (rep) {
		rep->stack_lo = k->rep.stack_lo;
		rep->stack_hi = k->rep.stack_hi;
		rep->resumed = 1;
	}
	return e;
}

/*
 * ---- A TLS CALLBACK IS NOT THE PROGRAM'S START (THM6, the dumper's TLS handling) ------------------------------
 *
 * A protector calls the program's TLS callbacks itself, after it decrypted the program and before it jumps to the
 * start: the first fetch in the program's ranges can be a callback. The dumper counts the callbacks the image
 * declares and does not take the first of them for the start:
 *   - HOW MANY. Its TLS directory, read out of memory as the run begins: on i386 the callback array is assumed
 *     right after the index (AddressOfCallBacks - AddressOfIndex, 4 to 16 bytes: that many callbacks); on amd64
 *     right before the directory (directory - AddressOfCallBacks, up to 5 pointers less the terminator). An MSVC
 *     layout, as the dumper says; any other layout counts none, and the first fetch is the start.
 *   - i386: the fetch is a callback when the return address is in the protector's section (the one the library-
 *     base compare selected, else any section that is not the program's) and is not the protector's exception
 *     handler (kgenome_emu_unp_pe_tm_handler), the first argument is page aligned (a module base) and the second
 *     is a reason (0..3). It is NOT RUN: the run returns to the protector as `ret 0xc` would (nothing of the
 *     program is initialised in a dump), and goes on to the next fetch. Anything else is the start.
 *   - amd64: the callback runs (the dumper lets it, and guards the protector's section to see it come back); the
 *     run's exec watch fires again when the protector next enters the program.
 * At most `total` times (the count bounds it); each is said in the trace.
 */
struct pe_tls {
	unsigned total, seen, w;
	uint64_t base, size;
};

static void pe_tls_init(struct kgenome_emu *e, const struct kgenome_pe_info *info, uint64_t base, struct pe_tls *t)
{
	const struct kgenome_pe_dir *d = &info->dir[KGENOME_PE_DIR_TLS];
	uint8_t td[32];
	uint64_t idx, cb, dist;

	memset(t, 0, sizeof *t);
	t->w = info->pe32_plus ? 8u : 4u;
	t->base = base;
	t->size = info->size_of_image;
	if (info->n_dirs <= KGENOME_PE_DIR_TLS || !d->size || !d->rva || d->rva >= info->size_of_image ||
	    !kgenome_emu_read(e, base + d->rva, td, t->w == 8u ? 32u : 16u))
		return;
	if (t->w == 4u) {
		idx = kof_ld_le32(td + 8);
		cb = kof_ld_le32(td + 12);
		dist = cb - idx;
		if (cb > idx && dist <= 16u)
			t->total = (unsigned)(dist / 4u);
	} else {
		cb = kof_ld_le64(td + 24);
		dist = base + d->rva - cb;
		if (base + d->rva > cb && dist <= 8u * 5u)
			t->total = (unsigned)(dist / 8u) - 1u;
	}
	if (t->total)
		KOF_TRACE("[oep] the TLS directory names up to %u callback(s): the first fetches of the program are checked\n",
			  t->total);
}

/* The dumper's IsTMExceptionHandler: within 64 bytes at `va`, `mov eax, [ebx+0xb8]` (8B 83 B8 00, CONTEXT.Eip on
 * i386) - the return address is the protector's exception handler, not a continuation of its VM. */
int kgenome_emu_unp_pe_tm_handler(struct kgenome_emu *e, uint64_t va)
{
	uint8_t d[64];
	unsigned n, i;

	for (n = 0; n < sizeof d && kgenome_emu_read(e, va + n, d + n, 1u); n++)
		;
	for (i = 0; i + 4u <= n && i < 60u; i++)
		if (d[i] == 0x8Bu && d[i + 1u] == 0x83u && d[i + 2u] == 0xB8u && !d[i + 3u])
			return 1;
	return 0;
}

/* 1 when the hand-over at rip was a TLS callback and the run goes on (see above). */
static int pe_tls_skip(struct kgenome_emu *e, const struct kgenome_pe_info *info, struct pe_tls *t)
{
	const uint64_t rip = kgenome_emu_rip(e);
	uint64_t sp, ret = 0, a[3] = { 0, 0, 0 }, lo, hi;
	uint32_t k;
	int prog = 0, tm = 0;

	if (t->seen >= t->total || kgenome_emu_last_stop(e) != KGENOME_EMU_STOP_HANDOFF)
		return 0;
	for (k = 0; kgenome_emu_watch_exec_at(e, k, &lo, &hi); k++)
		if (rip >= lo && rip < hi)
			prog = 1;
	if (!prog)
		return 0;
	if (t->w == 8u) {
		/* the run goes on FROM the callback: the watch's edge is crossed already (else the gate stops here again) */
		e->xw_was_in = 1;
		t->seen++;
		KOF_TRACE("[oep] TLS callback %u of %u at %#llx: run, the start is the next entry\n", t->seen, t->total,
			  (unsigned long long)rip);
		return 1;
	}
	sp = kgenome_emu_get_reg(e, KGENOME_EMU_RSP);
	{
		uint8_t b[16];

		if (!kgenome_emu_read(e, sp, b, sizeof b))
			return 0;
		ret = kof_ld_le32(b);
		a[0] = kof_ld_le32(b + 4);
		a[1] = kof_ld_le32(b + 8);
		a[2] = kof_ld_le32(b + 12);
	}
	if (e->lc.hi)
		tm = ret >= e->lc.lo && ret < e->lc.hi;
	else if (ret >= t->base && ret - t->base < t->size) {
		uint32_t i;

		for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
			const struct kgenome_pe_sec *s = &info->sec[i];
			int in_prog = 0;

			if (!(ret - t->base >= s->mem_rva && ret - t->base - s->mem_rva < s->mem_size))
				continue;
			for (k = 0; kgenome_emu_watch_exec_at(e, k, &lo, &hi); k++)
				if (lo < t->base + s->mem_rva + s->mem_size && hi > t->base + s->mem_rva)
					in_prog = 1;
			tm = !in_prog;
		}
	}
	if (!tm || kgenome_emu_unp_pe_tm_handler(e, ret) || (a[0] & 0xfffu) || a[1] > 3u) {
		KOF_TRACE("[oep] not a TLS callback at %#llx (ret %#llx; args %#llx %#llx %#llx): the start\n",
			  (unsigned long long)rip, (unsigned long long)ret, (unsigned long long)a[0],
			  (unsigned long long)a[1], (unsigned long long)a[2]);
		t->seen = t->total;     /* the dumper takes the start here and asks no more */
		return 0;
	}
	t->seen++;
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, sp + 16u);
	kgenome_emu_set_rip(e, ret);
	KOF_TRACE("[oep] TLS callback %u of %u at %#llx (%#llx, %llu): not run, back to %#llx\n", t->seen, t->total,
		  (unsigned long long)rip, (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)ret);
	return 1;
}

/* The machine's configuration from the request's budget and the image's width (both the run and the build-only path). */
static void pe_cfg(const struct kgenome_emu_unp_pe_req *rq, struct kgenome_emu_cfg *cfg)
{
	const struct kgenome_budget *bud = rq->bud;

	memset(cfg, 0, sizeof *cfg);
	cfg->max_insn = bud ? bud->max_insn : 0;
	cfg->max_pages = bud ? (bud->max_bytes + KGENOME_EMU_PAGE - 1u) / KGENOME_EMU_PAGE : 0;
	cfg->account = bud ? bud->account : NULL;
	cfg->account_user = bud ? bud->account_user : NULL;
	cfg->insn_spent = bud ? bud->insn_spent : NULL;
	/*
	 * The width comes from the FILE, exactly as on the ELF side: PE32
	 * holds i386 code and PE32+ holds amd64, and the parser has already
	 * decided which magic this carries.
	 */
	cfg->bits = rq->info->pe32_plus ? 64u : 32u;
	cfg->null_read_zero = 1;
}

/* What the build knows that the run half reads: where the image is, where it starts, whether the mapping was guessed. */
struct pe_built {
	uint64_t base, entry;
	int improvised;
};

/* Steps 1 to 6: a fresh machine, STOPPED AT ITS FIRST INSTRUCTION (the TLS thunk, or the entry). NULL when no machine could be made (the
 * import table refused: rep->refused). The ONE build both kgenome_emu_unp_run_pe and kgenome_emu_unp_build_pe use. */
static struct kgenome_emu *pe_build(const struct kgenome_emu_unp_pe_req *rq, const struct kgenome_emu_cfg *cfg, struct pe_built *out)
{
	const uint8_t *file = rq->file;
	const uint64_t n = rq->n;
	const struct kgenome_pe_info *info = rq->info;
	const struct kgenome_pe_imptab *imports = rq->imports;
	const unsigned n_oep = rq->n_oep;
	const struct kgenome_emu_decl *decl = rq->decl;
	struct kgenome_emu_unp_report *rep = rq->rep;
	uint8_t *patched = NULL;
	const uint8_t *img;
	struct kgenome_emu *e;
	uint64_t base, entry = 0;
	struct kgenome_emu_unp_map m;

	/*
	 * THE IMPORT TABLE IS THE OBJECT'S, made by its owner from these bytes and handed over; the run never builds one
	 * (PIPE-2, 2026-12-06: it built its own when the caller's was missing or of other bytes). One that is not of these
	 * bytes cannot fill the guest's IAT (its offsets index another buffer): refused before a machine is made, and said.
	 */
	if (!kgenome_pe_imptab_is_of(imports, kof_buf_make(file, n))) {
		KOF_TRACE("[emu] refused: %s\n", kgenome_emu_unp_refused_name(KGENOME_EMU_UNP_REFUSED_NO_IMPORTS));
		if (rep)
			rep->refused = KGENOME_EMU_UNP_REFUSED_NO_IMPORTS;
		return NULL;
	}
	e = kgenome_emu_new(cfg);
	if (!e)
		return NULL;

	img = file;
	if (decl && decl->n_patch) {
		patched = apply_patches(file, n, info, decl);
		if (patched)
			img = patched;
	}

	base = info->image_base ? info->image_base
			        : (cfg->bits == 64 ? KGENOME_EMU_UNP_PE_BASE_64 : KGENOME_EMU_UNP_PE_BASE_32);
	if (rq->events) {                       /* a forced run: regions at this base, events to the engine */
		struct kgenome_emu_events ev = *rq->events;

		ev.base = base;
		kgenome_emu_set_events(e, &ev);
	}

	kgenome_emu_unp_map_init(&m, ~0ull);
	m.borrow = img == file;         /* a patched copy is freed below: its pages must own their bytes */
	if (!pe_map_image(e, img, n, info, base, &m)) {
		free(patched);
		kgenome_emu_free(e);
		return NULL;
	}

	/* The pages own their bytes now; the patched copy has done its job. */
	free(patched);
	patched = NULL;

	if (!pe_entry_point(info, base, &m, rep, &entry)) {
		kgenome_emu_free(e);
		return NULL;
	}

	if (rep) {
		uint64_t top = cfg->bits == 32 ? KGENOME_EMU_UNP_STACK_TOP_32 : KGENOME_EMU_UNP_STACK_TOP;

		rep->stack_hi = top;
		rep->stack_lo = top - (uint64_t)KGENOME_EMU_UNP_STACK_PAGES * KGENOME_EMU_PAGE;
	}
	if (!pe_build_guest(e, file, n, info, imports, base, cfg->bits)) {
		kgenome_emu_free(e);
		return NULL;
	}
	pe_watch_handover(e, info, base, rq->oep, n_oep, rq->oep_file, pe32_base_of_data(file, n));
	if (n_oep)
		pe_antidump(e, file, n, base, info);
	pe_set_run_state(e, &(const struct pe_run_req){ .file = file, .n = n, .info = info, .base = base,
			 .bits = cfg->bits, .idle = rq->idle, .entry = entry, .n_oep = n_oep });
	pe_declare_watches(e, decl, rep);
	if (!n_oep)
		pe_tls_thunk(e, info, base, cfg->bits, entry);
	out->base = base;
	out->entry = entry;
	out->improvised = m.improvised;
	return e;
}

struct kgenome_emu *kgenome_emu_unp_build_pe(const struct kgenome_emu_unp_pe_req *rq)
{
	struct kgenome_emu_cfg cfg;
	struct pe_built b;
	struct kgenome_emu *e;

	if (!rq)
		return NULL;
	if (rq->rep)
		memset(rq->rep, 0, sizeof *rq->rep);
	if (!rq->file || !rq->n || !rq->info || !rq->info->valid)
		return NULL;
	pe_cfg(rq, &cfg);
	e = pe_build(rq, &cfg, &b);
	if (e && rq->rep) {
		rq->rep->entry = b.entry;
		rq->rep->improvised = b.improvised;
		rq->rep->base = b.base;
	}
	return e;
}

struct kgenome_emu *kgenome_emu_unp_run_pe(const struct kgenome_emu_unp_pe_req *rq)
{
	const struct kgenome_pe_info *info = rq->info;
	const struct kgenome_budget *bud = rq->bud;
	struct kgenome_emu_unp_report *rep = rq->rep;
	struct kgenome_emu_cfg cfg;
	struct kgenome_emu *e;
	struct pe_built b;

	if (rep)
		memset(rep, 0, sizeof *rep);
	if (!rq->file || !rq->n || !info || !info->valid) {
		if (rq->resume) {               /* taken over whatever the answer */
			kgenome_emu_free(rq->resume->em);
			rq->resume->em = NULL;
		}
		return NULL;
	}
	pe_cfg(rq, &cfg);
	if (rq->resume) {
		e = pe_resume(rq, &cfg);
		if (e)
			return e;
	}
	e = pe_build(rq, &cfg, &b);
	if (!e)
		return NULL;
	{
		struct pe_tls tls;
		enum kgenome_emu_stop st;

		if (rq->n_oep)
			pe_tls_init(e, info, b.base, &tls);
		else
			memset(&tls, 0, sizeof tls);
		do
			st = kgenome_emu_unp_emu_run_while_producing(e, bud ? bud->max_insn : 0, rq->hand_back, rq->extensions);
		while (st == KGENOME_EMU_STOP_HANDOFF && !kgenome_emu_lay_captured(e) && pe_tls_skip(e, info, &tls));
		kgenome_emu_lay_run_end(e, st);
		pe_report(e, rep, st, b.entry, b.improvised);
		if (rep)
			rep->base = b.base;   /* a forced run's region base */
	}
	if (rep && (kgenome_emu_hit(e) & KGENOME_EMU_HIT_DECL))
		rep->decl_cut++;        /* a range or pattern the emulator's own bound refused */
	return e;
}
