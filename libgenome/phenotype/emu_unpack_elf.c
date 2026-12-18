#define _GNU_SOURCE   /* kof_memmem's POSIX branch calls the real memmem */
/*
 * emu_unpack_elf.c - an ELF process image for the emulator, laid out the way Linux would,
 * and the run that fills it.
 * Part of the emulated unpack; see emu_unpack.h for what it is for and
 * emu_unpack_private.h for what the files share.
 */

#include "emu_unpack_private.h"
#include "emu_private.h"      /* kgenome_emu_arch_seed: the loader's register assumption is the architecture's */
#include "emu_lin_private.h"  /* kgenome_emu_lin_imports */
#include "emu_obs_private.h"  /* kgenome_emu_env_add */
#include <genotype/image/elf_image.h>   /* kgenome_elf_seg_align: the PT_TLS alignment */

#define DYN_BIAS      0x555555554000ull

/* Where a file with no usable PT_LOAD gets mapped instead. */
#define FLAT_BASE     0x0000000000400000ull

/*
 * The stack, laid out the way Linux lays it out and not merely somewhere the
 * registers point at.
 *
 * High to low: a terminating NULL, the argument strings, then auxv, envp, argv
 * and argc, with argc at the lowest address and rsp on it. Putting the block
 * lower and the strings just above it looks equivalent and is not: UPX walks to
 * the END of the block to find the stack top and then relocates the whole thing
 * relative to that. Measured - with the block placed low, it read its
 * relocation source from a megabyte above anything that had been written, and
 * copied zeroes over the trampoline it was about to jump through.
 */
/* What the kernel hands a process besides the stack: a page of 16 AT_RANDOM bytes and the kernel entry (`int 0x80; ret`, the vDSO's __kernel_vsyscall),
 * and for an i386 guest a thread block whose +0 is itself and +0x10 the kernel entry (glibc's tcbhead_t.sysinfo, which a bare `call *%gs:0x10` reads).
 * The page sits above the init thunk's (elf_init_thunk). The random bytes are a fixed pattern: a run must repeat. 0 when a page cannot be mapped. */
enum { ELF_AUX_RANDOM = 0x10, ELF_AUX_PAGES = 2, ELF_AUX_TCB = 3 };

static int elf_aux_pages(struct kgenome_emu *e, uint64_t top, unsigned bits, uint64_t *vdso, uint64_t *random)
{
	uint8_t pg[ELF_AUX_RANDOM + 16] = { 0xcd, 0x80, 0xc3 };
	uint64_t tcb;
	uint8_t t[0x14] = { 0 };
	unsigned i;

	*vdso = top - ((uint64_t)KGENOME_EMU_UNP_STACK_PAGES + ELF_AUX_PAGES) * KGENOME_EMU_PAGE;
	*random = *vdso + ELF_AUX_RANDOM;
	for (i = 0; i < 16u; i++)
		pg[ELF_AUX_RANDOM + i] = (uint8_t)(0x5au + 0x17u * i);
	if (!kgenome_emu_map(e, *vdso, pg, sizeof pg, KGENOME_EMU_PAGE, KGENOME_EMU_R | KGENOME_EMU_X))
		return 0;
	if (bits != 32)
		return 1;
	tcb = top - ((uint64_t)KGENOME_EMU_UNP_STACK_PAGES + ELF_AUX_TCB) * KGENOME_EMU_PAGE;
	kgenome_emu_unp_thunk_put(t, 0, tcb, 4);
	kgenome_emu_unp_thunk_put(t, 0x10, *vdso, 4);
	if (!kgenome_emu_map(e, tcb, t, sizeof t, KGENOME_EMU_PAGE, KGENOME_EMU_R | KGENOME_EMU_W))
		return 0;
	kgenome_emu_set_seg_base(e, 5u, tcb);
	return 1;
}

/* KNOWN DEFECT EMU-STACK-ROOM (2026-12-15, M) [sev M]: an i386 guest starts with about 0x80 bytes of stack above esp (empty envp, one argv string, top 0xfffff000).
 * Trigger: code that addresses up from its entry esp, as a real process may (msfvenom x86/opt_sub: esp += 0x289, then push; x86/unicode_upper reads esp+0x14a).
 * Effect: fault `write at 0xfffff205` / `read at 0xfffff0ca` above the top, the decoder never runs. Reproducer: /mnt/games/normtest/msfenc/msfprobe
 * s/x86_opt_sub s/x86_unicode_upper. Fix: lay out a kernel-sized block above sp (env strings, AT_PLATFORM, AT_EXECFN, a few KB) under the same top. */
static int build_stack(struct kgenome_emu *e, uint64_t entry, uint64_t phdr_va,
		       uint64_t phent, uint64_t phnum, uint64_t base,
		       unsigned bits)
{
	/* KNOWN DEFECT EMU-ARGV0-LITERAL (2026-12-16, M) [sev M]: every ELF run gets argv[0] = "/tmp/a", and a row shows it as if the program held it:
	 * nothing marks a string the emulator supplied. Trigger: Mirai unlink(argv[0]) prints `unlink /tmp/a`; /usr/bin/ls prints `memcpy /tmp/a` too.
	 * Effect: a rule on the literal matches every ELF; the real fact (the program deletes its OWN path) is not said. Reproducer: kofexaminer --emu
	 * ~/Desktop/MalwareLab/MalwareSourceCode/Linux/Mirai-Family/run1 and /usr/bin/ls (copies). Fix: flag strings read from the run's own argv/env/auxv
	 * (a C_* bit, e.g. C_ENV) and name them by role (argv[0]), so a row says "unlink <own path>" and no rule can key on the placeholder. */
	static const char nm[] = "/tmp/a";
	uint8_t zero[16] = { 0 };
	uint64_t v[32], sp, strv, vdso, rnd;
	uint64_t top = bits == 32 ? KGENOME_EMU_UNP_STACK_TOP_32 : KGENOME_EMU_UNP_STACK_TOP;
	int k = 0;

	if (!kgenome_emu_map(e, top - (uint64_t)KGENOME_EMU_UNP_STACK_PAGES * KGENOME_EMU_PAGE,
			 NULL, 0, (uint64_t)KGENOME_EMU_UNP_STACK_PAGES * KGENOME_EMU_PAGE,
			 KGENOME_EMU_R | KGENOME_EMU_W))
		return 0;

	if (!elf_aux_pages(e, top, bits, &vdso, &rnd))
		return 0;
	strv = (top - 16u - sizeof nm) & ~15ull;
	kgenome_emu_map(e, strv, (const uint8_t *)nm, sizeof nm, sizeof nm,
		    KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_map(e, top - 16u, zero, 8, 16, KGENOME_EMU_R | KGENOME_EMU_W);

	v[k++] = 1;                  /* argc      */
	v[k++] = strv;               /* argv[0]   */
	v[k++] = 0;                  /* argv NULL */
	v[k++] = 0;                  /* envp NULL */
	v[k++] = 3;  v[k++] = phdr_va;     /* AT_PHDR   - an ADDRESS, see below */
	v[k++] = 4;  v[k++] = phent;       /* AT_PHENT  */
	v[k++] = 5;  v[k++] = phnum;       /* AT_PHNUM  */
	v[k++] = 6;  v[k++] = KGENOME_EMU_PAGE;/* AT_PAGESZ */
	v[k++] = 9;  v[k++] = entry;       /* AT_ENTRY  */
	v[k++] = 7;  v[k++] = base;        /* AT_BASE   */
	v[k++] = 11; v[k++] = 0;           /* AT_UID    */
	v[k++] = 25; v[k++] = rnd;         /* AT_RANDOM */
	if (bits == 32) {
		v[k++] = 32; v[k++] = vdso;    /* AT_SYSINFO */
	}
	v[k++] = 0;  v[k++] = 0;           /* AT_NULL   */

	/*
	 * IN GUEST WORDS: four bytes each for a 32-bit process, eight for a 64-bit one. The block was
	 * written as 8-byte words whatever the guest, so an i386 program found argc followed by a zero
	 * where argv[0] belongs and every auxv pair at twice its offset (ED2, 2026-11-14,
	 * tests/lib/genome/emu_dispatch.c).
	 */
	{
		unsigned w = bits == 32 ? 4u : 8u, i;
		uint8_t blk[sizeof v];

		for (i = 0; i < (unsigned)k; i++) {
			if (w == 4u) {
				uint32_t x = (uint32_t)v[i];

				memcpy(blk + i * 4u, &x, 4);
			} else {
				memcpy(blk + i * 8u, &v[i], 8);
			}
		}
		sp = (strv - (uint64_t)k * w) & ~15ull;
		if (!kgenome_emu_map(e, sp, blk, (uint64_t)k * w,
				 (uint64_t)k * w, KGENOME_EMU_R | KGENOME_EMU_W))
			return 0;
	}
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, sp);
	return 1;
}

static unsigned perm_of(uint32_t p)
{
	unsigned r = 0;

	if (p & KGENOME_PERM_R) r |= KGENOME_EMU_R;
	if (p & KGENOME_PERM_W) r |= KGENOME_EMU_W;
	if (p & KGENOME_PERM_X) r |= KGENOME_EMU_X;
	return r ? r : KGENOME_EMU_R;
}

/* ld.so runs a dynamic program's DT_PREINIT_ARRAY, DT_INIT and DT_INIT_ARRAY (starts 1..n after the entry, elf_kind.c) with (argc, argv, envp)
 * before its entry, and so does the run: a guest routine at the page below the stack calls each, restores the stack and jumps to the entry.
 * x86 and x86-64 only (the bytes are written here); a static program's own libc runs its arrays, so it is left alone. */
enum { ELF_THUNK_MAX = 0x400, EM_386 = 3, EM_X86_64 = 62 };

/* KNOWN DEFECT EMU-INIT-BEFORE-ENTRY (2026-12-16, M) [sev H]: a dynamic PROGRAM's DT_INIT/INIT_ARRAY run here BEFORE e_entry; an entry stub that
 * decrypts .text therefore never runs, the run executes the encrypted frame_dummy. [Unverified] glibc's ld.so leaves the main program's constructors to
 * __libc_start_main, after _start. Trigger: PIE whose entry stub decrypts .text (varlab dyn K2/K3/K4/K7: decode at insn 21-23 or fault at 29; 14 files,
 * K7 undetected in every mode). Reproducer: /mnt/games/normtest/varlab/tools/vprobe /mnt/games/normtest/varlab/corpus/eragon.dyn.plain.K2 1000000. Fix: for a program start at e_entry and let the
 * libc model of __libc_start_main call the constructors; keep the thunk for a shared object (verify glibc's order first). */
static void elf_init_thunk(struct kgenome_emu *e, const struct kgenome_elf_info *info, uint64_t bias, uint64_t entry,
			   unsigned bits)
{
	static const uint8_t pro32[] = { 0x55, 0x89, 0xe5 }, pro64[] = { 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xf0 };
	static const uint8_t epi32[] = { 0x89, 0xec, 0x5d, 0xb8 }, epi64[] = { 0x48, 0x89, 0xec, 0x5d, 0x48, 0xb8 };
	const int w = bits == 64;
	const unsigned ws = w ? 8u : 4u;
	const uint64_t top = w ? KGENOME_EMU_UNP_STACK_TOP : KGENOME_EMU_UNP_STACK_TOP_32;
	const uint64_t at = top - ((uint64_t)KGENOME_EMU_UNP_STACK_PAGES + 1u) * KGENOME_EMU_PAGE;
	const uint64_t sp = kgenome_emu_get_reg(e, KGENOME_EMU_RSP);
	uint8_t c[ELF_THUNK_MAX];
	unsigned o, k, calls = 0;

	if (!kgenome_elf_kind_interp(info->kind) || (info->e_machine != EM_386 && info->e_machine != EM_X86_64) ||
	    info->starts.n < 2u || info->starts.v[0].src != KGENOME_START_ENTRY)
		return;
	o = w ? (unsigned)sizeof pro64 : (unsigned)sizeof pro32;
	memcpy(c, w ? pro64 : pro32, o);
	for (k = 1; k < info->starts.n; k++) {
		if (info->starts.v[k].src != KGENOME_START_PREINIT && info->starts.v[k].src != KGENOME_START_INIT &&
		    info->starts.v[k].src != KGENOME_START_INITARR)
			continue;
		if (w) {
			c[o++] = 0xbf; o = kgenome_emu_unp_thunk_put(c, o, 1, 4);                       /* mov edi, argc */
			c[o++] = 0x48; c[o++] = 0xbe; o = kgenome_emu_unp_thunk_put(c, o, sp + ws, 8);    /* mov rsi, argv */
			c[o++] = 0x48; c[o++] = 0xba; o = kgenome_emu_unp_thunk_put(c, o, sp + 3u * ws, 8); /* mov rdx, envp */
			c[o++] = 0x48; c[o++] = 0xb8;
		} else {
			c[o++] = 0x68; o = kgenome_emu_unp_thunk_put(c, o, sp + 3u * ws, 4);            /* push envp */
			c[o++] = 0x68; o = kgenome_emu_unp_thunk_put(c, o, sp + ws, 4);                  /* push argv */
			c[o++] = 0x6a; c[o++] = 0x01;                                                       /* push argc */
			c[o++] = 0xb8;
		}
		o = kgenome_emu_unp_thunk_put(c, o, bias + info->starts.v[k].at, ws);
		c[o++] = 0xff; c[o++] = 0xd0;                                                           /* call eax / rax */
		calls++;
	}
	if (!calls)
		return;
	memcpy(c + o, w ? epi64 : epi32, w ? sizeof epi64 : sizeof epi32);
	o += w ? (unsigned)sizeof epi64 : (unsigned)sizeof epi32;
	o = kgenome_emu_unp_thunk_put(c, o, entry, ws);
	c[o++] = 0xff; c[o++] = 0xe0;                                                                   /* jmp eax / rax */
	if (kgenome_emu_map(e, at, c, o, KGENOME_EMU_PAGE, KGENOME_EMU_R | KGENOME_EMU_X)) {
		kgenome_emu_env_add(e, at, o);                  /* ld.so's part, not the program's */
		kgenome_emu_set_rip(e, at);
	}
}

/*
 * THE THREAD BLOCK ld.so GIVES AN x86-64 PROCESS. A dynamic program finds %fs pointing at glibc's tcbhead_t with the static TLS
 * block just below it (variant II), and code reads and writes it from its first instruction: the stack protector reads fs:0x28,
 * libgcc's __stack_split_initialize writes fs:0x70 (__private_ss). With fs base 0 that was address 0x70, and a gccgo program
 * faulted 73 instructions in (sample 40c849f4, EMU-TCB64, tests/lib/genome/emu_libc.c). Two pages under the aux pages: the
 * lower is the TLS room, the block starts the upper one. +0 and +0x10 are the block itself (tcb, self), +0x28 the stack
 * guard and +0x30 the pointer guard, fixed patterns (a run must repeat) with the guard's low byte 0 as glibc makes it. The
 * PT_TLS initial image (.tdata) is copied to tp - roundup(memsz, align) when it fits the page; a larger one leaves the room
 * zeroed (its accesses below the page fault, honestly). A static program sets its own (arch_prctl) and is left alone.
 */
enum { ELF_TLS_PAGE = 4, ELF_PT_TLS = 7 };

static void elf_tcb64(struct kgenome_emu *e, const uint8_t *file, uint64_t n, const struct kgenome_elf_info *info)
{
	const uint64_t top = KGENOME_EMU_UNP_STACK_TOP;
	const uint64_t lo = top - ((uint64_t)KGENOME_EMU_UNP_STACK_PAGES + ELF_TLS_PAGE) * KGENOME_EMU_PAGE;
	const uint64_t tp = lo + KGENOME_EMU_PAGE;
	uint8_t blk[2u * KGENOME_EMU_PAGE];
	uint32_t i;

	if (!kgenome_elf_kind_interp(info->kind) || info->e_machine != EM_X86_64 || info->elf_class != KGENOME_ELFCLASS_64)
		return;
	memset(blk, 0, sizeof blk);
	kgenome_emu_unp_thunk_put(blk, KGENOME_EMU_PAGE, tp, 8);               /* tcb */
	kgenome_emu_unp_thunk_put(blk, KGENOME_EMU_PAGE + 0x10u, tp, 8);       /* self */
	kgenome_emu_unp_thunk_put(blk, KGENOME_EMU_PAGE + 0x28u, 0x5a17c3e92b6d4f00ull, 8);    /* stack_guard */
	kgenome_emu_unp_thunk_put(blk, KGENOME_EMU_PAGE + 0x30u, 0x3c91e07a5d28b6f4ull, 8);    /* pointer_guard */
	for (i = 0; i < info->seg_count && info->seg; i++) {
		const struct kgenome_elf_seg *g = &info->seg[i];
		uint64_t align = 0, off;

		if (g->type != ELF_PT_TLS)
			continue;
		if (!kgenome_elf_seg_align(kof_buf_make(file, n), info, i, &align) || !align || (align & (align - 1u)))
			align = 1;
		if (g->mem_size > KGENOME_EMU_PAGE || align > KGENOME_EMU_PAGE)
			break;
		off = (g->mem_size + align - 1u) & ~(align - 1u);
		if (off <= KGENOME_EMU_PAGE && g->file_size <= g->mem_size && g->file_off <= n && n - g->file_off >= g->file_size)
			memcpy(blk + KGENOME_EMU_PAGE - off, file + g->file_off, (size_t)g->file_size);
		break;
	}
	if (kgenome_emu_map(e, lo, blk, sizeof blk, sizeof blk, KGENOME_EMU_R | KGENOME_EMU_W))
		kgenome_emu_set_seg_base(e, 4u, tp);
}

/*
 * BUILDING THE IMAGE AND RUNNING IT ARE TWO JOBS, AND A SECOND CALLER WANTED
 * ONLY THE FIRST.
 *
 * The diagnose walk's emulate routine has to set instruction watches BEFORE
 * the first instruction executes - it stops at every syscall, reads the site
 * and chooses what the call returns - and a function that builds and runs in
 * one breath gives it nowhere to do that. The alternative was a second ELF
 * image builder beside this one, which is the thing rule 10 exists to stop.
 *
 * So the build is here and the run is in kgenome_emu_unp_run, which is this plus
 * kgenome_emu_run and the harvest. Nothing else moved.
 */
/* KNOWN DEFECT EMU-PIE-RELATIVE (2026-12-16, M) [sev H]: kgenome_emu_unp_build maps a PIE at a bias and applies no R_*_RELATIVE relocation.
 * Trigger: Linux-Malware-Samples/9cb46340... (C++ PIE, 23014 RELATIVE): std::__num_base::_S_atoms_out still holds file value 0xa2b708.
 * Effect: the first read through such a pointer faults (insn 1681, 0x896420): the run ends, "unpacked nothing - Limit reached".
 * Only the init thunk adds the bias itself, so DT_INIT_ARRAY calls work and every data pointer does not.
 * Fix: after mapping, walk DT_RELA/DT_REL (kgenome_elf_reloc_table) and add the bias to each RELATIVE word (addend or word in place). */
struct kgenome_emu *kgenome_emu_unp_build(const uint8_t *file, uint64_t n,
				  const struct kgenome_elf_info *info,
				  const struct kgenome_budget *bud,
				  struct kgenome_emu_unp_report *rep)
{
	struct kgenome_emu_cfg cfg;
	struct kgenome_emu *e;
	uint64_t bias, entry = 0, phdr_va = 0;
	uint32_t i;
	/*
	 * What the mapping learned, including the ranges holding REAL FILE BYTES,
	 * which is not the same as ranges that are mapped: p_memsz outlives
	 * p_filesz, so a segment contributes zero-filled pages past the content
	 * it actually carries, and a truncated file contributes a great many of
	 * them.
	 */
	struct kgenome_emu_unp_map m;

	if (rep)
		memset(rep, 0, sizeof *rep);
	if (!file || !n || !info || !info->valid)
		return NULL;

	memset(&cfg, 0, sizeof cfg);
	cfg.max_insn = bud ? bud->max_insn : 0;
	cfg.max_pages = bud ? (bud->max_bytes + KGENOME_EMU_PAGE - 1u) / KGENOME_EMU_PAGE : 0;
	cfg.account = bud ? bud->account : NULL;
	cfg.account_user = bud ? bud->account_user : NULL;
	cfg.insn_spent = bud ? bud->insn_spent : NULL;
	/*
	 * The width comes from the FILE, not from a caller's opinion: an ELF32
	 * holds i386 code and an ELF64 holds amd64, and the parser has already
	 * normalised which one this is. Reading it here is what keeps the two
	 * from ever disagreeing.
	 */
	cfg.bits = info->elf_class == KGENOME_ELFCLASS_32 ? 32u : 64u;
	cfg.null_read_zero = 1;
	e = kgenome_emu_new(&cfg);
	if (!e)
		return NULL;

	/* A position-independent kind (ET_DYN) is linked at zero and a loader picks the base; ET_EXEC carries
	 * its own addresses and must be left where it says it is. */
	bias = (kgenome_elf_kind_pic(info->kind) && info->min_vaddr == 0) ? DYN_BIAS : 0;

	kgenome_emu_unp_map_init(&m, ~0ull);
	m.borrow = 1;           /* `file` is the object, kept for the machine's life */
	for (i = 0; i < info->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
		const struct kgenome_elf_seg *s = &info->seg[i];
		struct kgenome_emu_unp_extent x;

		if (s->type != KGENOME_EMU_UNP_PT_LOAD_TYPE)
			continue;
		x.va = s->mem_addr + bias;
		x.off = s->file_off;
		x.file_size = s->file_size;
		x.mem_size = s->mem_size;
		x.perm = perm_of(s->perm);
		x.code = kgenome_elf_seg_is_code(s);
		/*
		 * Where code could start in this segment, which is not where the
		 * segment starts. The first PT_LOAD of an ordinary binary begins
		 * at file offset 0, so its first bytes are the ELF header and the
		 * program header table - guessing an entry there means decoding
		 * "\x7fELF" as instructions, which is knowably wrong before it is
		 * tried.
		 */
		x.code_skip = !x.off && info->hdr_claim_len
			      ? (info->hdr_claim_len + 15u) & ~15ull : 0;
		x.skip_past_end = 1;
		if (!kgenome_emu_unp_map_extent(e, &m, file, n, &x))
			continue;
		/*
		 * AT_PHDR is an ADDRESS and a stub reads its own program
		 * headers through it - UPX finds its packed data that way.
		 * Passing the file offset pointed it at an unmapped address
		 * near zero, where it read an all-zero header and unpacked
		 * nothing.
		 */
		if (info->phoff >= x.off && info->phoff < x.off + x.file_size)
			phdr_va = x.va + (info->phoff - x.off);
	}

	if (!m.mapped) {
		uint64_t at = (info->min_vaddr != KGENOME_NA && info->min_vaddr)
			      ? (info->min_vaddr & ~(uint64_t)(KGENOME_EMU_PAGE - 1u))
			      : FLAT_BASE;

		if (!kgenome_emu_unp_map_flat(e, &m, at, file, n)) {
			kgenome_emu_free(e);
			return NULL;
		}
		bias = at;
		if (info->phoff && info->phoff < n)
			phdr_va = at + info->phoff;
	}

	/*
	 * Where to start: the object's first start point (info->starts, elf_kind.c: a program's entry, a library's
	 * DT_INIT or first constructor, a module's init_module). It is used whenever it lands on something mapped -
	 * including when the collector called the entry unmapped, because "unmapped" was decided against the header's own
	 * segment table and the flat fallback above has since mapped everything. Only when there is nothing at that
	 * address does this fall back to the first executable mapping, and that is a guess and is reported as one. See
	 * kgenome_emu_unp_map_entry for the rules.
	 */
	{
		const uint64_t at = info->starts.n ? info->starts.v[0].at : 0;

		entry = at ? at + (m.mapped ? bias : 0) : 0;
		if (!m.mapped && at && at < n)
			entry = bias + at;   /* flat: treat it as an offset (a relocatable object's start IS one) */
	}
	if (!kgenome_emu_unp_map_entry(&m, entry, 1, rep, &entry)) {
		kgenome_emu_free(e);
		return NULL;
	}
	if (!entry) {
		kgenome_emu_free(e);
		return NULL;
	}

	{
		uint64_t top = cfg.bits == 32 ? KGENOME_EMU_UNP_STACK_TOP_32 : KGENOME_EMU_UNP_STACK_TOP;

		/* the machine knows its stack as the PE route's does (kgenome_emu_set_stack_range): the hop and snapshot tests leave it
		 * out, and the observer says STACK of code that runs there */
		kgenome_emu_set_stack_range(e, top - (uint64_t)KGENOME_EMU_UNP_STACK_PAGES * KGENOME_EMU_PAGE, top);
		if (rep) {
			rep->stack_hi = top;
			rep->stack_lo = top - (uint64_t)KGENOME_EMU_UNP_STACK_PAGES * KGENOME_EMU_PAGE;
		}
	}
	if (!build_stack(e, entry, phdr_va ? phdr_va : m.base_lo,
			 info->phentsize, info->phnum, m.base_lo, cfg.bits)) {
		kgenome_emu_free(e);
		return NULL;
	}
	kgenome_emu_set_self(e, file, n);
	kgenome_emu_set_rip(e, entry);
	if (m.mapped) {
		elf_init_thunk(e, info, bias, entry, cfg.bits);
		elf_tcb64(e, file, n, info);
		(void)kgenome_emu_lin_imports(e, file, n, info, bias);  /* the GOT, as ld.so would fill it (emu_lin_libc.c) */
	}

	/*
	 * THE GENERAL REGISTERS POINT AT THE ENTRY, not at zero.
	 *
	 * A whole family of encoders needs this. The Alpha2 unicode decoders
	 * take a BUFFER REGISTER - the caller is expected to leave a register
	 * pointing at the shellcode, because an exploit that lands one there is
	 * how they are used - and then index from it. Started with zeros,
	 * x86_unicode_upper read address 0x46 on its twenty-first instruction
	 * and faulted; every alphanumeric decoder of that family did the same.
	 *
	 * Zero was never right anyway. The ABI leaves these UNDEFINED at entry,
	 * so a real process finds whatever the loader left - never a page of
	 * zeros - and nothing that runs correctly may depend on their value.
	 * Pointing them at the entry is both closer to what a real run looks
	 * like and the one value that makes this family work.
	 *
	 * RSP and RBP are left alone: the stack is real and was just built, and
	 * overwriting the pointer to it would break every stub that pushes. Which
	 * registers these are is the architecture's (struct kgenome_emu_arch.seed).
	 */
	/* KNOWN DEFECT EMU-ELF-RDX-SEED (2026-12-16, M) [sev H]: the x86 seed sets RDX (EDX) = entry, but the SysV ABI makes it the atexit pointer
	 * (rtld_fini; the Linux kernel starts a process with it 0). libc's exit then jumps to it: _start runs again with a return address as argc.
	 * Trigger: any static uClibc/glibc ELF that calls exit; 5880e4bb... faults at insn 98649 (read 0x80000203b288 in __uClibc_main, 2nd entry).
	 * Fix: for an ELF process leave RDX/EDX 0 (only the raw route keeps the buffer-register seed); re-measure the msf alpha/unicode ELF set. */
	kgenome_emu_arch_seed(e, entry);

	/* WHAT THE BUILD KNOWS, published before it returns - the run half is
	 * a separate call now and cannot see these locals. */
	if (rep) {
		rep->entry = entry;
		rep->improvised = m.improvised;
		rep->base = bias;       /* the bias of the segments, or the flat base: a forced run's region base */
	}
	return e;
}

struct kgenome_emu *kgenome_emu_unp_run(const uint8_t *file, uint64_t n,
				const struct kgenome_elf_info *info,
				const struct kgenome_budget *bud,
				struct kgenome_emu_unp_report *rep)
{
	return kgenome_emu_unp_go(kgenome_emu_unp_build(file, n, info, bud, rep), rep);
}

/*
 * THE RUN HALF of kgenome_emu_unp_run, for a caller that sets the machine up between the build and the run (the
 * engine turns a forced run's events on there: kgenome_emu_set_events). The machine comes back, NULL with NULL.
 */
struct kgenome_emu *kgenome_emu_unp_go(struct kgenome_emu *e, struct kgenome_emu_unp_report *rep)
{
	if (!e)
		return NULL;

	{
		enum kgenome_emu_stop st = kgenome_emu_run(e);
		uint64_t xl = 0, xb = kgenome_emu_exc_scratch(e, &xl);

		kgenome_emu_lay_run_end(e, st);         /* a forced run's RUN_END (no-op otherwise) */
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
			/* entry and improvised were set by the build. */
			rep->detail = kgenome_emu_stop_detail(e);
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
	return e;
}
