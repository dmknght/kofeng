/*
 * emu_unpack.h - the bridge between what the ELF collector already worked out
 * and the interpreter in libgenome/phenotype.
 *
 * The emulator knows nothing about ELF and must not: it maps memory, runs
 * instructions and reports what got written. Everything about the file - where
 * the segments are, whether the header can be believed, whether the object even
 * looks packed - has already been established by the collector, and asking a
 * second parser the same questions would be two answers to disagree about. So
 * this is the only place the two meet, and it reads `struct kgenome_elf_info`
 * rather than the file.
 *
 * Two jobs, deliberately separate:
 *
 *   the gate   decides whether emulating is worth a budget at all
 *   the run    builds a process image and hands back what the run produced
 *
 * They are separate because the gate has to be cheap enough to ask about every
 * object and the run is not, and because a caller that already knows it wants
 * to emulate - the viewer, told so by a person - should not have to satisfy a
 * heuristic first.
 */

#ifndef KGENOME_EMU_UNP_H
#define KGENOME_EMU_UNP_H

#include <genotype/image/elf_types.h>
#include <genotype/image/pe_types.h>
#include <genotype/image/obj.h>
#include <phenotype/emu.h>
#include "../kgenome_budget.h"   /* struct kgenome_budget */

/*
 * Why this object is worth emulating - and the answer is never "because it
 * might be". Each of these is a positive statement about the file.
 */
/* Why a run was not attempted (kgenome_emu_unp_report.refused); kgenome_emu_unp_refused_name spells it. */
enum kgenome_emu_unp_refusal {
	KGENOME_EMU_UNP_RAN = 0,
	/* The declared entry lies past the bytes the file holds: the code that would have run is not in the file. A fact
	 * about the file - a truncated sample looks exactly like this. */
	KGENOME_EMU_UNP_REFUSED_PAST_BYTES,
	/* Nothing the loader would start: the object's start points (kgenome_elf_info.starts, kgenome_pe_info.starts) are
	 * empty - a resource DLL, an IL-only image, a library with no constructor and no entry. Not damage. The name is the
	 * ABI's; it was "no entry point" until the start points replaced the e_entry test (2026-11-23). */
	KGENOME_EMU_UNP_REFUSED_NO_ENTRY,
	/* APPENDED (PIPE-2, 2026-12-06). The PE import table handed over is not one made from these bytes (none, or another
	 * buffer's): the guest's IAT cannot be filled from it, and the run never builds one of its own (the object's owner
	 * does, once). A missing input, not a fact about the file. */
	KGENOME_EMU_UNP_REFUSED_NO_IMPORTS
};
const char *kgenome_emu_unp_refused_name(unsigned refused);

enum kgenome_emu_unp_why {
	KGENOME_EMU_UNP_NO = 0,

	/*
	 * The executable segments are too dense to be code. Measured over the
	 * clean corpus: a threshold of 7.5 bits per byte over PT_LOAD|PF_X
	 * selects 294 objects with no false positive on 2 252 clean ELF files,
	 * and every one of them is x86-64. Something in the file writes its own
	 * code before running it, and no unpacker here knows which packer did
	 * it - which is exactly when running it is the only way to find out.
	 */
	KGENOME_EMU_UNP_WHY_DENSE = 1,

	/*
	 * The header cannot be loaded as written, and THIS IS THE FAIL-SAFE.
	 *
	 * A hand-written loader, a stripped and patched binary, a file whose
	 * program header table was overwritten by the thing that packed it: the
	 * collector reports these as anomalies rather than refusing, so the
	 * facts to act on are already in hand. A static unpacker has nothing to
	 * work with here - it needs structure to read - while an interpreter
	 * needs only somewhere to start, and can be given one. So the case that
	 * defeats every other module is the case this handles best.
	 */
	KGENOME_EMU_UNP_WHY_BROKEN = 2,

	/*
	 * A payload sits ENCRYPTED in a segment that is not code, and the file
	 * imports something that can turn memory into code.
	 *
	 * This is the C-loader shape: the executable segments decode as ordinary
	 * code, so the DENSE test says nothing, but a block of a writable or
	 * read-only segment has the entropy of ciphertext and the object imports
	 * mprotect or memfd_create - the two ways a program hands itself a page
	 * it can execute. Neither fact alone is worth a run: a resource, a
	 * certificate or a compressed asset is a high-entropy block with no
	 * intent, and mprotect is imported by anything with a JIT. Together they
	 * are a program carrying code it means to run and hide until it does.
	 *
	 * Measured over 846 clean binaries: a block of at least 8 KB at 7.2 bits
	 * per byte in a non-executable PT_LOAD, AND the string "mprotect" or
	 * "memfd_create" present, fires on none of them. It only sees STRONG
	 * encryption - a single-byte XOR leaves code at the entropy of code and
	 * passes straight through, which is a limit of the signal, not a bug in
	 * it. What it catches is the RC4/AES-wrapped payload an interpreter can
	 * decrypt by running the loader that was written to decrypt it.
	 */
	KGENOME_EMU_UNP_WHY_LOADER = 3,
	/*
	 * THE ENTRY POINT IS IN THE LAST SECTION, and there is compressed data
	 * somewhere in the file. A PE reason; the ELF gate never returns it.
	 *
	 * This is the shape a packer leaves whatever its codec: it appends a
	 * stub section, points AddressOfEntryPoint at it, and puts the
	 * compressed original wherever it likes. A linker does the opposite -
	 * code goes first and the entry goes with it.
	 *
	 * Measured over 2678 clean x86/x64 PEs from System32 and SysWOW64, and
	 * the distribution is not close:
	 *
	 *   entry in section 0                  2331
	 *   entry in section 1                     7
	 *   entry in no section at all           340   (resource-only DLLs)
	 *   ENTRY IN THE LAST SECTION              0
	 *
	 *   a >= 16KB high-entropy blob          144   (5.4%)
	 *   both together                          0
	 *
	 * WHY IT IS HERE AND DENSE WAS NOT ENOUGH. DENSE measures the entropy
	 * of EXECUTABLE sections, so it only sees a packer that leaves its
	 * compressed data somewhere the CPU could run from. The record this
	 * project kept of its own ASPack sample says that one did not: it had
	 * "the zero-raw section without the writable-executable one" - the
	 * compressed original was not in an executable section, so DENSE reads
	 * the stub, finds ordinary code entropy, and says no. A whole family
	 * of packers was therefore invisible to the gate while matching the
	 * most obvious structural tell there is.
	 *
	 * IT SELECTS "PACKED", NOT "MALICIOUS", and that is the right job for
	 * a gate: it decides whether to spend an emulation budget. A legitimate
	 * installer that is genuinely packed will fire, and firing on it is
	 * correct - it IS packed. The corpus above is Microsoft system
	 * binaries, which is a narrow sample of "clean" and is named rather
	 * than dressed up as the whole world.
	 */
	KGENOME_EMU_UNP_WHY_APPENDED = 4
};

/* What the run did, for the caller to report rather than guess at. */
struct kgenome_emu_unp_report {
	enum kgenome_emu_unp_why why;
	enum kgenome_emu_stop    stop;
	uint64_t             insn;
	uint64_t             entry;      /* where it was started */
	int                  improvised; /* the entry or the mapping was guessed */
	uint32_t             images;     /* snapshots taken at a W->X mprotect */
	uint32_t             written;    /* runs of written memory */
	/* Declared patches, instruction patterns or shims past KGENOME_EMU_PATCH_MAX,
	 * KGENOME_EMU_INSN_WATCH_MAX or KGENOME_EMU_SHIM_MAX: not applied, and counted here. */
	uint32_t             decl_cut;
	/*
	 * THE STACK THIS RUN WAS GIVEN, so a harvest can leave it alone.
	 *
	 * A stub pushes, and what it pushed is not something it unpacked - but
	 * the written-memory set cannot tell the difference, so a scan of a
	 * 32-bit payload came back carrying a 4 KB page that was 94% zeros as
	 * though it were a recovered object. Reported rather than recomputed by
	 * the caller, because where the stack went is a decision made here and
	 * differs by width.
	 */
	uint64_t             stack_lo, stack_hi;
	/*
	 * AND THE SAME FOR THE EXCEPTION RECORDS, for exactly the reason above.
	 *
	 * An EXCEPTION_RECORD and a CONTEXT are written by the HOST into guest
	 * memory so that a guest handler can read them. They are therefore
	 * written memory, and the written-memory harvest cannot tell them from
	 * anything else the guest produced - so a run that faulted once came
	 * back carrying sixteen kilobytes of register dump as though it were a
	 * recovered object. Zero when no exception was raised.
	 */
	uint64_t             exc_lo, exc_hi;
	/*
	 * THE STUB RETURNED TO ITS CALLER - a PE ending, and a successful one.
	 *
	 * An ELF entry point is jumped to and finishes by calling exit or by
	 * handing off; a PE entry point is CALLED, so the ordinary way for one
	 * to finish is `ret`. build_stack_pe puts an unmapped sentinel there
	 * deliberately, which means that ordinary ending arrives as
	 * KGENOME_EMU_STOP_FAULT - the same stop as "ran off into nothing", which
	 * it is not.
	 *
	 * Set when the run faulted at exactly that sentinel, so a caller can
	 * tell the two apart without parsing `detail` and without the harvest
	 * having to treat every fault as a finished run. Never set by the ELF
	 * path, where returning is not how a stub ends.
	 */
	int                  returned;
	/* Calls to names the Windows model lists and does not implement, each answered 0 - see
	 * kgenome_emu_unmodelled_calls. A run with many of them is not a run of the real environment. */
	uint32_t             unmodelled;
	const char          *detail;     /* the emulator's own last word */
	/* Where the image was loaded (the ELF bias or flat base, the PE base): a forced run's region base. */
	uint64_t             base;
	/*
	 * Why no run was attempted at all (enum kgenome_emu_unp_refusal), 0 if one was.
	 *
	 * Distinct from a run that stopped early, and the distinction matters
	 * to whoever is reading: "the emulator could not unpack this" and "this
	 * file does not contain the code that would have unpacked it" are
	 * different findings, and only the second one is about the file. And of
	 * the refusals only PAST_BYTES says the file is short: NO_ENTRY is what a
	 * valid library declares (DMG-1, 2026-11-23: libcrypto.so.3 read "Damaged
	 * object" because the two were one string to the engine).
	 */
	uint8_t              refused;
	/*
	 * 1 when this run CARRIED ON the machine another reader of the object had started from the same
	 * entry (kgenome_emu_unp_pe_req.resume) instead of building one: `insn` then counts from the
	 * entry, the instructions the first reader ran included.
	 */
	int                  resumed;
};

/*
 * THE MACHINE A RUN FROM A PE'S ENTRY LEFT, KEPT FOR THE NEXT READER OF THE SAME OBJECT (EA8).
 *
 * The API-resolution run (kgenome_diag_apihash_make) and the unpack run both build the PE's process
 * image and start it at its entry. The first one leaves its machine here, with what its build said
 * (`rep`: the entry, the stack, whether the mapping was improvised) and the bytes it was built from;
 * the unpack run is handed it (kgenome_emu_unp_pe_req.resume) and carries it on, so nothing the
 * first one executed is executed again. `em` is NULL when nothing is kept. The keeper frees `em`
 * with kgenome_emu_free when no run takes it.
 */
struct kgenome_emu_unp_kept {
	struct kgenome_emu            *em;
	struct kgenome_emu_unp_report  rep;
	const uint8_t                 *file;
	uint64_t                       n;
};

/*
 * Cheap enough to ask about every ELF object: one pass over the executable
 * segments, and only when the object is x86-64 to begin with.
 */
/* `refused` (may be NULL) is set to KGENOME_EMU_UNP_REFUSED_NO_ENTRY when the shape fired and the object has no start point
 * (the answer is then NO: the route does not apply, and the caller says so), else to KGENOME_EMU_UNP_RAN. */
enum kgenome_emu_unp_why kgenome_emu_unp_gate(const struct kgenome_obj *obj,
				      const struct kgenome_elf_info *info,
				      const uint8_t *file, uint64_t n, unsigned *refused);

/*
 * Build a process image and run it. Returns the emulator on success - the
 * caller walks kgenome_emu_next_snapshot and kgenome_emu_next_written and then calls
 * kgenome_emu_free - or NULL if no image could be built at all.
 *
 * THE RUN'S COST IS THE CALLER'S, in `bud` (kgenome_budget.h): max_insn is the
 * instruction budget and max_bytes bounds the guest address space (rounded up to
 * pages). NULL, or a field left at zero, takes the emulator's own default. The
 * engine fills them from its scan options; the lib never reads them from
 * anywhere else.
 */
struct kgenome_emu *kgenome_emu_unp_run(const uint8_t *file, uint64_t n,
				const struct kgenome_elf_info *info,
				const struct kgenome_budget *bud,
				struct kgenome_emu_unp_report *rep);

/*
 * The same image, STOPPED AT ITS ENTRY. For a caller that has to arm the
 * machine before the first instruction - instruction watches, a chosen
 * register - and then drive kgenome_emu_run itself. `rep` gets what the build
 * knows; the fields the run fills stay zero until the caller runs.
 */
struct kgenome_emu *kgenome_emu_unp_build(const uint8_t *file, uint64_t n,
				  const struct kgenome_elf_info *info,
				  const struct kgenome_budget *bud,
				  struct kgenome_emu_unp_report *rep);

/*
 * The run half of kgenome_emu_unp_run, on a machine kgenome_emu_unp_build made and the caller set up (the engine
 * turns a forced run's events on: kgenome_emu_set_events). Runs it and fills `rep` as kgenome_emu_unp_run does;
 * answers the machine, NULL for NULL.
 */
struct kgenome_emu *kgenome_emu_unp_go(struct kgenome_emu *e, struct kgenome_emu_unp_report *rep);

/*
 * ---- BYTES THAT ARE NOT A PE OR AN ELF (emu_unpack_raw.c) -----------------
 *
 * Shellcode, a payload a decoder took out, a dump: laid at its guest addresses (each run of `seg`, or the whole object
 * at KGENOME_EMU_UNP_RAW_BASE when there is no table), RWX, in a process of the system `os` names (a Windows thread,
 * or a Linux process). Started at `entry_off` (KGENOME_NA: byte
 * 0). STOPPED AT ITS ENTRY, as kgenome_emu_unp_build: the caller arms it (events) and runs it with kgenome_emu_unp_go.
 * rep->base is the address of the lowest run, which kgenome_emu_unp_raw_base answers before the build.
 */
#define KGENOME_EMU_UNP_RAW_BASE 0x0000000010000000ull   /* below 4 GB, so a 32-bit payload's own arithmetic holds it */

/* The system the bytes are run in: the producer's (a PE's payload is a Windows one), said by the caller. The interpreter tells a Windows
 * process by its modules (kgenome_emu_win_direct_syscall: with kernel32 mapped a `syscall` is an NT service), so a process cannot be both. */
enum kgenome_emu_unp_os {
	KGENOME_EMU_UNP_OS_UNKNOWN = 0,         /* run as LINUX: no Windows environment is invented for bytes nothing placed in one */
	KGENOME_EMU_UNP_OS_WINDOWS,             /* a thread of a host program: TEB, PEB, loader list, the resident modules */
	KGENOME_EMU_UNP_OS_LINUX                /* system calls answered as an ELF's are */
};

struct kgenome_emu_unp_raw_req {
	const uint8_t *file;
	uint64_t n;
	unsigned bits;                          /* 32 or 64: the object's declared architecture */
	enum kgenome_emu_unp_os os;
	const struct kgenome_vseg *seg;         /* the object's guest addresses, NULL with n_seg 0 */
	uint32_t n_seg;
	uint64_t entry_off;                     /* a file offset, KGENOME_NA for byte 0 */
	const struct kgenome_budget *bud;
	struct kgenome_emu_unp_report *rep;
};
uint64_t kgenome_emu_unp_raw_base(const struct kgenome_emu_unp_raw_req *rq);
struct kgenome_emu *kgenome_emu_unp_build_raw(const struct kgenome_emu_unp_raw_req *rq);

/*
 * ---- THE SAME TWO JOBS, FOR A PE -----------------------------------------
 *
 * WHY THIS EXISTS AT ALL, GIVEN WHAT emu.h SAYS
 *
 * emu.h states the position plainly: on ELF the boundary worth stubbing is
 * the syscall, and "the Windows API surface that makes emulation an arms race
 * is simply not present here". That is still true and nothing below changes
 * it. What it does NOT say, and what was being read into it, is that a PE
 * cannot usefully be run at all.
 *
 * A stub does two things: it computes, and it calls. The computing half - the
 * XOR loop, the LZ decompressor, the RC4 schedule - is arithmetic over the
 * file's own bytes and needs no API whatsoever. The calling half is where an
 * API layer would be needed, and it comes AFTER: a packer must decode its
 * payload before it has anything to allocate for, so the API call marks the
 * END of the part worth emulating rather than the start.
 *
 * So a run with no API layer is not a crippled run. It is a run that goes
 * exactly as far as the arithmetic and then stops - and kgenome_emu_unp_run's
 * contract already says a stop is not a failure: every snapshot and every
 * written page is collected whatever the reason, because the whole design is
 * "a memory dumper with a budget". A stub that decodes 400 KB and then faults
 * reading the PEB has still decoded 400 KB.
 *
 * WHAT THIS THEREFORE DOES AND DOES NOT REACH
 *
 * Reaches: single-stage crypters and stub decoders whose work is arithmetic -
 * the shape most custom packers have, and the shape a static unpacker cannot
 * follow because nobody wrote a module for that one packer.
 *
 * Does not reach: anything whose decode is driven THROUGH an API this
 * environment does not model - a stub that allocates first and decodes into
 * what it got back stops at the allocation with nothing written if the
 * allocator is not one of the modelled calls.
 *
 * (This note used to add "nor anything resolving imports by walking the PEB,
 * which faults on the first read". It no longer does: the environment builds a
 * TEB, a PEB and a module list with an export directory for every library it
 * models, and a resolver that walks them - whatever hash it uses - arrives at
 * the stub of the function it meant. kgenome_emu_win_event_at says which. Measured
 * on a Metasploit stager and three rebuilds of it that change the hash.)
 *
 * x86 AND x86-64 ONLY, because the decoder decodes those. An ARM64 PE is refused
 * by the gate rather than started and left to fault on its first instruction.
 *
 * TWO REASONS, NOT THREE. The gate answers DENSE or BROKEN and never LOADER:
 * the conjunction that reason is built on loses its discriminating half on
 * Windows, where 16.6% of clean system binaries name VirtualAlloc. The
 * measurement is beside kgenome_emu_unp_gate_pe in the .c, along with what a
 * Windows-shaped replacement would have to be.
 */
enum kgenome_emu_unp_why kgenome_emu_unp_gate_pe(const struct kgenome_obj *obj,
					 const struct kgenome_pe_info *info,
					 const uint8_t *file, uint64_t n, unsigned *refused);

/*
 * `oep` and `n_oep` are ranges, as RVAs, where the object's program will be
 * once its loader has run - declared by the module that recognised the
 * container, because nothing structural tells a packer's own sections from the
 * program's. A fetch from one ends the run as KGENOME_EMU_STOP_HANDOFF, which is
 * the moment the memory is worth harvesting. NULL and 0 are normal.
 */
struct kgenome_emu_oep { uint64_t rva, len; };

/*
 * AND WHAT THE RANGES WERE DECLARED ON: the protected file's own section facts, read off ITS header, which a run
 * of the object a module made from it no longer has. A module that rebuilds a protected file into an image writes
 * every SizeOfRawData as the VirtualSize, so the run's own section 0 always reads "not compressed" and the
 * compressed variant (the text-base access watch and TMFinderCheck, emu_libcmp.c) never armed on a real file
 * (THM6-D1, measured: telvm section 0 0x2aef/0x1e00, its //0 child 0x2aef/0x2aef). The same holds for the v2
 * layout test, which reads the last two sections' file sizes. `kgenome_emu_unp_pe_oep_file` is the one reading of
 * a header into these; the engine calls it on the object a range is declared on and carries the answer with the
 * ranges to the run (`oep_file`); a request without it reads the header of the object run.
 */
struct kgenome_emu_oep_file {
	uint64_t sec0_mem, sec0_raw;    /* section 0: VirtualSize, SizeOfRawData */
	int      v2_by_sections;        /* last section 0x1000 in memory and on file, the one before 0x1000 in memory */
};

void kgenome_emu_unp_pe_oep_file(const struct kgenome_pe_info *info, struct kgenome_emu_oep_file *out);

/*
 * ---- PUTTING A RUN'S SECTIONS BACK INTO A FILE ----------------------------
 *
 * What a run leaves is regions, and only some of them are the program. Taken
 * from a PECompact2 sample, in the order the interpreter reports them:
 *
 *     0x401000   6,488,064   .text at its own address - the decompressed image
 *     0xc3b000      32,768   .rsrc at its own address
 *     0x20000000  ..299,008  three regions: memory the guest asked for
 *     0x2f000000     4,096   the host's exception records
 *     0x7ffe1000     4,096   the thread block
 *     0xfff7e000     4,096   the stack
 *
 * A region that STARTS EXACTLY at a section's virtual address is that section
 * as the loader meant it to be. Nothing else does: an allocation lands where
 * the allocator put it, and the block, the scratch and the stack are the
 * host's own. That one test separates them with no threshold in it.
 *
 * So this assembles a file from those regions and the parent's header, each at
 * its own address. The entry point is left at zero - where the unpacked
 * program starts is decided at run time and is not in the file - and nothing
 * else is invented: machine, image base, subsystem and the section table are
 * the parent's, and a section no region covered is left as zeroes.
 *
 * Returns 0 when no region starts at a section, which is the ordinary answer
 * for a run that unpacked nothing.
 */
/* How many allocations the assembled image can carry as sections of its own.
 * A stub makes a handful; a program that makes dozens is running, not
 * unpacking, and the rest come back as their own objects either way. */
#define KGENOME_EMU_UNP_PE_RUN_CHUNKS 8u

int kgenome_emu_unp_pe_image(struct kgenome_emu *e, const struct kgenome_pe_info *info,
			  uint64_t base, uint64_t cap,
			  uint8_t **out, uint64_t *out_len);

/*
 * AND THE INSTRUCTIONS A MODULE ASKED TO BE PAUSED ON.
 *
 * Passed in rather than set afterwards because the machine is built and
 * started by one call: there is no moment between them for a caller to reach
 * it. See kgenome_emu_watch_insn for what they are for.
 */
struct kgenome_emu_iwatch {
	uint8_t  b[8];
	uint8_t  n;
};

/*
 * EVERYTHING A MODULE DECLARED BEFORE THE RUN, in one record.
 *
 * What differs between packers is mostly data - which instruction to pause on,
 * what a particular anti-emulation test must be told, which bytes in the image
 * must not be executed as written - and none of it is worth a case inside the
 * interpreter. The interpreter keeps the mechanism; the module supplies the
 * facts.
 *
 *   iw      instruction patterns to pause on - see kgenome_emu_watch_insn
 *   shim    a return value for a Windows API - see kgenome_emu_shim_api
 *   patch   bytes to replace in the image before it is mapped
 *
 * THE PATCH IS APPLIED TO THE COPY THAT GETS MAPPED, never to the file and not
 * to the bytes the guest reads back as itself (kgenome_emu_set_self): a stub that
 * checksums its own file must see the file. It is applied before the guest
 * exists, so it is not a write the guest made and never counts as something the
 * stub produced. What it costs: the dump of an image that ran carries the
 * patched bytes, so a patch belongs where the program being unpacked does not
 * live - a packer's stub, a header.
 *
 * Bounds are on the DECLARATION. Nothing here grows with the file.
 */
#define KGENOME_EMU_SHIM_NAME  48u
#define KGENOME_EMU_PATCH_LEN  16u
#define KGENOME_EMU_PATCH_MAX  16u

struct kgenome_emu_shim {
	char     name[KGENOME_EMU_SHIM_NAME];
	uint64_t ret;
};

struct kgenome_emu_patch {
	uint8_t  find[KGENOME_EMU_PATCH_LEN];
	uint8_t  rep[KGENOME_EMU_PATCH_LEN];
	uint8_t  n;                     /* both are n bytes: nothing moves */
};

struct kgenome_emu_decl {
	/* As many patterns as the emulator will take (KGENOME_EMU_INSN_WATCH is only where its
	 * own table starts): a declaration the machine would have kept is not cut in the
	 * caller's array first. */
	struct kgenome_emu_iwatch iw[KGENOME_EMU_INSN_WATCH_MAX];
	uint32_t              n_iw, iw_len;
	struct kgenome_emu_shim   shim[KGENOME_EMU_SHIM_MAX];
	uint32_t              n_shim;
	struct kgenome_emu_patch  patch[KGENOME_EMU_PATCH_MAX];
	uint32_t              n_patch;
};

#define KGENOME_EMU_EXTEND_MAX 8u

/*
 * `info` and `imports` are the object's, parsed once by the scanner and handed
 * in: this reads the sections, the entry and the image base off `info` and
 * every import off `imports`, and walks neither again. `imports` is the table
 * kgenome_pe_imptab_build made from `file`, by the object's owner (NULL, or one built
 * from other bytes: the run is refused, NULL, rep->refused KGENOME_EMU_UNP_REFUSED_NO_IMPORTS; it never builds one, PIPE-2).
 * The API-hash resolution is not part of that analysis - it is what the
 * guest does when it runs - and stays here.
 */
struct kgenome_pe_imptab;

/*
 * ONE RUN OF A PE, as a request: what is run, how long, what a module declared,
 * and where the report goes. (This was twelve positional parameters; the header
 * showed fifteen in its signature only because the comments that explain three of
 * them sat inside the list. They are the field notes below now.)
 */
struct kgenome_emu_unp_pe_req {
	/* THE IMAGE. */
	const uint8_t                  *file;
	uint64_t                        n;
	const struct kgenome_pe_info   *info;
	const struct kgenome_pe_imptab *imports;

	/* HOW LONG. `bud` bounds the machine (NULL for the defaults). */
	const struct kgenome_budget    *bud;
	uint64_t                        idle;
	/*
	 * NON-ZERO WHEN A MODULE WANTS CONTROL BACK
	 * AFTER the instruction budget RATHER THAN AN EXTENSION.
	 *
	 * emu_run_while_producing keeps going past the budget for as long as each
	 * slice writes a new page - which is the right policy for an object nobody
	 * is watching, and the wrong one for a module that wants to LOOK at what
	 * has been decrypted and stop when it is enough. See `emu_slice` in
	 * kofsig.h.
	 */
	int                             hand_back;
	/*
	 * HOW MANY TIMES THE BUDGET MAY BE EXTENDED while the guest keeps writing
	 * new pages - KGENOME_EMU_EXTEND_MAX for a run somebody asked for, ZERO for
	 * the engine's own guess at an object nothing recognised. The budget is a
	 * bound only when this is zero: with the maximum it is the first of nine
	 * slices, and an object that keeps touching fresh pages is run for all of
	 * them.
	 */
	unsigned                        extensions;

	/* WHAT A MODULE DECLARED: instructions to pause on, and the rest. */
	const struct kgenome_emu_oep   *oep;
	unsigned                        n_oep;
	/* the file the ranges were declared on (see struct kgenome_emu_oep_file); NULL: the object run is that file */
	const struct kgenome_emu_oep_file *oep_file;
	const struct kgenome_emu_decl  *decl;

	/* THE RESULT: filled when non-NULL, zeroed first. */
	struct kgenome_emu_unp_report  *rep;
	/* A forced run's regions and events (kgenome_emu_set_events), the base filled in here: the engine sets it for
	 * KOF_EMU_ONLY and for nothing else. NULL: an ordinary run. */
	const struct kgenome_emu_events *events;
	/*
	 * THE OBJECT'S MACHINE, ALREADY STARTED FROM THE ENTRY, or NULL (EA8). Taken over (`resume->em` is
	 * NULL after the call, whatever it answers) and carried on to this request's ceiling when it was
	 * built from the same bytes and this request declares nothing that changes the machine before its
	 * first instruction - no patch, no instruction watch, no shim, no program range (`n_oep`); then
	 * `rep->resumed` is 1. Otherwise it is freed and a machine is built as without it: a declaration
	 * that applies from the entry cannot be applied to a machine that has run past it.
	 */
	struct kgenome_emu_unp_kept    *resume;
};

struct kgenome_emu *kgenome_emu_unp_run_pe(const struct kgenome_emu_unp_pe_req *rq);

#endif /* KGENOME_EMU_UNP_H */
