/*
 * emu.h - an x86-64 interpreter, for getting a packer stub to unpack itself.
 *
 * WHAT THIS IS FOR, AND WHAT IT IS NOT
 *
 * It is a memory dumper with a budget. The goal is never a faithful CPU: it is
 * to run a stub far enough that it writes its payload somewhere, and then to
 * hand those bytes to the scanner. An emulation that got sixty percent of the
 * way still produces bytes a signature can name, and a signature naming a
 * family beats any amount of correctness nobody reads.
 *
 * That is the whole reason this is affordable. A behavioural emulator has to be
 * right about everything the sample touches, forever; this one has to be right
 * about the few hundred instructions between an entry point and a decompressed
 * buffer, and it may give up loudly at any point.
 *
 *
 * WHY IT IS SAFE
 *
 * Nothing is executed. Every instruction is decoded by the decoder and applied to
 * registers and memory this module owns, so there is no privilege to escape
 * from - which is a stronger property than a virtual machine has, not a weaker
 * one. `rip` is an index into a page table kept here; a jump to a wild address
 * is a fault in this file rather than anything the host notices.
 *
 * The risk that IS real is the ordinary one: this is C parsing bytes an
 * attacker chose. It belongs under the sanitizers and the fuzzers like every
 * other parser in the tree, and the build puts it there.
 *
 *
 * WHY SYSCALLS AND NOT AN API TABLE
 *
 * On ELF the boundary worth stubbing is the syscall. bases/unp/ezuri.c records
 * that its stub "calls memfd_create and fork by their amd64 Linux syscall
 * numbers", and UPX's stub is the same shape. That surface is small - a stub
 * uses a handful - and the Linux syscall ABI does not move. The Windows API
 * surface that makes emulation an arms race is simply not present here.
 */

#ifndef KGENOME_EMU_H
#define KGENOME_EMU_H

#include <stdint.h>

/* KNOWN DEFECT STATIC-SYMTAB-LIMIT (2026-12-16, M) [sev M]: PARKED HERE (owner) - the sink is NOT found and is not in the emulator (emu_insn=0).
 * Trigger: a static glibc ELF that keeps .symtab (3310 symbols) ends broken=Limit reached, limit_hits=1, incomplete=0, emu_use 0 and 1 alike; strip -s
 * or no section table: no limit; strip -g (symtab kept): still Limit. Not EMBED/SIMILAR (a root that skipped them still says Limit). Candidate (Inference):
 * elf_lib_facts "library spans not whole (trueline list bound)", KGENOME_TRUE_MAX_SPANS_ALL 2048; also objctx_diag.c "function table cut", objctx_libcode.c,
 * objctx_strings.c. Reproducer: /mnt/games/normtest/varlab/tools/vkid /mnt/games/normtest/varlab/eng/databases /mnt/games/normtest/varlab/corpus/eragon.static.plain 1.
 * Fix: one make DEBUG=1 run grepping [cap]/[cut] names the site; move this comment above it and bound the input there, not the result (rule 4). */
struct kgenome_emu;

/* Page size of the emulated address space. Not the host's; this is a property
 * of what is being emulated and the ELF images it loads. */
#define KGENOME_EMU_PAGE      4096u
/* The pages a run may touch when its config says nothing: 64 MiB of guest
 * space. A caller with a smaller allowance passes fewer (kgenome_budget). */
#define KGENOME_EMU_DEF_PAGES (16u * 1024u)
/* Private pages the caller's account (cfg.account) is asked for at a time: 64 pages, 256 KiB. */
#define KGENOME_EMU_GRANT_PAGES 64u

/* General purpose registers, in the decoder's encoding order so a decoded operand
 * indexes this array directly rather than through a translation nobody would
 * keep in step. */
enum {
	KGENOME_EMU_RAX = 0, KGENOME_EMU_RCX, KGENOME_EMU_RDX, KGENOME_EMU_RBX,
	KGENOME_EMU_RSP,     KGENOME_EMU_RBP, KGENOME_EMU_RSI, KGENOME_EMU_RDI,
	KGENOME_EMU_R8,      KGENOME_EMU_R9,  KGENOME_EMU_R10, KGENOME_EMU_R11,
	KGENOME_EMU_R12,     KGENOME_EMU_R13, KGENOME_EMU_R14, KGENOME_EMU_R15,
	KGENOME_EMU_NGPR
};

/* Why the run ended. Only BUDGET and the two DONE reasons are ordinary; the
 * rest say the emulation went somewhere this build cannot follow, and are worth
 * counting because they are the map of what to implement next. */
enum kgenome_emu_stop {
	KGENOME_EMU_STOP_BUDGET = 0,   /* ran out of instructions - dump anyway */
	KGENOME_EMU_STOP_EXIT,         /* the stub called exit/exit_group */
	KGENOME_EMU_STOP_HANDOFF,      /* execve, or a jump into a page it wrote */
	KGENOME_EMU_STOP_FAULT,        /* read, wrote or fetched an unmapped address */
	KGENOME_EMU_STOP_UNSUPPORTED,  /* an instruction this build does not carry */
	KGENOME_EMU_STOP_DECODE,       /* the decoder refused the bytes */
	/*
	 * Waiting for something that is never going to happen. There is one
	 * instruction pointer here, so a guest blocking on another thread is
	 * blocking on nobody: a Go runtime handed a scheduler slot to a thread
	 * clone had reported starting and then waited on it, which would
	 * otherwise consume the entire budget in a loop three instructions
	 * long. Whatever has been written is still worth dumping.
	 */
	KGENOME_EMU_STOP_STALLED,
	/*
	 * THE INSTRUCTION ABOUT TO RUN IS ONE A MODULE ASKED TO SEE.
	 *
	 * Not a failure and not the end: the run is PAUSED with the guest's
	 * state intact, the module reads what it wants, and kgenome_emu_run called
	 * again carries on from the same place. See kgenome_emu_watch_insn.
	 */
	KGENOME_EMU_STOP_INSN,
	/*
	 * A LAYERED RUN THAT IS DONE (kgenome_emu_set_events, set only on a run a person forced): a layer was
	 * entered and then KGENOME_EMU_LAYER_QUIET instructions went by with no new layer and no newly written
	 * byte away from the stack. Never set on an ordinary run. It stays the last value of this public enum,
	 * which the lib tests use as the upper bound.
	 */
	KGENOME_EMU_STOP_QUIET
};

/*
 * WHAT ONE RUN MAY COST THE HOST, AND WHAT IT CANNOT COST AT ALL.
 *
 * The second half first, because it is the part that is structural rather than
 * tuned. This translation unit calls no system call, opens no file, starts no
 * process and no thread: the whole of what it uses from a C library is malloc,
 * free, the memory moves, qsort, snprintf and sqrt. A guest instruction is
 * decoded and SIMULATED - nothing is jitted, nothing is mapped executable,
 * nothing reaches the host's CPU as code. A guest syscall is answered from
 * synthesised state; the only file it can ever see is the buffer handed to
 * kgenome_emu_set_self, and every descriptor it opens refers to that. So a run
 * cannot read the machine it is running on, write to it, talk to a network, or
 * outlive the call.
 *
 * What remains is resource growth, and that is bounded rather than prevented,
 * because a guest is allowed to ask. Four things grow with guest BEHAVIOUR
 * rather than with the object's size:
 *
 *   instructions   cfg.max_insn - the CPU bound, counted per instruction and
 *                  per REP iteration, so a repeat over a megabyte costs a
 *                  megabyte of budget rather than one instruction's worth
 *   pages          cfg.max_pages - guest address space that has been touched
 *   live mappings  KGENOME_EMU_MAX_VMA, or the page budget when that is larger - mmap
 *                  costs the host a record even when it commits no page, so a loop of
 *                  reservations needs a ceiling
 *   snapshots      a byte total of the page budget - these are COPIES, the one thing
 *                  here that can cost the host more than the guest was given
 *
 * Hitting any of them is answered the way a kernel answers it - a refusal the
 * guest can see and carry on from - and never by growing. THE CALLER CAN SEE IT TOO:
 * kgenome_emu_hit() says which bound refused something, so a run that ended
 * cleanly with a refusal behind it is not read as a complete one.
 *
 * The instruction budget is a CPU bound rather than a time bound on purpose: a
 * wall-clock limit would make the same scan answer differently on a loaded
 * machine, and an answer that depends on what else is running is not one a
 * corpus measurement can be repeated against.
 */
/*
 * How long a run may go without writing to a page it has not written before.
 *
 * The instruction budget bounds work; this bounds the absence of it. Ten times
 * the densest interval measured on real decompression, so productive runs never
 * see it and an unproductive one ends in a fraction of a second.
 */
#define KGENOME_EMU_IDLE      (4u << 20)

#define KGENOME_EMU_MAX_VMA   1024u       /* the floor of the live-mapping ceiling, see above */

/* WHICH BOUND REFUSED SOMETHING, kgenome_emu_hit(): a set of these, sticky for the life of
 * the emulator. A bound that is hit is a run that is not the whole answer. */
enum kgenome_emu_hit_bit {
	KGENOME_EMU_HIT_DECL = 1u,        /* a declared range or instruction pattern was refused */
	KGENOME_EMU_HIT_SNAP = 2u,        /* a snapshot was refused: the byte budget was full */
	KGENOME_EMU_HIT_VMA  = 4u,        /* an mmap was refused for the live-mapping ceiling */
	KGENOME_EMU_HIT_RUN  = 8u,        /* kgenome_emu_next_written declined a run: buffers full */
	KGENOME_EMU_HIT_MEM  = 16u,       /* memory was refused: the caller's allowance (cfg.account) or the
	                                   * allocator itself - a page, a mapping record, a snapshot, a run
	                                   * buffer, a table of the Windows model was not made */
	KGENOME_EMU_HIT_LIB  = 32u,       /* a LoadLibrary was refused: the table of 16 modelled libraries a
	                                   * guest may ask for is full (appended) */
	KGENOME_EMU_HIT_INSN = 64u        /* the image rebuild's import trace ran out of instructions: the host's
	                                   * allowance (kgenome_emu_limit_insn) or one slot's bound - a redirected
	                                   * slot was left unnamed (appended) */
};
unsigned kgenome_emu_hit(const struct kgenome_emu *e);

/* HOW MANY CALLS WENT TO A NAME THAT HAS A STUB AND NO MODEL (emu_win_names.c), each answered 0. It is the
 * count of what the run asked of the environment and was not told: a run with a large one has taken
 * its decisions on answers that were not real. */
unsigned kgenome_emu_unmodelled_calls(const struct kgenome_emu *e);

/* Of those, how many were i386 calls to a name whose stdcall argument count nobody knows: the stub returned with
 * no cleanup, which is a guess about the guest's stack. Not a bound that cut the run (kgenome_emu_hit is for
 * those, and a verdict reads it); a number a reader of the report weighs. */
unsigned kgenome_emu_unmodelled_guessed(const struct kgenome_emu *e);

struct kgenome_emu_cfg {
	uint64_t max_insn;    /* instruction budget; 0 takes the default */
	uint64_t max_pages;   /* pages this emulation may own; 0 takes the default */
	/*
	 * STOP WHEN CONTROL ENTERS A PAGE THE RUN WROTE.
	 *
	 * Tempting as a universal "it has unpacked itself" signal, and wrong as
	 * one: a stub that relocates itself and carries on trips it long before
	 * the payload exists. Measured on UPX - it fires at 8 KB written where
	 * running to the budget yields the whole 38 KB image.
	 *
	 * So it is off by default. It is worth having for a stub that never
	 * exits and never execve's, where it is the only thing that would end
	 * the run early, but a caller asking for it should know it is a guess.
	 */
	int stop_on_written_jump;

	/* 1: a read of the unmapped null page answers zeros and is counted (kgenome_emu_null_reads); 0 (default): it faults, as in a real process.
	 * The unpack and diagnose runs set it: what they are FOR is the plaintext a guest writes after an environment it cannot answer gave it a null (emu_mem.c). */
	int null_read_zero;

	/*
	 * 32 or 64, and 0 means 64 - so a caller written before this existed
	 * still asks for what it used to get.
	 *
	 * WHAT IT CHANGES, and it is less than it looks: how the decoder is asked
	 * to decode, how wide a push and a pop are, and which syscall
	 * convention `int 0x80` and `syscall` name. The instruction handlers
	 * are already width-agnostic because they work from the operand sizes
	 * the decoder reports rather than from a machine word, and the loader
	 * reads the parser's normalised segment list, which is the same shape
	 * for an ELF32 and an ELF64.
	 */
	unsigned bits;
	/*
	 * APPENDED LAST, so a positional initialiser written before it still means what it did.
	 *
	 * MEMORY IS CHARGED AS IT IS TAKEN, NOT AS IT MIGHT BE.
	 *
	 * max_pages is the structure's own bound (the guest address space, the
	 * snapshot and run budgets): a number of the OBJECT, not of the caller's
	 * allowance, so that the same object gives the same answer under any
	 * allowance. The allowance is `account`: a callback that is asked for bytes
	 * BEFORE the machine takes them - the page table and the instruction cache
	 * at creation, each doubling of the instruction cache as the code a run
	 * executes fills it (a refusal there only empties the cache, and sets no
	 * KGENOME_EMU_HIT_MEM: it is speed, not evidence), a private page in chunks
	 * of KGENOME_EMU_GRANT_PAGES (a run touches ~15 of the 16384 it may own), a
	 * snapshot or a run buffer exactly -
	 * and told what is given back, once, when the machine is freed (a negative
	 * delta). Answering 0 refuses: the page, snapshot or buffer is not made and
	 * kgenome_emu_hit() carries KGENOME_EMU_HIT_MEM, which a caller reads as "this
	 * run is not the whole answer". A page borrowed from the caller's own bytes,
	 * or shared zeroes, costs no private memory and is not charged. NULL (a
	 * zeroed cfg) accounts nothing.
	 */
	int (*account)(void *user, int64_t bytes);
	void *account_user;
	/*
	 * APPENDED: the caller's count of executed instructions. When set, the machine
	 * adds its own total to it once, when it is freed (kgenome_emu_fork copies the
	 * pointer, and a fork has not run). A zeroed cfg counts nothing.
	 */
	uint64_t *insn_spent;
};

/* Page protection, as PT_LOAD's p_flags spells it: a mask of these. */
enum kgenome_emu_prot {
	KGENOME_EMU_X = 1,
	KGENOME_EMU_W = 2,
	KGENOME_EMU_R = 4
};

struct kgenome_emu *kgenome_emu_new(const struct kgenome_emu_cfg *cfg);
void            kgenome_emu_free(struct kgenome_emu *e);
/* A copy of an emulator that has never run; NULL when it has, or on OOM. */
struct kgenome_emu *kgenome_emu_fork(const struct kgenome_emu *t);

/*
 * Map `n` bytes of `src` at `va`, in a region `memsz` long - the tail past `n`
 * reads as zero, which is what a PT_LOAD with memsz > filesz means. `src` may
 * be NULL for a region that is all zero, which is how a stack is made.
 */
int kgenome_emu_map(struct kgenome_emu *e, uint64_t va, const uint8_t *src, uint64_t n,
		uint64_t memsz, unsigned prot);
/* The same, for an image whose bytes outlive the machine: whole pages are borrowed, not copied. */
int kgenome_emu_map_borrow(struct kgenome_emu *e, uint64_t va, const uint8_t *src, uint64_t n,
		uint64_t memsz, unsigned prot);

/*
 * THE FILE BEING EMULATED, AS THE STUB WILL ASK FOR IT.
 *
 * Not a convenience. UPX's ELF stub does readlink("/proc/self/exe") and opens
 * the result, then reads its compressed data back off disk rather than
 * carrying it in memory - measured, it is why a run without this ends with the
 * stub closing a file descriptor of -ENOSYS. So an emulated process has to be
 * able to read itself, and this is the bytes it reads.
 *
 * Borrowed, not copied: the caller keeps them alive for the emulation.
 */
void     kgenome_emu_set_self(struct kgenome_emu *e, const uint8_t *bytes, uint64_t n);

/*
 * The FS or GS base, for a guest whose thread block the host builds.
 *
 * A Linux guest sets its own with arch_prctl and this is not needed. A WINDOWS
 * guest never does: the base is installed by the loader before a single
 * instruction of the image runs, so an interpreter that starts at the entry
 * point has to supply what the loader would have. Measured without it - four
 * Themida protected PEs, each of which ran between 22 and 48 million
 * instructions and then faulted reading gs:[0x30], which is the TEB's pointer
 * to itself.
 *
 * `seg` is 4 for FS and 5 for GS, which is the decoder's numbering and the only
 * numbering this interpreter uses for segments anywhere.
 */
void     kgenome_emu_set_seg_base(struct kgenome_emu *e, unsigned seg, uint64_t base);

/*
 * ---- THE WINDOWS ENVIRONMENT ----------------------------------------------
 *
 * A Windows guest has no syscall it may use: it asks kernel32, and to ask it
 * must first find it. emu_winapi.c carries the answers; emu_unpack_pe_module.c builds the
 * kernel32 to find. The two have to agree on the name, the trap number and -
 * on i386, where the callee pops - the argument count of every function, so
 * the table lives in emu_win.c and is read through these.
 *
 * KGENOME_EMU_WIN_STUB is how far apart the stubs are. Eight bytes is what one
 * needs (load the trap number, trap, return) and sixteen leaves the next one
 * aligned, which matters only in that a disassembly of the page is readable.
 */
#define KGENOME_EMU_WIN_STUB 16u
/* Where the stubs sit inside every module image. One number, because the
 * images are all built the same way and a resolver never sees it. */
#define KGENOME_EMU_WIN_STUB_RVA 0x1000u

/* The libraries this environment can hand out a base for. kernel32 is first
 * because it is the one a stub always asks for and the one a report names. */
#define KGENOME_EMU_WIN_MOD_K32   0u
#define KGENOME_EMU_WIN_MOD_NTDLL 1u
/* The rest of win_mod[], in its order. Only the first two had names, so an
 * export belonging to any other module could not be written down. */
#define KGENOME_EMU_WIN_MOD_USER32   2u
#define KGENOME_EMU_WIN_MOD_ADVAPI32 3u
#define KGENOME_EMU_WIN_MOD_SHELL32  4u
#define KGENOME_EMU_WIN_MOD_SHLWAPI  5u
#define KGENOME_EMU_WIN_MOD_MSVCRT   6u
#define KGENOME_EMU_WIN_MOD_OLE32    7u
/*
 * AND KERNELBASE, WHICH IS NOT AN ALIAS FOR KERNEL32.
 *
 * A modern kernel32 forwards most of itself to kernelbase, so answering
 * GetModuleHandle("kernelbase.dll") with kernel32's base resolves exports
 * correctly and was what this did. It is wrong for the other thing a guest
 * does with that handle: a protector PATCHES kernelbase - measured, a Themida
 * loader takes the handle and VirtualAllocs four pages inside it - and with
 * one image behind both names those writes land on kernel32's export
 * directory. Its own image costs a mapping and keeps the two apart.
 */
#define KGENOME_EMU_WIN_MOD_KBASE    8u
/*
 * WS2_32, AND WHY IT IS HERE. A Windows stager has no import table to speak of:
 * it LoadLibrary's ws2_32 and walks its exports for socket, connect and recv.
 * With no such module the resolver searched every library it was shown, found
 * nothing, and ran off the end of the list - MEASURED on a plain Metasploit
 * stager, which stopped at its second lookup (WSAStartup) after resolving
 * LoadLibraryA by itself. The module is what lets the stager's OWN resolver run
 * to the end, whatever hash it uses.
 */
#define KGENOME_EMU_WIN_MOD_WS2      9u
/*
 * MSCOREE, THE ONE LIBRARY A PROCESS DOES NOT START WITH. The modules before
 * it are in the loader lists of a process that has just begun; this one is
 * there only after somebody LoadLibrary's it, and a program that asks
 * GetModuleHandle first is told no, as it would be. What it is here for: a
 * protected .NET executable's loader loads it, takes _CorExeMain and
 * _CorDllMain and then hooks the first of them. With no image behind the
 * handle the addresses it was handed were null-page thunks, and the hook went
 * to address zero - see kgenome_emu_win_mod_load.
 */
#define KGENOME_EMU_WIN_MOD_MSCOREE  10u
#define KGENOME_EMU_WIN_MOD_RESIDENT 10u  /* modules present at the start: the first of them */
#define KGENOME_EMU_WIN_MOD_COUNT 11u

/*
 * How much address space one synthetic library occupies. The builder in
 * emu_unpack_pe_module.c writes this as each module's SizeOfImage, and the interpreter
 * needs the same number to answer "is this address inside a library" - which
 * VirtualAlloc must know, because Windows refuses an explicit allocation
 * there and a protector asks in order to find out whether it is being
 * emulated.
 */
#define KGENOME_EMU_WIN_MOD_SPAN (256u * KGENOME_EMU_PAGE)

unsigned    kgenome_emu_win_api_count(void);
const char *kgenome_emu_win_api_name(unsigned i);
unsigned    kgenome_emu_win_api_argc(unsigned i);
unsigned    kgenome_emu_win_api_mod(unsigned i);
unsigned    kgenome_emu_win_api_slot(unsigned i);
uint32_t    kgenome_emu_win_api_trap(unsigned i);

/* A name a modelled library exports and nothing models: emu_win_names.c. `argc` is the i386 stdcall count of
 * its arguments, KGENOME_EMU_WIN_ARGC_UNKNOWN where nobody knows it. */
struct kgenome_emu_win_name {
	const char *name;
	uint8_t     argc;
};
#define KGENOME_EMU_WIN_ARGC_UNKNOWN 255u
unsigned kgenome_emu_win_export_names(unsigned mod, const struct kgenome_emu_win_name **names, unsigned *first);
unsigned kgenome_emu_win_export_total(void);
/* The i386 stdcall argument count of an API by NAME - the modelled ones and the listed exports - or
 * KGENOME_EMU_WIN_ARGC_UNKNOWN. */
unsigned kgenome_emu_win_argc_of_name(const char *name);
/* The number an export-only stub traps with (past the modelled ids) and what it says for itself. */
uint32_t kgenome_emu_win_export_trap(unsigned flat);
uint64_t kgenome_emu_win_export_answer(unsigned flat);
unsigned kgenome_emu_win_export_argc(unsigned flat);
const struct kgenome_emu_win_name *kgenome_emu_win_export_at(unsigned flat, unsigned *mod);

unsigned    kgenome_emu_win_mod_count(void);
const char *kgenome_emu_win_mod_name(unsigned i);
uint64_t    kgenome_emu_win_mod_base(unsigned i, unsigned bits);
void        kgenome_emu_win_set_module(struct kgenome_emu *e, unsigned i,
				   uint64_t base);
/* Where the process heap structure is. GetProcessHeap hands this back, and a
 * guest reads its Flags through it - so it is an address and not a token. */
void        kgenome_emu_win_set_heap(struct kgenome_emu *e, uint64_t heap);
/* The process heap as a region of its own (64 KB aligned, directly below `below` when there is room, the _HEAP
 * header in its first page), made the heap GetProcessHeap answers and HeapAlloc carves blocks from. Returns the
 * heap, 0 when no region could be made. See emu_win.c. */
#define KGENOME_EMU_WIN_HEAP_SPAN 0x100000ull
uint64_t    kgenome_emu_win_heap_make(struct kgenome_emu *e, uint64_t below);

/* Count reads that land inside a library image, so "never asked" can be told
 * from "asked and was not answered". Off by default - see mem_rd. */
void        kgenome_emu_count_mod_reads(struct kgenome_emu *e, int on);
uint64_t    kgenome_emu_mod_reads(const struct kgenome_emu *e, unsigned i);
/*
 * ---- INSTRUCTION TRACE ----------------------------------------------------
 *
 * The last N instructions, each with the registers AS THEY WERE BEFORE IT RAN.
 *
 * WHY THE REGISTERS AND NOT JUST THE ADDRESSES. kgenome_emu_first_hop and the rip
 * ring above answer "where did it go"; they cannot answer "where did that
 * address come from", and that is the question a wrong address always raises.
 * Measured on an MPRESS sample: the stub read a library at base+0x2296c
 * through `mov eax, [rsi]`, and knowing the instruction said nothing at all -
 * the work was finding what had put that value in RSI, which is upstream of
 * every address in the rip ring.
 *
 * OFF BY DEFAULT AND NOT CHEAP. Every instruction is disassembled to text and
 * sixteen registers are copied, which is far more work than interpreting most
 * of them. This is a diagnostic to turn on for one file, never something a
 * scan runs with.
 *
 * n is rounded down to KGENOME_EMU_ITRACE_MAX and 0 turns it off, freeing the
 * ring. Entries are read oldest first: k from 0 to kgenome_emu_itrace_count.
 *
 * THE RING KEEPS THE LAST N, WHICH IS USUALLY THE WRONG N. A run that goes
 * wrong at instruction 60000 and then wanders for another 250000 leaves
 * nothing of the mistake in a ring of any affordable size. kgenome_emu_itrace_at
 * names the address to stop recording at, so the ring holds the N
 * instructions BEFORE it - which is where the value that address was built
 * from came from. 0 records to the end.
 */
#define KGENOME_EMU_ITRACE_MAX 262144u

int         kgenome_emu_itrace(struct kgenome_emu *e, unsigned n);
void        kgenome_emu_itrace_at(struct kgenome_emu *e, uint64_t rip);
/* Or freeze at an instruction NUMBER, which an address cannot express: an
 * address inside a dispatch loop is reached thousands of times and the first
 * hit is never the interesting one. 0 for never. */
void        kgenome_emu_itrace_until(struct kgenome_emu *e, uint64_t insn);
void        kgenome_emu_itrace_on_null(struct kgenome_emu *e, int on);
unsigned    kgenome_emu_itrace_count(const struct kgenome_emu *e);
int         kgenome_emu_itrace_get(const struct kgenome_emu *e, unsigned k,
			       uint64_t *rip, const char **text,
			       const uint64_t **gpr);

void        kgenome_emu_first_hop(const struct kgenome_emu *e, uint64_t *insn,
			      uint64_t *rip);
/* And the last hop, plus how many there were: where execution had got to when
 * the run ended, which is the address a dump writes as its entry point. */
void        kgenome_emu_last_hop(const struct kgenome_emu *e, uint64_t *rip,
			     uint32_t *count);
/* The instruction whose taken branch entered the first and the last hop: the SITE of the transfer. 0 when the hop was not
 * entered by a branch the instruction before it took (a fall-through, a redirect): no site is known then. */
void        kgenome_emu_hop_from(const struct kgenome_emu *e, uint64_t *first, uint64_t *last);

/*
 * Tell the interpreter where the three Windows regions are. Until this is
 * called every entry point in that environment answers zero, so an ELF run
 * cannot reach any of it.
 */
void kgenome_emu_win_setup(struct kgenome_emu *e, uint64_t image_base);

/* The address a named export resolves to, for filling an import thunk. Zero
 * for a name this environment does not carry, which is a thunk to leave as the
 * file wrote it - see fill_iat_pe in emu_unpack_pe_module.c for why that is better than
 * a stub that shrugs. */
/*
 * WHAT THE GUEST CALLED, as a record the caller can read back.
 *
 * One entry per DISTINCT (call site, API): a stager that calls recv from the
 * same place a thousand times is one fact with a count of a thousand, so the
 * log grows with the program's code and not with how long it ran. `site` is
 * the address of the CALL instruction that entered the API stub - what the
 * program says it is doing, and where an analysis wants its node - and is zero
 * when the stub was entered some other way (a jump).
 *
 * The first four arguments are the ones the Windows APIs a stager uses carry
 * their meaning in; `ret` is what the environment answered.
 */
struct kgenome_emu_win_event {
	uint64_t site;
	uint32_t api;           /* an index for kgenome_emu_win_api_name; past kgenome_emu_win_api_count() an unmodelled
	                         * export, named by kgenome_emu_win_export_at(api - count) */
	uint32_t count;
	uint64_t arg[4];
	uint64_t ret;
};

uint32_t kgenome_emu_win_event_count(const struct kgenome_emu *e);
/* The address of the instruction that last transferred control. With the final
 * rip it says where a run LEFT from, which is the jump into a buffer the
 * program allocated and filled - the `jmp r15` at the end of a stager. */
uint64_t kgenome_emu_last_branch_at(const struct kgenome_emu *e);

/*
 * THE TWO CALL INSTRUCTIONS THAT MOST RECENTLY RAN, newest first (out[0], out[1]; 0 when there
 * were fewer). At a paused syscall this is who reached it: a libc wrapper called from many places
 * is one address, and the call sites are what tell one use from the next. Two and not one
 * because a wrapper often calls an inner one (`call wrapper` ... `call inner` ... `int 0x80`):
 * the newest is then the same for every caller and the one before it is not. It is the
 * interpreter's own record of calls (the same one the API-call log keys its sites on), so a
 * caller of the diagnose run has one source for "who called".
 */
void kgenome_emu_last_calls(const struct kgenome_emu *e, uint64_t out[2]);

int      kgenome_emu_win_event_at(const struct kgenome_emu *e, uint32_t i,
			      struct kgenome_emu_win_event *out);

uint64_t kgenome_emu_win_addr_of(struct kgenome_emu *e, const char *name);
/* The library (index) and the name of the export whose stub `va` is, or 0 - see the definition. */
int      kgenome_emu_win_name_at(const struct kgenome_emu *e, uint64_t va, unsigned *mod, const char **fn);
/* The same, but a plausible name the table lacks gets a miss thunk instead of
 * 0 - see the definition. For a resolver (GetProcAddress, the IAT fill). */
uint64_t kgenome_emu_win_resolve(struct kgenome_emu *e, const char *name);

void     kgenome_emu_set_rip(struct kgenome_emu *e, uint64_t rip);
void     kgenome_emu_set_reg(struct kgenome_emu *e, unsigned gpr, uint64_t v);
uint64_t kgenome_emu_get_reg(const struct kgenome_emu *e, unsigned gpr);
/*
 * Where the machine is. A module that PAUSED a run - see kgenome_emu_watch_insn -
 * is standing at an instruction it asked to stop at, and cannot check what
 * surrounds it without knowing where it is.
 */
uint64_t kgenome_emu_get_rip(const struct kgenome_emu *e);
uint64_t kgenome_emu_rip(const struct kgenome_emu *e);

enum kgenome_emu_stop kgenome_emu_run(struct kgenome_emu *e);

/*
 * ---- RUNNING ON, WHEN THE RUN IS STILL PRODUCING -------------------------
 *
 * A budget is a guess about how much work an object needs, and the guess is
 * wrong in both directions. Too small on a real one: measured on a PECompact2
 * sample, the run reached the ceiling after 168 million instructions having
 * decompressed 6.5 of the 8.6 megabytes its own header declares - it was
 * stopped two thirds of the way through something that was working. Too large
 * on a crafted one, where the whole ceiling buys nothing.
 *
 * So the ceiling is raised only for a run that has EARNED it, and the evidence
 * is the one the interpreter already keeps: kgenome_emu_last_write says how far
 * back the last page it had never written before was. A run still touching
 * fresh memory is still unpacking; one that has not for millions of
 * instructions is spinning, which is what KGENOME_EMU_STOP_STALLED already says
 * about a shorter version of the same thing.
 *
 * THE CALLER OWNS THE POLICY. This pair only reports and permits: how many
 * instructions have run, when memory was last first-written, and a new
 * ceiling. What a total limit should be, and how many times to grant one, is a
 * decision about a scan rather than about an interpreter - see emu_unpack_pe_dump.c.
 * Memory is NOT extended with it: max_pages and the snapshot budget are
 * unchanged, so a longer run cannot hold more than a short one.
 */
uint64_t kgenome_emu_last_write(const struct kgenome_emu *e);
void     kgenome_emu_set_max_insn(struct kgenome_emu *e, uint64_t n);
/* The ceiling as it stands, and set exactly (lower too): see the definition. */
uint64_t kgenome_emu_max_insn(const struct kgenome_emu *e);
void     kgenome_emu_limit_insn(struct kgenome_emu *e, uint64_t n);

/*
 * A MACHINE ONE READER STARTED, CARRIED ON BY THE NEXT (EA8: a PE was run twice from its entry).
 *
 * The API-resolution run and the unpack run of a PE start the same machine at the same entry; the
 * second reader takes the machine the first one left instead of building another. `cfg` is the new
 * owner's: `max_insn` is the run's whole ceiling counted from the entry (what a fresh machine would
 * have been given, so the carried run stops where a fresh one would have stopped; zero keeps the
 * ceiling), `insn_spent` replaces the first owner's count (the first owner has been told what ran up
 * to here and is not told again), and the wall-clock bound is dropped, as a fresh machine has none.
 * `account` must be the one the machine was built with: what it took is charged there, and the pages
 * the table was sized for (`max_pages`) are not changed. Answers 1 when the machine may run on (its
 * last stop was a bound: the budget, a stall), 0 when the program itself ended the run (exit, a
 * fault, a handover: the new owner reads what the run left and runs nothing), and -1, with nothing
 * changed, when the account differs or an argument is NULL.
 */
int      kgenome_emu_adopt(struct kgenome_emu *e, const struct kgenome_emu_cfg *cfg);
/* Why the machine last stopped (KGENOME_EMU_STOP_BUDGET for one that has not run). */
enum kgenome_emu_stop kgenome_emu_last_stop(const struct kgenome_emu *e);

/*
 * THE INSTRUCTION CACHE ON OR OFF. On by default. It is an acceleration and changes no result:
 * a run with it off and the same run with it on make the same stops, registers and instruction
 * counts. This exists so a test can run one fixture both ways and compare them - that
 * equivalence is the property, and nothing else should turn the cache off. Safe between runs
 * only (the cached decodings are dropped).
 */
void     kgenome_emu_set_icache(struct kgenome_emu *e, int on);
/*
 * HOW MANY TIMES THE RUN DECODED AN INSTRUCTION, over every run of the machine: a cache miss is a
 * decode and a hit is not. Executed instructions over this is the work-once measure of the
 * instruction cache (a loop is decoded once, not once a lap). 0 for NULL.
 */
uint64_t kgenome_emu_decodes(const struct kgenome_emu *e);

/*
 * RUN THE ONE INSTRUCTION THE MACHINE IS STOPPED ON, even when it is watched.
 *
 * A pause from kgenome_emu_watch_insn leaves rip ON the instruction, so resuming
 * pauses on it again and a caller can never see what it did. This executes
 * exactly it and restores the budget and the watch. Returns why the step
 * ended - KGENOME_EMU_STOP_BUDGET when it simply finished.
 */
enum kgenome_emu_stop kgenome_emu_step(struct kgenome_emu *e);

/*
 * THE TWO BOUNDS THAT ARE NOT AN INSTRUCTION COUNT.
 *
 * kgenome_emu_set_idle replaces KGENOME_EMU_IDLE for this run: how many instructions
 * may pass with no page touched for the first time before the run is called
 * finished. The default is the right answer for a scan; a diagnostic that
 * wants to see how far a guest WOULD get raises it, and takes on the risk the
 * default exists to avoid.
 *
 * kgenome_emu_set_deadline is a WALL CLOCK bound and is the only one that holds
 * when the others are lifted. An instruction budget bounds work, not time, and
 * the two stop being the same number as soon as the budget is large: a guest
 * that would run for an hour is not made safe by permitting it. 0 disables it.
 *
 * The clock is read once every 64K instructions, so it costs one masked
 * compare per instruction and is accurate to a few milliseconds.
 */
/* How many times the run called an import this environment does not export -
 * see the null page check in the loop. A high number is a list to extend. */
unsigned kgenome_emu_null_calls(const struct kgenome_emu *e);
/* And how many exceptions it raised that nothing caught. */
unsigned kgenome_emu_unhandled(const struct kgenome_emu *e);
/* And how many fields it read off a null pointer. */
unsigned kgenome_emu_null_reads(const struct kgenome_emu *e);
uint64_t kgenome_emu_idle_max(const struct kgenome_emu *e);
void     kgenome_emu_set_idle(struct kgenome_emu *e, uint64_t n);
void     kgenome_emu_set_deadline(struct kgenome_emu *e, uint64_t ms);

/*
 * Copy every run of written memory into the snapshot set, now.
 *
 * FOR THE MOMENT BEFORE A RUN IS ALLOWED TO CARRY ON. A snapshot survives
 * whatever the run does next; written memory is only harvested for some
 * endings, so work that was finished and then followed by a fault is thrown
 * away. Measured: a PECompact2 sample decompressed 6.5 MB, was granted more
 * budget, and faulted in the extra slice - and the 6.5 MB went with it.
 *
 * Taking a copy at each extension makes the grant safe: the state that earned
 * it is kept before the risk is taken. Bounded by the same snapshot budget as
 * every other snapshot, so this cannot grow memory without limit.
 */
void     kgenome_emu_snap_written(struct kgenome_emu *e);

/*
 * Make a Windows API of this environment return `ret`, whatever it would have
 * computed. Returns 1 when `name` is one of this environment's APIs and the
 * declaration was kept, 0 when it is not (a name the table lacks is answered by
 * the null-call policy and has no handler to replace) or the table is full.
 * Later declarations of the same name replace earlier ones.
 */
int      kgenome_emu_shim_api(struct kgenome_emu *e, const char *name, uint64_t ret);

/* How many instructions were retired, and where it stopped. For deciding
 * whether a dump is worth taking and for reporting what a build cannot do. */
uint64_t    kgenome_emu_insn_count(const struct kgenome_emu *e);
/*
 * THE WORK A COUNTED DELAY LOOP DID NOT DO (emu_loop.c): the instructions the skipped laps would have executed, and in
 * `*loops` (may be NULL) how many loops were skipped. They are not in kgenome_emu_insn_count, so no instruction bound
 * (cfg.max_insn, kgenome_emu_limit_insn, the caller's insn_spent and the tree charge made from it) counts them: a bound
 * here bounds the work the host did, and a skip is made only after 16 laps were run (the probe) and runs the last lap,
 * so its cost is in `insn`. A run that passed a wait longer than its bound did so honestly; this is where it says so.
 * Saturates at UINT64_MAX.
 */
uint64_t    kgenome_emu_skipped_insn(const struct kgenome_emu *e, uint32_t *loops);

/* Faults offered to a guest exception handler, faults a handler took, and how
 * many vectored handlers the guest registered. See the exception dispatcher in
 * emu_win_exc.c for why the first two are counted separately. */
void kgenome_emu_exc_counts(const struct kgenome_emu *e, uint32_t *raised,
			uint32_t *taken, uint32_t *veh);

/* Where the exception records were built, so a harvest can leave them alone -
 * the same reason kgenome_emu_unp_report carries the stack. Zero when no exception
 * was ever raised, in which case nothing was built. */
uint64_t kgenome_emu_exc_scratch(const struct kgenome_emu *e, uint64_t *len);
const char *kgenome_emu_stop_name(enum kgenome_emu_stop s);
/* The mnemonic that ended an UNSUPPORTED run, or "" - this is the list that
 * says what to implement next, so it is kept rather than merely counted. */
const char *kgenome_emu_stop_detail(const struct kgenome_emu *e);

/*
 * THE LAST FEW ADDRESSES EXECUTED, NEWEST LAST.
 *
 * A run that ends at `rip 0` says nothing on its own; the twenty instructions
 * before it say which call returned zero. Kept always rather than behind a
 * build flag because the cost is a ring of sixteen words and the alternative is
 * rebuilding to ask a question that only reproduces sometimes.
 *
 * Returns how many were written into `out`.
 */
#define KGENOME_EMU_TRACE   256u
unsigned kgenome_emu_trace(const struct kgenome_emu *e, uint64_t *out, unsigned n);

/*
 * Read emulated memory. Returns 0 if any byte of the range is unmapped, and
 * touches nothing then - a partial read is the failure mode this whole module
 * is arranged to make impossible, so it is not offered here either.
 */
int kgenome_emu_read(struct kgenome_emu *e, uint64_t va, void *dst, unsigned n);
int kgenome_emu_write(struct kgenome_emu *e, uint64_t va, const void *src, unsigned n);

/*
 * ---- WHERE THE ORIGINAL PROGRAM WILL BE, AND STOPPING WHEN IT RUNS --------
 *
 * A packer that hollows an image leaves its original sections with a size and
 * no bytes, fills them at run time and jumps in. The moment of that jump is
 * the one worth stopping at: everything before it is the loader and everything
 * after it is the program, and the memory at that instant is the unpacked
 * image.
 *
 * THIS IS NOT stop_on_written_jump, and the difference is why that one is off.
 * A jump into any page the run wrote "LOOKS like the handoff, and often is
 * not" - UPX writes and jumps within its own stub constantly. A range declared
 * here is narrower by construction: it is a region the FILE said exists and
 * did not supply, so nothing but the run could have put code there.
 *
 * THE TECHNIQUE IS NOT MINE - see THIRD-PARTY.md, under "Read, not taken",
 * which is where this project records what it learned from whom. Kept there
 * rather than here so that a reader looking for what kofeng owes anyone finds
 * all of it in one file instead of by grepping the source.
 *
 * WHAT ENDS THE RUN IS ENTERING A RANGE, NOT BEING IN ONE. A run that starts
 * inside a watched range, or is still executing through it, has handed nothing
 * over; only a fetch that crosses IN from outside has. For a range the loader
 * never runs in - which is every case this was first written for - the two
 * readings are the same, because every arrival crosses in. They part company
 * on a packer that shares a section with the program it unpacks: PECompact
 * decompresses into the section its own entry point is in, so "being in one"
 * ended the run at instruction 0.
 *
 * Ranges are half open. KGENOME_EMU_EXEC_WATCH is how many the table starts with: it
 * GROWS, bounded by the page budget (a range is memory the guest has or will have), and a
 * range refused for that bound answers 0 and sets KGENOME_EMU_HIT_DECL. A packed PE
 * declares one per section, and the loader's own mappings add more; neither is a reason
 * to stop watching.
 */
#define KGENOME_EMU_EXEC_WATCH 16u

int kgenome_emu_watch_exec(struct kgenome_emu *e, uint64_t lo, uint64_t hi);
/* The i-th range watched for execution, half open; 0 past the last. What a module declared the program's
 * ranges to be (kof_rebuild_oep_range), read back by the image rebuild: its import tables are looked for
 * there (kgenome_emu_unp_pe_image). */
int kgenome_emu_watch_exec_at(const struct kgenome_emu *e, uint32_t i, uint64_t *lo, uint64_t *hi);

/*
 * ---- STOPPING ON WHAT IS ABOUT TO RUN, RATHER THAN ON WHERE ----------------
 *
 * kgenome_emu_watch_exec names an ADDRESS, and that is the wrong question for
 * three families this engine meets:
 *
 *   - PECompact copies its loader to 0x20000000 and finishes there, so the
 *     bytes that hand over are never executed at the address they occupy in
 *     the file. The public OllyDbg scripts search them IN MEMORY.
 *   - Petite ends the same way, at `9D 5F F3 AA 61 66 9D 83 C4 08`.
 *   - Sality is polymorphic: the whole first stage differs per sample and the
 *     only fixed thing about it is that it ends in a one-byte `C3`.
 *
 * So a module names BYTES. The run stops when the instruction about to execute
 * begins with them, and that is a pause: registers and memory are as the guest
 * left them, kgenome_emu_get_reg and kgenome_emu_read answer about that moment, and calling
 * kgenome_emu_run again continues from it.
 *
 * WHY A PAUSE AND NOT A CALLBACK. A callback would put module code inside the
 * loop that executes hostile bytes, and the one architectural rule here is that
 * the interpreter has no path out to a module - it gathers, and the module
 * decides afterwards. A pause keeps that: the module is the caller throughout,
 * and what it gets is a machine that has stopped.
 *
 * This is how TinyAntivirus finds Sality - hook every instruction, wait for a
 * one-byte C3, read [ESP] and check what is there - expressed without a hook.
 * See THIRD-PARTY.md.
 *
 * `n` is 1 to KGENOME_EMU_INSN_WATCH_LEN bytes. KGENOME_EMU_INSN_WATCH patterns is what
 * the table starts with and what a kgenome_emu_decl carries; it grows to
 * KGENOME_EMU_INSN_WATCH_MAX. The cost of a pattern is a compare per instruction run, so
 * that ceiling is a CPU bound; a pattern past it, or one longer than the LEN, answers 0
 * and sets KGENOME_EMU_HIT_DECL. Answers 1 when kept (or when the call disarms).
 */
#define KGENOME_EMU_INSN_WATCH     8u
#define KGENOME_EMU_INSN_WATCH_MAX 256u
/* Declared API return values per run - a bound on a module's declaration, not
 * on anything the file supplies. */
#define KGENOME_EMU_SHIM_MAX       16u
#define KGENOME_EMU_INSN_WATCH_LEN 8u

int kgenome_emu_watch_insn(struct kgenome_emu *e, const uint8_t *bytes, unsigned n);

/*
 * AND WHETHER THE WHOLE INSTRUCTION IS THAT LONG, which is what tells `C3`
 * from `C2 imm16` and from a longer instruction that merely starts with those
 * bytes. 0 means "do not care".
 */
void kgenome_emu_watch_insn_len(struct kgenome_emu *e, unsigned len);

/*
 * AND AN ADDRESS TO PAUSE AT (2026-12-17, the walk's hybrid resolution, diag_walk_ep.c): the run stops BEFORE the instruction at `va`
 * executes, as a watched instruction does (KGENOME_EMU_STOP_INSN, rip on it, resumable), and kgenome_emu_step runs it. A watched ADDRESS and
 * not kgenome_emu_watch_exec: that one stops on ENTERING a range and leaves no way past the instruction it stopped on (the edge is the run's
 * own state). The table is KGENOME_EMU_BREAK_MAX addresses, a compare each per instruction while any is armed (a CPU bound on a caller's
 * declaration, nothing the file supplies); an address past it answers 0 and sets KGENOME_EMU_HIT_DECL. kgenome_emu_break_del disarms one.
 */
#define KGENOME_EMU_BREAK_MAX 64u
int  kgenome_emu_break_at(struct kgenome_emu *e, uint64_t va);
void kgenome_emu_break_del(struct kgenome_emu *e, uint64_t va);

/*
 * AND WHERE THE CIPHERTEXT IS.
 *
 * A protector decrypts the program's sections in place, so the first write
 * into one of them says the plaintext is arriving - which is a statement about
 * the DATA rather than about where execution goes, and is the only signal
 * available when the loader never hands over in any recognisable way.
 * themida-dumper polls the same sections from outside the process for the same
 * reason; see THIRD-PARTY.md.
 */
int kgenome_emu_watch_write(struct kgenome_emu *e, uint64_t lo, uint64_t hi);
int  kgenome_emu_write_seen(const struct kgenome_emu *e);

/*
 * WHERE THE STUB ITSELF LIVES, so that a jump into a page it wrote is only a
 * handover when it LEAVES.
 *
 * stop_on_written_jump on its own is the signal emu.h warns about: a stub
 * that decompresses into its own section and jumps there has written and
 * executed without handing anything over. Measured with it alone, a PECompact2
 * sample stopped after eighteen instructions and a Themida sample lost a child
 * it had been producing.
 *
 * Adding "and the target is outside this range" is the second half of the
 * condition, and the pair is what Unpacker (github.com/anpa1200/Unpacker, MIT)
 * documents Unipacker as using - section hopping OR write-and-execute. See
 * THIRD-PARTY.md. Given as the entry point's section, which is the stub's own
 * by definition.
 */
void kgenome_emu_set_stub_range(struct kgenome_emu *e, uint64_t lo, uint64_t hi);
/* And the stack, for the same test and the same reason. */
void kgenome_emu_set_stack_range(struct kgenome_emu *e, uint64_t lo, uint64_t hi);
/* And where the image is - see the dump at the handover in the run loop. */
void kgenome_emu_set_image_range(struct kgenome_emu *e, uint64_t lo, uint64_t hi);

/*
 * THE HANDOVER, BY THE SHAPE OF THE TRANSFER RATHER THAN BY ITS ADDRESS.
 *
 * A stub ends by giving control to the program with the stack exactly as it
 * found it - every push undone. A stub CALLING something has not. That one
 * invariant, plus a target inside the image on a page this run wrote, plus a
 * tail instruction of the shape a packer ends with, is what XVolkolak's
 * XEmulUnpacker builds every one of its per-packer OEP rules on; see
 * THIRD-PARTY.md. It needs no ranges from a module and no guess about where
 * the program will be.
 */
void kgenome_emu_set_oep_watch(struct kgenome_emu *e, int on);

/*
 * ---- SECTION HOPPING ------------------------------------------------------
 *
 * A region execution has not been in before is a stage that has just been
 * built: the run starts in the stub's section and everything else it reaches
 * was written while it ran. Entering one for the first time is worth a
 * SNAPSHOT.
 *
 * SNAPSHOT AND CARRY ON, NOT STOP. A packed sample can have several stages and
 * stopping at the first gets one of them; taking a copy and letting the run
 * continue gets all of them, and costs a memory copy. The region is added to
 * the seen set as it is taken, so a loop inside it copies nothing more.
 *
 * NOT THE SAME AS stop_on_written_jump, which stays off. That fires on a stub
 * decompressing into its own section - measured, a PECompact2 sample stopped
 * eighteen instructions in and a Themida sample lost a stage. Unipacker
 * (github.com/unipacker/unipacker, GPL-2) keeps it off by default too and
 * makes section hopping the ordinary mechanism; its source was read to
 * understand that and none of it is reproduced here. See THIRD-PARTY.md.
 */
int kgenome_emu_hop_add(struct kgenome_emu *e, uint64_t lo, uint64_t hi, int seen);

/*
 * WATCH ONE ADDRESS, so "nothing ever wrote it" can be told apart from "the
 * write went somewhere else".
 *
 * A stub that jumps through a slot holding zero has either not written the slot
 * or written a different one, and reading the code cannot settle which. Records
 * the rip and value of every write that touches the byte at `va`.
 */
#define KGENOME_EMU_WATCH_MAX 16u
void     kgenome_emu_watch(struct kgenome_emu *e, uint64_t va);
unsigned kgenome_emu_watch_hits(const struct kgenome_emu *e, uint64_t *rip,
			    uint64_t *val, unsigned n);

/*
 * THE SYSCALLS THIS BUILD REFUSED, newest last.
 *
 * A stub that asks for something unimplemented gets -ENOSYS and carries on,
 * which is usually right and is occasionally the reason it later computes
 * nonsense - UPX stores the answer as a file descriptor and closes it. So the
 * numbers are kept: they are the list of what to implement next, and without
 * them a wrong result looks like an emulation bug rather than a missing stub.
 */
#define KGENOME_EMU_UNKSYS  8u
unsigned kgenome_emu_unknown_syscalls(const struct kgenome_emu *e, uint32_t *out,
				  unsigned n);

/*
 * EVERY SYSCALL THE STUB MADE, newest last, capped at the last KGENOME_EMU_SYSLOG.
 *
 * kgenome_emu_unknown_syscalls says what was refused; this says what was asked and
 * what it was told, which is a different question. A stub that gets a plausible
 * answer to the wrong question fails silently much later - a read served short,
 * an fstat size the decompressor then trusts - and there is no way to see that
 * from the register dump at the end.
 */
#define KGENOME_EMU_SYSLOG 64u
struct kgenome_emu_syscall {
	uint64_t nr, arg[6], ret;
};
unsigned kgenome_emu_syscall_log(const struct kgenome_emu *e,
			     struct kgenome_emu_syscall *out, unsigned n);

/*
 * WHAT THE GUEST PRINTED, from the beginning and no more than KGENOME_EMU_SAY.
 *
 * A runtime that refuses to start says why on its standard error, and that
 * sentence is worth more than any register dump: a Go-built packer printed a
 * traceback naming the function it died in, which is how the missing pieces
 * were found. The FIRST bytes are kept, not the last - a panic explains itself
 * on its opening lines and then prints a stack that pushes them out of a ring.
 * Returns the number of bytes placed in `out`; nothing is NUL-terminated for
 * the caller.
 */
#define KGENOME_EMU_SAY 4096u

/*
 * WHAT THE STUB DECOMPRESSED, CAUGHT WHILE IT STILL EXISTS.
 *
 * A packer that means to run what it unpacked has to make those bytes
 * executable, and it does that in one place - an mprotect granting PROT_EXEC
 * over memory the run itself wrote. That instant is the payload's complete
 * form, and it is the only reliable one: reading the same addresses at the end
 * of the run can find anything at all there. Measured on a UPX-packed
 * PyInstaller binary, the unpacked bootloader ran, opened a file and mapped a
 * second image over its own text, so the final memory held the packed header
 * again - the payload was gone from the address it had just been built at.
 *
 * Walk with *it = 0 until it returns 0. Snapshots are owned by the emulator.
 * A packer that maps its payload PROT_EXEC from the start never mprotects, and
 * leaves nothing here; kgenome_emu_next_written still has those pages.
 */
int kgenome_emu_next_snapshot(struct kgenome_emu *e, uint32_t *it, uint64_t *va,
			  const uint8_t **bytes, uint64_t *len);

/* A forced run's regions and events (routine v2): emu_events.h. */
#include "emu_events.h"
/* The read-only observer of a run: emu_obs.h. */
#include "emu_obs.h"

/*
 * WHAT THE STUB WROTE, WHICH IS THE ENTIRE POINT.
 *
 * Walks the pages that were written to during the run, coalescing neighbours so
 * a caller gets runs rather than a page at a time. Start with *it = 0 and call
 * until it returns 0. The bytes stay owned by the emulator and are valid until
 * it is freed.
 */
int kgenome_emu_next_written(struct kgenome_emu *e, uint32_t *it, uint64_t *va,
			 const uint8_t **bytes, uint64_t *len);

/* A walk that ends early because the buffers it holds filled the page budget says so:
 * kgenome_emu_hit() has KGENOME_EMU_HIT_RUN. */

#endif /* KGENOME_EMU_H */
