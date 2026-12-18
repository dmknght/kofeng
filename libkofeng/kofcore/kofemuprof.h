/*
 * kofemuprof.h - part of koftypes.h: WHAT ONE EMULATED RUN OF AN OBJECT DID, as a person reads it (design
 * kofeng-emulator-events-v1, steps 1 and 2). kof_result.emu_profile carries one per forced run (KOF_EMU_ONLY) of the object,
 * borrowed for the callback like `lineage`.
 *
 * A PROFILE IS OBSERVATIONS, NOT CONCLUSIONS. Each group is what the emulator SAW, counted: one call site calling one
 * function through one interface with one model behind it, or one kind of execution event at one place. What the model
 * answered is said (`model`, the outcome counts), so a call answered by a stub's constant is never read as a call that
 * did something. No verdict, no score and no hypothesis is made here.
 *
 * THE VALUES are the emulator's own (libgenome phenotype/emu_obs.h, enum kgenome_emu_obs_*); a host that does not link
 * libgenome reads them through the KOF_EMU_OBS_* spellings below, which objctx_emu_obs.c holds equal to them at build
 * time.
 *
 * BOUNDS OF COST, each one said when hit: at most KOF_EMU_PROF_GROUPS groups a run (an event that would open one more is
 * counted in dropped[kind] and `overflow` is set; RUN_END is never a group, so the end is always said); a count saturates
 * at UINT32_MAX and the group says so. A group keeps the first and last seq and insn, the FIRST call's arguments and the
 * first and last answer: the order of every event cannot be recovered from a group, by design.
 */
#ifndef KOFEMUPROF_H
#define KOFEMUPROF_H

#include <stdint.h>
#include <stddef.h>

#define KOF_EMU_PROF_GROUPS 1024u

/* kind (enum kgenome_emu_obs_kind) */
#define KOF_EMU_OBS_CALL       1u
#define KOF_EMU_OBS_MEMORY     2u
#define KOF_EMU_OBS_EXEC       3u
#define KOF_EMU_OBS_IMAGE      4u
#define KOF_EMU_OBS_IO         5u
#define KOF_EMU_OBS_SEGMENT    6u
#define KOF_EMU_OBS_EXCEPTION  7u
#define KOF_EMU_OBS_RUN_END    8u
#define KOF_EMU_OBS_KINDS      9u       /* arrays indexed by kind have this many rows; row 0 is unused */
/* subkind */
#define KOF_EMU_OBS_EXEC_HANDOFF   1u   /* a forced run handed over to a region it wrote */
#define KOF_EMU_OBS_EXEC_LAYER     2u   /* execution reached a written byte in the same region */
#define KOF_EMU_OBS_EXEC_ENTER     3u   /* control is in another region than the instruction before */
#define KOF_EMU_OBS_EXEC_REWRITTEN 4u   /* a byte that ran, was written since, runs again */
#define KOF_EMU_OBS_MEM_ALLOC      1u
#define KOF_EMU_OBS_MEM_PROTECT    2u
#define KOF_EMU_OBS_MEM_FREE       3u
#define KOF_EMU_OBS_IMG_LOAD       1u   /* LoadLibrary */
#define KOF_EMU_OBS_IMG_QUERY      2u   /* GetModuleHandle */
#define KOF_EMU_OBS_IMG_RESOLVE    3u   /* GetProcAddress */
#define KOF_EMU_OBS_IO_EXPORT      1u
#define KOF_EMU_OBS_IO_PORT_IN  2u   /* faulting port access: code = port, span = width in bytes */
#define KOF_EMU_OBS_IO_PORT_OUT 3u
#define KOF_EMU_OBS_MEM_WRITE   4u   /* contiguous stores, no claim about the previous contents */
#define KOF_EMU_OBS_MEM_COPY    6u   /* completed guest copy: buf/len -> va/span, one per destination run of one prot and place
                                      * (prot, M_STACK / M_IN_ALLOC / M_IN_IMAGE); the copy's writes are not also a WRITE */
#define KOF_EMU_OBS_MEM_DECOMP  5u   /* modelled decompression: buf/len -> va/span */
#define KOF_EMU_OBS_SEG_BASE       1u   /* FS or GS given a base (arch_prctl) */
#define KOF_EMU_OBS_SEG_SELECTOR   2u   /* a selector read (mov r, cs) */
#define KOF_EMU_OBS_SEG_ACCESS     3u   /* a memory operand through FS or GS */
#define KOF_EMU_OBS_EXC_RAISED     1u
#define KOF_EMU_OBS_EXC_HANDLER    2u
#define KOF_EMU_OBS_EXC_RESUMED    3u
#define KOF_EMU_OBS_EXC_DECLINED   4u
#define KOF_EMU_OBS_EXC_FAULT_END  5u
/* EXEC flags: where (one of STACK, DYNAMIC, IMAGE, OTHER) and what was done to the byte (WRITTEN, SELF_MODIFIED: only
 * with BYTES_KNOWN; WRITTEN_PAGE without) */
#define KOF_EMU_X_STACK         0x01u
#define KOF_EMU_X_DYNAMIC       0x02u
#define KOF_EMU_X_IMAGE         0x04u
#define KOF_EMU_X_OTHER         0x08u
#define KOF_EMU_X_WRITTEN       0x10u
#define KOF_EMU_X_WRITTEN_PAGE  0x20u
#define KOF_EMU_X_SELF_MODIFIED 0x40u
#define KOF_EMU_X_BYTES_KNOWN   0x80u
#define KOF_EMU_X_IMAGE_HEAD    0x100u /* DYNAMIC: the adjacent program mappings holding pc begin with an MZ or ELF header */
/* MEMORY flags */
#define KOF_EMU_M_FILE           0x01u  /* a window onto the scanned file */
#define KOF_EMU_M_HOST           0x02u  /* made by the environment, outside any call */
#define KOF_EMU_M_EXEC_NOW       0x04u  /* PROTECT made the range executable */
#define KOF_EMU_M_WRITTEN_BEFORE 0x08u  /* PROTECT over pages the guest had written */
#define KOF_EMU_M_IMAGE_HEAD     0x10u  /* PROTECT to executable of a range that begins with an MZ or ELF header */
#define KOF_EMU_M_STACK          0x20u  /* WRITE, COPY: the destination is inside the run's stack (spills and frames, listed apart) */
#define KOF_EMU_M_IN_ALLOC       0x40u  /* WRITE, COPY: into a program mapping; a WRITE's `buf` is the mapping's start */
#define KOF_EMU_M_IN_IMAGE       0x80u  /* WRITE, COPY: into the object's image; a WRITE's `buf` is its start */
#define KOF_EMU_C_WRITTEN        0x01u  /* CALL: the run wrote the page of `text` (the argument string): built or decoded */
#define KOF_EMU_C_WIDE           0x02u  /* CALL: `text` was UTF-16LE, its low bytes are kept */
#define KOF_EMU_C_RESOLVED       0x04u  /* CALL: `text` is the name the emulator's resolver answered net_addr for, not an argument */
#define KOF_EMU_C_DNS_QUERY      0x08u  /* CALL: `text` is the name the DNS query the call sent (to port 53) asks for, not an argument */
#define KOF_EMU_C_CALLEE         0x10u  /* CALL: `text` is the called import's name (KOF_EMU_ABI_LIBC with no model; `name` NULL) */
#define KOF_EMU_C_OUT            0x20u  /* CALL: `text` is what the call wrote at argument `code` (read's buffer), not an input */
#define KOF_EMU_C_CUT            0x40u  /* CALL: the string went on past what the emulator reads of one (KOF_EMU_TEXT_MAX bytes) */
#define KOF_EMU_TEXT_MAX         4096u  /* the most of an argument string the emulator reads (text_full) */
/* CALL: what data_* holds (kof_on_emu only): PRINTED what a libc output call printed (printf family, puts, fputs, fwrite,
 * fputc, putchar, perror); BUILT the whole text a sprintf-family call made; WRITTEN the buffer of a write, pwrite64, send or
 * sendto or what a memcpy or memmove (and _chk) copied, its length argument's bytes. At most KOF_EMU_DATA_MAX kept, data_total the bytes there were. */
#define KOF_EMU_D_PRINTED        1u
#define KOF_EMU_D_BUILT          2u
#define KOF_EMU_D_WRITTEN        3u
#define KOF_EMU_DATA_MAX         (1u << 20)
/* EXCEPTION: mech of a HANDLER, and flags */
#define KOF_EMU_E_VEH    1u
#define KOF_EMU_E_SEH    2u
#define KOF_EMU_E_TABLE  3u
#define KOF_EMU_E_TOP    4u
#define KOF_EMU_E_SIGNAL 5u
#define KOF_EMU_E_RAISE  0x01u          /* raised by a call (RaiseException) */
#define KOF_EMU_E_LOOP   0x02u          /* the same fault again */
/* IMAGE: mech */
#define KOF_EMU_I_RESIDENT 1u           /* a module the environment models */
#define KOF_EMU_I_NO_IMAGE 2u           /* a handle with no image */
#define KOF_EMU_I_ABSENT   3u           /* told absent */
#define KOF_EMU_I_SELF     4u           /* the program itself */
#define KOF_EMU_I_MISS     5u           /* RESOLVE answered by the missing-import thunk */
#define KOF_EMU_PROF_TEXT  40u          /* bytes of a group's text, the NUL included (a longer name is cut: text_cut) */
/* abi (enum kgenome_emu_obs_abi) */
#define KOF_EMU_ABI_WINAPI     1u       /* a modelled Windows API */
#define KOF_EMU_ABI_WINEXPORT  2u       /* a listed Windows export */
#define KOF_EMU_ABI_LINUX      3u       /* a Linux system call */
#define KOF_EMU_ABI_NT_DIRECT  4u       /* a Windows guest's own syscall instruction */
#define KOF_EMU_ABI_LIBC       5u       /* an import of a dynamic ELF, answered by its stub */
/* model (enum kgenome_emu_obs_model) */
#define KOF_EMU_MODELLED       1u       /* a model of the call ran */
#define KOF_EMU_PARTIAL        2u       /* a fixed answer with its out-parameters written */
#define KOF_EMU_STUB           3u       /* a constant, nothing done */
#define KOF_EMU_UNMODELLED     4u       /* refused as a system refuses a call it lacks */
/* source state, per kind */
#define KOF_EMU_SRC_UNSUPPORTED 0u      /* no source of this build emits the kind */
#define KOF_EMU_SRC_ON          1u      /* emitted, nothing lost */
#define KOF_EMU_SRC_LOST        2u      /* emitted, and some of it did not fit (dropped[kind]) */

/*
 * ONE GROUP IS ONE ROW, AND A ROW IS AN EVENT OF THE PROGRAM (owner, 2026-12-16: "the call is where the event happens; the other
 * places only collect information"). The engine decides which records are rows (objctx_emu_obs.c, oc_emu_row): a call whose
 * function has a word (`cap`; its word is what the called function does), a call no model answered, control entering memory
 * the run made (EXEC, cap exec-memory), an exception raised, a port access or a buffer handed out by the program's own
 * instruction, the run's end. What happened INSIDE a call (its mapping, protect, copy, image answer) is carried by the call's
 * row (`prot`, `place`, `mech`); what the program's own instructions did that has no word (stores, segment reads,
 * entering its own code) and the phases of an exception after it was raised are the trace's (`kof_emu_trace`), never a row;
 * the end of a fault is carried by the RUN_END row (`va`, `text`). A host lists what it is given and filters nothing.
 */
struct kof_emu_obs_group {
	uint32_t kind, subkind;
	uint32_t abi, id;               /* CALL or in_call: interface and id, including the guest syscall number */
	uint32_t model;                 /* CALL */
	uint16_t cap;                   /* CALL: the capability (nucleo), 0 when the call carries none */
	uint8_t  cap_flags;             /* CALL: the flow flags the first call's arguments implied */
	uint8_t  bits;                  /* the guest's width at the first event */
	const char *name, *module;      /* CALL or in_call: static text of the emulator's tables, valid for the process; NULL when none */
	uint64_t pc;                    /* CALL: call site. EXEC: fetch address. WRITE: store or call site. */
	uint64_t src;                   /* EXEC: branch site, prior region PC or page writer by subkind */
	uint32_t from_label, to_label;  /* EXEC: the regions (0: none) */
	uint32_t count;                 /* events in the group (CALL: completed calls) */
	uint32_t n_success, n_failed, n_unknown, n_noret;   /* CALL: what the calls were told */
	uint8_t  saturated;             /* a count stopped at UINT32_MAX */
	uint8_t  n_arg, arg_count_known;/* CALL: the first call's arguments, and whether n_arg is the interface's count */
	uint8_t  stopped;               /* the run ended at an event of this group (`stop`) */
	uint8_t  from_written;          /* EXEC, IO: the first event's code was written by the run */
	uint32_t stop;                  /* enum kgenome_emu_stop, when `stopped` */
	uint64_t first_seq, last_seq, first_insn, last_insn;
	uint64_t arg[6];
	uint64_t ret_first, ret_last;   /* CALL */
	uint64_t buf, len;              /* IO: the first buffer handed out; WRITE: buf the start of what it landed in (KOF_EMU_M_IN_*) */
	/* the kinds of design step 2 (EXEC where and what, MEMORY, SEGMENT, EXCEPTION, IMAGE): see emu_obs.h for each */
	uint32_t flags;                 /* EXEC: KOF_EMU_X_*; MEMORY: KOF_EMU_M_*; EXCEPTION: KOF_EMU_E_RAISE, _LOOP; CALL: KOF_EMU_C_* */
	uint32_t region;                /* EXEC, MEMORY: the mapping record (DYNAMIC) or layout range (IMAGE), 1-based; 0 none */
	uint32_t prot;                  /* EXEC: the page's; MEMORY: the range's; CALL: of the memory the first call mapped or
	                                 * protected (0: it did neither) */
	uint32_t code;                  /* EXCEPTION: the status or signal; SEGMENT: the register (0..5 = ES..GS); CALL: the index of `text` */
	uint32_t mech;                  /* EXCEPTION HANDLER: KOF_EMU_E_VEH...; CALL: KOF_EMU_I_* of the module or address it answered */
	uint32_t exc_id;                /* EXCEPTION: the first event's exception */
	uint32_t in_call;               /* the call (call_id) the first event happened inside, 0 none */
	uint64_t va, span;              /* the first event's: EXEC the region, EXCEPTION the address; RUN_END: the fault's address */
	uint64_t target;                /* CALL: the stub; EXCEPTION: the handler */
	char     text[KOF_EMU_PROF_TEXT];   /* EXCEPTION, RUN_END: the fault's kind; CALL: the first argument that read as a string
	                                     * when the call was made; "" when none (part of the key) */
	uint8_t  text_cut;              /* the text was longer than the group keeps */
	/* EXEC: the taken branch, call or return that brought control here (the first event's), as the run decoded and executed it.
	 * via_len 0: none (a fall-through, the run's start). via_id is the decoder's instruction id (kgenome's enum kgenome_x86_id),
	 * the data a rule reads; via_code the bytes as they ran, which kof_emu_via_text spells for a person. */
	uint64_t via_at;                /* where it ran */
	uint16_t via_id;
	uint8_t  via_len, via_mode;     /* bytes; 32 or 64 */
	uint8_t  via_code[16];
	/* CALL: the socket address the call was given, read at ENTER (part of the key: two peers are two groups).
	 * net_family KOF_EMU_NET_IPV4 / _IPV6, 0 when none was read; net_port in host order; net_addr in network order
	 * (4 bytes used for IPV4, 16 for IPV6). */
	uint16_t net_family, net_port;
	uint8_t  net_addr[16];
	/* kof_on_emu only: 0 for an event; n for the record that says the last `repeat_len` events delivered happened n times more,
	 * in that order, equal in every value (their seq, insn, call index and exception index differ; first_seq..last_seq and
	 * first_insn..last_insn span the repeats; `count` is n; the other fields are the first of those events'). repeat_len 1 is
	 * one event repeated. The profile's groups leave both 0. */
	uint32_t repeat, repeat_len;
	/* CALL: bit k set when argument k is known to be one of the call's (all below n_arg when arg_count_known, else those nucleo's
	 * shape names); a report writes the others as "...". */
	uint8_t  arg_known;
	uint8_t  net_arg;               /* CALL: 1 + the argument that is the peer's address (a report writes the peer there), 0 none */
	/* APPENDED (owner, 2026-12-16: "string bị cut nặng", "lấy được đầy đủ"). kof_on_emu only, valid during the callback; the
	 * profile's groups leave them 0. text_full: the whole of `text` (which keeps its first KOF_EMU_PROF_TEXT - 1 bytes, the key
	 * a group is found by), text_full_len bytes, NUL-terminated, may hold tab, newline and carriage return; KOF_EMU_C_CUT when
	 * the emulator's own bound cut it. data: what the call printed, built or wrote (data_kind KOF_EMU_D_*, 0 none), data_len
	 * bytes, any byte, data_total how many the call produced (more only past KOF_EMU_DATA_MAX). */
	const char *text_full;
	uint32_t text_full_len;
	uint32_t data_kind;
	const uint8_t *data;
	uint64_t data_len, data_total;
	/* APPENDED (owner, 2026-12-16: one row per event, the rest is what the row carries). CALL: KOF_EMU_M_* of the memory a call of a
	 * memory word (mem-alloc, mem-copy, ...) mapped, protected or copied into - where it is (M_IN_ALLOC, M_IN_IMAGE, M_STACK) and
	 * what it held (M_IMAGE_HEAD, M_WRITTEN_BEFORE, M_FILE, M_HOST) - with its permission in `prot`; 0 when none. */
	uint32_t place;
	/* APPENDED (owner, 2026-12-16: the "#" of a row counted the emulator's events, which are not rows since one row per event).
	 * kof_on_emu: the number of this record in the run's stream, 1 for the first one delivered (a repeat's record is one too).
	 * The profile's groups: the number of the record that delivered the group's first event; 0 when none was delivered (no
	 * kof_on_emu registered). `first_seq` stays the emulator's event seq, the trace's coordinate. */
	uint64_t row;
};

#define KOF_EMU_NET_IPV4 4u
#define KOF_EMU_NET_IPV6 6u

/* The instruction a group's via_* holds, as the disassembler spells it, blanks folded ("JMP r15"); 0 and "" when none.
 * PRESENTATION ONLY: it decodes the bytes the run executed (via_code, kept as they ran) once per call, for a person; the run
 * and the profile never format (objctx_emu_obs.c). */
size_t kof_emu_via_text(const struct kof_emu_obs_group *g, char *buf, size_t cap);

/* Synchronous, read-only observations of a forced run, before grouping. Each
 * event has count == 1, except the record of a repeat: events that repeat the last 1..16 delivered, in order and equal in every
 * value, are not delivered one by one, and when the repeat ends (a different event, the run's end) ONE record says how many
 * times (`repeat`, `repeat_len`; owner 2026-12-15: a loop's same calls printed thousands of times), then what was held of an
 * unfinished cycle. Calls are delivered once at LEAVE, so sequence numbers
 * can skip ENTER. RUN_END is delivered even when profile storage filled up.
 * The object path (NULL if unavailable) and event are borrowed for this callback.
 * Do not re-enter the scanner from this callback. */
typedef void (*kof_on_emu)(const char *object, uint32_t run, const struct kof_emu_obs_group *event, void *user);

/* Ordered evidence survives grouping. seq is the revision of a WRITE, COPY or DECOMP range.
 * ALLOC/FREE delimit generations even when the next allocation uses the same address.
 * IO_EXPORT is an attempted use. Its CALL LEAVE says how the model answered.
 * For a transform, input bytes are those just before ENTER, not the later output.
 * No guest bytes or guest pointers are retained. All addresses are guest numbers. */
#define KOF_EMU_TRACE_MAX 2048u
struct kof_emu_trace {
	uint64_t seq, pc, va, span, buf, len;
	uint32_t kind, subkind, call_id, region;
	uint32_t group;                 /* 1-based, 0 for ENTER or when the group was dropped */
	uint32_t phase, outcome;        /* CALL: ENTER = 1, LEAVE = 2, outcome as below */
	uint32_t abi, id, model;        /* CALL: preserved even if LEAVE is missing or the group is full */
	uint16_t cap, row;              /* Nucleo capability and name row */
	uint8_t n_arg, arg_count_known;
	uint64_t arg[6], result;        /* CALL: raw scalar arguments, then the answer */
};

#define KOF_EMU_CALL_ENTER 1u
#define KOF_EMU_CALL_LEAVE 2u
#define KOF_EMU_SUCCESS    1u
#define KOF_EMU_FAILED     2u
#define KOF_EMU_UNKNOWN    3u
#define KOF_EMU_NO_RETURN  4u

struct kof_emu_profile {
	uint32_t size;                  /* sizeof (struct kof_emu_profile) */
	uint32_t run;                   /* 1, 2, ... among this object's forced runs */
	uint32_t emu_case;              /* the dispatch's case: 0 none, 1 unpack, 2 decrypt */
	uint8_t  ended;                 /* 1: RUN_END was observed; 0: closed when the run was released without one */
	uint8_t  overflow;              /* an event did not fit: dropped[] says which kinds */
	uint32_t stop;                  /* enum kgenome_emu_stop, when `ended` */
	uint64_t insn;                  /* instructions when the run ended or was closed */
	uint64_t events_seen;           /* every record the emulator emitted (ENTER and LEAVE counted apart) */
	uint64_t repeats;               /* events folded into a group that already existed */
	uint64_t calls_started, calls_completed, calls_incomplete;
	uint64_t unmodelled;            /* completed calls answered by a stub or refused (model STUB or UNMODELLED) */
	uint64_t dropped[KOF_EMU_OBS_KINDS];
	uint8_t  source[KOF_EMU_OBS_KINDS];     /* KOF_EMU_SRC_* */
	uint32_t n_group;
	const struct kof_emu_obs_group *group;  /* in the order first seen */
	uint32_t n_trace;
	const struct kof_emu_trace *trace;   /* prefix in event order, borrowed as long as group */
	uint64_t first_missing_seq;          /* first gap in that prefix, zero if complete */
	uint64_t bytes;                 /* what the profile holds, charged to the scan's ledger */
};

/* Find the last observed producer of the first byte of [va,va+*n) BEFORE seq.
 * Shrink *n to the contiguous prefix with that producer. Repeat at va+*n to
 * enumerate mixed inputs. NULL means unknown, including after a trace gap.
 * A FREE is a barrier, not a producer. ALLOC describes origin, not contents. */
static inline const struct kof_emu_trace *
kof_emu_source_before(const struct kof_emu_profile *p, uint64_t seq, uint64_t va, uint64_t *n)
{
	uint32_t i;

	if (!p || !n || !*n || !seq || *n - 1u > UINT64_MAX - va ||
	    (p->first_missing_seq && seq > p->first_missing_seq))
		return NULL;
	for (i = p->n_trace; i; i--) {
		const struct kof_emu_trace *t = p->trace + i - 1u;
		uint64_t left;

		if (t->seq >= seq || t->kind != KOF_EMU_OBS_MEMORY || !t->span ||
		    t->subkind == KOF_EMU_OBS_MEM_PROTECT)
			continue;
		if (t->va > va) {
			if (t->va - va < *n)
				*n = t->va - va;
			continue;
		}
		if (va - t->va >= t->span)
			continue;
		left = t->span - (va - t->va);
		if (left < *n)
			*n = left;
		return t->subkind == KOF_EMU_OBS_MEM_FREE ? NULL : t;
	}
	return NULL;
}

#endif /* KOFEMUPROF_H */
