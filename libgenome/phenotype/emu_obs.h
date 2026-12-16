#ifndef KGENOME_EMU_OBS_H
#define KGENOME_EMU_OBS_H
/*
 * emu_obs.h - part of the emulator's public surface (emu.h includes it): a READ-ONLY OBSERVER of a run, the record a
 * person reads to trace a behaviour back to the call, its arguments, what the model answered and where it was made
 * (design kofeng-emulator-events-v1, step 1). Definitions in emu_obs.c; the call points are emu_sys.c (every Windows
 * API stub and every Linux system call passes kgenome_emu_do_syscall), emu_ops.c (a Windows guest's direct syscall) and
 * emu_layer.c (the forced run's events, reported here BEFORE the event callback answers, so an event the dispatch stops
 * the run at is observed too).
 *
 * The observer decides nothing: it returns void, it is handed a const record valid for the call only, and it may not
 * call the emulator back. Off unless set; the run costs one NULL test per system call when it is off.
 *
 * WHAT IS EMITTED, by kind (kgenome_emu_obs_supported answers which; a kind no source fills is said "not supported" by a
 * consumer, not "not seen"). `in_call` on every record but CALL is the call being answered when it happened (0: the guest's
 * own instruction, or the environment's own preparation):
 *   CALL      ENTER and LEAVE of one call, one call_id; LEAVE always follows its ENTER (the call is one C call: a model that
 *             runs guest code (a handler) returns before LEAVE), and a call that ended the run has LEAVE with `stop` set
 *             and outcome NO_RETURN.
 *   EXEC      `pc` the instruction about to run, `flags` KGENOME_EMU_OBS_X_* (where it is, what was done to its byte), and
 *             the region it is in (`region`, `va`, `span`, `prot`). Subkinds: HANDOFF / LAYER, the forced run's events
 *             (emu_events.h); ENTER, control is in another region than the instruction before (the first fetch of a run
 *             included: `src` 0), `src` the last branch; REWRITTEN, a byte that ran, was written since, and runs again
 *             (byte marks: a forced run only), `src` its writer.
 *   MEMORY    ALLOC / PROTECT / FREE of [va, va+span): the mapping records (mmap, VirtualAlloc, the heaps, mremap; mprotect,
 *             VirtualProtect; munmap, VirtualFree), `prot`, `region` the record made (ALLOC), `flags` KGENOME_EMU_OBS_M_*.
 *   SEGMENT   BASE (arch_prctl set FS or GS: `code` the register, `va` the base), SELECTOR (a selector read: `va` what was
 *             answered), ACCESS (a memory operand through FS or GS: `va` the offset from the base); `code` 0..5 = ES..GS.
 *   EXCEPTION RAISED (a fault or RaiseException offered to the guest's handlers: `code` the status or signal, `va` the
 *             fault address, `text` the fault's kind), HANDLER (offered to `target` through `mech`), RESUMED (the handler
 *             continued: `pc` where), DECLINED (no handler took it), FAULT_END (the run ends at a fault: `flags`
 *             KGENOME_EMU_OBS_E_LOOP when it was the same fault again). `exc_id` joins the phases of one exception.
 *   IMAGE     LOAD (LoadLibrary, LdrLoadDll), QUERY (GetModuleHandle), RESOLVE (GetProcAddress): `text` the name the model
 *             read (NULL by ordinal), `target` the handle or address answered, `mech` KGENOME_EMU_OBS_I_*.
 *   IO        subkind EXPORT: a buffer handed out (write to fd > 2, WriteFile), `buf`, `len`, `src` the caller.
 *   RUN_END   the stop (enum kgenome_emu_stop).
 *
 * NOT EMITTED YET (owner, 2026-12-15): RUNTIME ANOMALIES, a technique the run proved, said once per run with its evidence.
 * The first missing one is API HASHING: the guest reads PEB.Ldr, walks a module's export name table and calls an address
 * that neither the loader (IAT) nor GetProcAddress handed out. Today that call is a plain CALL, indistinguishable from an
 * imported one, and the PEB read is only a SEGMENT ACCESS. (diag_apihash.c lists the APIs such a program resolves, behind
 * a static gate that encoded code hides; it states no technique and is not part of this stream.)
 * The second is EXECUTION OF AN IN-MEMORY IMAGE that no known unpacker produced (reflective or manual loading): control
 * enters a PE or ELF the run built or wrote in memory. Today only the EXEC record's IMAGE_HEAD flag hints at it (a header at
 * the start of the run of mappings), per event and with no "said once" fact, and nothing tells it apart from an unpacker's
 * hand-over to its payload.
 */
#include <stdint.h>

#define KGENOME_EMU_OBS_VERSION 4u

enum kgenome_emu_obs_kind {
	KGENOME_EMU_OBS_CALL = 1,
	KGENOME_EMU_OBS_MEMORY,
	KGENOME_EMU_OBS_EXEC,
	KGENOME_EMU_OBS_IMAGE,
	KGENOME_EMU_OBS_IO,
	KGENOME_EMU_OBS_SEGMENT,
	KGENOME_EMU_OBS_EXCEPTION,
	KGENOME_EMU_OBS_RUN_END,
	KGENOME_EMU_OBS_KINDS                   /* one past the last */
};
#define KGENOME_EMU_OBS_EXEC_HANDOFF   1u
#define KGENOME_EMU_OBS_EXEC_LAYER     2u
#define KGENOME_EMU_OBS_EXEC_ENTER     3u
#define KGENOME_EMU_OBS_EXEC_REWRITTEN 4u
#define KGENOME_EMU_OBS_MEM_ALLOC      1u
#define KGENOME_EMU_OBS_MEM_PROTECT    2u
#define KGENOME_EMU_OBS_MEM_FREE       3u
#define KGENOME_EMU_OBS_IMG_LOAD       1u
#define KGENOME_EMU_OBS_IMG_QUERY      2u
#define KGENOME_EMU_OBS_IMG_RESOLVE    3u
#define KGENOME_EMU_OBS_IO_EXPORT      1u
#define KGENOME_EMU_OBS_IO_PORT_IN  2u   /* faulting port access: code = port, span = width in bytes */
#define KGENOME_EMU_OBS_IO_PORT_OUT 3u
#define KGENOME_EMU_OBS_MEM_WRITE   4u   /* contiguous stores, no claim about the previous contents */
#define KGENOME_EMU_OBS_MEM_COPY    6u   /* completed guest copy: buf/len -> va/span, one per destination run of one prot and place
                                             * (prot, M_STACK / M_IN_ALLOC / M_IN_IMAGE); the copy's writes are not also a WRITE */
#define KGENOME_EMU_OBS_MEM_DECOMP  5u   /* modelled decompression: buf/len -> va/span */
#define KGENOME_EMU_OBS_SEG_BASE       1u
#define KGENOME_EMU_OBS_SEG_SELECTOR   2u
#define KGENOME_EMU_OBS_SEG_ACCESS     3u
#define KGENOME_EMU_OBS_EXC_RAISED     1u
#define KGENOME_EMU_OBS_EXC_HANDLER    2u
#define KGENOME_EMU_OBS_EXC_RESUMED    3u
#define KGENOME_EMU_OBS_EXC_DECLINED   4u
#define KGENOME_EMU_OBS_EXC_FAULT_END  5u

/*
 * EXEC flags. Where: exactly one of STACK (the stack range the run was given), DYNAMIC (a live mapping record the run made:
 * mmap, VirtualAlloc, a heap), IMAGE (the object's own layout, or the image range) and OTHER (the environment's pages, or
 * memory nobody described). A record unmapped and mapped again is another `region`, so two generations never share one.
 * What was done to the byte at pc: WRITTEN (the guest wrote it), SELF_MODIFIED (it ran, was written since, and runs again);
 * both are read from the forced run's byte marks and are meaningful only with BYTES_KNOWN; without them WRITTEN_PAGE says
 * the guest wrote somewhere on the page. IMAGE_HEAD (DYNAMIC only): the first bytes of the run of adjacent live
 * program mappings that holds pc (a loader maps an image a segment at a time), at the fetch, are an executable's header ("MZ" or "\177ELF"); read from a page already present, never one made for the question.
 */
#define KGENOME_EMU_OBS_X_STACK         0x01u
#define KGENOME_EMU_OBS_X_DYNAMIC       0x02u
#define KGENOME_EMU_OBS_X_IMAGE         0x04u
#define KGENOME_EMU_OBS_X_OTHER         0x08u
#define KGENOME_EMU_OBS_X_WRITTEN       0x10u
#define KGENOME_EMU_OBS_X_WRITTEN_PAGE  0x20u
#define KGENOME_EMU_OBS_X_SELF_MODIFIED 0x40u
#define KGENOME_EMU_OBS_X_BYTES_KNOWN   0x80u
#define KGENOME_EMU_OBS_X_IMAGE_HEAD    0x100u
#define KGENOME_EMU_OBS_X_WHERE (KGENOME_EMU_OBS_X_STACK | KGENOME_EMU_OBS_X_DYNAMIC | KGENOME_EMU_OBS_X_IMAGE | KGENOME_EMU_OBS_X_OTHER)
/* MEMORY flags: FILE a window onto the scanned file; HOST made by the environment outside any call; EXEC_NOW a PROTECT that
 * made the range executable; WRITTEN_BEFORE a PROTECT over pages the guest had written. */
#define KGENOME_EMU_OBS_M_FILE           0x01u
#define KGENOME_EMU_OBS_M_HOST           0x02u
#define KGENOME_EMU_OBS_M_EXEC_NOW       0x04u
#define KGENOME_EMU_OBS_M_WRITTEN_BEFORE 0x08u
#define KGENOME_EMU_OBS_M_IMAGE_HEAD     0x10u  /* a PROTECT to executable of a range that begins with an MZ or ELF header */
#define KGENOME_EMU_OBS_M_STACK          0x20u  /* a WRITE (or COPY destination) inside the stack the run was given */
#define KGENOME_EMU_OBS_M_IN_ALLOC       0x40u  /* a WRITE (or COPY destination) into a program mapping; a WRITE's `buf` is the mapping's start */
#define KGENOME_EMU_OBS_M_IN_IMAGE       0x80u  /* a WRITE (or COPY destination) into the object's image; a WRITE's `buf` is its start */
/* CALL: `text` is the first KNOWN argument (arg_known) that reads as a string when the call is made (at least 4 printable
 * characters - tab, newline and carriage return count - ending in a NUL, or cut at KGENOME_EMU_OBS_TEXT_MAX bytes and flagged
 * C_CUT; pages already present only), `code` its index. Said at ENTER; on
 * LEAVE it is read again, and when the call changed those bytes it is what the call wrote there (C_OUT), or gone. */
#define KGENOME_EMU_OBS_C_WRITTEN        0x01u  /* the run wrote the string's page: built or decoded while it ran */
#define KGENOME_EMU_OBS_C_WIDE           0x02u  /* the string is UTF-16LE; `text` holds its low bytes */
#define KGENOME_EMU_OBS_C_RESOLVED       0x04u  /* `text` is not an argument: the name the environment's resolver answered net_addr for */
#define KGENOME_EMU_OBS_C_DNS_QUERY      0x08u  /* `text` is not an argument: the name the DNS query sent to port 53 asks for */
#define KGENOME_EMU_OBS_C_CALLEE         0x10u  /* `text` is not an argument: the name of the called import, which has no static
						 * name (ABI_LIBC with no model); no argument string is read for such a call */
#define KGENOME_EMU_OBS_C_OUT            0x20u  /* LEAVE: `text` is what the call wrote at argument `code` (read's buffer), not its
						 * input: the bytes there before the call were not the call's argument */
#define KGENOME_EMU_OBS_C_CUT            0x40u  /* `text` is the first KGENOME_EMU_OBS_TEXT_MAX bytes of a longer string */
/* The longest argument string a record carries (owner, 2026-12-16 "string bị cut nặng": it was 63 bytes and stopped at a
 * newline). A cost bound on a guest's unterminated bytes, read once per call; a longer one is cut and flagged C_CUT. */
#define KGENOME_EMU_OBS_TEXT_MAX         4096u
/* CALL LEAVE: what `data` holds (owner, 2026-12-16: "format text, put ... lấy được chính xác"). PRINTED the bytes a libc
 * output call printed (the printf family's expansion, puts with its newline, fputs, fwrite, fputc, putchar, perror); BUILT the
 * whole expansion a sprintf-family call made (the whole text, also where snprintf's size cut what it stored); WRITTEN the
 * buffer a write, pwrite64, send or sendto was given, or what a memcpy or memmove (and their _chk forms) copied, its length
 * argument's bytes. */
#define KGENOME_EMU_OBS_D_PRINTED        1u
#define KGENOME_EMU_OBS_D_BUILT          2u
#define KGENOME_EMU_OBS_D_WRITTEN        3u
/* The most bytes `data` carries; `data_total` says how many there were. A cost bound (the printf family produces at most as
 * much), reported, never silent. */
#define KGENOME_EMU_OBS_DATA_MAX         (1u << 20)
/* EXCEPTION: `mech` of a HANDLER; `flags` */
#define KGENOME_EMU_OBS_E_VEH    1u             /* a vectored handler */
#define KGENOME_EMU_OBS_E_SEH    2u             /* the FS:[0] chain (i386) */
#define KGENOME_EMU_OBS_E_TABLE  3u             /* the faulting function's unwind record (x64) */
#define KGENOME_EMU_OBS_E_TOP    4u             /* the top level filter */
#define KGENOME_EMU_OBS_E_SIGNAL 5u             /* a Linux signal handler (rt_sigaction) */
#define KGENOME_EMU_OBS_E_RAISE  0x01u          /* flags: raised by a call (RaiseException), not by an instruction */
#define KGENOME_EMU_OBS_E_LOOP   0x02u          /* flags: FAULT_END of the same fault again, or a handler's own fault too deep */
/* IMAGE: `mech` */
#define KGENOME_EMU_OBS_I_RESIDENT 1u           /* a module this environment models (its exports are stubs) */
#define KGENOME_EMU_OBS_I_NO_IMAGE 2u           /* a handle with no image (every name answered by the missing-import thunk) */
#define KGENOME_EMU_OBS_I_ABSENT   3u           /* told absent: 0 (an analysis tool's library, a full table, a name not found) */
#define KGENOME_EMU_OBS_I_SELF     4u           /* the program itself (GetModuleHandle(NULL)) */
#define KGENOME_EMU_OBS_I_MISS     5u           /* RESOLVE: answered by the missing-import thunk */

enum kgenome_emu_obs_phase { KGENOME_EMU_OBS_ENTER = 1, KGENOME_EMU_OBS_LEAVE };

/* Which interface the call came through. */
enum kgenome_emu_obs_abi {
	KGENOME_EMU_OBS_ABI_WINAPI = 1,         /* a modelled Windows API (id: kgenome_emu_win_api_name) */
	KGENOME_EMU_OBS_ABI_WINEXPORT,          /* a listed export (id: kgenome_emu_win_export_at's flat index) */
	KGENOME_EMU_OBS_ABI_LINUX,              /* a Linux system call (id: the number as the guest gave it; `bits` its table) */
	KGENOME_EMU_OBS_ABI_NT_DIRECT,          /* a Windows guest's own syscall instruction (id: the service number) */
	KGENOME_EMU_OBS_ABI_LIBC                /* an import of a dynamic ELF answered by its stub (id: the stub; `name` a modelled
						 * one's, NULL with the import's own spelling in `text` and C_CALLEE for the rest) */
};

/* What answered it. */
enum kgenome_emu_obs_model {
	KGENOME_EMU_OBS_MODELLED = 1,           /* a model of the call ran */
	KGENOME_EMU_OBS_PARTIAL,                /* a fixed answer with its out-parameters written (a Zw alias, IsWow64Process...) */
	KGENOME_EMU_OBS_STUB,                   /* a name with a stub and no model: answered a constant, nothing done */
	KGENOME_EMU_OBS_UNMODELLED              /* refused as the system refuses a call it lacks (ENOSYS, STATUS_INVALID_SYSTEM_SERVICE) */
};

/* What the guest was told, read by the call's contract (nucleo's result kind, or a Linux errno). UNKNOWN when the
 * contract says nothing (a value, a void, a name with no row) or the answer was a stub's constant. */
enum kgenome_emu_obs_outcome {
	KGENOME_EMU_OBS_SUCCESS = 1,
	KGENOME_EMU_OBS_FAILED,
	KGENOME_EMU_OBS_UNKNOWN,
	KGENOME_EMU_OBS_NO_RETURN
};

#define KGENOME_EMU_OBS_ARGS 6u

struct kgenome_emu_obs_ev {
	uint32_t size;                          /* sizeof the record the lib filled (a reader reads no member past it) */
	uint32_t kind, subkind, phase;
	uint64_t seq;                           /* 1, 2, ... in the order emitted, per run */
	uint64_t insn;                          /* instructions run when emitted */
	uint32_t call_id;                       /* CALL: 1, 2, ... per run, shared by ENTER and LEAVE; 0 otherwise */
	uint32_t abi, id, bits;                 /* CALL or in_call: interface and id. bits is the guest width. */
	const char *name, *module;              /* CALL or in_call: the lib's own table strings (static, valid for the process); NULL when none */
	uint16_t cap, row;                      /* CALL: nucleo capability (refined by the arguments) and row, 0 when none; EXEC: exec-memory
	                                         * when control entered memory the run made (emu_obs.c, obs_exec_cap), else 0 */
	uint8_t  cap_flags;                     /* CALL: the flow flags the arguments imply (nucleo) */
	uint8_t  n_arg;                         /* CALL: arguments read into arg[] */
	uint8_t  arg_count_known;               /* CALL: 1 when n_arg is the interface's count, 0 when the count is unknown (4 read) */
	uint8_t  stopped;                       /* LEAVE: the call ended the run; RUN_END: 1. `stop` says how */
	uint32_t model, outcome;                /* CALL: set on ENTER (model as far as known) and final on LEAVE */
	uint64_t pc;                            /* CALL: the call site (Windows: the CALL into the stub; Linux: the syscall instruction);
	                                         * EXEC: the instruction about to run. WRITE: the store or call site. */
	uint64_t target;                        /* CALL: the stub's address (Windows), else 0 */
	uint64_t src;                           /* EXEC: branch site, prior region PC or page writer by subkind */
	uint64_t arg[KGENOME_EMU_OBS_ARGS];
	uint64_t ret;                           /* LEAVE */
	uint32_t stop;                          /* when `stopped`: enum kgenome_emu_stop */
	uint32_t from_label, to_label;          /* EXEC */
	int      from_written;                  /* EXEC, IO: the code that did it was written by the run */
	uint64_t buf, len;                      /* IO; COPY, DECOMP: the input; WRITE: buf the start of what it landed in (M_IN_*) */
	/* the members below were added with the EXEC, MEMORY, SEGMENT, EXCEPTION and IMAGE sources (`size` covers them) */
	uint32_t flags;                         /* EXEC: X_*; MEMORY: M_*; EXCEPTION: E_RAISE, E_LOOP; CALL: C_* */
	uint32_t region;                        /* EXEC, MEMORY: the mapping record (1-based), 0 when none */
	uint64_t va, span;                      /* EXEC: the region; MEMORY: the range; SEGMENT, EXCEPTION: see the kinds above */
	uint32_t prot;                          /* EXEC: the page's; MEMORY: the range's (KGENOME_EMU_R / W / X) */
	uint32_t code;                          /* EXCEPTION: the status or signal; SEGMENT: the register; CALL: the index of `text` */
	uint32_t exc_id;                        /* EXCEPTION: 1, 2, ... per run, shared by the phases of one */
	uint32_t mech;                          /* EXCEPTION HANDLER: E_VEH...; IMAGE: I_* */
	uint32_t in_call;                       /* the call_id being answered when this happened, 0 when none */
	const char *text;                       /* IMAGE: the name; EXCEPTION: the fault's kind; CALL: an argument string (C_*).
	                                         * Valid during the callback only */
	/* EXEC: the taken branch, call or return that brought control here, as the run decoded and executed it (via_len 0: the
	 * instruction before fell through, or the run just started): where it ran, the decoder's instruction id (enum
	 * kgenome_x86_id), its length, the mode (32, 64) and its bytes as they ran (via_code, valid during the callback only). */
	uint64_t via_at;
	uint16_t via_id;
	uint8_t  via_len, via_mode;
	const uint8_t *via_code;
	/* CALL: the socket address the call was given (connect, bind: argument 1; sendto: argument 4; i386 socketcall: the same
	 * slot of its argument array), read from guest memory at ENTER, before the answer. net_family KGENOME_EMU_OBS_NET_*
	 * (0: none read: no such argument, unmapped, or a family other than these two); net_port in host order; net_addr the
	 * address in network order (4 bytes used for IPV4, 16 for IPV6). */
	uint16_t net_family, net_port;
	uint8_t  net_addr[16];
	/* CALL: bit k set when argument k is known to be one of the call's: every one below n_arg when arg_count_known, otherwise
	 * those nucleo's shape of the call gives a role (read: fd 0, buffer 1). A position not set is not known to be an argument. */
	uint8_t  arg_known;
	/* CALL: 1 + the argument that IS the socket address net_* was read from (connect 2, sendto 5), 0 when the address is no
	 * argument of the call (i386 socketcall: a word of the array its second argument points at) or none was read. */
	uint8_t  net_arg;
	/* CALL LEAVE: the bytes the call printed, built or wrote (data_kind KGENOME_EMU_OBS_D_*, 0 none): data_len of them at
	 * `data` (valid during the callback only, not NUL-terminated, any byte), data_total how many the call produced (more than
	 * data_len only past KGENOME_EMU_OBS_DATA_MAX or when the copy could not be allocated). */
	uint32_t data_kind;
	const uint8_t *data;
	uint64_t data_len, data_total;
};

#define KGENOME_EMU_OBS_NET_IPV4 4u
#define KGENOME_EMU_OBS_NET_IPV6 6u

struct kgenome_emu;
typedef void (*kgenome_emu_obs_fn)(void *user, const struct kgenome_emu_obs_ev *ev);
struct kgenome_emu_observer {
	uint32_t size;                          /* sizeof (struct kgenome_emu_observer) */
	kgenome_emu_obs_fn fn;
	void *user;
};
/* On (NULL: off). Copied; refused (off) when `size` is not this header's. Restarts seq and call_id. */
void kgenome_emu_set_observer(struct kgenome_emu *e, const struct kgenome_emu_observer *o);
/* 1 when a source of this build emits `kind` (every kind but 0 and KINDS); 0 for the others. IO reports exported buffers and
 * attempted IN/OUT, separately from the resulting privilege fault. */
int kgenome_emu_obs_supported(uint32_t kind);

#endif /* KGENOME_EMU_OBS_H */
