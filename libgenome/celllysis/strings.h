/*
 * strings.h - THE STRINGS A PROGRAM'S CODE NAMES, read as an OBSERVER of the walk's one decode (fix_pipe P5, 2026-12-07).
 *
 * Owner (2026-12-06): "collect hết string rồi mới norm string ấy" (collect every string first, then normalise those strings); "String sẽ detect theo nạp
 * vào symbol hoặc nạp stack" (an address loaded by the code, or a string built on the stack); "cover luôn tất cả các arch còn lại"; blocks are cut once by
 * the walk and the trace is not a store. So this reads each instruction the walk decodes, once, as the walk hands it over, and keeps no instruction: it
 * decodes nothing and reads no code byte except the one word an ARM64 `adr`/`adrp` is told apart by.
 *
 * WHAT IT SAYS, through the caller's callbacks (it keeps no list):
 *   place  the FILE OFFSET of a datum the code names by its address (the caller's map turns the address into the offset; an address with no byte in
 *          the file is not said): an x86 immediate, absolute or rip-relative operand; a RISC constant completed in a register (adrp+add, lui+addiu,
 *          lis+addi, movw+movt, movz+movk); a literal-pool or GOT word loaded into a register. Only the place: owner 2026-12-07, "gom string ban đầu chỉ
 *          lấy size và offset vị trí string" - the size is the engine's (the next place), the bytes are read later through the engine's map.
 *   built  a string the code BUILDS on the stack (stores of constants to adjacent slots of sp or fp), with its bytes in memory order and the code range
 *          of the stores that made it [first, end): it has no range in the file, so its value is collected at once (owner: "trường hợp string stack kiểu
 *          push thì xử lý collect luôn").
 * Which named address is a string, and how far it goes, is the engine's (the ranges, DESIGN_P5_STRINGS.md §2.3); this says only what the code names.
 *
 * ONE TABLE OF ARCHITECTURES (owner: "dispatch theo arch"): a row per instruction set with its stack and frame registers, the base a pc-relative operand
 * is measured from, its zero register and its handler. An architecture with no row is KGENOME_UNSUPPORTED from kgenome_strings_begin, never "none".
 *
 * WIDTH AND BYTE ORDER COME FROM THE OBJECT, handed in by the caller from kgenome_obj_ptr_size and kgenome_obj_big_endian (genotype/image/obj.h): this
 * file decides neither (PTRW-ARCH-1A..1D: the width already has other carriers; this is not a fourth). The width is the size of a word read from a literal
 * pool or a GOT entry when the instruction does not say; the order is how a pool word and a stack store are laid out in memory.
 *
 * NAMED LIMITS, each with the next algorithm:
 *   - Thumb: the walk reads one instruction set a space (A32) - UNSUPPORTED as a row (PIPE-14); next: the walk reading Thumb.
 *   - MIPS $gp-relative GOT loads need the value of $gp (`req.gp`); with 0 they are not followed (counted in `limit_gp`). Next: the walk's own $gp.
 *   - PPC64 TOC (r2)-relative loads: not followed (counted in `limit_toc`). Next: the TOC base from .TOC. / the ABI.
 *   - a constant built through memory or across a call is not tracked (a call forgets the registers); a string stored with `stp` is not read.
 *   - one `push imm32` is not a string (STACKSTR-PUSH-ONE, laptop: text read as code makes one of every "h" and four letters); two or more are.
 */
#ifndef KGENOME_CELLLYSIS_STRINGS_H
#define KGENOME_CELLLYSIS_STRINGS_H

#include <stdint.h>

#include <celllysis/cell.h>
#include "../kgenome_status.h"

/*
 * The fewest printable characters a stack string has. 4 is the laptop's value, measured on ONE sample (STACKSTR-MIN-ONE-SAMPLE).
 * TODO(owner): measure on the corpora (the owner: "optimize sau dựa vào thực tế").
 */
#define KGENOME_STRINGS_STACK_MIN 4u

/*
 * The bytes one stack run may span: a DoS bound on one run's buffer, not on what is kept. A store outside the window ends the run and starts a new
 * one there (the evidence is split, not dropped).
 */
#define KGENOME_STRINGS_RUN 512u

/* How many branches keep what the registers held for the path that starts at their target (strings.c use_path_start). */
#define KGENOME_STRINGS_SNAPS 32u
/* How many slots of the frame the observer remembers a place in (an unoptimised program keeps its pointers there). */
#define KGENOME_STRINGS_SLOTS 16u

/*
 * HOW A PLACE IS USED, read from the same decode (owner 2026-12-09: "từ disasm kể cả file thường và file stripped static vẫn detect được đúng dạng data được sử dụng").
 *
 * A place says WHERE a datum is. What the code DOES with it says what the datum is, and needs no symbol, no size and no terminator (a stripped static object has
 * none of them, and a variable may be binary): a byte read at index i is a char array or a byte table; an element read at scale 8 is a table of 8-byte values or
 * of pointers; a row multiplied by a constant before it is added is a table of rows of that stride; an address that only goes to a call is a buffer or a string.
 * Content then confirms (celllysis/datakind.h); this says what the instructions did.
 *
 * ONE RECORD PER ACCESS, said through `cb->use` (the caller keeps the sum: kgenome_use_merge; nothing here holds a list):
 *   how     ADDR  the address was taken (lea, mov reg, imm, push imm, a pc-relative operand): the datum is reached through a pointer;
 *           LOAD / STORE  an access of `width` bytes at the place (+ `disp`), through a register that held it or directly;
 *           DEREF a value LOADED from the place (of the pointer's size) was used as an address (a base, an argument): the place holds a pointer;
 *           STEP  a register that held the place was advanced by `width` bytes right after an access of that width (a pointer walked along an array: `mov rdi,[rbx]; add rbx,8`);
 *           ARG   a register that held the place was an argument of a call (rdi rsi rdx rcx r8 r9), or a pushed argument (x86-32).
 *   scale   the index scale of the access (1, 2, 4, 8), 0 when it was not indexed;
 *   stride  the constant the index was multiplied by (imul, shl) before it was added to the address: the size of a row. 0: none seen;
 *   bound   the immediate the index register was last compared with: a count, or the last index. 0: none seen. Said as it was, not adjusted.
 *
 * NAMED LIMITS: x86 and x86-64 only (kgenome_strings_use_supported; every other architecture says nothing, and the answer is "not asked", never "none"); a pointer
 * kept in memory (spilled to the stack) is not followed; a register copied through memory loses its place; an address built by arithmetic other than add, lea,
 * imul and shl is dropped; two places in one register are not told apart (the last one set wins).
 */
enum kgenome_use_how { KGENOME_USE_ADDR = 1, KGENOME_USE_LOAD, KGENOME_USE_STORE, KGENOME_USE_ARG, KGENOME_USE_DEREF, KGENOME_USE_STEP };

struct kgenome_strings_use {
	uint64_t off;           /* the place: a file offset, as `place` says it */
	int32_t  disp;          /* bytes from the place to the access (a field of a record, an offset into the datum) */
	uint32_t stride;
	uint32_t bound;
	uint8_t  how;           /* enum kgenome_use_how */
	uint8_t  width;         /* bytes the access moves; 0 for ADDR and ARG */
	uint8_t  scale;
	uint8_t  _pad;
};

/* WHAT ONE PLACE WAS USED FOR, summed by the caller over every record it was given. Plain data: 40 bytes. */
struct kgenome_use_sum {
	uint32_t n;             /* records merged */
	uint32_t n_addr, n_arg, n_deref, n_load, n_store, n_indexed, n_disp, n_step;
	uint8_t  step_w;                /* bit per width, as load_w: the widths a pointer was advanced by after an access of that width */
	int32_t  dmin, dmax;            /* the lowest and the highest offset from the place an access was made at */
	uint8_t  misaligned;            /* an access at an offset that is not a multiple of its width */
	uint32_t stride, bound; /* the largest seen */
	uint8_t  load_w, store_w;       /* bit per width: 1 -> bit 0, 2 -> bit 1, 4 -> bit 2, 8 -> bit 3 */
	uint8_t  scale_mask;            /* bit per scale, same bits */
	uint8_t  _pad;
};

/* What the instructions say the datum is, from a kgenome_use_sum. Content confirms it; this never reads a byte of the datum. */
enum kgenome_use_kind {
	KGENOME_UK_NONE = 0,    /* no record */
	KGENOME_UK_ADDR,        /* the address was taken and nothing was seen done with it */
	KGENOME_UK_ARG,         /* the address was only passed to a call: a buffer or a string */
	KGENOME_UK_SCALAR,      /* one value read or written in place */
	KGENOME_UK_STRUCT,      /* several fields (accesses at offsets, or of mixed widths) */
	KGENOME_UK_BYTES,       /* bytes read one at a time: a char array, a string, a byte table */
	KGENOME_UK_WORDS,       /* elements of 2, 4 or 8 bytes read by index: a table of numbers */
	KGENOME_UK_PTRS,        /* elements of the object's pointer size read by index: a table of pointers (or of numbers that wide) */
	KGENOME_UK_ROWS,        /* rows of `stride` bytes: a two-dimensional array (bytes read inside a row, or the row passed whole) */
	KGENOME_UK_PTRVAR       /* one pointer-sized value that the code followed as an address: a variable that holds a pointer */
};

/* 1 when the architecture's instructions are read for use records; 0: no `use` record will be said for it. */
int  kgenome_strings_use_supported(unsigned arch);
void kgenome_use_merge(struct kgenome_use_sum *sum, const struct kgenome_strings_use *u);
/* `ptr` is the object's pointer size (4 or 8). */
enum kgenome_use_kind kgenome_use_kind_of(const struct kgenome_use_sum *sum, unsigned ptr);

/* A register that holds a place, or a pointer made from one: the place, the bytes added to it, the index scale, stride and bound carried with it. Observer state. */
struct kgenome_strings_ptr {
	uint64_t off;
	int64_t  disp;
	uint32_t stride, bound;
	uint8_t  scale;
};

/* A slot of the frame that holds a place. Observer state. */
struct kgenome_strings_slot {
	uint64_t key;                           /* the frame register and the displacement */
	struct kgenome_strings_ptr pl;
	uint8_t  used;
};

/* What the registers held at a branch, for the path that starts at its target. Observer state. */
struct kgenome_strings_snap {
	uint64_t key;                           /* the target's file offset + 1; 0: empty */
	uint16_t pl_ok, ld_ok;
	struct kgenome_strings_ptr pl[16];
	uint32_t mulc[16], mroot[16], cmpc[16];
	uint64_t ld[16];
	struct kgenome_strings_slot slot[KGENOME_STRINGS_SLOTS];
};

struct kgenome_strings_built {
	uint64_t       first, end;      /* the code offsets of the first store and the end of the last one */
	const uint8_t *bytes;           /* the text, without the NULs that end it; valid during the call */
	uint32_t       n;
};

/* The caller's: each answers 1 when it kept the fact, 0 when it refused (then the observer stops and says OVER_BUDGET: what was kept is partial). */
struct kgenome_strings_cb {
	int  (*place)(void *user, uint64_t off);
	int  (*built)(void *user, const struct kgenome_strings_built *b);
	void  *user;
	int  (*use)(void *user, const struct kgenome_strings_use *u);     /* NULL: how a place is used is not asked */
};

/* One request: the object's architecture, its width and order, its bytes and the map from an address to a file offset (the walk's cell space). */
struct kgenome_strings_req {
	unsigned                          arch;     /* enum kgenome_arch */
	unsigned                          ptr;      /* 4 or 8: kgenome_obj_ptr_size */
	int                               be;       /* the DATA is big-endian: kgenome_obj_big_endian */
	const uint8_t                    *base;     /* the object's bytes */
	uint64_t                          size;
	uint64_t                        (*off_of_va)(void *priv, uint64_t va);  /* the cell space's map (celllysis.h); KGENOME_BROKEN: no byte of the file */
	void                             *priv;
	uint64_t                          gp;       /* MIPS: the value of $gp, 0 when unknown */
	const struct kgenome_strings_cb  *cb;
};

struct kgenome_strings_row;

/* The observer's state: the caller's (on its stack or in its walk), set up by kgenome_strings_begin. Plain data, no allocation. */
struct kgenome_strings {
	const struct kgenome_strings_row *row;
	struct kgenome_strings_req        rq;
	enum kgenome_status               st;
	uint64_t                          last;             /* the offset said last: a repeat of it is not said again */
	uint64_t                          at;               /* the offset of the instruction being read: a callback may read it, it is the SITE of the place or use it is told (the engine attributes a datum to the function that names it) */
	uint32_t                          reg_ok;           /* bit r: reg_val[r] is a constant this observer built */
	uint64_t                          reg_val[32];
	uint64_t                          n_named, n_built, limit_gp, limit_toc;
	struct {
		int      on;
		uint8_t  base;                          /* the register the slots are relative to; 0xff: pushes */
		int64_t  anchor, push_disp;
		uint64_t first, end;
		uint32_t n_put, lo, hi;
		uint8_t  buf[KGENOME_STRINGS_RUN], have[KGENOME_STRINGS_RUN];
	} run;
	/* how a place is used (x86, x86-64): the registers that hold a place, what an index was multiplied by and compared with */
	struct kgenome_strings_ptr        pl[16];
	uint32_t                          mulc[16], mroot[16], cmpc[16];     /* a register as a multiple of a value: the value, the constant; what it was compared with */
	uint32_t                          root_n;
	uint8_t                           accw[16];             /* the width of the last access made through register r, while it holds a place */
	struct kgenome_strings_slot       slot[KGENOME_STRINGS_SLOTS];
	unsigned                          slot_next;
	uint16_t                          pl_ok;
	uint64_t                          n_use;
	uint16_t                          ld_ok;                /* bit r: r was loaded from the place ld[r] */
	uint64_t                          ld[16];
	struct kgenome_strings_snap       snap[KGENOME_STRINGS_SNAPS];
	unsigned                          snap_next;
};

/* Does the architecture have a row: 1 or 0. The ONE answer the engine asks (no list of its own: INV-DATAREF-GATE-TWICE). */
int kgenome_strings_supported(unsigned arch);
/* Set `s` up for one object. KGENOME_UNSUPPORTED: no row for rq->arch; KGENOME_BAD_INPUT: no callbacks, no map, or a width other than 4 or 8. */
enum kgenome_status kgenome_strings_begin(struct kgenome_strings *s, const struct kgenome_strings_req *rq);
/* One decoded instruction, in the order the walk reads them; `path_start` 1 at the first instruction of a path (what was built before does not reach it). */
void kgenome_strings_feed(struct kgenome_strings *s, const struct kgenome_cell_insn *in, int path_start);
/* The walk is over: a run still open is said. The state: OK, or OVER_BUDGET when a callback refused. */
enum kgenome_status kgenome_strings_end(struct kgenome_strings *s);

#endif /* KGENOME_CELLLYSIS_STRINGS_H */
