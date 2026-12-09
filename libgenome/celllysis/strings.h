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
